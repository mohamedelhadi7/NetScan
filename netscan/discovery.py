"""Step 1 - Host discovery: which devices are alive on the network?

Techniques used (all standard, non-intrusive):
  * ICMP echo ("ping") through the operating system's ping command
  * TCP probe: if a port answers OR actively refuses, a device exists there
  * ARP table: the OS remembers IP -> MAC pairs of devices it talked to
"""
import errno
import ipaddress
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

from . import fastnet
from .data import OUI, PROBE_PORTS

WINDOWS = platform.system() == "Windows"
REFUSED = {errno.ECONNREFUSED, 10061}  # 10061 = WSAECONNREFUSED on Windows
MAX_AUTO = 1024     # biggest range scanned automatically (a /22)
MAX_TARGET = 65536  # biggest range you can ask for explicitly (a /16)


def _run(cmd, timeout=6):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="ignore",
                              timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def local_ip():
    """Our own address. Connecting a UDP socket sends no packets; it only
    asks the OS which interface it *would* use."""
    # Ask for the route to a public address first: that is the adapter that
    # really leads to the internet (Wi-Fi/Ethernet), not a virtual one.
    for probe in ("8.8.8.8", "10.255.255.255"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((probe, 80))
            ip = s.getsockname()[0]
            if not ip.startswith(("0.", "127.")):
                return ip
        except OSError:
            pass
        finally:
            s.close()
    return "127.0.0.1"


# Adapters created by virtual machines, WSL, Docker or VPN software. They are
# real networks, but tiny and internal - not the network the user means.
VIRTUAL = re.compile(r"vEthernet|WSL|Hyper-V|VMware|VirtualBox|Docker|vboxnet|vmnet|virbr|docker\d|br-|veth|"
                     r"Loopback|Bluetooth|ZeroTier|Tailscale|Npcap|VPN|TAP|TUN|Wintun|WireGuard|OpenVPN|v2ray|xray|"
                     r"Outline|Hiddify|Clash|sing-box|Amnezia|utun|ppp|wg\d|VmVApp", re.I)
# Names of real, physical adapters (English and Russian Windows, Linux, macOS)
PHYSICAL = re.compile(r"Wi-?Fi|Wireless|WLAN|Ethernet|Беспроводная|Подключение по локальной сети|^wl|^eth|^en\d|^enp", re.I)


def _from_mask(ip, mask):
    """'192.168.1.5' + '255.255.255.0' (or hex '0xffffff00') -> '192.168.1.0/24'."""
    if mask.lower().startswith("0x"):
        mask = str(ipaddress.IPv4Address(int(mask, 16)))
    return str(ipaddress.ip_network(f"{ip}/{mask}", strict=False))


def local_networks():
    """Every IPv4 network this computer is connected to, as a list of dicts:
    {"ip": our address there, "network": "192.168.1.0/24", "size": 254}.

    The subnet mask (the "/24" part) says how big the network is. It is read
    from the operating system instead of being guessed, so the tool scans the
    right range on home Wi-Fi, university/office networks and phone hotspots.
    """
    found = []  # (adapter name, ip, mask)
    if WINDOWS:
        # PowerShell gives the same output on every Windows language (Russian, French...)
        out = _run(["powershell", "-NoProfile", "-Command",
                    "Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { $_.InterfaceAlias + '|' + $_.IPAddress + '/' + $_.PrefixLength }"])
        found = re.findall(r"(?m)^(?:(.*?)\|)?(\d+\.\d+\.\d+\.\d+)/(\d+)", out)
        if not found:  # fallback: pair each address in ipconfig with the mask that follows it
            quads = re.findall(r"\d+\.\d+\.\d+\.\d+", _run(["ipconfig"]))
            found = [("", a, b) for a, b in zip(quads, quads[1:]) if b.startswith("255.") and not a.startswith("255.")]
    else:
        out = _run(["ip", "-4", "-o", "addr", "show"])
        found = [(name, ip, m) for name, ip, m in re.findall(r"(?m)^(?:\d+:\s*(\S+)\s+)?.*?inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out)]
        if not found:  # macOS / BSD
            found = [("", ip, m) for ip, m in
                     re.findall(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)", _run(["ifconfig"]))]

    nets, seen = [], set()
    for name, ip, mask in found:
        try:
            net = _from_mask(ip, mask) if "." in mask or mask.startswith("0x") else str(ipaddress.ip_network(f"{ip}/{mask}", strict=False))
        except ValueError:
            continue
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback or addr.is_link_local or net in seen:  # skip 127.x and 169.254.x (no real network)
            continue
        seen.add(net)
        size = max(ipaddress.ip_network(net).num_addresses - 2, 1)
        name = (name or "").strip()
        # A network of 1-2 addresses (/30, /31, /32) is a point-to-point link:
        # typically a VPN tunnel between this PC and the VPN app, not a LAN.
        tunnel = size <= 2
        nets.append({"ip": ip, "network": net, "size": size, "name": name,
                     "virtual": bool(VIRTUAL.search(name)) or tunnel})

    # Order: real adapters first (Wi-Fi/Ethernet by name), then the one that
    # leads to the internet. VPNs often take over the internet route, so the
    # route alone cannot be trusted to find the local network.
    me = local_ip()
    nets.sort(key=lambda n: (n["virtual"], not PHYSICAL.search(n["name"]), n["ip"] != me))
    if not nets and me != "127.0.0.1":  # last resort: the old /24 guess
        nets.append({"ip": me, "network": str(ipaddress.ip_network(me + "/24", strict=False)), "size": 254,
                     "name": "", "virtual": False})
    return nets


def estimate_seconds(addresses, workers=128):
    """Rough total time. Discovery: an empty address costs ~1.5 s (0.5 s for all
    TCP knocks at once + 1 s ping), `workers` addresses at the same time.
    Scanning: assume ~3% of addresses are devices, ~6 s each, 8 in parallel.
    (Measured on a real 4,094-address dorm network: 84 devices.)"""
    return addresses * 1.5 / workers + addresses * 0.03 * 6 / 8


def estimate_minutes(addresses, workers=128):
    return max(1, round(estimate_seconds(addresses, workers) / 60))


def human_time(seconds):
    return f"about {round(seconds)} seconds" if seconds < 90 else f"about {round(seconds / 60)} minutes"


def default_target(net, limit=MAX_AUTO):
    """Big networks (a whole university /16 = 65,534 addresses) would take hours.
    For those, scan the block of `limit` addresses around our own IP."""
    n = ipaddress.ip_network(net["network"])
    if n.num_addresses <= limit:
        return net["network"], False
    prefix = 32 - (limit.bit_length() - 1)
    return str(ipaddress.ip_network(f"{net['ip']}/{prefix}", strict=False)), True


def default_gateway(ips=None):
    """The router's IP. With a VPN there are several "default" routes (the
    VPN's and the Wi-Fi's), so prefer the gateway that is inside the network
    we are scanning."""
    if WINDOWS:
        gws = re.findall(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", _run(["route", "print", "-4"]))
    else:
        gws = re.findall(r"default via (\d+\.\d+\.\d+\.\d+)", _run(["ip", "route", "show", "default"])) \
            or re.findall(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", _run(["route", "-n", "get", "default"]))
    wanted = set(ips or [])
    return next((g for g in gws if g in wanted), gws[0] if gws else None)


def route_source(ip):
    """Which of our addresses would the OS use to reach `ip` on its own?
    (A UDP 'connect' sends nothing; it only asks the routing table.)"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((ip, 9))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def vpn_check(ips):
    """Return a message if a VPN is pulling local traffic into its tunnel."""
    if not ips:
        return ""
    mine = fastnet.source_for(ips[0])
    via = route_source(ips[0])
    if mine and via and via != mine:
        return (f"A VPN or virtual adapter is capturing local traffic (the OS would send it from {via}). "
                f"NetScan forces the scan out through your network adapter ({mine}) instead.")
    return ""


def parse_targets(spec):
    """'192.168.1.0/24', '10.0.0.5' or a comma-separated mix -> list of IPs."""
    ips = []
    for part in spec.split(","):
        net = ipaddress.ip_network(part.strip(), strict=False)
        if net.version != 4:
            raise ValueError("only IPv4 is supported")
        if net.num_addresses > MAX_TARGET:
            raise ValueError(f"{net} is too large (max /16, 65,536 addresses)")
        ips += [str(h) for h in net.hosts()] or [str(net.network_address)]
    return list(dict.fromkeys(ips))


def is_private(ip):
    a = ipaddress.ip_address(ip)
    return a.is_private or a.is_loopback or a.is_link_local


def ping(ip):
    src = fastnet.source_for(ip)
    if WINDOWS:
        cmd = ["ping", "-n", "1", "-w", "800"] + (["-S", src] if src else []) + [ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1"] + (["-I", src] if src else []) + [ip]
    out = _run(cmd, timeout=3)
    return "ttl=" in out.lower()


def tcp_alive(ip, timeout=0.5):
    """Knock on several common doors at the same time. 'open' or 'closed'
    (refused = "someone is home, door shut") both prove a device exists."""
    states = fastnet.probe(ip, PROBE_PORTS, timeout, stop_on_first=True)
    return any(st != "filtered" for st in states.values())


def arp_table():
    """IP -> MAC for neighbours the OS already knows about."""
    table = {}
    text = _run(["arp", "-a"]) + "\n" + ("" if WINDOWS else _run(["ip", "neigh"]))
    for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\D[^\n]*?((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})", text):
        mac = ":".join(p.zfill(2) for p in re.split("[:-]", mac)).upper()
        if mac not in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
            table[ip] = mac
    return table


def vendor(mac):
    return OUI.get(mac.replace(":", "")[:6], "") if mac else ""


def is_random_mac(mac):
    """Phones and laptops now hide their real MAC address on Wi-Fi ("private
    Wi-Fi address" on iPhone, "randomized MAC" on Android/Windows). Such MACs
    have the 'locally administered' bit set: the 2nd hex digit is 2, 6, A or E.
    The manufacturer cannot be looked up, but it tells us it is a personal device."""
    return bool(mac) and mac.replace(":", "")[1:2].upper() in ("2", "6", "A", "E")


def hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def discover(ips, use_ping=True, workers=128, progress=None):
    """Return a list of host dicts for every address that responded.

    TCP knocking goes first because it is fast (all doors at once, 0.5 s);
    ping only runs for addresses that stayed silent. Afterwards the ARP
    table catches devices that ignore both (our knocking made the OS ask
    "who has this IP?" on the local network, and they had to reply)."""
    fastnet.raise_file_limit()

    def check(ip):
        how = "tcp" if tcp_alive(ip) else ("ping" if (use_ping and ping(ip)) else None)
        if progress:
            progress()
        return ip, how

    with ThreadPoolExecutor(max_workers=workers) as pool:
        alive = {ip: how for ip, how in pool.map(check, ips) if how}

    arp, wanted = arp_table(), set(ips)
    for ip in arp:  # devices that ignore ping but showed up in ARP
        if ip in wanted and ip not in alive:
            alive[ip] = "arp"

    me, gw = local_ip(), default_gateway(ips)
    mine = {fastnet.source_for(ip) for ip in ips} - {None}
    with ThreadPoolExecutor(max_workers=32) as pool:
        names = dict(zip(alive, pool.map(hostname, alive)))
    hosts = []
    for ip in sorted(alive, key=lambda x: tuple(map(int, x.split(".")))):
        mac = arp.get(ip, "")
        hosts.append({"ip": ip, "mac": mac, "vendor": vendor(mac), "random_mac": is_random_mac(mac), "hostname": names[ip],
                      "found_by": alive[ip], "is_self": ip == me or ip in mine, "is_gateway": ip == gw,
                      "ports": [], "findings": []})
    return hosts
