"""What changed since the last scan?

One scan shows the state of a network today. Comparing two scans shows events:
a device nobody knows joined, or a port that was closed yesterday is open now.
That is often the first visible sign of a break-in or a mistake.
"""
import json

from . import guard

ORDER = ["critical", "high", "medium", "low", "info"]
RISKY_SERVICES = {"telnet", "ftp", "rdp", "vnc", "smb", "redis", "mongodb", "docker", "adb", "elasticsearch", "memcached"}


def load(path):
    """Devices from an earlier report.json. Raises ValueError with a readable message."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data["hosts"]
    except OSError as err:
        raise ValueError(f"cannot read {path}: {err.strerror}")
    except (ValueError, KeyError, TypeError):
        raise ValueError(f"{path} is not a NetScan report.json")


def _match(old, new):
    """Pair up devices. The MAC address (hardware ID) is the best key, because routers hand out new IP
    addresses. Phones use random MACs, so those, and devices without one, are paired by IP."""
    by_mac = {h["mac"]: h for h in old if h.get("mac") and not h.get("random_mac")}
    by_ip = {h["ip"]: h for h in old}
    pairs, used = [], set()
    for h in new:
        stable = h.get("mac") and not h.get("random_mac")
        before = by_mac.get(h["mac"]) if stable else None
        if before is None:
            same_ip = by_ip.get(h["ip"])
            other_device = same_ip and stable and same_ip.get("mac") and not same_ip.get("random_mac")
            before = None if other_device else same_ip
        if before is not None and id(before) in used:
            before = None
        if before is not None:
            used.add(id(before))
        pairs.append((before, h))
    return pairs, [h for h in old if id(h) not in used]


def _name(h):
    label = h.get("hostname") or h.get("vendor") or h.get("type") or "unknown device"
    return f"{h['ip']} ({label})"


def _versions(h):
    return {(p["port"], x["name"]): x["version"] for p in h["ports"] for x in p.get("products", []) if x.get("version")}


def compare(old, new):
    """[{severity, title, detail}] sorted with the most worrying change first."""
    out = []
    add = lambda sev, title, detail: out.append({"severity": sev, "title": title, "detail": detail})
    pairs, gone = _match(old, new)
    was = next((h for h in old if h.get("is_gateway") and h.get("mac")), None)
    now = next((h for h in new if was and h.get("is_gateway") and h["ip"] == was["ip"]), None)
    if now:
        out += guard.check({h["ip"]: h["mac"] for h in new if h.get("mac")}, now["ip"], was["mac"],
                           {h["ip"] for h in new if h.get("is_self")})
    for before, h in pairs:
        if before is None:
            ports = ", ".join(f"{p['port']} {p['service']}" for p in h["ports"]) or "none"
            add("high", f"New device: {_name(h)}",
                f"It was not there in the earlier scan. Open ports: {ports}. Do you recognise it? If not, change the Wi-Fi password.")
            continue
        if before["ip"] != h["ip"]:
            add("info", f"{_name(h)} has a new IP address", f"It was {before['ip']} before. Normal when the router renews addresses.")
        had, has = {p["port"]: p for p in before["ports"]}, {p["port"]: p for p in h["ports"]}
        for port in sorted(set(has) - set(had)):
            service = has[port]["service"]
            add("high" if service in RISKY_SERVICES else "medium", f"New open port {port} ({service}) on {_name(h)}",
                "This entry point was closed before. Find out which program opened it, and close it if nobody needs it.")
        for port in sorted(set(had) - set(has)):
            add("info", f"Port {port} ({had[port]['service']}) is now closed on {_name(h)}", "One entry point fewer.")
        v_old, v_new = _versions(before), _versions(h)
        for key in sorted(set(v_old) & set(v_new)):
            if v_old[key] != v_new[key]:
                add("info", f"{key[1]} changed version on {_name(h)}", f"Port {key[0]}: {v_old[key]} before, {v_new[key]} now.")
        known = {(f["title"], f["port"]) for f in before["findings"]}
        for f in h["findings"]:
            opened_now = f["port"] and f["port"] not in had       # already reported as a new port
            if (f["title"], f["port"]) not in known and f["severity"] in ("critical", "high") and not opened_now:
                add(f["severity"], f"New problem on {_name(h)}: {f['title']}", f["fix"])
    for h in gone:
        add("info", f"Device gone: {_name(h)}", "It did not answer this time. It may be switched off or away.")
    out.sort(key=lambda c: ORDER.index(c["severity"]))
    return out
