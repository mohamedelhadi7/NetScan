"""Command-line interface: ties discovery -> scan -> checks -> report together."""
import argparse
import datetime
import ipaddress
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from . import __version__, changes, checks, db, discovery, fastnet, guard, intel, lab, online, report, scanner
from .data import TOP_PORTS

C = {"critical": "\033[95m", "high": "\033[91m", "medium": "\033[93m", "low": "\033[33m",
     "info": "\033[96m", "ok": "\033[92m", "dim": "\033[90m", "bold": "\033[1m", "end": "\033[0m"}


def paint(text, color):
    return f"{C[color]}{text}{C['end']}" if sys.stdout.isatty() else str(text)


def parse_ports(spec):
    if spec == "top":
        return TOP_PORTS
    if spec == "full":
        return sorted(set(range(1, 1025)) | set(TOP_PORTS))
    ports = set()
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        ports.update(range(int(lo), int(hi or lo) + 1))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports must be between 1 and 65535")
    return sorted(ports)


def build_parser():
    p = argparse.ArgumentParser(prog="netscan", description="NetScan - educational network mapper and vulnerability auditor. "
                                "Use only on networks you own or are authorised to test.")
    p.add_argument("target", nargs="?", help="IP or CIDR, e.g. 192.168.1.0/24 (default: the network this computer is connected to)")
    p.add_argument("--list-networks", action="store_true", help="show the networks this computer is connected to and exit")
    p.add_argument("--full-network", action="store_true", help="on networks larger than 1024 addresses, scan all of them without asking (slow)")
    p.add_argument("--all-networks",action="store_true", help="scan every connected network (Wi-Fi + Ethernet + ...), not just the main one")
    p.add_argument("-p", "--ports", default="top", help="'top' (default, ~50 common ports), 'full' (1-1024) or a list like 22,80,8000-8100")
    p.add_argument("-t", "--timeout", type=float, default=0.6, help="seconds to wait per port (default 0.6)")
    p.add_argument("-o", "--output", default="netscan_report", help="output folder (default ./netscan_report)")
    p.add_argument("--no-ping", action="store_true", help="skip ICMP ping, use TCP/ARP discovery only")
    p.add_argument("--demo", action="store_true", help="scan a built-in practice lab of fake weak services on 127.0.0.1")
    p.add_argument("--compare", metavar="REPORT", help="show what changed since an earlier scan (give its report.json): "
                   "new devices, newly opened ports, new problems")
    p.add_argument("--watch", type=float, metavar="MINUTES", help="scan again every MINUTES minutes, report changes, and "
                   "check in between that nobody impersonates the router (stop with Ctrl+C)")
    p.add_argument("--online", action="store_true", help="also check detected software versions against the online NVD "
                   "database (300,000+ CVEs) and CISA's list of actively exploited vulnerabilities (sends product names/versions only)")
    p.add_argument("--ai", action="store_true", help="add an AI-written assessment (needs ANTHROPIC_API_KEY; sends the scan summary to the Claude API)")
    p.add_argument("-y", "--yes", action="store_true", help="confirm authorisation without prompting")
    p.add_argument("--allow-public", action="store_true", help="permit non-private addresses (you must have written permission)")
    p.add_argument("--version", action="version", version=f"netscan {__version__}")
    return p


def print_changes(found):
    print(paint("\nChanges since the earlier scan:", "bold"))
    for c in found:
        print("   " + paint(f"{c['severity'].upper():<8}", c["severity"]) + f" {c['title']}\n            " + paint(c["detail"], "dim"))
    if not found:
        print("   nothing changed")


def watch(args, argv):
    """Scan, wait, scan again, and compare each scan with the one before."""
    argv, skip, once = list(sys.argv[1:] if argv is None else argv), False, []
    for a in argv:                       # the same command without --watch
        if skip:
            skip = False
        elif a == "--watch":
            skip = True
        elif not a.startswith("--watch="):
            once.append(a)
    last = os.path.join(args.output, "report.json")
    code = main(once)                    # the first scan asks for permission as usual
    if code:
        return code
    state = {"macs": {}, "shown": set()}

    def alert(a):
        now = datetime.datetime.now().strftime("%H:%M:%S")
        print("\a" + paint(f"{now}  {a['severity'].upper()}  {a['title']}", a["severity"]) + "\n            " + a["detail"])
        with open(os.path.join(args.output, "alerts.log"), "a", encoding="utf-8") as f:
            f.write(json.dumps({"time": datetime.datetime.now().isoformat(timespec="seconds"), **a}) + "\n")
    try:
        while True:
            print(paint(f"\nWatching. The router is checked every 15 seconds, next full scan in {args.watch:g} minute(s). "
                        "Press Ctrl+C to stop.", "dim"))
            guard.stand_by(args.watch * 60, state, alert)
            again = [a for i, a in enumerate(once) if a != "--compare" and not a.startswith("--compare=")
                     and (i == 0 or once[i - 1] != "--compare")]
            main(again + ["--yes", "--compare", last])
    except KeyboardInterrupt:
        print("\nStopped watching.")
        return 0


def main(argv=None):
    os.system("")  # enables ANSI colours in the Windows terminal
    args = build_parser().parse_args(argv)
    if args.watch is not None:
        if args.watch <= 0:
            print("error: --watch needs a number of minutes above 0")
            return 2
        return watch(args, argv)
    earlier = None
    if args.compare:                     # read it first: the new report may overwrite the same file
        try:
            earlier = changes.load(args.compare)
        except ValueError as err:
            print("error:", err)
            return 2
    if args.list_networks:
        nets = discovery.local_networks()
        for i, n in enumerate(nets):
            tag = " (main - scanned by default)" if i == 0 else " (virtual: VPN tunnel / VM / WSL / Docker)" if n["virtual"] else ""
            print(f"{n['network']:<20} {n['size']:>6} addresses   this computer: {n['ip']:<15} {n['name']}{tag}")
        if not nets:
            print("Not connected to any network.")
        return 0
    local_nets = discovery.local_networks()
    fastnet.set_local_networks(local_nets)  # VPN-proof: pin traffic to the right adapter
    try:
        ports = lab.DEMO_PORTS if args.demo else parse_ports(args.ports)
        if args.demo:
            practice = lab.start_network()
            target = ",".join(practice)
        elif args.target:
            target = args.target
        else:
            nets = local_nets
            if not nets:
                print("error: this computer is not connected to any network.")
                return 2
            chosen = [n for n in nets if not n["virtual"]] or nets[:1] if args.all_networks else nets[:1]
            parts = []
            for n in chosen:
                part, trimmed = discovery.default_target(n)
                print(f"Connected network: {n['network']} ({n['size']} addresses), this computer is {n['ip']}"
                      + (f" on '{n['name']}'" if n.get("name") else ""))
                if trimmed:
                    full_time = discovery.human_time(discovery.estimate_seconds(n["size"]))
                    print(f"   This is a large network (more than {discovery.MAX_AUTO} addresses).\n"
                          f"   Quick option: scan the {discovery.MAX_AUTO} addresses around you ({part}), "
                          f"{discovery.human_time(discovery.estimate_seconds(discovery.MAX_AUTO))}.\n"
                          f"   Full option:  scan all {n['size']} addresses, {full_time} (depends on how many devices answer).")
                    if args.full_network or (not args.yes and input(
                            "   Scan the whole network? It will take much longer. [y/N] ").strip().lower() == "y"):
                        part = n["network"]
                        print(f"   OK, scanning the whole network. Expect {full_time}.")
                    else:
                        print(f"   OK, quick option: scanning {part}.")
                parts.append(part)
            target = ",".join(parts)
        ips = discovery.parse_targets(target)
    except ValueError as err:
        print("error:", err)
        return 2

    public = [ip for ip in ips if not discovery.is_private(ip)]
    if public and not args.allow_public:
        print(f"error: {public[0]} is a public address. NetScan is meant for your own local network.\n"
              "If you have written permission to test it, add --allow-public.")
        return 2
    print(paint(f"NetScan {__version__}", "bold"), f"- target {target} ({len(ips)} addresses, {len(ports)} ports)")
    print(paint("      " + db.summary_line(), "dim"))
    if not (args.yes or args.demo):
        if input("Scanning networks without permission may be illegal. Do you own this network "
                 "or have authorisation to test it? [y/N] ").strip().lower() != "y":
            print("Aborted.")
            return 1

    note = "" if args.demo else discovery.vpn_check(ips)
    if note:
        print(paint("      " + note, "info"))
    start = time.time()
    print(paint("[1/3] Discovering devices...", "bold"))
    hosts = discovery.discover(ips, use_ping=not args.no_ping)
    if args.demo and not hosts:
        hosts = discovery.discover(ips, use_ping=False)
    if args.demo:
        for h in hosts:
            h["hostname"], h["is_self"] = practice[h["ip"]], False
    print(f"      {len(hosts)} device(s) alive")
    vpn_on = any(n["virtual"] and n["size"] <= 2 for n in local_nets)
    if vpn_on and not args.demo:
        print(paint("      VPN detected: devices are still found through their local Wi-Fi address (ARP), even if they "
                    "or you use a VPN.", "dim"))
        if len([h for h in hosts if not h["is_self"]]) == 0:
            print(paint("      Found nobody else? Your VPN app may block the local network. Turn on its 'Allow LAN' / "
                        "'Bypass LAN' / 'Local network sharing' option, then scan again.", "medium"))

    print(paint("[2/3] Scanning ports and identifying services...", "bold"))
    # several devices at once: while one device is slow to answer, others are being scanned
    with ThreadPoolExecutor(max_workers=8) as pool:
        for h in pool.map(lambda x: scanner.scan_host(x, ports, args.timeout), hosts):
            print(f"      {h['ip']:<15} {len(h['ports'])} open  {paint(h['hostname'] or h['vendor'], 'dim')}")

    print(paint("[3/3] Checking for vulnerabilities (rules + known-dangerous version database)...", "bold"))
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(checks.audit_host, hosts))

    if args.online:
        print(paint("[+] Online check: NVD + CISA Known Exploited Vulnerabilities...", "bold"))
        stats = online.enrich(hosts, log=print)
        for h in hosts:
            checks.score_host(h)
        print(f"      {stats['lookups']} product lookup(s), {stats['new_cves']} extra CVE(s) found online")

    print()
    for h in sorted(hosts, key=lambda x: -x["score"]):
        colour = "ok" if h["grade"] in "AB" else "medium" if h["grade"] == "C" else "high"
        print(paint(f"{h['ip']}  [{h['type']}]  grade {h['grade']}  score {h['score']}/100", colour))
        for f in h["findings"]:
            where = f" (port {f['port']})" if f["port"] else ""
            hot = paint(" [ACTIVELY EXPLOITED]", "critical") if any(c.get("kev") for c in f["cves"]) else ""
            print("   " + paint(f"{f['severity'].upper():<8}", f["severity"]) + f" {f['title']}{where}{hot}")

    insights = intel.analyse_network(hosts)
    if not args.demo:
        insights = guard.check({h["ip"]: h["mac"] for h in hosts if h["mac"]},
                               next((h["ip"] for h in hosts if h["is_gateway"]), None),
                               mine={h["ip"] for h in hosts if h["is_self"]}) + insights
    print(paint("\nAnalyst view (attack paths between devices):", "bold"))
    for i in insights:
        print("   " + paint(f"{i['severity'].upper():<8}", i["severity"]) + f" {i['title']}\n            " + paint(i["detail"], "dim"))

    changed = None if earlier is None else changes.compare(earlier, hosts)
    if changed is not None:
        print_changes(changed)

    meta = {"tool": f"NetScan {__version__}", "target": target, "seconds": round(time.time() - start, 1),
            "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "ports_scanned": len(ports),
            "library": db.summary_line() + (" + online NVD/KEV" if args.online else "")}
    os.makedirs(args.output, exist_ok=True)
    html, js = os.path.join(args.output, "report.html"), os.path.join(args.output, "report.json")
    ai_text = ""
    if args.ai:
        print(paint("\nAsking the AI assistant...", "bold"))
        ai_text = intel.ask_llm(meta, hosts, insights)
        print(ai_text)
    report.write_html(html, meta, hosts, insights, ai_text, changed)
    report.write_json(js, meta, hosts, insights, ai_text, changed)
    counts = report.summary(hosts)
    print("\nSummary: " + ", ".join(f"{counts[s]} {s}" for s in counts) + f"  (scan took {meta['seconds']} s)")
    print(f"Reports: {html}\n         {js}")
    return 0
