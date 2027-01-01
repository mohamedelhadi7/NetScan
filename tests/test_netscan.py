"""NetScan test suite.  Run with:  python -m unittest discover tests -v

Groups:
  TargetTests      - parsing addresses, ports, network detection on every OS
  EngineTests      - the fast connection engine (open / closed / filtered)
  LibraryTests     - integrity of the port and vulnerability libraries
  VersionTests     - version parsing and range matching (the heart of CVE matching)
  DetectionTests   - many real-world banners -> expected findings (and no false alarms)
  ActiveCheckTests - SMBv1, VNC, MQTT, memcached, web apps against fake servers
  OnlineTests      - NVD / CISA KEV lookups with the internet replaced by fake answers
  ChangesTests     - comparing two scans, and watching a network
  GuardTests       - somebody pretending to be the router (ARP spoofing)
  EndToEndTests    - full scan of the practice lab, reports, large-network question
"""
import builtins
import ipaddress
import json
import os
import re
import socket
import tempfile
import time
import unittest
from unittest import mock

from netscan import changes, checks, cli, db, discovery, fastnet, guard, intel, lab, online, report, scanner
from netscan.db import ports as portdb
from netscan.db import vulns as vulndb

lab.start()


def titles(findings):
    return " | ".join(f["title"] for f in findings)


def sig(banner, headers=None, body=""):
    """Run the vulnerability library on a fake service."""
    svc = {"banner": banner, "port": 1, "raw": "", "extra": "", "http": None}
    if headers is not None or body:
        svc["http"] = {"headers": {k.lower(): v for k, v in (headers or {}).items()}, "body": body, "title": "", "status": 200}
    return intel.match_signatures(svc)


# --------------------------------------------------------------------------- targets
class TargetTests(unittest.TestCase):
    def test_targets(self):
        self.assertEqual(len(discovery.parse_targets("192.168.1.0/24")), 254)
        self.assertEqual(discovery.parse_targets("10.0.0.5"), ["10.0.0.5"])
        self.assertEqual(len(discovery.parse_targets("10.0.0.0/16")), 65534)
        self.assertEqual(discovery.parse_targets("10.0.0.1,10.0.0.1/32"), ["10.0.0.1"])  # no duplicates
        with self.assertRaises(ValueError):
            discovery.parse_targets("10.0.0.0/8")
        with self.assertRaises(ValueError):
            discovery.parse_targets("fe80::1/64")

    def test_private(self):
        self.assertTrue(discovery.is_private("192.168.0.10"))
        self.assertTrue(discovery.is_private("10.20.30.40"))
        self.assertFalse(discovery.is_private("8.8.8.8"))

    def test_ports(self):
        self.assertEqual(cli.parse_ports("22,80-82"), [22, 80, 81, 82])
        self.assertEqual(cli.parse_ports("top"), portdb.TOP_PORTS)
        self.assertGreater(len(cli.parse_ports("full")), 1024)
        for bad in ("70000", "0", "abc"):
            with self.assertRaises(ValueError):
                cli.parse_ports(bad)

    def test_vendor(self):
        self.assertEqual(discovery.vendor("B8:27:EB:00:00:01"), "Raspberry Pi")
        self.assertEqual(discovery.vendor(""), "")
        self.assertTrue(discovery.is_random_mac("DA:A1:19:00:00:01"))   # iPhone "private Wi-Fi address"
        self.assertFalse(discovery.is_random_mac("B8:27:EB:00:00:01"))  # real manufacturer MAC

    def test_device_types_from_real_scan(self):
        """Cases seen on a real network."""
        def host(ports, **kw):
            h = {"ip": "10.0.0.9", "ports": [{"port": p, "service": sv, "banner": "", "raw": "", "extra": "",
                                               "http": None, "tls": None, "scheme": None, "products": []}
                                              for p, sv in ports], "findings": [], **kw}
            return checks.audit_host(h)
        iphone = host([(49152, "upnp"), (62078, "iphone-sync")])
        self.assertEqual(iphone["type"], "Apple mobile device")
        self.assertEqual(iphone["findings"], [])   # 49152 on an iPhone is not UPnP: no false alarm
        self.assertEqual(host([(8291, "mikrotik-winbox")])["type"], "Router / access point")
        self.assertEqual(host([], random_mac=True)["type"], "Phone / laptop (private Wi-Fi address)")

    def _nets(self, windows, outputs):
        with mock.patch.object(discovery, "WINDOWS", windows), \
             mock.patch.object(discovery, "_run", lambda cmd, timeout=6: outputs.get(cmd[0], "")), \
             mock.patch.object(discovery, "local_ip", lambda: "0.0.0.0"):
            return [(n["network"], n["size"]) for n in discovery.local_networks()]

    def test_network_detection_every_os(self):
        self.assertEqual(self._nets(False, {"ip": "inet 127.0.0.1/8 scope host lo\ninet 10.135.42.17/16 brd x"}),
                         [("10.135.0.0/16", 65534)])
        self.assertEqual(self._nets(False, {"ip": "", "ifconfig": "inet 127.0.0.1 netmask 0xff000000\n"
                                                                 "inet 172.20.10.3 netmask 0xfffffff0 broadcast x"}),
                         [("172.20.10.0/28", 14)])
        self.assertEqual(self._nets(True, {"powershell": "127.0.0.1/8\n192.168.0.104/24\n169.254.12.5/16\n"}),
                         [("192.168.0.0/24", 254)])
        ru = ("IPv4-адрес. . . . . . . . . . . . : 192.168.43.120\n"
              "Маска подсети . . . . . . . . . . : 255.255.255.0\nОсновной шлюз. . . . . . . . . : 192.168.43.1\n")
        self.assertEqual(self._nets(True, {"powershell": "", "ipconfig": ru}), [("192.168.43.0/24", 254)])
        two = self._nets(False, {"ip": "inet 192.168.1.5/24 x\ninet 10.8.0.2/24 x"})
        self.assertEqual(len(two), 2)  # Wi-Fi + VPN: both found

    def test_wifi_beats_vpn_tunnel(self):
        """Seen on a real laptop: a VPN app ('VmVApp', a /30 tunnel) held the internet route."""
        ps = ("VmVApp|172.19.0.1/30\nWi-Fi|192.168.91.35/20\nVMware Network Adapter VMnet8|192.168.181.1/24\n"
              "VMware Network Adapter VMnet1|192.168.137.1/24\nLoopback Pseudo-Interface 1|127.0.0.1/8\n")
        with mock.patch.object(discovery, "WINDOWS", True), \
                mock.patch.object(discovery, "_run", lambda cmd, timeout=6: ps if cmd[0] == "powershell" else ""), \
                mock.patch.object(discovery, "local_ip", lambda: "172.19.0.1"):
            nets = discovery.local_networks()
        self.assertEqual((nets[0]["network"], nets[0]["name"]), ("192.168.80.0/20", "Wi-Fi"))
        self.assertTrue(all(n["virtual"] for n in nets[1:]))

    def test_real_adapter_beats_virtual(self):
        """Seen on a real laptop: WSL's tiny virtual network was scanned instead of the Wi-Fi."""
        ps = ("Loopback Pseudo-Interface 1|127.0.0.1/8\nvEthernet (WSL (Hyper-V firewall))|172.19.0.1/30\n"
              "VMware Network Adapter VMnet8|192.168.80.1/24\nWi-Fi|192.168.1.37/24\n")
        with mock.patch.object(discovery, "WINDOWS", True), \
                mock.patch.object(discovery, "_run", lambda cmd, timeout=6: ps if cmd[0] == "powershell" else ""), \
                mock.patch.object(discovery, "local_ip", lambda: "172.19.0.1"):
            nets = discovery.local_networks()
        self.assertEqual((nets[0]["network"], nets[0]["name"]), ("192.168.1.0/24", "Wi-Fi"))
        self.assertTrue(all(n["virtual"] for n in nets[1:]))

    def test_big_network_trim_and_estimate(self):
        part, trimmed = discovery.default_target({"ip": "10.135.42.17", "network": "10.135.0.0/16", "size": 65534})
        self.assertTrue(trimmed)
        self.assertEqual(ipaddress.ip_network(part).num_addresses, discovery.MAX_AUTO)
        self.assertIn(ipaddress.ip_address("10.135.42.17"), ipaddress.ip_network(part))
        self.assertEqual(discovery.default_target({"ip": "192.168.1.5", "network": "192.168.1.0/24", "size": 254}),
                         ("192.168.1.0/24", False))
        self.assertLess(discovery.estimate_minutes(65534), 40)
        self.assertLess(discovery.estimate_seconds(1024), discovery.estimate_seconds(4094))
        self.assertIn("seconds", discovery.human_time(30))


# --------------------------------------------------------------------------- engine
class EngineTests(unittest.TestCase):
    def test_states(self):
        srv = socket.create_server(("127.0.0.1", 0))
        open_port = srv.getsockname()[1]
        tmp = socket.create_server(("127.0.0.1", 0))
        closed_port = tmp.getsockname()[1]
        tmp.close()
        st = fastnet.probe("127.0.0.1", [open_port, closed_port], 0.5)
        self.assertEqual(st[open_port], "open")
        # Linux/macOS report "refused" instantly. Windows retries for ~1 s first,
        # so within 0.5 s the port is still pending ("filtered"). Both are correct.
        self.assertIn(st[closed_port], ("closed", "filtered"))
        self.assertEqual(fastnet.probe("127.0.0.1", [closed_port], 3)[closed_port], "closed")
        srv.close()

    def test_scan_many_ports_fast(self):
        start = time.time()
        found = scanner.scan_ports("127.0.0.1", list(range(1, 65536)), 0.5)
        self.assertLess(time.time() - start, 20)
        for p in lab.DEMO_PORTS:
            self.assertIn(p, found)

    def test_accept_everything_device(self):
        """A device answering 'open' on every port must not produce a flood of false alarms."""
        servers = []
        for p in portdb.TOP_PORTS:
            try:
                servers.append(socket.create_server(("127.0.0.1", 40000 + p % 20000)))
            except OSError:
                pass
        ports = sorted(s.getsockname()[1] for s in servers)
        host = {"ip": "127.0.0.1", "mac": "", "vendor": "", "hostname": "", "found_by": "tcp", "ports": [], "findings": []}
        checks.audit_host(scanner.scan_host(host, ports))
        self.assertEqual(host["all_open"], len(ports))
        self.assertEqual([f["title"].split(" (")[0] for f in host["findings"]], ["Almost every port answers"])
        for s in servers:
            s.close()

    def test_lab_device_is_alive(self):
        self.assertTrue(discovery.tcp_alive("127.0.0.1"))


class VpnTests(unittest.TestCase):
    """With a VPN on, every connection must leave through the local adapter.
    Here 127.0.0.5 plays the role of the Wi-Fi address; a recording server
    checks where each connection really comes from."""

    def test_every_connection_is_pinned(self):
        import socketserver
        import threading
        peers = []

        class Rec(socketserver.BaseRequestHandler):
            def handle(self):
                peers.append(self.client_address[0])
                try:
                    self.request.settimeout(1)
                    self.request.recv(100)
                    self.request.sendall(b"HTTP/1.0 200 OK\r\n\r\nhi")
                except OSError:
                    pass

        class Srv(socketserver.ThreadingTCPServer):
            allow_reuse_address = daemon_threads = True

            def handle_error(self, *a):
                pass
        srv = Srv(("127.0.0.1", 0), Rec)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        fastnet.set_local_networks([{"network": "127.0.0.0/8", "ip": "127.0.0.5", "size": 16777214}])
        try:
            fastnet.probe("127.0.0.1", [port], 1)              # port scan
            scanner.read_banner("127.0.0.1", port, 1)           # greeting
            scanner.http_get("127.0.0.1", port)                 # web
            checks.check_vnc_noauth("127.0.0.1", port)          # active checks
            checks.check_mqtt_anonymous("127.0.0.1", port)
            checks.check_ftp_anonymous("127.0.0.1", port)
            time.sleep(0.3)
            self.assertGreaterEqual(len(peers), 6)
            self.assertEqual(set(peers), {"127.0.0.5"}, peers)
            with mock.patch.object(discovery, "route_source", lambda ip: "172.19.0.1"):
                self.assertIn("forces the scan out through your network adapter (127.0.0.5)",
                              discovery.vpn_check(["127.0.0.1"]))
            with mock.patch.object(discovery, "route_source", lambda ip: "127.0.0.5"):
                self.assertEqual(discovery.vpn_check(["127.0.0.1"]), "")  # no VPN interference
            self.assertIsNone(fastnet.source_for("8.8.8.8"))     # internet traffic is not pinned
        finally:
            fastnet.set_local_networks([])
            srv.shutdown()

    def test_tunnels_are_not_used_as_source(self):
        fastnet.set_local_networks([{"network": "172.19.0.0/30", "ip": "172.19.0.1", "size": 2},
                                    {"network": "192.168.80.0/20", "ip": "192.168.91.35", "size": 4094}])
        self.assertIsNone(fastnet.source_for("172.19.0.2"))
        self.assertEqual(fastnet.source_for("192.168.85.7"), "192.168.91.35")
        fastnet.set_local_networks([])

    def test_gateway_inside_scanned_network(self):
        route = ("          0.0.0.0          0.0.0.0       172.19.0.2      172.19.0.1     5\n"
                 "          0.0.0.0          0.0.0.0     192.168.80.1   192.168.91.35     35\n")
        with mock.patch.object(discovery, "WINDOWS", True), mock.patch.object(discovery, "_run", lambda c, timeout=6: route):
            self.assertEqual(discovery.default_gateway(["192.168.80.1", "192.168.80.2"]), "192.168.80.1")


# --------------------------------------------------------------------------- library
class LibraryTests(unittest.TestCase):
    SEVS = {"critical", "high", "medium", "low", "info"}

    def test_sizes(self):
        s = db.stats()
        self.assertGreaterEqual(s["ports"], 300)
        self.assertGreaterEqual(s["risky_services"], 150)
        self.assertGreaterEqual(s["cves"], 100)

    def test_port_library(self):
        for port, name in portdb.PORTS.items():
            self.assertTrue(1 <= port <= 65535, port)
            self.assertRegex(name, r"^[a-z0-9-]+$")
        for name, (cat, sev, title, why, fix) in portdb.SERVICES.items():
            self.assertIn(cat, portdb.CATEGORIES, name)
            self.assertIn(sev, self.SEVS, name)
            self.assertTrue(title and len(why) > 20 and fix, name)
        unused = set(portdb.SERVICES) - set(portdb.PORTS.values())
        self.assertFalse(unused, f"rules for services no port maps to: {unused}")

    def test_vuln_library(self):
        seen = set()
        for v in vulndb.VULNS:
            where = f"{v['product']} {v['cve']}"
            self.assertIn(v["product"], vulndb.PRODUCTS, where)
            self.assertIn(v["severity"], self.SEVS, where)
            if v["cve"]:
                self.assertRegex(v["cve"], r"^CVE-\d{4}-\d{4,}$")
                self.assertNotIn((v["product"], v["cve"]), seen, "duplicate")
                seen.add((v["product"], v["cve"]))
                self.assertTrue(0 < v["cvss"] <= 10, where)
                self.assertTrue(1999 <= v["year"] <= 2026, where)
            for lo, hi in v["ranges"]:
                if lo and hi:
                    p = vulndb.PRODUCTS[v["product"]].get("p_suffix", False)
                    self.assertLess(intel.parse_version(lo, p), intel.parse_version(hi, p), where)
            self.assertTrue(v["title"] and len(v["why"]) > 20 and v["fix"], where)
        for pid, prod in vulndb.PRODUCTS.items():
            self.assertRegex(prod["cpe"], r"^[a-z0-9_.-]+:[a-z0-9_.-]+$", pid)
            for pat in prod["patterns"]:
                self.assertEqual(re.compile(pat).groups, 1, pid)
        for rule in vulndb.PRESENCE:
            re.compile(rule["regex"])
            for c in rule["cves"]:
                self.assertRegex(c, r"^CVE-\d{4}-\d{4,}$")


# --------------------------------------------------------------------------- versions
class VersionTests(unittest.TestCase):
    def test_parse(self):
        pv = intel.parse_version
        self.assertEqual(pv("2.4.49"), (2, 4, 49))
        self.assertLess(pv("1.0.1f"), pv("1.0.1g"))
        self.assertLess(pv("1.0.1"), pv("1.0.1a"))
        self.assertLess(pv("0.9.8z"), pv("0.9.8za"))
        self.assertEqual(pv("9.8p1", True), (9, 8, 1))
        self.assertEqual(pv("8.0.0-beta1"), (8, 0, 0))

    def test_ranges_boundaries(self):
        r = [["2.4.49", "2.4.51"]]
        self.assertFalse(intel.in_ranges("2.4.48", r))
        self.assertTrue(intel.in_ranges("2.4.49", r))
        self.assertTrue(intel.in_ranges("2.4.50", r))
        self.assertFalse(intel.in_ranges("2.4.51", r))  # the fixed version is safe
        self.assertTrue(intel.in_ranges("1.0", [[None, "2.0"]]))
        self.assertTrue(intel.in_ranges("99", [["1.0", None]]))
        self.assertFalse(intel.in_ranges("2.4", [["2.4.0", "2.4.0"]]))


# --------------------------------------------------------------------------- detection
class DetectionTests(unittest.TestCase):
    # (banner, headers, body) -> text that must appear in the findings ("" = must find nothing)
    CASES = [
        ("SSH-2.0-OpenSSH_9.3p1 Ubuntu-1ubuntu3", None, "", "CVE-2024-6387"),
        ("SSH-2.0-OpenSSH_9.8p1", None, "", "CVE-2025-26466"),
        ("SSH-2.0-OpenSSH_9.9p2", None, "", ""),
        ("SSH-2.0-OpenSSH_10.0", None, "", ""),
        ("SSH-2.0-OpenSSH_7.4", None, "", "OpenSSH 7.4 has"),
        ("SSH-2.0-OpenSSH_for_Windows_8.1", None, "", "OpenSSH 8.1"),
        ("SSH-2.0-dropbear_2014.63", None, "", "CVE-2016-7406"),
        ("SSH-2.0-Erlang/5.1.4", None, "", "CVE-2025-32433"),
        ("220 (vsFTPd 2.3.4)", None, "", "CVE-2011-2523"),
        ("220 (vsFTPd 3.0.5)", None, "", ""),
        ("220 ProFTPD 1.3.5 Server", None, "", "CVE-2015-3306"),
        ("220 ProFTPD 1.3.8 Server", None, "", ""),
        ("220 mail ESMTP Exim 4.89", None, "", "CVE-2019-10149"),
        ("220 mail ESMTP Exim 4.98", None, "", ""),
        ("", {"Server": "Apache/2.4.49 (Unix)"}, "", "CVE-2021-41773"),
        ("", {"Server": "Apache/2.4.62 (Debian)"}, "", "CVE-2025-49812"),
        ("", {"Server": "Apache/2.4.65"}, "", ""),
        ("", {"Server": "Apache/2.2.15 (CentOS)"}, "", "end-of-life"),
        ("", {"Server": "nginx/1.18.0"}, "", "CVE-2021-23017"),
        ("", {"Server": "nginx/1.28.0"}, "", ""),
        ("", {"Server": "Microsoft-IIS/6.0"}, "", "CVE-2017-7269"),
        ("", {"Server": "Microsoft-IIS/10.0"}, "", ""),
        ("", {"Server": "Apache", "X-Powered-By": "PHP/8.1.10"}, "", "CVE-2024-4577"),
        ("", {"X-Powered-By": "PHP/8.3.20"}, "", ""),
        ("", {"Server": "Apache/2.4.7 OpenSSL/1.0.1f"}, "", "CVE-2014-0160"),
        ("", {"X-Jenkins": "2.426.2"}, "", "CVE-2024-23897"),
        ("", {"X-Jenkins": "2.426.3"}, "", ""),
        ("", {"X-Jenkins": "2.500"}, "", ""),
        ("", {}, '<meta name="ajs-version-number" content="7.13.0"> Confluence', "CVE-2022-26134"),
        ("", {}, '<meta name="ajs-version-number" content="7.13.0"> Jira', ""),  # same tag, other product
        ("", {}, "<h3>Apache Tomcat/9.0.30</h3>", "CVE-2020-1938"),
        ("", {}, "<h3>Apache Tomcat/10.1.40</h3>", ""),
        ("", {}, '{"name":"x","version":{"number":"1.4.2","lucene_version":"4.10.2"}}', "CVE-2015-1427"),
        ("", {}, '{"couchdb":"Welcome","version":"2.0.0"}', "CVE-2017-12635"),
        ("", {"Server": "MiniServ/1.910"}, "", "CVE-2019-15107"),
        ("", {"Server": "RomPager/4.07 UPnP/1.0"}, "", "CVE-2014-9222"),
        ("", {}, '<meta name="generator" content="WordPress 5.2.4" />', "Outdated WordPress"),
        ("", {}, "<title>GlobalProtect Portal</title>", "CVE-2024-3400"),
        ("", {}, "<title>Citrix Gateway</title>", "CVE-2023-4966"),
        ("", {"Server": "nginx"}, "<title>Welcome to nginx!</title>", ""),
    ]

    def test_banner_table(self):
        for banner, headers, body, expected in self.CASES:
            found = titles(sig(banner, headers, body)) + " " + " ".join(
                c["cve"] or "" for f in sig(banner, headers, body) for c in f["cves"])
            if expected:
                self.assertIn(expected, found, f"{banner or headers or body[:40]} should report {expected}")
            else:
                self.assertEqual(found.strip(), "", f"false alarm for {banner or headers or body[:40]}: {found}")

    def test_grouped_fix_names_safe_version(self):
        f = sig("", {"Server": "Apache/2.4.49"})[0]
        self.assertIn("2.4.64 or later", f["fix"])
        self.assertTrue(any(c["kev"] for c in f["cves"]))
        f = sig("SSH-2.0-OpenSSH_9.6p1")[0]
        self.assertIn("9.9p2", f["fix"])


# --------------------------------------------------------------------------- active checks
class ActiveCheckTests(unittest.TestCase):
    def test_smbv1(self):
        self.assertIsNotNone(checks.check_smbv1("127.0.0.1", 14455))
        self.assertIsNone(checks.check_smbv1("127.0.0.1", 2222))  # not SMB

    def test_vnc_mqtt_memcached(self):
        self.assertIn("without a password", checks.check_vnc_noauth("127.0.0.1", 5901)["title"])
        self.assertIn("anonymous", checks.check_mqtt_anonymous("127.0.0.1", 18831)["title"])
        self.assertIn("1.4.15", checks.check_memcached("127.0.0.1", 11299)["title"])
        self.assertIsNone(checks.check_memcached("127.0.0.1", 2222))

    def test_identify(self):
        self.assertEqual(scanner.identify("127.0.0.1", 18831)["service"], "mqtt")
        self.assertEqual(scanner.identify("127.0.0.1", 61617)["service"], "activemq")
        self.assertEqual(scanner.identify("127.0.0.1", 5901)["service"], "vnc")
        svc = scanner.identify("127.0.0.1", 8083)
        self.assertEqual(svc["scheme"], "http")
        self.assertEqual(svc["http"]["headers"]["x-jenkins"], "2.441")


# --------------------------------------------------------------------------- online
class OnlineTests(unittest.TestCase):
    KEV = {"vulnerabilities": [{"cveID": "CVE-2021-41773", "vulnerabilityName": "Apache traversal", "dateAdded": "2021-11-03",
                                "knownRansomwareCampaignUse": "Known"},
                               {"cveID": "CVE-2099-0001", "vulnerabilityName": "Fake", "dateAdded": "2099-01-01",
                                "knownRansomwareCampaignUse": "Unknown"}]}
    NVD = {"vulnerabilities": [
        {"cve": {"id": "CVE-2099-0001", "published": "2099-01-02T00:00:00", "vulnStatus": "Analyzed",
                 "descriptions": [{"lang": "en", "value": "Fake future bug for testing."}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.1}}]}}},
        {"cve": {"id": "CVE-2099-0002", "published": "2099-02-02T00:00:00", "vulnStatus": "Rejected",
                 "descriptions": [{"lang": "en", "value": "Rejected entry."}], "metrics": {}}},
        {"cve": {"id": "CVE-2021-41773", "published": "2021-10-05T00:00:00", "vulnStatus": "Analyzed",
                 "descriptions": [{"lang": "en", "value": "Already known offline."}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}}}]}

    def test_enrich(self):
        tmp = tempfile.mkdtemp()
        urls = []

        def fake_get(url, headers=None, timeout=30):
            urls.append(url)
            return self.KEV if "cisa" in url else self.NVD
        with mock.patch.object(online, "CACHE_DIR", tmp), mock.patch.object(online, "_get_json", fake_get), \
                mock.patch.object(online, "_last_nvd_call", [0.0]), mock.patch("time.sleep"):
            svc = {"banner": "", "port": 80, "raw": "", "extra": "", "http": {
                "headers": {"server": "Apache/2.4.49"}, "body": "", "title": "", "status": 200}}
            host = {"ip": "10.0.0.2", "findings": intel.match_signatures(svc), "ports": [svc]}
            stats = online.enrich([host], log=lambda *a: None)
            self.assertEqual(stats["new_cves"], 1)                       # rejected + already-known skipped
            new = [f for f in host["findings"] if f["title"].startswith("NVD lists")][0]
            self.assertEqual(new["cves"][0]["cve"], "CVE-2099-0001")
            self.assertTrue(new["cves"][0]["kev"])                       # marked from the KEV list
            self.assertEqual(new["severity"], "critical")
            self.assertTrue(any("virtualMatchString=cpe%3A2.3%3Aa%3Aapache%3Ahttp_server%3A2.4.49" in u for u in urls))
            self.assertNotIn("10.0.0.2", " ".join(urls))                 # never sends IP addresses
            # second run: answered from the cache, no new download
            urls.clear()
            online.enrich([{"ip": "x", "findings": [], "ports": [svc]}], log=lambda *a: None)
            self.assertEqual(urls, [])

    def test_offline_failure_is_graceful(self):
        def boom(*a, **k):
            raise OSError("no internet")
        with mock.patch.object(online, "CACHE_DIR", tempfile.mkdtemp()), mock.patch.object(online, "_get_json", boom):
            self.assertEqual(online.load_kev(log=lambda *a: None), {})
            self.assertIsNone(online.nvd_lookup("apache:http_server", "2.4.49", log=lambda *a: None))


# --------------------------------------------------------------------------- end to end
class EndToEndTests(unittest.TestCase):
    def test_demo_scan(self):
        out = tempfile.mkdtemp()
        self.assertEqual(cli.main(["--demo", "-o", out]), 0)
        with open(os.path.join(out, "report.json"), encoding="utf-8") as f:
            data = json.load(f)
        every = [f for h in data["hosts"] for f in h["findings"]]
        found = titles(every)
        for expected in ("CVE-2011-2523", "anonymous login", "Telnet", "OpenSSH 6.6", "Redis accepts commands",
                         "RediShell", "VNC accepts connections without a password", "MQTT broker accepts anonymous",
                         "Apache httpd 2.4.49", "OpenSSL 1.0.1f", "PHP 7.3.5", "CVE-2024-23897", "CVE-2023-46604",
                         "Werkzeug debug console", "Jupyter server runs code", "Ollama AI API", "CVE-2024-37032",
                         "CVE-2021-43798", "FortiGate", "Login form served over unencrypted HTTP"):
            self.assertIn(expected, found)
        self.assertIn(len(data["hosts"]), (6, 1))        # macOS offers only 127.0.0.1
        self.assertIn("F", [h["grade"] for h in data["hosts"]])
        for h in data["hosts"]:                          # repeated header findings are merged per device
            self.assertLessEqual(len([f for f in h["findings"] if f["title"].startswith("Missing HTTP")]), 1)
        with open(os.path.join(out, "report.html"), encoding="utf-8") as f:
            html = f.read()
        self.assertIn("Fix these first", html)
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2021-41773", html)
        self.assertIn("ACTIVELY EXPLOITED", html)

    def test_report_escapes_untrusted_text(self):
        f = checks.finding("high", "<img src=x onerror=alert(1)>", "w", "f", 1)
        host = {"ip": "127.0.0.1", "mac": "", "vendor": "", "hostname": "<script>x</script>", "found_by": "tcp",
                "ports": [{"port": 1, "service": "x", "banner": "<b>evil</b>", "products": []}], "findings": [f],
                "score": 25, "grade": "D", "type": "t"}
        path = os.path.join(tempfile.mkdtemp(), "r.html")
        report.write_html(path, {"target": "t", "date": "d", "seconds": 1}, [host])
        with open(path, encoding="utf-8") as fh:
            html = fh.read()
        for bad in ("<script>x", "<img src=x", "<b>evil"):
            self.assertNotIn(bad, html)

    def test_attack_paths(self):
        f = checks.finding("critical", "Redis accepts commands without a password", "", "", 6379)
        a = {"ip": "10.0.0.2", "type": "Server (database)", "score": 40, "findings": [f], "ports": [{"service": "redis"}]}
        b = {"ip": "10.0.0.3", "type": "Windows computer / file server", "score": 0, "findings": [], "ports": [{"service": "smb"}]}
        t = " ".join(i["title"] for i in intel.analyse_network([a, b]))
        self.assertIn("entry point: 10.0.0.2", t)
        self.assertIn("lateral movement", t)

    def test_large_network_question(self):
        big = [{"ip": "10.135.42.17", "network": "10.135.0.0/16", "size": 65534}]
        for answer, expected in (("n", "10.135.40.0/22"), ("y", "10.135.0.0/16")):
            answers, printed = iter([answer, "n"]), []
            with mock.patch.object(discovery, "local_networks", lambda: big), \
                    mock.patch.object(builtins, "input", lambda q: next(answers)), \
                    mock.patch.object(builtins, "print", lambda *a, **k: printed.append(" ".join(map(str, a)))):
                self.assertEqual(cli.main([]), 1)  # we answer "n" to the permission question: nothing is scanned
            self.assertTrue(any(f"target {expected}" in p for p in printed), (answer, printed))

    def test_public_address_refused(self):
        with mock.patch.object(builtins, "print"):
            self.assertEqual(cli.main(["8.8.8.8", "-y"]), 2)


def device(ip, ports=(), mac="", findings=(), random_mac=False):
    return {"ip": ip, "mac": mac, "random_mac": random_mac, "hostname": "", "vendor": "", "type": "Device",
            "ports": [{"port": p, "service": s, "products": []} for p, s in ports],
            "findings": [{"title": t, "port": p, "severity": sev, "fix": "Fix it."} for t, p, sev in findings]}


class ChangesTests(unittest.TestCase):
    def titles(self, old, new):
        return [(c["severity"], c["title"]) for c in changes.compare(old, new)]

    def test_same_network_has_no_changes(self):
        net = [device("10.0.0.1", [(80, "http")], "aa:aa"), device("10.0.0.2")]
        self.assertEqual(self.titles(net, net), [])

    def test_new_device_and_gone_device(self):
        got = self.titles([device("10.0.0.1"), device("10.0.0.2")], [device("10.0.0.1"), device("10.0.0.9")])
        self.assertEqual(got, [("high", "New device: 10.0.0.9 (Device)"), ("info", "Device gone: 10.0.0.2 (Device)")])

    def test_new_port_is_worse_when_the_service_is_risky(self):
        got = self.titles([device("10.0.0.1")], [device("10.0.0.1", [(23, "telnet"), (8080, "http")])])
        self.assertEqual([s for s, _ in got], ["high", "medium"])

    def test_same_hardware_on_a_new_address_is_not_a_new_device(self):
        got = self.titles([device("10.0.0.5", mac="aa:bb")], [device("10.0.0.7", mac="aa:bb")])
        self.assertEqual(got, [("info", "10.0.0.7 (Device) has a new IP address")])

    def test_other_hardware_on_the_same_address_is_a_new_device(self):
        got = self.titles([device("10.0.0.5", mac="aa:bb")], [device("10.0.0.5", mac="cc:dd")])
        self.assertEqual(got[0], ("high", "New device: 10.0.0.5 (Device)"))

    def test_new_problem_on_an_old_port(self):
        old = device("10.0.0.1", [(80, "http")])
        new = device("10.0.0.1", [(80, "http")], findings=[("Bad version", 80, "critical")])
        self.assertEqual(self.titles([old], [new])[0][0], "critical")

    def test_command_line(self):
        first, second = tempfile.mkdtemp(), tempfile.mkdtemp()
        with mock.patch("builtins.print"):
            self.assertEqual(cli.main(["--demo", "-o", first]), 0)
            path = os.path.join(first, "report.json")
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            data["hosts"][-1]["ports"] = []
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
            self.assertEqual(cli.main(["--demo", "-o", second, "--compare", path]), 0)
            self.assertEqual(cli.main(["--demo", "--compare", "missing.json"]), 2)
        with open(os.path.join(second, "report.json"), encoding="utf-8") as f:
            self.assertTrue(any("New open port" in c["title"] for c in json.load(f)["changes"]))
        with open(os.path.join(second, "report.html"), encoding="utf-8") as f:
            self.assertIn("What changed since the earlier scan", f.read())

    def test_watch_scans_again_and_compares(self):
        out, calls, real = tempfile.mkdtemp(), [], cli.main

        def spy(argv=None):
            calls.append(list(argv))
            return 0
        with mock.patch("builtins.print"), mock.patch.object(cli, "main", spy), \
                mock.patch.object(cli.guard, "stand_by", side_effect=[None, KeyboardInterrupt]):
            self.assertEqual(real(["--demo", "-o", out, "--watch", "5"]), 0)
        self.assertEqual(calls[0], ["--demo", "-o", out])
        self.assertEqual(calls[1], ["--demo", "-o", out, "--yes", "--compare", os.path.join(out, "report.json")])


class GuardTests(unittest.TestCase):
    """Somebody pretending to be the router."""
    HOME = {"192.168.1.1": "AA:AA", "192.168.1.20": "BB:BB", "192.168.1.30": "CC:CC"}

    def test_normal_network_is_quiet(self):
        self.assertEqual(guard.check(self.HOME, "192.168.1.1", "AA:AA"), [])
        self.assertEqual(guard.check({}, "192.168.1.1", "AA:AA"), [])
        self.assertEqual(guard.check(self.HOME, None), [])

    def test_attack(self):
        spoofed = dict(self.HOME, **{"192.168.1.1": "CC:CC"})
        found = guard.check(spoofed, "192.168.1.1", "AA:AA")
        self.assertEqual([f["severity"] for f in found], ["critical"])
        self.assertIn("192.168.1.30", found[0]["detail"])

    def test_shared_address_alone_is_only_a_warning(self):
        self.assertEqual([f["severity"] for f in guard.check({"10.0.0.1": "AA", "10.0.0.2": "AA"}, "10.0.0.1")], ["medium"])
        self.assertEqual(guard.check({"10.0.0.1": "AA", "10.0.0.2": "AA"}, "10.0.0.1", mine={"10.0.0.2"}), [])

    def watch(self, *tables):
        """Run stand_by over a list of (router, ARP table) moments; returns the alerts."""
        seen, clock = [], [0]
        moments = list(tables)
        with mock.patch.object(guard.discovery, "default_gateway", lambda: moments[clock[0]][0]), \
                mock.patch.object(guard.discovery, "arp_table", lambda: moments[clock[0]][1]), \
                mock.patch.object(guard.discovery, "tcp_alive", lambda ip: True), \
                mock.patch.object(guard.discovery, "local_ip", lambda: "192.168.1.99"), \
                mock.patch.object(guard.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(guard.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + 1)):
            guard.stand_by(len(moments) - 1, {"macs": {}, "shown": set()}, seen.append, every=1)
        return [a["severity"] for a in seen]

    def test_attack_while_watching_is_reported_once(self):
        home, spoofed = ("192.168.1.1", self.HOME), ("192.168.1.1", dict(self.HOME, **{"192.168.1.1": "CC:CC"}))
        self.assertEqual(self.watch(home, home, spoofed, spoofed, spoofed), ["critical"])

    def test_moving_to_another_wifi_is_not_an_attack(self):
        home, cafe = ("192.168.1.1", self.HOME), ("10.0.0.1", {"10.0.0.1": "DD:DD"})
        self.assertEqual(self.watch(home, cafe, home, cafe), [])

    def test_compare_reports_a_changed_router(self):
        old = dict(device("192.168.1.1", mac="AA:AA"), is_gateway=True)
        new = dict(device("192.168.1.1", mac="CC:CC"), is_gateway=True)
        self.assertEqual(changes.compare([old], [new])[0]["severity"], "critical")


if __name__ == "__main__":
    unittest.main()
