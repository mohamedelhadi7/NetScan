"""Step 3 - Vulnerability and misconfiguration checks.

Each check only *observes* (reads a banner, makes one harmless request).
Nothing here exploits, brute-forces or changes anything on the target.
"""
import ftplib
import json
import re
import socket
import struct

from . import fastnet
from .data import SERVICES, WEIGHTS
from .scanner import http_get, read_banner


def finding(sev, title, why, fix, port=None, category=None, confidence="confirmed", cves=None, product=None):
    """One problem found on a device.

    confidence says how sure we are:
      confirmed - we observed it directly (port open, login worked without password...)
      likely    - the software version is in a vulnerable range
      possible  - the product is present and has a history of serious flaws
    """
    return {"severity": sev, "title": title, "why": why, "fix": fix, "port": port, "category": category,
            "confidence": confidence, "cves": cves or [], "product": product}


# ---------------------------------------------------------------- active checks
# Each one sends one harmless, read-only request, like a normal client would.

def check_smbv1(ip, port=445):
    """Ask the server to speak SMB version 1 (the protocol WannaCry/EternalBlue
    abused). Modern Windows refuses; if it accepts, SMBv1 is enabled."""
    header = (b"\xffSMB\x72" + b"\x00" * 4 + b"\x18" + b"\x01\x28" + b"\x00" * 2 + b"\x00" * 8 +
              b"\x00" * 2 + b"\x00" * 2 + b"\xff\xfe" + b"\x00" * 2 + b"\x00" * 2)
    dialects = b"\x02NT LM 0.12\x00"
    smb = header + b"\x00" + struct.pack("<H", len(dialects)) + dialects
    reply = read_banner(ip, port, 3, send=b"\x00" + struct.pack(">I", len(smb))[1:] + smb)
    if reply[4:8] == b"\xffSMB":
        return finding("high", "SMBv1 is enabled", "SMB version 1 is the 30-year-old protocol exploited by EternalBlue "
                       "(WannaCry, NotPetya). Microsoft disabled it by default since 2017.",
                       "Disable SMBv1 (Windows: 'Turn Windows features on or off' -> uncheck SMB 1.0/CIFS).", port,
                       category="file-sharing", cves=[{"cve": "CVE-2017-0144", "title": "EternalBlue", "cvss": 8.1,
                                                       "kev": True, "year": 2017, "severity": "high"}])
    return None


def check_vnc_noauth(ip, port):
    """RFB handshake: does the VNC server offer security type 1 ('None')?"""
    try:
        with fastnet.connect(ip, port, 3) as s:
            hello = s.recv(12)
            if not hello.startswith(b"RFB"):
                return None
            s.sendall(b"RFB 003.008\n")
            data = s.recv(64)
    except OSError:
        return None
    if data and 1 in data[1:1 + data[0]]:
        return finding("critical", "VNC accepts connections without a password",
                       "Anyone on the network can see this screen and control the mouse and keyboard.",
                       "Set a VNC password, or disable the VNC server.", port, category="remote-access")
    return None


def check_mqtt_anonymous(ip, port):
    """Send an MQTT CONNECT with no username; return code 0 = accepted."""
    connect = b"\x10\x13\x00\x04MQTT\x04\x02\x00\x3c\x00\x07netscan"
    try:
        with fastnet.connect(ip, port, 3) as s:
            s.sendall(connect)
            ack = s.recv(4)
            try:
                s.sendall(b"\xe0\x00")  # polite DISCONNECT (the broker may already have closed)
            except OSError:
                pass
    except OSError:
        return None
    if ack[:1] == b"\x20" and len(ack) >= 4 and ack[3] == 0:
        return finding("high", "MQTT broker accepts anonymous clients",
                       "Anyone can subscribe to every IoT topic (sensor data, door locks, alarms) and publish fake commands.",
                       "Set allow_anonymous false and require usernames/passwords (or client certificates).", port,
                       category="iot")
    return None


def check_memcached(ip, port):
    reply = read_banner(ip, port, 2, send=b"stats\r\n")
    if reply.startswith(b"STAT "):
        m = re.search(rb"STAT version (\S+)", reply)
        return finding("critical", "Memcached answers without authentication" + (f" (version {m.group(1).decode()})" if m else ""),
                       "Anyone can read and overwrite cached data such as sessions and tokens.",
                       "Bind memcached to 127.0.0.1 (-l 127.0.0.1) and disable UDP (-U 0).", port, category="database")
    return None


def check_web_apps(ip, svc):
    """Recognise web apps that are dangerous when they need no login."""
    out, port, page = [], svc["port"], svc["http"]
    tls = svc.get("scheme") == "https"
    body = page["body"]
    if "Ollama is running" in body:
        ver = http_get(ip, port, tls, "/api/version")
        if ver:
            m = re.search(r'"version"\s*:\s*"([\d.]+)"', ver["body"])
            if m:
                svc["extra"] += f"\nollama_version:{m.group(1)}"
        tags = http_get(ip, port, tls, "/api/tags")
        if tags and tags["status"] == 200 and '"models"' in tags["body"]:
            try:
                n = len(json.loads(tags["body"]).get("models", []))
            except ValueError:
                n = 0
            out.append(finding("high", f"Ollama AI API answers without a password ({n} model(s) visible)",
                               "Anyone on the network can run prompts on your GPU, download models, or delete them.",
                               "Set OLLAMA_HOST=127.0.0.1, or put an authenticating reverse proxy in front.", port, category="ai"))
    if re.search(r"jupyter", body, re.I):
        k = http_get(ip, port, tls, "/api/kernels")
        if k and k["status"] == 200 and k["body"].lstrip().startswith("["):
            out.append(finding("critical", "Jupyter server runs code without a password or token",
                               "Jupyter executes Python code by design. Without authentication, anyone on the network can run "
                               "any command on this machine.", "Enable a token/password (jupyter server password) and bind to localhost.",
                               port, category="ai"))
    if "werkzeug" in page["headers"].get("server", "").lower():
        c = http_get(ip, port, tls, "/console")
        if c and c["status"] == 200 and ("__debugger__" in c["body"] or "Interactive Console" in c["body"]):
            locked = "locked" in c["body"].lower()
            out.append(finding("high" if locked else "critical",
                               "Flask/Werkzeug debug console is exposed" + (" (PIN-protected)" if locked else ""),
                               "The debug console runs Python code on the server. Debug mode must never run on a shared network.",
                               "Run the app with debug=False; use a real web server (gunicorn/waitress).", port, category="web"))
    if svc["service"] == "etcd" or '"etcdserver"' in body:
        v = http_get(ip, port, tls, "/version")
        if v and "etcdserver" in v["body"]:
            out.append(finding("critical", "etcd answers without a client certificate",
                               "etcd holds Kubernetes secrets (passwords, tokens, keys). Anyone can read them.",
                               "Enable --client-cert-auth and TLS.", port, category="devops"))
    if svc["service"] == "couchdb" or '"couchdb":"Welcome"' in body.replace(" ", ""):
        d = http_get(ip, port, tls, "/_all_dbs")
        if d and d["status"] == 200 and d["body"].lstrip().startswith("["):
            out.append(finding("high", "CouchDB lists its databases without a login",
                               "The server is in 'admin party' mode or allows anonymous reads.",
                               "Create an admin user and require authentication.", port, category="database"))
    return out


def check_ftp_anonymous(ip, port):
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, port, timeout=4, source_address=fastnet.source_address(ip))
        ftp.login()  # user "anonymous", no real password
        ftp.quit()
    except Exception:
        return None
    return finding("high", "FTP allows anonymous login",
                   "Anyone on the network can log in without a password and may read or upload files.",
                   "Disable anonymous access in the FTP server configuration.", port, category="file-sharing")


def check_ssh(banner, port):
    out = []
    if banner.startswith("SSH-1."):
        out.append(finding("high", "SSH protocol version 1 is supported",
                           "SSHv1 has known cryptographic flaws that allow session hijacking.",
                           "Allow only SSH protocol 2.", port, category="remote-access"))
    return out


def check_http(svc):
    page, port, out = svc["http"], svc["port"], []
    h, body, secure = page["headers"], page["body"].lower(), svc.get("scheme") == "https"
    if not secure and re.search(r"<input[^>]+type=[\"']?password", body):
        out.append(finding("medium", "Login form served over unencrypted HTTP",
                           "The password typed into this page travels in clear text and can be sniffed on the network.",
                           "Serve the page over HTTPS only.", port, category="web"))
    if not secure and "basic" in h.get("www-authenticate", "").lower():
        out.append(finding("medium", "HTTP Basic authentication without encryption",
                           "Basic auth only base64-encodes the password - it is trivially readable in transit.",
                           "Enable HTTPS for this interface.", port, category="web"))
    if "<title>index of /" in body or "directory listing for" in body:
        out.append(finding("medium", "Web server directory listing is enabled",
                           "Visitors can browse every file in the folder, including backups and configs.",
                           "Disable auto-indexing on the web server.", port, category="web"))
    missing = [n for n, key in (("Content-Security-Policy", "content-security-policy"),
                                ("X-Content-Type-Options", "x-content-type-options"),
                                ("X-Frame-Options", "x-frame-options")) if key not in h]
    if secure and "strict-transport-security" not in h:
        missing.append("Strict-Transport-Security")
    if missing:
        out.append(finding("low", "Missing HTTP security headers: " + ", ".join(missing),
                           "These headers tell browsers to block clickjacking, content sniffing and script injection.",
                           "Add the headers in the web server or application configuration.", port, category="web"))
    server = h.get("server", "")
    if re.search(r"\d+\.\d+", server):
        out.append(finding("info", f"Web server discloses its version ({server[:60]})",
                           "Exact versions help an attacker look up matching known vulnerabilities (CVEs).",
                           "Hide version details (e.g. 'ServerTokens Prod' / 'server_tokens off').", port, category="web"))
    return out


def check_tls(tls, port):
    out = []
    if tls.get("days_left") is not None and tls["days_left"] < 0:
        out.append(finding("medium", "TLS certificate has expired",
                           f"Expired on {tls.get('not_after')}. Users learn to click through warnings, which hides real attacks.",
                           "Renew the certificate.", port, category="web"))
    if tls.get("self_signed"):
        out.append(finding("low", "Self-signed TLS certificate",
                           "Browsers cannot verify the device's identity, so a man-in-the-middle would look the same.",
                           "Normal for home devices; for servers, use a certificate from a trusted CA.", port, category="web"))
    if tls.get("legacy"):
        out.append(finding("medium", f"Obsolete protocol {tls['legacy']} is accepted",
                           "TLS 1.0/1.1 are deprecated (RFC 8996) and vulnerable to attacks such as BEAST and POODLE.",
                           "Allow only TLS 1.2 and 1.3.", port, category="web"))
    return out


def audit_host(host):
    """Run every relevant check against one scanned host."""
    from .intel import match_signatures
    ip, found = host["ip"], []
    services = {p["service"] for p in host["ports"]}
    for svc in host["ports"]:
        name, port, banner = svc["service"], svc["port"], svc["banner"]
        if name in SERVICES:
            cat, sev, title, why, fix = SERVICES[name]
            f = finding(sev, title, why, fix, port, category=cat)
            f["kind"] = "exposure"  # "this risky door is open" (may be replaced by a sharper finding below)
            found.append(f)
        if name == "ftp":
            f = check_ftp_anonymous(ip, port)
            if f:
                found.append(f)
        elif name == "ssh":
            found += check_ssh(banner, port)
        elif name == "smb" and port == 445:
            f = check_smbv1(ip, port)
            if f:
                found.append(f)
        elif name in ("vnc",) or banner.startswith("RFB "):
            f = check_vnc_noauth(ip, port)
            if f:
                found.append(f)
        elif name == "mqtt":
            f = check_mqtt_anonymous(ip, port)
            if f:
                found.append(f)
        elif name == "memcached":
            f = check_memcached(ip, port)
            if f:
                found.append(f)
        elif name == "redis":
            if banner.startswith("+PONG"):
                info = read_banner(ip, port, 2, send=b"INFO server\r\n").decode("utf-8", "ignore")
                m = re.search(r"redis_version:([\d.]+)", info)
                if m:
                    svc["extra"] += f"\nredis_version:{m.group(1)}"
                found.append(finding("critical", "Redis accepts commands without a password",
                                     "Anyone on the network can read and modify all data, and often gain code execution on the server.",
                                     "Set 'requirepass', enable protected-mode and bind to 127.0.0.1.", port, category="database"))
        elif name == "docker":
            page = http_get(ip, port, path="/version")
            if page and "ApiVersion" in page["body"]:
                found.append(finding("critical", "Docker API is exposed without authentication",
                                     "Full control of containers means full control of the host machine.",
                                     "Never expose port 2375; use the local socket or TLS client certificates.", port, category="devops"))
        elif name == "elasticsearch" and svc["http"] and "cluster_name" in svc["http"]["body"]:
            found.append(finding("high", "Elasticsearch answers without authentication",
                                 "All indexed data can be read or deleted by anyone on the network.",
                                 "Enable security features (xpack.security) and firewall port 9200.", port, category="database"))
        if svc["http"]:
            found += check_web_apps(ip, svc)
            found += check_http(svc)
        found += match_signatures(svc)
        if svc["tls"]:
            found += check_tls(svc["tls"], port)
    if any(p["port"] == 80 and p.get("scheme") == "http" for p in host["ports"]) and \
            not any(p.get("scheme") == "https" for p in host["ports"]):
        found.append(finding("low", "Web interface is available only over HTTP",
                             "No encrypted alternative exists, so everything sent to this device is readable on the network.",
                             "Enable HTTPS on the device if it supports it.", 80, category="web"))
    order = list(WEIGHTS)
    # If a sharper finding exists for the same port (e.g. "Redis needs no password"),
    # drop the generic "Redis port is reachable" one so the report is not repetitive.
    sharper = [f for f in found if f.get("kind") != "exposure"]
    found = [f for f in found if f.get("kind") != "exposure" or not any(
        g["port"] == f["port"] and g["category"] in (f["category"], "vulnerable-software") and
        order.index(g["severity"]) <= order.index(f["severity"]) for g in sharper)]
    if "iphone-sync" in services:  # on iPhones/iPads port 49152 is an Apple service, not a UPnP router API
        found = [f for f in found if not (f["port"] == 49152 and f.get("kind") == "exposure")]
    if host.get("all_open"):
        found.append(finding("info", f"Almost every port answers ({host['all_open']} open): results limited",
                             "This device accepts connections on nearly every port. That is typical of a firewall, proxy or "
                             "virtual-machine bridge (e.g. WSL, Hyper-V, VMware) answering for everything, so an open port here "
                             "does not prove a real service. Only ports that sent real data are reported.",
                             "Nothing to fix by itself. If this is a real device, check it individually.", None, category="network"))
    host["findings"] = merge_repeats(found)
    host["type"] = guess_type(host, services)
    return score_host(host)


def merge_repeats(found):
    """Turn 8 x 'Missing HTTP security headers' into one finding listing the ports."""
    groups = {"Missing HTTP security headers": [], "Web server discloses its version": [], "Self-signed TLS certificate": []}
    rest = []
    for f in found:
        key = next((k for k in groups if f["title"].startswith(k)), None)
        (groups[key] if key else rest).append(f)
    for key, items in groups.items():
        if len(items) == 1:
            rest.append(items[0])
        elif items:
            first = dict(items[0])
            first["title"] = f"{key} on {len(items)} web services (ports {', '.join(str(i['port']) for i in items)})"
            first["why"] = items[0]["why"] + " Details: " + "; ".join(f"port {i['port']}: {i['title']}" for i in items)
            first["port"] = None
            rest.append(first)
    return rest


def score_host(host):
    """Sort findings (worst first) and compute the risk score and grade.
    An actively exploited CVE (CISA KEV) counts as critical for the grade."""
    order = list(WEIGHTS)
    host["findings"].sort(key=lambda f: (order.index(f["severity"]), not any(c.get("kev") for c in f["cves"]),
                                         f["confidence"] != "confirmed"))
    host["score"] = min(100, sum(WEIGHTS["critical" if any(c.get("kev") for c in f["cves"]) else f["severity"]]
                                 for f in host["findings"]))
    s = host["score"]
    host["grade"] = "A" if s == 0 else "B" if s < 10 else "C" if s < 25 else "D" if s < 50 else "F"
    return host


def guess_type(host, services):
    """Educated guess of the device kind from its open services."""
    ports = {p["port"] for p in host["ports"]}
    if host.get("is_gateway"):
        return "Router / gateway"
    if host.get("is_self"):
        return "This computer"
    products = " ".join(x["name"] for p in host["ports"] for x in p.get("products", []))
    if services & {"mikrotik-winbox", "mikrotik-api", "tr069"} or re.search(
            r"RouterOS|TP-Link|D-Link|Zyxel|FortiGate|SonicWall|router", products, re.I):
        return "Router / access point"
    if ports & {9100, 631, 515}:
        return "Printer"
    if "rtsp" in services:
        return "IP camera / media device"
    if "cast" in services or 8008 in ports:
        return "Smart TV / Chromecast"
    if "iphone-sync" in services:
        return "Apple mobile device"
    if services & {"smb", "rdp", "msrpc"}:
        return "Windows computer / file server"
    if services & {"mysql", "postgresql", "mongodb", "redis", "mssql", "elasticsearch"}:
        return "Server (database)"
    if "ssh" in services:
        return "Linux / network device"
    if services & {"http", "https"}:
        return "Device with web interface"
    if host.get("random_mac"):
        return "Phone / laptop (private Wi-Fi address)"
    return host.get("vendor") or "Unknown device"
