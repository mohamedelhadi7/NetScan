"""Step 2 - Port scanning and service fingerprinting.

A "port" is a numbered door on a device. We try a normal TCP connection
("connect scan" - needs no admin rights). If the door opens, we read the
greeting ("banner") the service sends, or speak a little HTTP/TLS to learn
what software is behind it.
"""
import http.client
import os
import re
import socket
import ssl
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from . import fastnet
from .data import PORTS, SILENT


def scan_ports(ip, ports, timeout=0.6):
    """Return the open ports. Uses the fast engine: all ports of a batch are
    tried at the same time, so 1000 ports cost ~10 timeouts, not 1000."""
    states = fastnet.probe_parallel(ip, list(ports), timeout)
    return sorted(p for p, st in states.items() if st == "open")


def read_banner(ip, port, timeout=1.0, send=None):
    """Connect, optionally send something, return whatever comes back."""
    try:
        with fastnet.connect(ip, port, timeout) as s:
            if send:
                s.sendall(send)
            return s.recv(2048)
    except OSError:
        return b""


def _insecure_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we inspect the certificate ourselves
    return ctx


def http_get(ip, port, tls=False, path="/", timeout=3):
    """Small HTTP client. Returns dict(status, headers, body, title) or None."""
    if tls:
        conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=_insecure_ctx(),
                                           source_address=fastnet.source_address(ip))
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout, source_address=fastnet.source_address(ip))
    try:
        conn.request("GET", path, headers={"User-Agent": "NetScan-audit/1.0", "Host": ip})
        r = conn.getresponse()
        body = r.read(20000).decode("utf-8", "ignore")
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        conn.close()  # always, even when the device answered garbage
    t = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return {"status": r.status, "headers": {k.lower(): v for k, v in r.getheaders()},
            "body": body, "title": t.group(1).strip()[:80] if t else ""}


def tls_info(ip, port, timeout=3):
    """Inspect a TLS endpoint: protocol version, certificate dates/issuer,
    and whether obsolete TLS 1.0/1.1 is still accepted."""
    info = {}
    try:
        with fastnet.connect(ip, port, timeout) as raw:
            with _insecure_ctx().wrap_socket(raw) as s:
                info["version"] = s.version()
                der = s.getpeercert(True)
    except (OSError, ssl.SSLError):
        return None
    try:  # decode the certificate without trusting it
        fd, path = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        cert = ssl._ssl._test_decode_cert(path)
        os.remove(path)
        info["subject"] = dict(x[0] for x in cert.get("subject", ())).get("commonName", "")
        info["self_signed"] = cert.get("subject") == cert.get("issuer")
        info["not_after"] = cert.get("notAfter", "")
        info["days_left"] = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400)
    except Exception:
        pass
    try:  # does the server still accept TLS 1.0 / 1.1?
        ctx = _insecure_ctx()
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        with fastnet.connect(ip, port, timeout) as raw:
            with ctx.wrap_socket(raw) as s:
                info["legacy"] = s.version()
    except Exception:
        info["legacy"] = None
    return info


# Services that wait for the client to speak first, so reading a greeting
# would only waste a timeout: go straight to HTTP.
WEB_FIRST = {"http", "https", "http-alt", "http-dev", "http-admin", "webmin", "ollama", "comfyui", "couchdb", "etcd",
             "kibana", "solr", "home-assistant", "influxdb", "consul", "vault", "rabbitmq-admin", "activemq-admin",
             "hadoop-yarn", "hadoop-namenode", "hadoop-datanode", "spark-ui", "ray-dashboard", "nessus", "splunkd",
             "cpanel", "whm", "glassfish", "weblogic", "websphere", "jboss-admin", "docker", "docker-tls",
             "elasticsearch", "mongodb-http", "odoo", "plex", "vnc-http", "wsus", "zimbra-admin", "riak",
             "couchbase", "neo4j", "orientdb", "sap", "puppet", "statsd"}
# Ports where HTTPS is far more likely than plain HTTP
TLS_PORTS = {443, 444, 2083, 2087, 2376, 4443, 5001, 5986, 6443, 8243, 8443, 8834, 8089, 9443, 9943, 10443, 10000}
PLAIN_ON_TLS = ("plain HTTP request was sent to HTTPS port", "speaking plain HTTP to an SSL-enabled server",
                "This combination of host and port requires TLS", "Client sent an HTTP request to an HTTPS server")


def _printable(text):
    return "".join(c for c in text if c.isprintable() or c in "\r\n\t")


def identify(ip, port, timeout=1.0, http_timeout=3):
    """Work out what is listening on an open port.

    1. Known silent services (SMB, RDP...) are left alone.
    2. Otherwise read the greeting the service sends by itself (SSH, FTP,
       SMTP, Telnet, ActiveMQ, VNC... all introduce themselves).
    3. If it says nothing, speak HTTP to it - most unknown ports today are
       web panels or APIs - first over TLS if the port usually uses it.
    """
    svc = {"port": port, "service": PORTS.get(port, "unknown"), "banner": "", "raw": "", "extra": "",
           "http": None, "tls": None, "scheme": None, "products": []}
    if svc["service"] in SILENT:
        return svc
    raw = b"" if svc["service"] in WEB_FIRST else read_banner(ip, port, timeout)
    text = _printable(raw.decode("utf-8", "ignore")).strip()
    svc["raw"] = text[:1500]
    if text.startswith("SSH-"):
        svc["service"] = "ssh"
    elif raw[:1] == b"\xff":  # telnet option negotiation byte
        svc["service"] = "telnet"
    elif text.startswith("220") and ("ftp" in text.lower() or svc["service"] == "ftp"):
        svc["service"] = "ftp"
    elif text.startswith("220") and "smtp" in text.lower():
        svc["service"] = "smtp"
    elif text.startswith("RFB "):
        svc["service"] = "vnc"
    elif "ActiveMQ" in text:
        svc["service"] = "activemq"
    first = text.splitlines()[0] if text else ""
    svc["banner"] = first[:120]

    if not raw:
        tls_first = port in TLS_PORTS or svc["service"] in ("https", "docker-tls", "nessus", "splunkd")
        for tls in ([True, False] if tls_first else [False, True]):
            page = http_get(ip, port, tls, timeout=http_timeout)
            if not page or (not tls and any(m in page["body"] for m in PLAIN_ON_TLS)):
                continue
            svc["http"], svc["scheme"] = page, "https" if tls else "http"
            if svc["service"] in ("unknown", "http", "https"):
                svc["service"] = svc["scheme"]
            svc["banner"] = (page["headers"].get("server", "") + " " + page["title"]).strip()[:120]
            if tls:
                svc["tls"] = tls_info(ip, port)
            break
    if not raw and not svc["http"] and svc["service"] in ("redis", "unknown"):
        pong = read_banner(ip, port, timeout, send=b"PING\r\n")
        if pong.startswith((b"+PONG", b"-NOAUTH", b"-ERR")):
            svc["service"], svc["banner"] = "redis", pong.decode("utf-8", "ignore").strip()[:60]
        else:  # IoT brokers often run MQTT on unusual ports: try an MQTT hello
            ack = read_banner(ip, port, timeout, send=b"\x10\x13\x00\x04MQTT\x04\x02\x00\x3c\x00\x07netscan")
            if ack[:1] == b"\x20" and len(ack) >= 4:
                svc["service"], svc["banner"] = "mqtt", "MQTT broker (CONNACK %d)" % ack[3]
    return svc


def scan_host(host, ports, timeout=0.6):
    open_ports = scan_ports(host["ip"], ports, timeout)
    # A device where (almost) every port is "open" is usually a firewall, proxy or
    # virtual-machine bridge that accepts every connection on behalf of others.
    # An accepted connection then proves nothing, so keep only ports that sent real data
    # (and wait less for each one, since most will stay silent).
    all_open = len(open_ports) >= 50 and len(open_ports) >= 0.6 * len(ports)
    wait, http_wait, workers = (0.5, 1, 64) if all_open else (1.0, 3, 32)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        host["ports"] = list(pool.map(lambda p: identify(host["ip"], p, wait, http_wait), open_ports))
    if all_open:
        host["all_open"] = len(open_ports)
        host["ports"] = [p for p in host["ports"] if p["banner"] or p["raw"] or p["http"]]
    return host
