"""Practice lab: deliberately weak FAKE services on 127.0.0.1.

They are tiny imitations (a few lines each) that only exist while the demo
runs, so you can see the scanner detect problems without touching any real
network. Start with:  python -m netscan --demo

Each fake service copies what the real software would send, e.g. the exact
greeting of the backdoored vsftpd 2.3.4 or the headers of an old Jenkins.
"""
import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeFTP(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 (vsFTPd 2.3.4)\r\n")
        for line in self.rfile:
            cmd = line[:4].upper().strip()
            reply = {b"USER": b"331 Password required\r\n", b"PASS": b"230 Login successful\r\n",
                     b"QUIT": b"221 Bye\r\n"}.get(cmd, b"502 Not implemented\r\n")
            self.wfile.write(reply)
            if cmd == b"QUIT":
                break


class FakeSSH(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"SSH-2.0-OpenSSH_6.6.1\r\n")


class FakeTelnet(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"\xff\xfd\x18\r\nDemoRouter login: ")
        self.rfile.read(1)


class FakeRedis(socketserver.StreamRequestHandler):
    """Redis 7.2.4 with no password (vulnerable to 'RediShell')."""
    def handle(self):
        for line in self.rfile:
            if line.upper().startswith(b"INFO"):
                body = b"# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\n"
                self.wfile.write(b"$" + str(len(body)).encode() + b"\r\n" + body + b"\r\n")
            elif line.strip():
                self.wfile.write(b"+PONG\r\n")


class FakeVNC(socketserver.StreamRequestHandler):
    """VNC server offering security type 1 = 'None' (no password)."""
    def handle(self):
        self.wfile.write(b"RFB 003.008\n")
        if self.rfile.read(12):
            self.wfile.write(b"\x01\x01")


class FakeMQTT(socketserver.StreamRequestHandler):
    """MQTT broker that accepts anyone (CONNACK return code 0)."""
    def handle(self):
        if self.request.recv(2)[:1] == b"\x10":
            self.wfile.write(b"\x20\x02\x00\x00")


class FakeActiveMQ(socketserver.StreamRequestHandler):
    """ActiveMQ 5.15.3 OpenWire greeting (vulnerable to CVE-2023-46604)."""
    def handle(self):
        self.wfile.write(b"\x00\x00\x01\x1d\x01ActiveMQ\x00\x00\x00\x0c\x01\x00\x00\x01\x0b\x00\x00\x00\x0c"
                         b"\x00\x0fProviderVersion\x09\x00\x065.15.3\x00\x0cProviderName\x09\x00\x08ActiveMQ")


class FakeMemcached(socketserver.StreamRequestHandler):
    def handle(self):
        if self.rfile.readline().startswith(b"stats"):
            self.wfile.write(b"STAT pid 1\r\nSTAT version 1.4.15\r\nEND\r\n")


class FakeSMB1(socketserver.StreamRequestHandler):
    """Answers an SMBv1 negotiate request with an SMBv1 header."""
    def handle(self):
        if self.request.recv(1024)[4:8] == b"\xffSMB":
            self.wfile.write(b"\x00\x00\x00\x25\xffSMB\x72" + b"\x00" * 32)


def web(server_header, pages, extra_headers=None):
    """Build a fake web server. pages = {path: (status, body)}."""
    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = server_header, ""

        def do_GET(self):
            status, body = pages.get(self.path.split("?")[0], (404, "<h1>Not found</h1>"))
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json" if body[:1] in "[{" else "text/html")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass
    return Handler


LOGIN = ("<html><head><title>{}</title></head><body><form method=post><input name=user>"
         "<input type='password' name=pass><button>Login</button></form></body></html>")

WEB = {
    8081: web("DemoCam/1.0", {"/": (200, LOGIN.format("DemoCam admin"))}),
    8082: web("Apache/2.4.49 (Unix) OpenSSL/1.0.1f PHP/7.3.5", {"/": (200, "<title>Intranet</title>It works!")}),
    8083: web("Jetty(9.4.43)", {"/": (200, "<title>Dashboard [Jenkins]</title>")}, {"X-Jenkins": "2.441"}),
    3002: web("", {"/": (200, '<title>Grafana</title><script>window.grafanaBootData = {"settings":{"buildInfo":'
                              '{"commit":"abc","edition":"Open Source","version":"8.2.6"}}}</script>')}),
    5002: web("Werkzeug/2.0.1 Python/3.9.7", {"/": (200, "<title>My Flask app</title>"),
                                              "/console": (200, "<title>Console // Werkzeug Debugger</title>"
                                                                "<script src='?__debugger__=yes&cmd=resource'></script>")}),
    8889: web("TornadoServer/6.1", {"/": (200, "<title>Home Page - Select or create a notebook</title>Jupyter Notebook"),
                                    "/api/kernels": (200, "[]")}),
    11435: web("", {"/": (200, "Ollama is running"), "/api/version": (200, '{"version":"0.1.30"}'),
                    "/api/tags": (200, json.dumps({"models": [{"name": "llama3:8b"}, {"name": "mistral:7b"}]}))}),
    10444: web("xxxxxxxx-xxxxx", {"/": (200, '<html><title>FortiGate</title><script>top.location="/remote/login"</script>')}),
}
RAW = {2121: FakeFTP, 2222: FakeSSH, 2323: FakeTelnet, 6380: FakeRedis, 5901: FakeVNC, 18831: FakeMQTT, 61617: FakeActiveMQ}
# Used by the unit tests only (not scanned in --demo)
EXTRA = {11299: FakeMemcached, 14455: FakeSMB1}

DEMO_PORTS = sorted(list(RAW) + list(WEB))


class Quiet(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # scanners hang up abruptly; that is expected


class QuietHTTP(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


_running = []


def start():
    """Start all fake services in background threads (once); returns the servers."""
    if _running:
        return _running
    for port, handler in list(RAW.items()) + list(EXTRA.items()):
        _running.append(Quiet(("127.0.0.1", port), handler))
    for port, handler in WEB.items():
        _running.append(QuietHTTP(("127.0.0.1", port), handler))
    for s in _running:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return _running


# The same services spread over six pretend devices, so the report shows a real-looking network.
NETWORK = {
    "127.0.0.11": ("office-router", [2323, 10444]),
    "127.0.0.12": ("door-camera", [8081]),
    "127.0.0.13": ("web-server", [2222, 8082, 8083]),
    "127.0.0.14": ("database", [6380, 18831, 61617]),
    "127.0.0.15": ("developer-laptop", [5002, 5901, 8889, 11435]),
    "127.0.0.16": ("file-server", [2121, 3002]),
}
_network = []


def start_network():
    """Start the practice network. Returns {ip: name}.

    Every 127.x.x.x address belongs to this computer, so nothing leaves it. macOS only
    switches on 127.0.0.1; there all services run on that one address, as in start()."""
    if _network:
        return {ip: name for ip, (name, _) in NETWORK.items()}
    try:
        for ip, (_, ports) in NETWORK.items():
            for port in ports:
                _network.append(Quiet((ip, port), RAW[port]) if port in RAW else QuietHTTP((ip, port), WEB[port]))
    except OSError:
        for s in _network:
            s.server_close()
        _network.clear()
        start()
        return {"127.0.0.1": "practice-lab"}
    for s in _network:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return {ip: name for ip, (name, _) in NETWORK.items()}
