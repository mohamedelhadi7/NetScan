"""Vulnerability library.

Three parts:
  PRODUCTS  - fingerprints: how to recognise a product and read its version
              from what a service sends back (banner, HTTP headers, page).
  VULNS     - known vulnerabilities (CVEs) per product, with the affected
              version ranges. A range [lo, hi] means lo <= version < hi
              (lo = None means "from the oldest version").
  PRESENCE  - products that hide their version but have a history of
              actively exploited flaws: we report that the product is there
              and which CVEs to check.

Field guide:
  cvss  - severity score from 0 to 10 (CVSS v3, from NVD)
  kev   - True if the US agency CISA lists it as "Known Exploited": attackers
          really use it in the wild. These go to the top of the fix list.
  year  - year the CVE was published

To add a vulnerability: append a dict to VULNS. The tests check every entry.
Version matching is a strong lead, not proof: Linux distributions often fix
bugs without changing the version number ("back-porting").
"""

# id -> name, NVD CPE "vendor:product", regexes whose group(1) is the version,
#       optional "require" regex that must also appear (to tell products apart)
PRODUCTS = {
    "openssh": {"name": "OpenSSH", "cpe": "openbsd:openssh", "p_suffix": True,
                "patterns": [r"OpenSSH_(?:for_Windows_)?(\d+\.\d+(?:p\d+)?)"]},
    "dropbear": {"name": "Dropbear SSH", "cpe": "dropbear_ssh_project:dropbear_ssh",
                 "patterns": [r"dropbear[_-](\d{4}\.\d+)"]},
    "vsftpd": {"name": "vsftpd", "cpe": "vsftpd_project:vsftpd", "patterns": [r"vsFTPd (\d+\.\d+\.\d+)"]},
    "proftpd": {"name": "ProFTPD", "cpe": "proftpd:proftpd", "patterns": [r"ProFTPD (\d+\.\d+\.\d+[a-z]?)"]},
    "apache": {"name": "Apache httpd", "cpe": "apache:http_server", "patterns": [r"Apache/(\d+\.\d+\.\d+)"]},
    "nginx": {"name": "nginx", "cpe": "f5:nginx", "patterns": [r"nginx/(\d+\.\d+\.\d+)"]},
    "iis": {"name": "Microsoft IIS", "cpe": "microsoft:internet_information_services",
            "patterns": [r"Microsoft-IIS/(\d+\.\d+)"]},
    "php": {"name": "PHP", "cpe": "php:php", "patterns": [r"PHP/(\d+\.\d+\.\d+)"]},
    "openssl": {"name": "OpenSSL", "cpe": "openssl:openssl", "patterns": [r"OpenSSL/(\d+\.\d+\.\d+[a-z]{0,2})"]},
    "exim": {"name": "Exim", "cpe": "exim:exim", "patterns": [r"Exim (\d+\.\d+(?:\.\d+)?)"]},
    "webmin": {"name": "Webmin", "cpe": "webmin:webmin", "patterns": [r"MiniServ/(\d+\.\d+)"]},
    "rompager": {"name": "Allegro RomPager", "cpe": "allegrosoft:rompager", "patterns": [r"RomPager/(\d+\.\d+)"]},
    "boa": {"name": "Boa web server", "cpe": "boa:boa", "patterns": [r"Boa/(\d+\.\d+(?:\.\d+)?)"]},
    "lighttpd": {"name": "lighttpd", "cpe": "lighttpd:lighttpd", "patterns": [r"lighttpd/(\d+\.\d+\.\d+)"]},
    "jenkins": {"name": "Jenkins", "cpe": "jenkins:jenkins", "patterns": [r"X-Jenkins:\s*(\d+(?:\.\d+)+)"]},
    "grafana": {"name": "Grafana", "cpe": "grafana:grafana",
                "patterns": [r'"buildInfo":\{[^}]*?"version":"(\d+\.\d+\.\d+)']},
    "confluence": {"name": "Atlassian Confluence", "cpe": "atlassian:confluence_server", "require": r"confluence",
                   "patterns": [r'ajs-version-number"\s+content="(\d+\.\d+\.\d+)']},
    "tomcat": {"name": "Apache Tomcat", "cpe": "apache:tomcat", "patterns": [r"Apache Tomcat/(\d+\.\d+\.\d+)"]},
    "elasticsearch": {"name": "Elasticsearch", "cpe": "elastic:elasticsearch", "require": r"lucene_version|You Know, for Search",
                      "patterns": [r'"number"\s*:\s*"(\d+\.\d+\.\d+)"']},
    "couchdb": {"name": "Apache CouchDB", "cpe": "apache:couchdb",
                "patterns": [r'"couchdb"\s*:\s*"Welcome"[^}]*?"version"\s*:\s*"(\d+\.\d+\.\d+)"']},
    "redis": {"name": "Redis", "cpe": "redis:redis", "patterns": [r"redis_version:(\d+\.\d+\.\d+)"]},
    "activemq": {"name": "Apache ActiveMQ", "cpe": "apache:activemq",
                 "patterns": [r"ActiveMQ[\s\S]{0,600}?ProviderVersion[\s\S]{0,12}?(\d+\.\d+\.\d+)"]},
    "ollama": {"name": "Ollama", "cpe": "ollama:ollama", "patterns": [r"ollama_version:(\d+\.\d+\.\d+)"]},
    "wordpress": {"name": "WordPress", "cpe": "wordpress:wordpress",
                  "patterns": [r'<meta name="generator" content="WordPress (\d+\.\d+(?:\.\d+)?)']},
    "drupal": {"name": "Drupal", "cpe": "drupal:drupal",
               "patterns": [r'(?:generator"\s+content="|X-Generator:\s*)Drupal (\d+)']},
}

# --------------------------------------------------------------------- VULNS
V = []


def vuln(product, cve, ranges, severity, cvss, year, title, why, fix, kev=False):
    V.append({"product": product, "cve": cve, "ranges": ranges, "severity": severity, "cvss": cvss,
              "year": year, "kev": kev, "title": title, "why": why, "fix": fix})


EOL = None  # "cve" value for end-of-life findings (no single CVE)

# OpenSSH ("9.8p1" is read as 9.8.1)
vuln("openssh", "CVE-2024-6387", [["8.5.1", "9.8.1"], [None, "4.4.1"]], "high", 8.1, 2024,
     "regreSSHion: unauthenticated remote code execution as root",
     "A race condition in the SSH server's login timeout handler lets an attacker run code as root on glibc Linux, without a password.",
     "Update OpenSSH to 9.8p1 or later (or your distribution's patched package); LoginGraceTime 0 is a temporary workaround.")
vuln("openssh", "CVE-2023-38408", [[None, "9.3.2"]], "high", 9.8, 2023,
     "ssh-agent forwarding remote code execution",
     "If a user forwards their ssh-agent to a malicious server, that server can make the agent load libraries and run code on the user's machine.",
     "Update OpenSSH to 9.3p2 or later; avoid agent forwarding (ssh -A) to untrusted servers.")
vuln("openssh", "CVE-2023-48795", [[None, "9.6"]], "medium", 5.9, 2023,
     "Terrapin attack on the SSH handshake",
     "A man-in-the-middle can silently remove security messages at the start of an SSH session, weakening its protection.",
     "Update to OpenSSH 9.6+ (strict key exchange) or disable ChaCha20-Poly1305 and *-etm MACs.")
vuln("openssh", "CVE-2021-41617", [["6.2", "8.8"]], "high", 7.0, 2021,
     "Privilege escalation through AuthorizedKeysCommand",
     "Helper programs configured in sshd ran with extra group privileges, which can lead to privilege escalation.",
     "Update OpenSSH to 8.8 or later.")
vuln("openssh", "CVE-2018-15473", [[None, "7.8"]], "medium", 5.3, 2018,
     "Username enumeration",
     "Attackers can test which usernames exist on the server, making password guessing much easier.",
     "Update OpenSSH to 7.8 or later.")
vuln("openssh", "CVE-2025-26466", [["9.5.1", "9.9.2"]], "medium", 5.9, 2025,
     "Pre-authentication denial of service",
     "An attacker can make the SSH server use excessive memory and CPU before logging in, blocking real users.",
     "Update OpenSSH to 9.9p2 or later.")
vuln("dropbear", "CVE-2016-7406", [[None, "2016.74"]], "critical", 9.8, 2016,
     "Format-string remote code execution",
     "Old Dropbear builds (common on routers and IoT) let a remote user run code through a crafted username.",
     "Update the device firmware.")

# FTP servers
vuln("vsftpd", "CVE-2011-2523", [["2.3.4", "2.3.5"]], "critical", 9.8, 2011,
     "Backdoored release gives a root shell",
     "This exact version was distributed with a hidden backdoor: logging in with a username ending in ':)' opens a root shell on port 6200.",
     "Replace it immediately with a current vsftpd from a trusted source.")
vuln("proftpd", "CVE-2015-3306", [["1.3.5", "1.3.5a"]], "critical", 9.8, 2015,
     "mod_copy lets anyone copy files (remote code execution)",
     "Unauthenticated users can copy arbitrary files on the server, e.g. write a PHP web shell into the website folder.",
     "Upgrade ProFTPD or disable mod_copy.")
vuln("proftpd", "CVE-2019-12815", [[None, "1.3.5e"], ["1.3.6", "1.3.6b"]], "critical", 9.8, 2019,
     "mod_copy arbitrary file copy (again)",
     "The SITE CPFR/CPTO commands still allowed unauthenticated file copying in later releases.",
     "Upgrade ProFTPD to 1.3.6b / 1.3.5e or later, or disable mod_copy.")
vuln("proftpd", "CVE-2010-4221", [[None, "1.3.3c"]], "critical", 10.0, 2010,
     "Telnet IAC buffer overflow (remote code execution)",
     "A crafted command overflows a buffer in the FTP server and runs attacker code.",
     "Upgrade ProFTPD.")

# Apache httpd
vuln("apache", "CVE-2021-41773", [["2.4.49", "2.4.50"]], "critical", 9.8, 2021,
     "Path traversal and remote code execution",
     "Attackers read files outside the website folder and run commands when CGI is enabled. Exploited within days of disclosure.",
     "Upgrade Apache httpd to 2.4.51 or later.", kev=True)
vuln("apache", "CVE-2021-42013", [["2.4.49", "2.4.51"]], "critical", 9.8, 2021,
     "Path traversal fix bypass (remote code execution)",
     "The fix in 2.4.50 was incomplete; the same attack works with double URL encoding.",
     "Upgrade Apache httpd to 2.4.51 or later.", kev=True)
vuln("apache", "CVE-2021-44790", [["2.4.0", "2.4.52"]], "critical", 9.8, 2021,
     "mod_lua buffer overflow",
     "A crafted request body can overflow memory in mod_lua's multipart parser.",
     "Upgrade Apache httpd to 2.4.52 or later.")
vuln("apache", "CVE-2022-22720", [["2.4.0", "2.4.53"]], "critical", 9.8, 2022,
     "HTTP request smuggling",
     "Apache failed to close connections on errors, letting attackers smuggle hidden requests past security controls.",
     "Upgrade Apache httpd to 2.4.53 or later.")
vuln("apache", "CVE-2022-31813", [["2.4.0", "2.4.54"]], "critical", 9.8, 2022,
     "mod_proxy X-Forwarded-* header bypass",
     "A client can make the proxy drop X-Forwarded-For headers, bypassing IP-based access controls in the back-end.",
     "Upgrade Apache httpd to 2.4.54 or later.")
vuln("apache", "CVE-2023-25690", [["2.4.0", "2.4.56"]], "critical", 9.8, 2023,
     "mod_proxy request smuggling",
     "Some RewriteRule/ProxyPassMatch setups let attackers smuggle requests to internal back-ends.",
     "Upgrade Apache httpd to 2.4.56 or later.")
vuln("apache", "CVE-2024-38476", [["2.4.0", "2.4.60"]], "critical", 9.8, 2024,
     "Backend response headers can trigger code execution / SSRF",
     "Malicious or exploitable back-end applications can make Apache run local handlers or leak information.",
     "Upgrade Apache httpd to 2.4.60 or later.")
vuln("apache", "CVE-2024-38474", [["2.4.0", "2.4.60"]], "critical", 9.8, 2024,
     "mod_rewrite encoded question mark bypass",
     "Encoded characters in rewritten URLs let attackers run scripts as source code or reach forbidden folders.",
     "Upgrade Apache httpd to 2.4.60 or later.")
vuln("apache", "CVE-2025-49812", [["2.4.0", "2.4.64"]], "high", 7.4, 2025,
     "mod_ssl TLS upgrade session hijacking",
     "With 'SSLEngine optional', a man-in-the-middle could hijack an HTTP session via a TLS upgrade.",
     "Upgrade Apache httpd to 2.4.64 or later.")
vuln("apache", "CVE-2019-0211", [["2.4.17", "2.4.39"]], "high", 7.8, 2019,
     "CARPE (DIEM): local privilege escalation to root",
     "Code running in a website worker (e.g. a PHP script) can become root on the server.",
     "Upgrade Apache httpd to 2.4.39 or later.")
vuln("apache", "CVE-2017-9798", [["2.2.0", "2.4.28"]], "high", 7.5, 2017,
     "Optionsbleed memory leak",
     "OPTIONS requests can leak fragments of server memory (possibly secrets) in the Allow header.",
     "Upgrade Apache httpd.")
vuln("apache", EOL, [[None, "2.4.0"]], "high", None, 2018,
     "End-of-life Apache 2.2 or older",
     "Apache 2.2 stopped receiving security fixes in 2018; every bug found since then stays open.",
     "Migrate to Apache 2.4 (current release).")

# nginx
vuln("nginx", "CVE-2021-23017", [["0.6.18", "1.20.1"]], "high", 7.7, 2021,
     "DNS resolver memory corruption",
     "If nginx uses the 'resolver' directive, a spoofed DNS reply can corrupt memory (possible code execution).",
     "Update nginx to 1.20.1 / 1.21.0 or later.")
vuln("nginx", "CVE-2017-7529", [["0.5.6", "1.13.3"]], "high", 7.5, 2017,
     "Range filter integer overflow (memory leak)",
     "A crafted Range header leaks cache file headers and possibly sensitive memory.",
     "Update nginx to 1.13.3 / 1.12.1 or later.")
vuln("nginx", "CVE-2013-2028", [["1.3.9", "1.4.1"]], "high", 7.5, 2013,
     "Chunked encoding stack overflow",
     "A crafted chunked request overflows the stack, with public remote-code-execution exploits.",
     "Update nginx.")
vuln("nginx", "CVE-2022-41741", [["1.1.3", "1.22.1"], ["1.23.0", "1.23.2"]], "high", 7.8, 2022,
     "mp4 module memory corruption",
     "With the mp4 module enabled, a crafted video file can corrupt worker memory.",
     "Update nginx to 1.22.1 / 1.23.2 or later.")
vuln("nginx", "CVE-2025-23419", [["1.11.4", "1.26.3"], ["1.27.0", "1.27.4"]], "medium", 5.3, 2025,
     "TLS session resumption bypasses client-certificate checks",
     "With several virtual servers sharing session tickets, a client can skip client-certificate authentication.",
     "Update nginx to 1.26.3 / 1.27.4 or later.")

# Microsoft IIS / Windows Server
vuln("iis", "CVE-2017-7269", [["6.0", "6.1"]], "critical", 9.8, 2017,
     "IIS 6.0 WebDAV buffer overflow (remote code execution)",
     "Windows Server 2003's web server has a public exploit that runs code with a single request.",
     "Retire Windows Server 2003; migrate to a supported version.", kev=True)
vuln("iis", EOL, [[None, "10.0"]], "high", None, 2023,
     "End-of-life Windows Server (IIS 8.5 or older)",
     "IIS before 10.0 means Windows Server 2012 R2 or older, which stopped receiving security updates in October 2023.",
     "Upgrade to Windows Server 2019/2022/2025.")

# PHP
vuln("php", "CVE-2024-4577", [["8.1.0", "8.1.29"], ["8.2.0", "8.2.20"], ["8.3.0", "8.3.8"]], "critical", 9.8, 2024,
     "PHP-CGI argument injection on Windows (remote code execution)",
     "On Windows with some languages (e.g. Chinese/Japanese code pages), a 'soft hyphen' character smuggles options to PHP-CGI and runs code. "
     "Used by ransomware groups within days.",
     "Update PHP (8.3.8 / 8.2.20 / 8.1.29) and avoid running PHP as CGI.", kev=True)
vuln("php", "CVE-2019-11043", [["7.1.0", "7.1.33"], ["7.2.0", "7.2.24"], ["7.3.0", "7.3.11"]], "critical", 9.8, 2019,
     "PHP-FPM + nginx underflow (remote code execution)",
     "A crafted URL with a newline breaks nginx's fastcgi_split_path_info and lets attackers run code.",
     "Update PHP.", kev=True)
vuln("php", "CVE-2012-1823", [[None, "5.3.12"], ["5.4.0", "5.4.2"]], "critical", 9.8, 2012,
     "PHP-CGI query string injection",
     "Adding '?-s' or '?-d' to a URL passes options to PHP-CGI, leading to source disclosure and code execution.",
     "Update PHP.", kev=True)
vuln("php", EOL, [[None, "8.2.0"]], "high", None, 2025,
     "End-of-life PHP version",
     "PHP 8.1 and older no longer receive security fixes (8.1 ended on 31 Dec 2025); new bugs are never patched.",
     "Upgrade to a supported PHP release (8.2 or newer).")

# OpenSSL (seen in Server headers such as 'Apache/2.4.7 OpenSSL/1.0.1f')
vuln("openssl", "CVE-2014-0160", [["1.0.1", "1.0.1g"]], "high", 7.5, 2014,
     "Heartbleed: server memory leak (keys, passwords)",
     "Anyone can read 64 KB chunks of server memory per request, including private keys, session cookies and passwords.",
     "Update OpenSSL, then replace the TLS certificate/private key and reset passwords.", kev=True)
vuln("openssl", "CVE-2014-0224", [["0.9.8", "0.9.8za"], ["1.0.0", "1.0.0m"], ["1.0.1", "1.0.1h"]], "high", 7.4, 2014,
     "CCS injection (man-in-the-middle)",
     "An attacker in the middle can force weak keys and decrypt or change traffic.",
     "Update OpenSSL.")
vuln("openssl", "CVE-2016-2107", [["1.0.1", "1.0.1t"], ["1.0.2", "1.0.2h"]], "medium", 5.9, 2016,
     "AES-NI padding oracle",
     "A man-in-the-middle can decrypt traffic using a padding-oracle attack.",
     "Update OpenSSL.")
vuln("openssl", "CVE-2022-3602", [["3.0.0", "3.0.7"]], "high", 7.5, 2022,
     "X.509 email address buffer overflow",
     "A crafted certificate can crash (or, in rare builds, exploit) programs that verify certificates.",
     "Update OpenSSL to 3.0.7 or later.")
vuln("openssl", EOL, [[None, "3.0.0"]], "medium", None, 2023,
     "End-of-life OpenSSL (1.1.1 or older)",
     "OpenSSL 1.1.1 reached end of life in September 2023 (1.0.2 in 2019); new flaws are not fixed publicly.",
     "Upgrade to OpenSSL 3.x.")

# Exim mail server
vuln("exim", "CVE-2019-10149", [["4.87", "4.92"]], "critical", 9.8, 2019,
     "'Return of the WIZard': remote command execution as root",
     "A crafted recipient address makes Exim run commands as root. Mass-exploited by the Sandworm group.",
     "Upgrade Exim.", kev=True)
vuln("exim", "CVE-2019-15846", [[None, "4.92.2"]], "critical", 9.8, 2019,
     "TLS SNI heap overflow (remote code execution as root)",
     "A trailing backslash in the TLS SNI value overflows memory during the handshake.",
     "Upgrade Exim to 4.92.2 or later.")
vuln("exim", "CVE-2020-28017", [[None, "4.94.2"]], "critical", 9.8, 2021,
     "21Nails: multiple remote code execution bugs",
     "Qualys found 21 flaws, several giving unauthenticated root code execution.",
     "Upgrade Exim to 4.94.2 or later.")
vuln("exim", "CVE-2023-42115", [[None, "4.96.1"]], "critical", 9.8, 2023,
     "AUTH out-of-bounds write (remote code execution)",
     "A bug in the EXTERNAL authenticator allows unauthenticated code execution.",
     "Upgrade Exim to 4.96.1 or later.")

# Webmin / embedded web servers
vuln("webmin", "CVE-2019-15107", [["1.882", "1.930"]], "critical", 9.8, 2019,
     "Backdoored password-reset page",
     "A supply-chain backdoor in the official download allowed unauthenticated command execution as root.",
     "Upgrade Webmin to 1.930 or later.", kev=True)
vuln("webmin", "CVE-2022-0824", [[None, "1.990"]], "high", 8.8, 2022,
     "Improper access control (logged-in user to root)",
     "Any Webmin user can run commands as root through the file manager.",
     "Upgrade Webmin to 1.990 or later.")
vuln("rompager", "CVE-2014-9222", [[None, "4.34"]], "critical", 9.8, 2014,
     "'Misfortune Cookie' router takeover",
     "A crafted HTTP cookie gives an attacker administrative control of the router without a password (12 million devices affected).",
     "Update router firmware or replace the device.")
vuln("boa", EOL, [[None, None]], "medium", None, 2005,
     "Boa web server (abandoned since 2005)",
     "Boa is discontinued but still embedded in cameras and routers; its flaws are never fixed (used in attacks on India's power grid in 2022).",
     "Update firmware, and isolate the device from the rest of the network.")
vuln("lighttpd", "CVE-2014-2323", [[None, "1.4.35"]], "critical", 9.8, 2014,
     "SQL injection / path traversal in mod_mysql_vhost",
     "A crafted Host header can inject SQL and reach files outside the web root.",
     "Update lighttpd.")

# Jenkins (version from the X-Jenkins header; LTS versions look like 2.426.2)
vuln("jenkins", "CVE-2024-23897", [[None, "2.426.3"], ["2.427", "2.442"]], "critical", 9.8, 2024,
     "CLI arbitrary file read (often remote code execution)",
     "The command-line parser expands '@file' arguments, letting attackers read secrets like credentials.xml and master.key.",
     "Update Jenkins to 2.442 / LTS 2.426.3 or later and disable the CLI if unused.", kev=True)
vuln("jenkins", "CVE-2018-1000861", [[None, "2.138.4"], ["2.139", "2.154"]], "critical", 9.8, 2018,
     "Stapler routing remote code execution",
     "Unauthenticated users can reach internal methods and run code (used by cryptominer botnets).",
     "Update Jenkins.", kev=True)

# Grafana / Atlassian / Tomcat / data stores
vuln("grafana", "CVE-2021-43798", [["8.0.0", "8.0.7"], ["8.1.0", "8.1.8"], ["8.2.0", "8.2.7"], ["8.3.0", "8.3.1"]], "high", 7.5, 2021,
     "Plugin path traversal: read any file without logging in",
     "'/public/plugins/<id>/../../../etc/passwd' returns files from the server, including grafana.db with password hashes.",
     "Update Grafana to 8.3.1 / 8.2.7 / 8.1.8 / 8.0.7 or later.")
vuln("confluence", "CVE-2022-26134",
     [[None, "7.4.17"], ["7.5.0", "7.13.7"], ["7.14.0", "7.14.3"], ["7.15.0", "7.15.2"], ["7.16.0", "7.16.4"],
      ["7.17.0", "7.17.4"], ["7.18.0", "7.18.1"]], "critical", 9.8, 2022,
     "OGNL injection: unauthenticated remote code execution",
     "A crafted URL runs code on the Confluence server; it was exploited as a zero-day and then by many groups.",
     "Update Confluence to a fixed version.", kev=True)
vuln("confluence", "CVE-2021-26084", [[None, "6.13.23"], ["6.14.0", "7.4.11"], ["7.5.0", "7.11.6"], ["7.12.0", "7.12.5"]],
     "critical", 9.8, 2021, "Webwork OGNL injection (remote code execution)",
     "Unauthenticated attackers can run code; mass-exploited for cryptomining within days.",
     "Update Confluence.", kev=True)
vuln("confluence", "CVE-2023-22515", [["8.0.0", "8.3.3"], ["8.4.0", "8.4.3"], ["8.5.0", "8.5.2"]], "critical", 10.0, 2023,
     "Broken access control: attackers create admin accounts",
     "Unauthenticated attackers can re-run the setup and create their own administrator account.",
     "Update Confluence to 8.3.3 / 8.4.3 / 8.5.2 or later.", kev=True)
vuln("confluence", "CVE-2023-22527", [["8.0.0", "8.5.4"]], "critical", 10.0, 2023,
     "Template injection: unauthenticated remote code execution",
     "A crafted request to a template file runs code on the server.",
     "Update Confluence to 8.5.4 or later.", kev=True)
vuln("tomcat", "CVE-2025-24813", [["9.0.0", "9.0.99"], ["10.1.0", "10.1.35"], ["11.0.0", "11.0.3"]], "critical", 9.8, 2025,
     "Partial PUT path equivalence (remote code execution)",
     "With writes enabled on the default servlet and file-based sessions, a crafted PUT leads to deserialization and code execution.",
     "Update Tomcat to 9.0.99 / 10.1.35 / 11.0.3 or later.", kev=True)
vuln("tomcat", "CVE-2024-50379", [["9.0.0", "9.0.98"], ["10.1.0", "10.1.34"], ["11.0.0", "11.0.2"]], "critical", 9.8, 2024,
     "JSP compile race condition (remote code execution)",
     "On case-insensitive file systems (Windows) with writes enabled, uploaded files can be compiled as JSP.",
     "Update Tomcat to 9.0.98 / 10.1.34 / 11.0.2 or later.")
vuln("tomcat", "CVE-2020-1938", [["6.0.0", "7.0.100"], ["8.5.0", "8.5.51"], ["9.0.0", "9.0.31"]], "critical", 9.8, 2020,
     "Ghostcat: AJP file read / inclusion",
     "Through the AJP port (8009), attackers read web-app files and configuration, sometimes leading to code execution.",
     "Update Tomcat and disable or secure the AJP connector.")
vuln("tomcat", "CVE-2017-12617", [["7.0.0", "7.0.82"], ["8.0.0", "8.0.47"], ["8.5.0", "8.5.23"], ["9.0.0", "9.0.1"]], "high", 8.1, 2017,
     "PUT JSP upload (remote code execution)",
     "With HTTP PUT enabled, attackers upload a JSP file and run it.",
     "Update Tomcat and keep 'readonly' = true.", kev=True)
vuln("tomcat", EOL, [[None, "9.0.0"]], "high", None, 2024,
     "End-of-life Apache Tomcat (8.5 or older)",
     "Tomcat 8.5 reached end of life in March 2024; older branches even earlier.",
     "Upgrade to Tomcat 10.1 or 11.")
vuln("elasticsearch", "CVE-2014-3120", [[None, "1.2.0"]], "critical", 9.8, 2014,
     "Dynamic scripting remote code execution",
     "Search requests could contain scripts that run Java code on the server without any login.",
     "Upgrade Elasticsearch (and enable security).", kev=True)
vuln("elasticsearch", "CVE-2015-1427", [["1.3.0", "1.3.8"], ["1.4.0", "1.4.3"]], "critical", 9.8, 2015,
     "Groovy sandbox escape (remote code execution)",
     "Scripts in search requests escape the sandbox and run commands; used by DDoS botnets.",
     "Upgrade Elasticsearch.", kev=True)
vuln("elasticsearch", EOL, [[None, "7.0.0"]], "high", None, 2022,
     "End-of-life Elasticsearch (6.x or older)",
     "Elasticsearch 6.x and older no longer receive security fixes, and had no free authentication before 6.8.",
     "Upgrade to a supported version and enable security features.")
vuln("couchdb", "CVE-2017-12635", [[None, "1.7.0"], ["2.0.0", "2.1.1"]], "critical", 9.8, 2017,
     "Privilege escalation to admin (leading to code execution)",
     "Duplicate 'roles' keys in a user document let anyone create an admin user, then run commands via CVE-2017-12636.",
     "Upgrade CouchDB.")
vuln("couchdb", "CVE-2022-24706", [[None, "3.2.2"]], "critical", 9.8, 2022,
     "Default Erlang cookie remote code execution",
     "Installations used a default 'monster' cookie, letting anyone on the network run code as the CouchDB user.",
     "Upgrade CouchDB to 3.2.2+ and set a random Erlang cookie.")
vuln("redis", "CVE-2025-49844", [[None, "6.2.20"], ["7.0.0", "7.2.11"], ["7.4.0", "7.4.6"], ["8.0.0", "8.0.4"], ["8.2.0", "8.2.2"]],
     "critical", 9.9, 2025, "'RediShell': Lua use-after-free (remote code execution)",
     "A crafted Lua script escapes the sandbox and runs code on the host. Combined with Redis's frequent lack of a password, this is critical.",
     "Update Redis (6.2.20 / 7.2.11 / 7.4.6 / 8.0.4 / 8.2.2), set a password, and restrict EVAL with ACLs.")
vuln("redis", "CVE-2022-24834", [["2.6.0", "6.2.13"], ["7.0.0", "7.0.12"]], "high", 8.8, 2023,
     "Lua cjson heap overflow",
     "A crafted Lua script can corrupt memory and possibly run code.", "Update Redis.")
vuln("activemq", "CVE-2023-46604", [[None, "5.15.16"], ["5.16.0", "5.16.7"], ["5.17.0", "5.17.6"], ["5.18.0", "5.18.3"]],
     "critical", 10.0, 2023, "OpenWire deserialization: unauthenticated remote code execution",
     "A crafted message to port 61616 makes the broker load a remote class and run code. HelloKitty and other ransomware used it.",
     "Update ActiveMQ to 5.15.16 / 5.16.7 / 5.17.6 / 5.18.3 or later.", kev=True)
vuln("ollama", "CVE-2024-37032", [[None, "0.1.34"]], "high", 8.8, 2024,
     "'Probllama': path traversal leading to remote code execution",
     "The model-pull API did not validate digests, letting an attacker overwrite files on the server.",
     "Update Ollama to 0.1.34 or later and do not expose the API.")
vuln("wordpress", EOL, [[None, "6.0"]], "medium", None, 2022,
     "Outdated WordPress core",
     "WordPress older than 6.0 misses years of security releases; outdated sites are routinely hacked.",
     "Update WordPress core, themes and plugins; enable automatic updates.")
vuln("drupal", EOL, [[None, "10"]], "high", None, 2023,
     "End-of-life Drupal (9 or older)",
     "Drupal 9 and older no longer get security fixes. Old Drupal sites were mass-hacked via Drupalgeddon2 (CVE-2018-7600).",
     "Upgrade to Drupal 10/11.")

VULNS = V

# ------------------------------------------------------------------- PRESENCE
# Product seen (no reliable version). regex is matched against banner + HTTP
# headers + page. "cves" are the famous actively exploited ones to verify.
PRESENCE = [
    {"id": "fortigate", "regex": r"FortiGate|/remote/login|fgt_lang", "name": "Fortinet FortiGate SSL-VPN", "severity": "medium",
     "cves": ["CVE-2024-21762", "CVE-2023-27997", "CVE-2022-40684", "CVE-2018-13379"]},
    {"id": "citrix", "regex": r"NetScaler|Citrix Gateway|/vpn/index\.html|/logon/LogonPoint", "name": "Citrix NetScaler ADC / Gateway",
     "severity": "medium", "cves": ["CVE-2025-5777", "CVE-2023-4966", "CVE-2023-3519", "CVE-2019-19781"]},
    {"id": "ivanti", "regex": r"Ivanti Connect Secure|Pulse Connect Secure|/dana-na/", "name": "Ivanti (Pulse) Connect Secure VPN",
     "severity": "medium", "cves": ["CVE-2025-0282", "CVE-2024-21887", "CVE-2023-46805", "CVE-2019-11510"]},
    {"id": "globalprotect", "regex": r"GlobalProtect Portal|global-protect/login", "name": "Palo Alto GlobalProtect",
     "severity": "medium", "cves": ["CVE-2024-3400"]},
    {"id": "sonicwall", "regex": r"SonicWall|SonicWALL|SonicOS", "name": "SonicWall firewall / SSL-VPN",
     "severity": "medium", "cves": ["CVE-2024-53704", "CVE-2024-40766"]},
    {"id": "cisco-asa", "regex": r"/\+CSCOE\+/|webvpn", "name": "Cisco ASA / FTD WebVPN", "severity": "medium",
     "cves": ["CVE-2025-20333", "CVE-2020-3452"]},
    {"id": "exchange", "regex": r"X-OWA-Version|/owa/auth|Outlook Web App", "name": "Microsoft Exchange (Outlook Web Access)",
     "severity": "medium", "cves": ["CVE-2021-26855", "CVE-2021-34473", "CVE-2022-41082"]},
    {"id": "sharepoint", "regex": r"MicrosoftSharePointTeamServices", "name": "Microsoft SharePoint", "severity": "medium",
     "cves": ["CVE-2025-53770", "CVE-2023-29357"]},
    {"id": "vcenter", "regex": r"VMware vSphere|ID_VC_Welcome|vCenter Server", "name": "VMware vCenter / ESXi", "severity": "medium",
     "cves": ["CVE-2021-21972", "CVE-2021-21985", "CVE-2023-34048"]},
    {"id": "moveit", "regex": r"MOVEit Transfer|moveitisapi", "name": "Progress MOVEit Transfer", "severity": "medium",
     "cves": ["CVE-2023-34362"]},
    {"id": "teamcity", "regex": r"TeamCity", "name": "JetBrains TeamCity", "severity": "medium", "cves": ["CVE-2024-27198", "CVE-2023-42793"]},
    {"id": "gitlab", "regex": r"GitLab Community Edition|GitLab Enterprise Edition|content=\"GitLab\"", "name": "GitLab",
     "severity": "low", "cves": ["CVE-2023-7028", "CVE-2021-22205"]},
    {"id": "crushftp", "regex": r"CrushFTP", "name": "CrushFTP", "severity": "medium", "cves": ["CVE-2025-31161", "CVE-2024-4040"]},
    {"id": "wingftp", "regex": r"Wing FTP Server", "name": "Wing FTP Server", "severity": "medium", "cves": ["CVE-2025-47812"]},
    {"id": "sap", "regex": r"SAP NetWeaver", "name": "SAP NetWeaver", "severity": "medium", "cves": ["CVE-2025-31324"]},
    {"id": "zimbra", "regex": r"Zimbra", "name": "Zimbra Collaboration", "severity": "medium", "cves": ["CVE-2022-41352", "CVE-2022-27925"]},
    {"id": "roundcube", "regex": r"Roundcube Webmail|rcmloginuser", "name": "Roundcube Webmail", "severity": "medium",
     "cves": ["CVE-2025-49113", "CVE-2023-5631"]},
    {"id": "hikvision", "regex": r"Hikvision|App-webs/|DNVRS-Webs|doc/page/login\.asp", "name": "Hikvision camera / NVR",
     "severity": "medium", "cves": ["CVE-2021-36260", "CVE-2017-7921"]},
    {"id": "tplink", "regex": r"TP-LINK|tplinkwifi|Archer AX21", "name": "TP-Link router", "severity": "low",
     "cves": ["CVE-2023-1389"]},
    {"id": "dlink", "regex": r"D-LINK|D-Link|dlinkrouter", "name": "D-Link router / NAS", "severity": "low",
     "cves": ["CVE-2024-3273", "CVE-2019-16920"]},
    {"id": "qnap", "regex": r"QNAP|QTS Login", "name": "QNAP NAS", "severity": "medium", "cves": ["CVE-2024-27130", "CVE-2022-27596"]},
    {"id": "zyxel", "regex": r"ZyXEL|Zyxel", "name": "Zyxel device", "severity": "low", "cves": ["CVE-2023-28771", "CVE-2022-30525"]},
    {"id": "mikrotik-web", "regex": r"RouterOS|mikrotik", "name": "MikroTik RouterOS", "severity": "low", "cves": ["CVE-2018-14847", "CVE-2023-30799"]},
    {"id": "phpmyadmin", "regex": r"phpMyAdmin", "name": "phpMyAdmin database admin panel", "severity": "medium",
     "cves": ["CVE-2018-12613", "CVE-2016-5734"]},
    {"id": "erlang-ssh", "regex": r"SSH-2\.0-Erlang", "name": "Erlang/OTP SSH server", "severity": "high",
     "cves": ["CVE-2025-32433"]},
    {"id": "opensmtpd", "regex": r"ESMTP OpenSMTPD", "name": "OpenSMTPD mail server", "severity": "medium", "cves": ["CVE-2020-7247"]},
    {"id": "mlflow", "regex": r"<title>MLflow", "name": "MLflow (machine-learning platform)", "severity": "medium",
     "cves": ["CVE-2023-1177", "CVE-2023-6831"]},
    {"id": "ray", "regex": r"<title>Ray Dashboard", "name": "Ray AI compute dashboard", "severity": "high", "cves": ["CVE-2023-48022"]},
]

PRESENCE_TEXT = (
    "This product has a history of serious vulnerabilities that attackers target on a large scale (for example {cves}). "
    "It hides its exact version, so NetScan cannot tell whether this device is patched.")
PRESENCE_FIX = "Check the installed version against the vendor's security advisories and install the latest update."
