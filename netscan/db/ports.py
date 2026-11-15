"""Library of network entry points: which service usually listens on which
port, and why each risky service is a danger when it is reachable.

To extend it: add a port to PORTS, and (if it is risky) a rule to SERVICES.
Severity guide:
  critical - gives control or data to anyone, usually with no password
  high     - a frequent real-world attack target, or passwords sent in clear text
  medium   - should not be reachable from the whole network; risky if misconfigured
  low      - minor exposure or information leak
"""

# ---------------------------------------------------------------- port -> service
PORTS = {
    # classic internet services
    7: "echo", 9: "discard", 13: "daytime", 19: "chargen", 20: "ftp-data", 21: "ftp", 22: "ssh",
    23: "telnet", 25: "smtp", 37: "time", 43: "whois", 49: "tacacs", 53: "dns", 69: "tftp", 70: "gopher",
    79: "finger", 80: "http", 81: "http", 82: "http", 88: "kerberos", 102: "s7comm", 104: "dicom",
    106: "pop3pw", 110: "pop3", 111: "rpcbind", 113: "ident", 119: "nntp", 123: "ntp", 135: "msrpc",
    137: "netbios", 139: "netbios", 143: "imap", 161: "snmp", 179: "bgp", 199: "smux", 211: "http",
    264: "checkpoint-topo", 389: "ldap", 427: "slp", 443: "https", 444: "https", 445: "smb", 465: "smtps",
    497: "retrospect", 500: "ike", 502: "modbus", 503: "modbus", 512: "rexec", 513: "rlogin", 514: "rsh",
    515: "lpd", 523: "db2", 540: "uucp", 548: "afp", 554: "rtsp", 587: "smtp", 593: "msrpc-http",
    623: "ipmi", 631: "ipp", 636: "ldaps", 646: "ldp", 664: "ipmi", 691: "exchange-routing",
    771: "realport", 789: "redlion", 873: "rsync", 902: "vmware-auth", 912: "vmware-auth", 990: "ftps",
    993: "imaps", 995: "pop3s", 999: "http",
    # 1000-9999
    1024: "msrpc", 1025: "msrpc", 1080: "socks", 1099: "java-rmi", 1194: "openvpn", 1352: "lotus-notes",
    1433: "mssql", 1434: "mssql", 1521: "oracle", 1522: "oracle", 1604: "citrix-ica", 1723: "pptp",
    1755: "mms", 1777: "http", 1883: "mqtt", 1900: "upnp", 1911: "niagara-fox", 1962: "pcworx",
    2000: "cisco-sccp", 2049: "nfs", 2082: "cpanel", 2083: "cpanel", 2086: "whm", 2087: "whm", 2100: "oracle-xdb",
    2121: "ftp", 2181: "zookeeper", 2222: "ssh", 2323: "telnet", 2375: "docker", 2376: "docker-tls",
    2379: "etcd", 2380: "etcd", 2404: "iec-104", 2455: "codesys", 2480: "orientdb", 2601: "quagga",
    2604: "quagga", 3000: "http-dev", 3001: "http-dev", 3128: "proxy", 3260: "iscsi", 3268: "ldap-gc",
    3269: "ldap-gc", 3283: "apple-remote-desktop", 3299: "sap-router", 3306: "mysql", 3310: "clamav",
    3389: "rdp", 3478: "stun", 3632: "distccd", 3690: "svn", 3702: "ws-discovery", 4000: "http",
    4022: "http", 4040: "spark-ui", 4369: "erlang-epmd", 4443: "https", 4444: "backdoor-4444", 4500: "ike",
    4505: "saltstack", 4506: "saltstack", 4567: "http", 4711: "http", 4712: "http", 4786: "cisco-smart-install",
    4840: "opc-ua", 4848: "glassfish", 4911: "niagara-fox", 5000: "http", 5001: "https", 5005: "java-debug",
    5006: "http", 5007: "melsec", 5009: "airport-admin", 5038: "asterisk-ami", 5060: "sip", 5061: "sips",
    5094: "hart-ip", 5222: "xmpp", 5269: "xmpp", 5353: "mdns", 5357: "wsdapi", 5432: "postgresql",
    5433: "postgresql", 5554: "sasser-backdoor", 5555: "adb", 5556: "adb", 5601: "kibana", 5631: "pcanywhere",
    5632: "pcanywhere", 5672: "amqp", 5683: "coap", 5800: "vnc-http", 5801: "vnc-http", 5900: "vnc",
    5901: "vnc", 5902: "vnc", 5903: "vnc", 5984: "couchdb", 5985: "winrm", 5986: "winrm",
    6000: "x11", 6001: "x11", 6379: "redis", 6380: "redis", 6443: "kubernetes-api", 6513: "netconf",
    6543: "http", 6566: "sane", 6588: "proxy", 6666: "irc-botnet", 6667: "irc", 6668: "irc-botnet",
    6669: "irc-botnet", 6697: "irc", 7000: "airplay", 7001: "weblogic", 7002: "weblogic", 7070: "http",
    7071: "zimbra-admin", 7077: "spark", 7199: "cassandra-jmx", 7474: "neo4j", 7547: "tr069",
    7548: "tr069", 7676: "http", 7777: "http", 7779: "http", 8000: "http", 8001: "http", 8002: "http",
    8008: "http", 8009: "ajp", 8010: "http", 8020: "hadoop-namenode", 8042: "hadoop-yarn",
    8060: "http", 8069: "odoo", 8080: "http", 8081: "http", 8082: "http", 8083: "http", 8086: "influxdb",
    8088: "hadoop-yarn", 8089: "splunkd", 8090: "http", 8091: "couchbase", 8098: "riak", 8112: "http",
    8123: "home-assistant", 8126: "statsd", 8139: "puppet", 8140: "puppet", 8161: "activemq-admin",
    8180: "http", 8181: "http", 8188: "comfyui", 8200: "vault", 8222: "http", 8243: "https", 8265: "ray-dashboard",
    8280: "http", 8291: "mikrotik-winbox", 8333: "bitcoin", 8334: "bitcoin", 8383: "http", 8400: "http",
    8443: "https", 8500: "consul", 8530: "wsus", 8531: "wsus", 8545: "ethereum-rpc", 8554: "rtsp",
    8686: "http", 8728: "mikrotik-api", 8729: "mikrotik-api", 8765: "http", 8800: "http", 8834: "nessus",
    8880: "http", 8883: "mqtts", 8888: "http-alt", 8983: "solr", 8999: "http", 9000: "http", 9001: "http",
    9002: "http", 9042: "cassandra", 9043: "websphere", 9060: "websphere", 9080: "http", 9090: "http-admin",
    9091: "http", 9092: "kafka", 9100: "jetdirect", 9160: "cassandra", 9200: "elasticsearch",
    9300: "elasticsearch", 9306: "sphinx", 9418: "git", 9443: "https", 9600: "omron-fins", 9800: "http",
    9876: "http", 9943: "https", 9990: "jboss-admin", 9996: "backdoor-9996", 9999: "http",
    # 10000+
    10000: "webmin", 10001: "http", 10050: "zabbix-agent", 10051: "zabbix", 10250: "kubelet",
    10255: "kubelet-ro", 10443: "https", 11211: "memcached", 11434: "ollama", 12345: "netbus-backdoor",
    15672: "rabbitmq-admin", 16010: "hbase", 16992: "intel-amt", 16993: "intel-amt", 18245: "ge-srtp",
    20000: "dnp3", 20547: "proconos", 22222: "ssh", 25565: "minecraft", 27017: "mongodb", 27018: "mongodb",
    28017: "mongodb-http", 31337: "backorifice-backdoor", 32400: "plex", 37777: "dahua-dvr",
    44818: "ethernet-ip", 47808: "bacnet", 49152: "upnp", 50000: "sap", 50070: "hadoop-namenode",
    50075: "hadoop-datanode", 51820: "wireguard", 55553: "metasploit-rpc", 61616: "activemq",
    62078: "iphone-sync",
}
TOP_PORTS = sorted(PORTS)

# Ports used only to decide "is this host alive?" during discovery.
# A mix that covers Windows, Linux, phones, printers, cameras, routers, Macs.
PROBE_PORTS = [80, 443, 22, 445, 139, 135, 3389, 53, 8080, 62078, 554, 9100, 631, 5000, 7000, 8008, 49152, 23]

# Services that never send a readable greeting - no point waiting for one
SILENT = {"smb", "netbios", "msrpc", "rdp", "dns", "rpcbind", "nfs", "winrm", "iphone-sync", "jetdirect",
          "pptp", "afp", "kerberos", "ldap", "ldaps", "ldap-gc", "snmp", "ike", "upnp", "mdns", "airplay",
          "modbus", "s7comm", "dnp3", "ethernet-ip", "bacnet", "iec-104", "kubelet", "kubernetes-api",
          "intel-amt", "ipmi", "x11", "ajp", "java-rmi", "iscsi", "wsdapi", "ws-discovery", "openvpn",
          "wireguard", "sip", "sips", "coap", "omron-fins", "melsec", "codesys", "ge-srtp", "pcworx",
          "opc-ua", "hart-ip", "niagara-fox", "proconos", "dahua-dvr", "mikrotik-winbox", "msrpc-http",
          "kafka", "cassandra", "zookeeper", "erlang-epmd", "retrospect", "ldp", "bgp", "tacacs", "vmware-auth"}

# Which family each service belongs to (shown in the report)
CATEGORIES = {
    "remote-access": "Remote control / login",
    "file-sharing": "File sharing",
    "database": "Database",
    "admin-panel": "Admin / management interface",
    "iot": "IoT, camera or smart device",
    "ics": "Industrial control system (ICS / SCADA)",
    "devops": "DevOps, cloud or container platform",
    "ai": "AI / machine-learning service",
    "messaging": "Message queue / broker",
    "mail": "Mail",
    "network": "Network infrastructure",
    "legacy": "Legacy or insecure protocol",
    "backdoor": "Port often used by malware",
    "web": "Web service",
}

# --------------------------------------------- service -> (category, severity, title, why, fix)
# These fire simply because the service is reachable on the network.
S = {}


def rule(names, category, severity, title, why, fix):
    for n in names.split():
        S[n] = (category, severity, title, why, fix)


# Remote access ------------------------------------------------------------
rule("telnet", "remote-access", "high", "Telnet remote login is exposed",
     "Telnet sends usernames, passwords and every command in clear text. Anyone on the same network can capture them. "
     "Telnet with default passwords is how the Mirai botnet took over hundreds of thousands of cameras and routers.",
     "Disable Telnet and use SSH instead. Change any default password on the device.")
rule("rlogin rsh rexec", "remote-access", "high", "Legacy BSD remote shell (rlogin/rsh/rexec) is exposed",
     "These 1980s services trust IP addresses instead of passwords, or send passwords in clear text. Spoofing an address can give a shell.",
     "Disable them and use SSH.")
rule("rdp", "remote-access", "medium", "Remote Desktop (RDP) is exposed",
     "RDP is one of the most attacked services: password guessing, stolen credentials and critical bugs like BlueKeep (CVE-2019-0708) "
     "and DejaBlue. Ransomware gangs often get in through RDP.",
     "Enable Network Level Authentication, use strong passwords + MFA, allow RDP only through a VPN, keep Windows updated.")
rule("vnc vnc-http", "remote-access", "high", "VNC remote desktop is exposed",
     "VNC often uses a weak 8-character password or none at all, and weak encryption. Full screen and keyboard control is the prize.",
     "Require a strong password, tunnel VNC through SSH/VPN, or disable it.")
rule("x11", "remote-access", "high", "X11 display server is reachable over the network",
     "An open X server can let others capture screenshots and keystrokes or inject input.",
     "Disable TCP listening for X (-nolisten tcp); use SSH X forwarding instead.")
rule("pcanywhere", "remote-access", "high", "pcAnywhere remote control is exposed",
     "Symantec pcAnywhere is discontinued and has public remote-code-execution flaws (e.g. CVE-2011-3478).",
     "Uninstall it and use a supported remote-access tool behind a VPN.")
rule("apple-remote-desktop", "remote-access", "medium", "Apple Remote Desktop / Screen Sharing is exposed",
     "Remote control of a Mac is a high-value target for password guessing.",
     "Turn off Remote Management/Screen Sharing when not needed; restrict to specific users.")
rule("winrm", "remote-access", "medium", "Windows Remote Management (WinRM/PowerShell remoting) is exposed",
     "WinRM gives remote command execution to anyone with valid credentials; attackers use it to move between Windows machines.",
     "Allow WinRM only from admin workstations (firewall) and prefer HTTPS (5986).")
rule("citrix-ica", "remote-access", "medium", "Citrix ICA remote session port is exposed",
     "Published desktops/apps are a frequent target; Citrix has had several actively exploited flaws.",
     "Publish only through a patched Citrix Gateway; keep the platform updated.")
rule("intel-amt", "remote-access", "high", "Intel AMT remote management is exposed",
     "AMT works below the operating system (power, KVM, disk). CVE-2017-5689 allowed login with an empty password.",
     "Update the firmware, set a strong AMT password, or disable AMT in the BIOS.")
rule("ipmi", "remote-access", "high", "IPMI/BMC server management is exposed",
     "Server BMCs control power and console of the machine. IPMI 2.0 leaks password hashes to anyone (RAKP flaw).",
     "Put BMC/IPMI interfaces on an isolated management network only.")
rule("java-debug", "remote-access", "critical", "Java debug port (JDWP) is exposed",
     "A reachable Java debugger lets anyone run arbitrary code inside the application with no password.",
     "Never run production apps with the -agentlib:jdwp debug option; firewall the port.")

# File sharing -------------------------------------------------------------
rule("ftp", "file-sharing", "medium", "FTP file transfer is exposed",
     "FTP transmits usernames, passwords and files unencrypted.",
     "Replace FTP with SFTP/FTPS or disable it if unused.")
rule("tftp", "file-sharing", "high", "TFTP is reachable",
     "TFTP has no authentication at all. Routers and phones often store configuration files (with passwords) on TFTP servers.",
     "Disable TFTP or restrict it to the devices that need it.")
rule("smb", "file-sharing", "medium", "Windows file sharing (SMB) is exposed",
     "SMB is the favourite target of worms and ransomware (EternalBlue/WannaCry, SMBGhost CVE-2020-0796) "
     "and of credential relay attacks.",
     "Keep Windows patched, disable SMBv1, require SMB signing, and restrict port 445 with a firewall.")
rule("netbios", "file-sharing", "low", "NetBIOS session service is exposed",
     "Legacy Windows networking leaks computer and share names and enables name-poisoning attacks (NBT-NS/LLMNR).",
     "Disable NetBIOS over TCP/IP if no legacy systems need it.")
rule("nfs", "file-sharing", "medium", "NFS file sharing is exposed",
     "Misconfigured NFS exports let anyone on the network mount the share and read or change files.",
     "Restrict exports to specific hosts and avoid no_root_squash.")
rule("afp", "file-sharing", "low", "Apple Filing Protocol (AFP) is exposed",
     "AFP is deprecated by Apple and older implementations have known flaws.",
     "Use SMB instead and restrict sharing to trusted users.")
rule("rsync", "file-sharing", "high", "rsync daemon is reachable",
     "rsync modules are often configured without a password, allowing anyone to download or overwrite whole folders.",
     "Require 'auth users' + 'secrets file' for every module, or run rsync over SSH.")
rule("iscsi", "file-sharing", "medium", "iSCSI storage target is reachable",
     "Without CHAP authentication, anyone can attach the disk and read it block by block.",
     "Enable CHAP authentication and isolate storage on its own network.")
rule("svn git", "file-sharing", "medium", "Source-code repository server is reachable",
     "Unauthenticated code repositories leak source code, secrets and passwords committed by mistake.",
     "Require authentication and expose the server only to developers.")
rule("ftp-data ftps", "file-sharing", "low", "FTP data / FTPS port is open",
     "File transfer service is reachable; make sure only intended users can log in.",
     "Restrict access and disable anonymous logins.")

# Databases ----------------------------------------------------------------
for name, label, fix in (
        ("mysql", "MySQL / MariaDB", "Bind to 127.0.0.1 (bind-address) or firewall port 3306."),
        ("postgresql", "PostgreSQL", "Restrict listen_addresses / pg_hba.conf or firewall the port."),
        ("mssql", "Microsoft SQL Server", "Firewall the port; disable the 'sa' account or give it a strong password."),
        ("oracle", "Oracle database listener", "Firewall the listener and use a listener password / valid node checking."),
        ("db2", "IBM DB2", "Firewall the port and allow only application servers."),
        ("oracle-xdb", "Oracle XML DB", "Disable XDB HTTP/FTP if unused."),
        ("sphinx", "Sphinx search", "Bind to localhost."),
        ("orientdb", "OrientDB", "Bind to localhost and change default credentials."),
        ("riak", "Riak", "Firewall the port."),
        ("influxdb", "InfluxDB", "Enable authentication (auth-enabled = true) and firewall port 8086."),
        ("neo4j", "Neo4j graph database", "Change the default neo4j/neo4j password and bind to localhost."),
        ("couchbase", "Couchbase", "Firewall admin ports and use strong credentials."),
        ("cassandra cassandra-jmx", "Cassandra", "Enable PasswordAuthenticator and JMX authentication; firewall the ports.")):
    rule(name, "database", "medium", f"{label} port is reachable from the network",
         "A database should only be reachable by the application that uses it. Exposed databases are hit by password guessing, "
         "data theft and ransom attacks (data wiped, ransom note left).", fix)
rule("mongodb mongodb-http", "database", "high", "MongoDB is reachable from the network",
     "MongoDB used to ship without authentication; exposed instances are routinely wiped and ransomed. "
     "'MongoBleed' (CVE-2025-14847, actively exploited) leaks server memory to unauthenticated attackers on unpatched versions.",
     "Enable authentication, bind to localhost or a private interface, and update to the latest patch release.")
rule("redis", "database", "medium", "Redis port is reachable from the network",
     "Redis is designed for trusted networks only. Without a password anyone can read/write data and often run code on the server.",
     "Set 'requirepass', keep protected-mode on, bind to 127.0.0.1, and update (CVE-2025-49844 'RediShell').")
rule("memcached", "database", "high", "Memcached is reachable from the network",
     "Memcached has no authentication: anyone can read or overwrite cached data (sessions, tokens). It was also abused for record DDoS attacks.",
     "Bind to localhost or firewall port 11211; disable UDP.")
rule("elasticsearch", "database", "high", "Elasticsearch is reachable from the network",
     "Older or misconfigured clusters answer without authentication; billions of records have leaked from open Elasticsearch servers.",
     "Enable security (xpack.security.enabled) and firewall ports 9200/9300.")
rule("couchdb", "database", "high", "CouchDB is reachable from the network",
     "CouchDB has had remote code execution flaws (CVE-2017-12635/12636, CVE-2022-24706) and older versions run in 'admin party' mode with no password.",
     "Create an admin user, update CouchDB, and bind to localhost.")
rule("zookeeper", "devops", "medium", "ZooKeeper coordination service is reachable",
     "ZooKeeper often runs without authentication and stores cluster configuration and secrets.",
     "Enable SASL authentication and firewall the port.")
rule("hbase", "database", "medium", "HBase web UI is reachable", "Exposes cluster details and data operations.",
     "Firewall the port and enable Kerberos authentication.")
rule("solr", "database", "high", "Apache Solr is reachable",
     "Solr admin APIs have had remote code execution flaws (CVE-2019-17558, CVE-2019-0193) and often need no login.",
     "Enable authentication, update Solr, and firewall port 8983.")

# Admin panels / management ------------------------------------------------
rule("webmin", "admin-panel", "high", "Webmin server administration panel is exposed",
     "Webmin gives root-level control of the server. Several versions contained a backdoor (CVE-2019-15107).",
     "Update Webmin, restrict access by IP, and enable two-factor authentication.")
rule("cpanel whm", "admin-panel", "medium", "cPanel/WHM hosting control panel is exposed",
     "A hosting control panel is a high-value target for password guessing.", "Restrict by IP and enable 2FA.")
rule("glassfish weblogic websphere jboss-admin", "admin-panel", "high", "Java application-server admin port is exposed",
     "WebLogic, JBoss and GlassFish admin interfaces have many actively exploited remote-code-execution bugs "
     "(e.g. WebLogic CVE-2020-14882, CVE-2023-21839).", "Never expose admin consoles; patch quarterly and restrict by firewall.")
rule("ajp", "admin-panel", "high", "Apache JServ (AJP) connector is exposed",
     "'Ghostcat' (CVE-2020-1938) lets anyone read files from Tomcat web apps through AJP, sometimes leading to code execution.",
     "Disable the AJP connector or bind it to localhost and set a 'secret'; update Tomcat.")
rule("java-rmi", "admin-panel", "high", "Java RMI registry is exposed",
     "RMI endpoints are often vulnerable to deserialization attacks that run code with no password.",
     "Firewall RMI ports; avoid exposing JMX/RMI.")
rule("tr069", "admin-panel", "medium", "TR-069 remote management port is open",
     "ISP management interfaces on routers have been abused by botnets (Mirai variant hit 900,000 routers via port 7547).",
     "Ask your ISP to disable it if unused; keep router firmware updated.")
rule("mikrotik-winbox mikrotik-api", "admin-panel", "high", "MikroTik router management (Winbox/API) is exposed",
     "CVE-2018-14847 let attackers read the router's password file through Winbox; it was exploited on a massive scale.",
     "Update RouterOS, restrict Winbox/API to a management address list, and change the admin password.")
rule("cisco-smart-install", "admin-panel", "critical", "Cisco Smart Install is enabled",
     "Smart Install needs no authentication; attackers can download or replace the switch configuration (abused by state actors).",
     "Run 'no vstack' on the switch.")
rule("http-admin", "admin-panel", "low", "Web administration port is open", "Admin dashboards should not face the whole network.",
     "Restrict access to administrators.")
rule("asterisk-ami", "admin-panel", "high", "Asterisk Manager Interface (AMI) is exposed",
     "AMI controls the phone system; weak passwords lead to toll fraud.", "Bind AMI to localhost and use strong credentials.")
rule("nessus", "admin-panel", "low", "Nessus scanner web UI is reachable", "Contains scan results about your whole network.",
     "Restrict access to the security team.")
rule("splunkd", "admin-panel", "medium", "Splunk management port is reachable",
     "Splunk's management API runs with high privileges; default credentials have been abused.",
     "Change default credentials and restrict the port.")
rule("vmware-auth", "admin-panel", "medium", "VMware authentication daemon is exposed",
     "ESXi/vCenter management is a top ransomware target (e.g. ESXiArgs exploiting OpenSLP CVE-2021-21974).",
     "Keep ESXi patched and put management interfaces on an isolated network.")
rule("slp", "network", "high", "Service Location Protocol (SLP) is exposed",
     "OpenSLP on VMware ESXi was mass-exploited by ESXiArgs ransomware (CVE-2021-21974).",
     "Disable the SLP service on ESXi hosts if not needed and patch.")
rule("sap sap-router", "admin-panel", "high", "SAP service port is reachable",
     "SAP systems hold critical business data; flaws like RECON (CVE-2020-6287) and CVE-2025-31324 were exploited without a password.",
     "Patch SAP regularly and expose it only to business users.")
rule("zimbra-admin", "admin-panel", "high", "Zimbra admin console is exposed",
     "Zimbra has had multiple actively exploited flaws (e.g. CVE-2022-41352).", "Restrict the admin port and patch Zimbra.")
rule("odoo", "admin-panel", "low", "Odoo ERP is reachable", "Business application; make sure the database manager is disabled.",
     "Set list_db = False and a strong master password.")
rule("home-assistant", "iot", "low", "Home Assistant smart-home hub is reachable",
     "Controls locks, cameras and alarms in the house.", "Use strong passwords + MFA; do not expose it to the internet.")
rule("wsus", "admin-panel", "medium", "Windows Server Update Services (WSUS) is reachable",
     "If WSUS uses plain HTTP, updates can be hijacked on the network (WSUSpect); CVE-2025-59287 allowed remote code execution.",
     "Use HTTPS for WSUS and keep the server patched.")
rule("airport-admin", "admin-panel", "low", "Apple AirPort admin port is open", "Old router management interface.",
     "Update or replace the device.")
rule("kibana", "admin-panel", "medium", "Kibana dashboard is reachable",
     "Kibana exposes Elasticsearch data; old versions had RCE (CVE-2019-7609).", "Enable authentication and update.")
rule("rabbitmq-admin activemq-admin", "messaging", "medium", "Message broker admin console is reachable",
     "Broker consoles ship with default credentials (guest/guest, admin/admin).",
     "Change default credentials and restrict access.")

# IoT / cameras / printers --------------------------------------------------
rule("rtsp", "iot", "medium", "Video stream service (RTSP) is exposed",
     "IP camera streams are often viewable with default or no credentials.",
     "Set a strong camera password and isolate cameras on a separate network/VLAN.")
rule("dahua-dvr", "iot", "high", "Dahua DVR/NVR service port is exposed",
     "Dahua recorders had authentication bypass flaws (CVE-2021-33044) used by botnets.",
     "Update firmware and never expose the DVR outside the local network.")
rule("jetdirect lpd ipp", "iot", "low", "Network printing service is reachable",
     "Printers accept raw jobs from anyone; PRET-style attacks can read stored documents or change settings. "
     "Linux CUPS had a remote code execution chain in 2024 (CVE-2024-47176).",
     "Restrict printing to known computers and update printer firmware.")
rule("upnp", "network", "medium", "UPnP service is exposed",
     "UPnP lets any program on the network open ports in the router without a password; buggy stacks were mass-exploited (CallStranger).",
     "Disable UPnP on the router unless you really need it.")
rule("mqtt", "iot", "medium", "MQTT message broker is exposed without TLS",
     "IoT brokers on port 1883 are unencrypted and frequently allow anonymous access to every sensor and command topic.",
     "Require authentication and use MQTT over TLS (8883).")
rule("coap", "iot", "low", "CoAP IoT service is reachable", "Constrained IoT protocol often without authentication.",
     "Use DTLS and restrict access.")
rule("adb", "iot", "critical", "Android Debug Bridge (ADB) is exposed over the network",
     "Network ADB gives a full shell on the device with no password on many builds (TVs, boxes, phones). Botnets scan for it.",
     "Turn off 'ADB over network' / developer options on the device.")
rule("dicom", "iot", "medium", "DICOM medical-imaging service is reachable",
     "Medical image servers often accept queries without authentication and leak patient data.",
     "Restrict DICOM to known modalities and enable TLS.")
rule("airplay", "iot", "low", "Apple AirPlay receiver is reachable",
     "'AirBorne' flaws (2025) in AirPlay allowed remote code execution on unpatched devices on the same network.",
     "Update the device; set AirPlay to 'Current User' or turn it off.")
rule("plex", "iot", "low", "Plex media server is reachable", "Old Plex versions were exploited to breach a LastPass engineer's computer (CVE-2020-5741).",
     "Keep Plex updated.")
rule("sane", "iot", "low", "Network scanner (SANE) is reachable", "Remote scanning service; restrict to trusted computers.",
     "Restrict access.")

# Industrial control systems ------------------------------------------------
for name, label in (("modbus", "Modbus/TCP"), ("s7comm", "Siemens S7"), ("dnp3", "DNP3"), ("ethernet-ip", "EtherNet/IP (CIP)"),
                    ("bacnet", "BACnet building automation"), ("iec-104", "IEC 60870-5-104"), ("omron-fins", "OMRON FINS"),
                    ("melsec", "Mitsubishi MELSEC"), ("codesys", "CODESYS runtime"), ("ge-srtp", "GE SRTP"),
                    ("pcworx", "Phoenix Contact PCWorx"), ("redlion", "Red Lion Crimson"), ("opc-ua", "OPC UA"),
                    ("hart-ip", "HART-IP"), ("niagara-fox", "Niagara Fox"), ("proconos", "ProConOS")):
    rule(name, "ics", "critical", f"Industrial control protocol {label} is reachable",
         "Industrial protocols were designed without authentication: anyone who can reach this port can often read or change "
         "physical processes (pumps, valves, power). Attacks like Stuxnet, Industroyer and FrostyGoop used them.",
         "Isolate industrial devices on a separate network behind a firewall; never connect them to office or guest networks.")

# DevOps / cloud ------------------------------------------------------------
rule("docker", "devops", "high", "Docker API port is open",
     "If the Docker API answers without TLS, anyone can start a privileged container and take over the host machine.",
     "Never expose port 2375; use the local socket or TLS client certificates (2376).")
rule("docker-tls", "devops", "low", "Docker API (TLS) is exposed", "Remote Docker control with TLS; make sure client certificates are required.",
     "Require --tlsverify with client certificates.")
rule("kubernetes-api", "devops", "medium", "Kubernetes API server is reachable",
     "Cluster control plane; misconfigured anonymous access or leaked tokens give control of every workload.",
     "Disable anonymous auth, use RBAC and restrict network access.")
rule("kubelet kubelet-ro", "devops", "high", "Kubernetes kubelet API is reachable",
     "With anonymous auth enabled (an old default), the kubelet lets anyone run commands in any container on the node.",
     "Set --anonymous-auth=false and --authorization-mode=Webhook; disable the read-only port 10255.")
rule("etcd", "devops", "critical", "etcd key-value store is reachable",
     "etcd stores all Kubernetes secrets. Without client-certificate authentication, anyone can read them.",
     "Require client certificates and firewall ports 2379/2380.")
rule("consul", "devops", "high", "HashiCorp Consul is reachable",
     "With ACLs off, the Consul API lets anyone register services that run commands on nodes.",
     "Enable ACLs (default deny) and disable script checks.")
rule("vault", "devops", "low", "HashiCorp Vault is reachable", "Secret store; make sure it is sealed/unsealed properly and uses TLS.",
     "Use TLS and restrict network access.")
rule("saltstack", "devops", "critical", "SaltStack master is reachable",
     "CVE-2020-11651/11652 let attackers control every managed server; it was exploited within days of release.",
     "Update Salt and firewall ports 4505/4506 to managed minions only.")
rule("puppet", "devops", "medium", "Puppet server is reachable", "Configuration-management master controls many machines.",
     "Restrict to managed nodes and keep it patched.")
rule("hadoop-yarn hadoop-namenode hadoop-datanode", "devops", "high", "Hadoop web/API port is reachable",
     "Unauthenticated YARN ResourceManagers let anyone submit jobs that run code; widely abused by cryptominers.",
     "Enable Kerberos authentication and firewall Hadoop ports.")
rule("spark spark-ui", "devops", "medium", "Apache Spark master/UI is reachable",
     "Unauthenticated Spark masters accept jobs from anyone (code execution).", "Enable spark.authenticate and restrict access.")
rule("distccd", "devops", "critical", "distcc compiler daemon is exposed",
     "distccd without restrictions runs commands for anyone (CVE-2004-2687).", "Restrict with --allow or disable.")
rule("zabbix-agent zabbix", "devops", "medium", "Zabbix monitoring port is reachable",
     "Agents with EnableRemoteCommands=1 run commands from the server; leaked server access means control of all agents.",
     "Disable remote commands and restrict to the Zabbix server.")
rule("statsd", "devops", "low", "StatsD metrics port is open", "Metrics can be injected or read.", "Bind to localhost.")
rule("http-dev", "web", "low", "Development web server port is open",
     "Ports 3000/3001 are typical for development servers (Node, React, Grafana) that are often left with debug mode or no login.",
     "Do not leave development servers running on shared networks.")
rule("erlang-epmd", "devops", "medium", "Erlang port mapper (EPMD) is reachable",
     "With a weak or default cookie, Erlang distribution gives remote code execution (RabbitMQ, CouchDB use it).",
     "Firewall EPMD and Erlang distribution ports; use a strong cookie.")
rule("ethereum-rpc bitcoin", "devops", "high", "Cryptocurrency node RPC is reachable",
     "Open wallet RPC interfaces have been drained of funds by automated attackers.", "Bind RPC to localhost and require authentication.")
rule("metasploit-rpc", "backdoor", "high", "Metasploit RPC service is running",
     "An attack framework's control port is open on this device. Either a pentester left it running or the device is compromised.",
     "Find out who runs it; stop the service if unknown.")

# AI / ML (new attack surface) ------------------------------------------------
rule("ollama", "ai", "high", "Ollama AI model server is reachable",
     "Ollama's API has no authentication: anyone on the network can run, download or delete models and use your GPU. "
     "CVE-2024-37032 ('Probllama') allowed remote code execution on versions before 0.1.34.",
     "Set OLLAMA_HOST=127.0.0.1, put an authenticating proxy in front if remote access is needed, and update.")
rule("ray-dashboard", "ai", "critical", "Ray (AI compute cluster) dashboard is reachable",
     "Ray's job API has no authentication by design; 'ShadowRay' (CVE-2023-48022) campaigns used it to run code and steal AI credentials.",
     "Never expose Ray outside a trusted network; put it behind authentication.")
rule("comfyui", "ai", "medium", "ComfyUI image-generation server is reachable",
     "ComfyUI has no login; custom nodes can run code, and malicious nodes have been used to steal data.",
     "Bind ComfyUI to 127.0.0.1 (--listen is off by default).")

# Messaging -----------------------------------------------------------------
rule("activemq", "messaging", "high", "Apache ActiveMQ broker is reachable",
     "CVE-2023-46604 (CVSS 10, actively exploited by ransomware) gives remote code execution on unpatched ActiveMQ.",
     "Update ActiveMQ and firewall port 61616.")
rule("amqp", "messaging", "medium", "AMQP message broker (RabbitMQ) is reachable", "Default guest credentials and exposed queues leak data.",
     "Remove the guest user and restrict access.")
rule("kafka", "messaging", "medium", "Kafka broker is reachable", "Kafka is often configured without authentication; anyone can read topics.",
     "Enable SASL/TLS authentication and ACLs.")
rule("xmpp irc", "messaging", "low", "Chat server port is open", "Make sure registrations and admin functions are restricted.",
     "Restrict access.")
rule("sip sips", "messaging", "low", "VoIP (SIP) service is reachable",
     "SIP is scanned constantly for weak extension passwords used for toll fraud.", "Use strong SIP passwords and fail2ban.")

# Mail ---------------------------------------------------------------------
rule("pop3 imap", "mail", "low", "Unencrypted mail retrieval (POP3/IMAP) is enabled",
     "Mail passwords are sent in clear text unless STARTTLS is enforced.", "Use the TLS ports (993/995) and disable plain logins.")
rule("exchange-routing", "mail", "low", "Exchange routing engine port is open", "Exchange servers have had many critical flaws (ProxyLogon, ProxyShell).",
     "Keep Exchange fully patched.")

# Network infrastructure -----------------------------------------------------
rule("snmp smux", "network", "medium", "SNMP management service is reachable",
     "SNMP with the default 'public'/'private' community string leaks (or lets attackers change) device configuration.",
     "Use SNMPv3 with authentication, or disable SNMP.")
rule("socks proxy", "network", "medium", "Open proxy server port is reachable",
     "An open proxy lets anyone route traffic through your network, including into internal systems.",
     "Require authentication and restrict which clients can use it.")
rule("pptp", "network", "medium", "PPTP VPN service is exposed",
     "PPTP encryption (MS-CHAPv2) is broken and can be cracked offline.", "Migrate to WireGuard, OpenVPN or IKEv2.")
rule("quagga", "network", "medium", "Router daemon (Quagga/Zebra) console is reachable",
     "Routing daemon terminals with default passwords allow changing routes.", "Bind to localhost and set strong passwords.")
rule("tacacs", "network", "low", "TACACS+ authentication service is reachable", "Network-device authentication server.",
     "Restrict to network devices.")
rule("netconf", "network", "medium", "NETCONF device configuration port is reachable", "Full configuration access to network devices.",
     "Restrict to management stations.")
rule("checkpoint-topo", "network", "medium", "Check Point firewall topology port is open",
     "Leaks firewall information; CVE-2024-24919 on Check Point gateways was exploited to read files.", "Patch and restrict.")
rule("ws-discovery wsdapi", "network", "low", "Web Services Discovery is reachable", "Device discovery protocol abused for DDoS amplification.",
     "Disable if not needed.")

# Legacy / insecure ------------------------------------------------------------
rule("echo discard daytime chargen time", "legacy", "low", "Legacy 'simple TCP/IP service' is enabled",
     "These test services are useless today and can be abused for denial-of-service loops.", "Disable simple TCP/IP services.")
rule("finger", "legacy", "medium", "Finger service is exposed", "Reveals user account names and login times, useful for password guessing.",
     "Disable finger.")
rule("nntp gopher uucp", "legacy", "low", "Obsolete protocol service is running", "Unmaintained services increase the attack surface.",
     "Disable it if unused.")
rule("mms", "legacy", "low", "Microsoft Media Server (MMS) streaming is enabled", "Obsolete streaming protocol.", "Disable it.")
rule("lotus-notes", "legacy", "low", "Lotus Notes/Domino port is open", "Legacy groupware with a long vulnerability history.",
     "Keep it patched or retire it.")
rule("rpcbind", "legacy", "low", "RPC portmapper is exposed", "Lists internal RPC services (often NFS) and has been used for DDoS amplification.",
     "Firewall port 111.")
rule("msrpc msrpc-http", "legacy", "low", "Microsoft RPC endpoint mapper is exposed",
     "Reveals internal Windows services and is used in lateral movement (e.g. PetitPotam relay attacks).", "Firewall from untrusted networks.")
rule("retrospect", "legacy", "low", "Retrospect backup client is open", "Backup clients have had auth bypass flaws.", "Update or restrict.")
rule("clamav", "legacy", "medium", "ClamAV daemon is reachable",
     "An exposed clamd accepts commands (scan files, shutdown) from anyone.", "Bind clamd to localhost.")
rule("whois ident", "legacy", "low", "Legacy information service is enabled", "Leaks information about users or systems.", "Disable it.")

# Ports commonly used by malware -------------------------------------------------
for name, label in (("backdoor-4444", "4444 (Metasploit default listener, Blaster worm)"),
                    ("backdoor-9996", "9996 (Sasser worm FTP)"), ("sasser-backdoor", "5554 (Sasser worm)"),
                    ("netbus-backdoor", "12345 (NetBus trojan)"), ("backorifice-backdoor", "31337 (Back Orifice)"),
                    ("irc-botnet", "6666-6669 (IRC botnet control)")):
    rule(name, "backdoor", "high", f"Port {label} is open",
         "This port is a classic choice for backdoors and botnet control channels. It may be a legitimate program, "
         "but it deserves a check: an unknown listener here can mean the device is compromised.",
         "Find which program listens on it (Windows: 'netstat -ano', Linux: 'ss -tlnp') and remove it if you do not recognise it.")

SERVICES = S
