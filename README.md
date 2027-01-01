# NetScan

[![tests](https://github.com/mohamedelhadi7/netscan/actions/workflows/tests.yml/badge.svg)](https://github.com/mohamedelhadi7/netscan/actions/workflows/tests.yml)

**Educational network scanner and vulnerability auditor with an AI analyst.**
Pure Python 3.8+, no dependencies, works on Windows, Linux and macOS.

NetScan detects the network your computer is connected to, finds every device on it, checks which ports
(entry points) are open, identifies the software behind each one, and compares it with a built-in library of
dangerous services and known vulnerabilities (CVEs). Optionally it also checks the official NVD database
(300,000+ CVEs) and CISA's list of vulnerabilities that attackers are actively exploiting. It then works out how
an attacker could move *between* devices and writes an HTML report in plain language, starting with the fixes
to make first.

![NetScan report: devices found, findings per severity, and the five fixes to make first](docs/report.png)

> Use only on networks you own or have written permission to test.
> NetScan observes and reports. It contains no exploits and no brute-forcing.

## Quick start

```
pip install git+https://github.com/mohamedelhadi7/NetScan

netscan --demo                # safe practice network: six pretend devices on your own computer
netscan                       # audit the network you are connected to
netscan --list-networks       # which networks is this computer connected to?
netscan --online              # + check versions against NVD and CISA KEV (needs internet)
netscan 192.168.1.0/24 -p full
netscan 192.168.1.10 -p 22,80,8000-8100 --ai
```

Then open `netscan_report/report.html`. Without installing, `python -m netscan ...` works from a copy of this repository.

## See what changed

```
netscan --compare old_scan/report.json      # compare with an earlier scan
netscan --watch 30                          # scan every 30 minutes, and guard the router in between
```

NetScan reports new devices, newly opened ports, new serious problems and changed versions. It recognises a device
by its hardware (MAC) address, so a laptop that gets a new IP address is not reported as a stranger.

### Somebody pretending to be your router

In an **ARP spoofing** attack, a device on your Wi-Fi claims to be the router, and your traffic passes through it.
While watching, NetScan checks the router every 15 seconds. It raises a critical alert when the router's hardware address
changes, and names the other device if one shares the new address. Alerts are also saved in `alerts.log`.
It only reads your computer's own address table. It was tested with simulated attacks, not on a live one.

![Network map with six devices coloured by risk grade](docs/map.png)

## Built-in library

| | |
|---|---|
| Ports mapped to services | 316 |
| Risky-service rules (why it is dangerous + how to fix) | 180, in 14 families: remote access, file sharing, databases, admin panels, IoT/cameras, industrial control (ICS/SCADA), DevOps/cloud, AI/ML services, message brokers, mail, network gear, legacy protocols, malware ports |
| Products recognised from banners / headers / pages | 53 |
| CVEs | 118 (from 2010 to 2025, e.g. Heartbleed, EternalBlue, regreSSHion, Citrix Bleed 2, RediShell and unauthenticated code-execution bugs in Jenkins, Confluence and ActiveMQ) |
| End-of-life rules | 9 (old PHP, Apache 2.2, Windows Server 2012, Tomcat 8.5, OpenSSL 1.1.1...) |
| Active checks (one harmless request each) | anonymous FTP, Redis/memcached/VNC/MQTT without password, SMBv1, Docker API, Elasticsearch, CouchDB, etcd, Jupyter, Ollama, Werkzeug debug console, TLS certificate and protocol checks, HTTP security headers |

Run `python -c "from netscan import db; print(db.summary_line())"` to see the current numbers.
Add a vulnerability by appending one entry to `netscan/db/vulns.py`; the tests check every entry.

## How it works (pipeline)

| Step | File | What happens |
|------|------|--------------|
| 0. Network | `discovery.py` | Reads the real network size (subnet mask) of every adapter from the OS (PowerShell on Windows, `ip`/`ifconfig` elsewhere). Networks bigger than 1,024 addresses: asks before scanning all of it, with a time estimate |
| 1. Discovery | `discovery.py`, `fastnet.py` | Knocks on 18 common ports of each address *at the same time*, then ping, then the OS ARP table (finds devices that ignore both) |
| 2. Scanning | `scanner.py`, `fastnet.py` | Non-blocking connect scan (hundreds of ports at once, 8 devices in parallel), greeting/banner reading, HTTP and TLS fingerprinting on any port |
| 3. Checks | `checks.py` | Risky-service rules + active checks listed above |
| 3b. Analyst | `intel.py` | Product/version detection, CVE range matching, attack-path engine, optional LLM assessment |
| 3c. Online | `online.py` | `--online`: NVD API + CISA KEV feed, cached in `~/.netscan` (only product names and versions are sent) |
| 4. Report | `report.py` | HTML (plain-language summary, "fix these first", network map, CVE links, glossary) and JSON |

## Speed (measured)

| | before | now |
|---|---|---|
| Discover 1,022 empty addresses | 36.2 s | 5.2 s |
| Scan 1,055 ports on a silent device | 3.6 s | 1.8 s |
| Scan all 65,535 ports on a live device | - | under 1 s |
| Full audit of 254 live devices, 316 ports each | - | 7 s |

## The AI part, stated precisely

* **Knowledge base** (`db/`): hand-curated library of dangerous services, products and CVEs with affected version ranges.
* **Expert engine** (`analyse_network`): rule-based reasoning over the whole network: likely entry point, lateral
  movement paths, sniffable credentials, gateway weakness, missing segmentation between IoT and computers.
* **LLM assistant** (`--ai`): sends a compact scan summary to the Claude API and embeds a prioritised,
  beginner-friendly assessment in the report. It needs `ANTHROPIC_API_KEY`; choose the model with `NETSCAN_MODEL`.
  Banners are untrusted input, so the prompt isolates them as data (prompt-injection defence).

This is a knowledge-driven system plus a pre-trained language model. No custom machine-learning model was trained for it.

## Limits

* Version matching gives *leads*, not proof: Linux distributions back-port fixes without changing version numbers,
  and many products hide their version. Findings carry a confidence level: confirmed / likely / possible.
* It sees which devices exist and what they expose. It does not capture traffic, so it cannot list live
  connections between two other devices.
* `--watch` trusts the router it sees first. An attack already running when you start is not noticed as a change.
* `--watch` compares scans. It does not inspect traffic, so it can miss something that appears and disappears between two scans.
* TCP only; no UDP services (DNS, SNMP, SSDP). IPv4 only.
* On public or university Wi-Fi, "client isolation" usually hides other devices: you will only see the router.
* Works with a VPN switched on: NetScan picks the real Wi-Fi/Ethernet adapter and pins every connection to it, so the
  VPN cannot capture the scan. If the VPN app blocks local network access entirely, enable its "Allow LAN" option.
  Devices that are themselves on a VPN are still found through ARP, but their own firewall may hide their ports.

## Tests

```
python -m unittest discover tests -v
```

47 tests: network detection on Windows (English and Russian), Linux and macOS outputs; choosing Wi-Fi over VPN tunnels and virtual adapters; VPN-proof routing (every connection leaves through the local adapter); the fast engine; devices that answer on every port; integrity
of every library entry; version-range boundaries; 40 real-world banners (detections *and* no false alarms on
up-to-date software); active checks against fake servers; the online lookup with the internet replaced by fake
answers; comparing two scans and watching a network; and a full end-to-end scan of the practice lab that must find every planted weakness.

## Built with

Built with Claude (Anthropic) as an AI coding assistant, which wrote most of the code. Mohamed Hedi Mahroug set the
goals, ran and tested the tool, checked the results and learned how each part works.
