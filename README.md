<div align="center">

<img src="img/logo.svg" alt="ArpMap" width="120">

# ArpMap

**Nmap was blind. ArpMap sees.**

![Python](https://img.shields.io/badge/Python-3.11+-18181b?style=flat-square&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-18181b?style=flat-square)
![License](https://img.shields.io/badge/License-GPL--v3-18181b?style=flat-square)
![Theme](https://img.shields.io/badge/Theme-Dark%20%26%20Light-18181b?style=flat-square)

Network monitoring & visualization for security researchers and network administrators.

![ArpMap home](img/screenshots/dark-home.png)

</div>

---

## What is ArpMap?

ArpMap combines ARP host discovery, a full nmap integration and a live topology graph in a clean, [shadcn/ui](https://ui.shadcn.com/)-inspired desktop UI with **dark and light themes**. Use it from the GUI, or headless from the CLI for scripting.

> **ArpMap is a fork of [L0p4Map](https://github.com/HaxL0p4/L0p4Map) by HaxL0p4**, released under the same GPL-3.0 license. The scanning engine and features come from upstream; this fork adds a redesigned interface, a theme system and the rename.

### What's different in this fork

- shadcn-style design: zinc palette, rounded controls, quiet monochrome with colour reserved for status
- **Dark / light theme** with a toolbar toggle; the choice is remembered between runs
- A single place to tweak colours: `PALETTES` in [`ui/theme.py`](ui/theme.py), no hard-coded colours in the UI code
- Theme-aware topology graph (nodes, edges, legend, tooltips)
- Reproducible screenshots: `python tools/gen_screenshots.py`

---

## Features

- **Multi-platform**: Linux (Debian/Arch), Windows and macOS with the same interface
- **Continuous monitoring**: lightweight agent that passively watches ARP and mDNS traffic and alerts when a new, unknown device appears
- **Continuous SNMP polling**: keeps device status current between scans
- **ARP network scan**: fast host discovery with a local IEEE OUI vendor database
- **Range cartography**: scan any IP / CIDR / range; routed ranges are mapped via traceroute
- **Hostname resolution**: reverse DNS, NetBIOS (Windows) and mDNS/Avahi
- **Device fingerprinting**: TTL-based OS hint, TCP port probing, raw SNMP `sysDescr` query (no external libs)
- **Embedded service fingerprinting**: flags iLO / InfoPrint / XPort / SATO / Zebra devices known to ship with default credentials, for manual verification
- **Role detection**: gateway, router, access point, switch, PC, Apple, mobile, Raspberry Pi, VM, unknown
- **Real topology graph**: hierarchical vis.js graph (gateway on top, intermediates, clients grouped by parent), toggleable to Force Atlas; subnet bounding boxes; typed edges (uplink, backbone, client)
- **Full nmap integration**: SYN, UDP, OS detection, service version, NSE scripts, banner grabbing
- **Attack surface**: exposed services, open ports and CVE overview per host with CVSS scoring and NVD links, exportable as CSV
- **Traffic analyzer**: live packet capture with per-device stats, protocol colouring, filter bar, CSV export
- **Traceroute**, interface selection, live auto-refresh (30 / 60 / 120 s), scan/graph export (txt, CSV, PNG)

---

## Screenshots

| Dark | Light |
| :-: | :-: |
| ![Home, dark](img/screenshots/dark-home.png) | ![Home, light](img/screenshots/light-home.png) |
| ![Graph, dark](img/screenshots/dark-graph.png) | ![Graph, light](img/screenshots/light-graph.png) |
| ![Attack surface, dark](img/screenshots/dark-attack-surface.png) | ![Attack surface, light](img/screenshots/light-attack-surface.png) |
| ![Traffic analyzer, dark](img/screenshots/dark-traffic.png) | ![Traffic analyzer, light](img/screenshots/light-traffic.png) |

<details>
<summary>More screens</summary>

![Port scan](img/screenshots/dark-scan.png)
![Force Atlas layout](img/screenshots/dark-graph-force.png)

</details>

*Screenshots use mock data on an example network.*

---

## Requirements

### Linux (Debian or Arch)
- Python 3.11+
- nmap (`sudo apt install nmap` or `sudo pacman -S nmap`)
- libpcap for packet capture (normally already present)
- Root privileges (ARP scanning and packet capture)

### Windows 10/11
- Python 3.11+
- [Nmap for Windows](https://nmap.org) (includes Npcap), Npcap in "WinPcap API-compatible" mode
- Run as Administrator

### macOS (Intel and Apple Silicon)
- Python 3.11+
- nmap (`brew install nmap`)
- Root privileges

---

## Installation

### Linux / macOS

```bash
git clone https://github.com/acardoso-dev/ArpMap.git
cd ArpMap
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
chmod +x ArpMap.sh
```

### Windows

```powershell
git clone https://github.com/acardoso-dev/ArpMap.git
cd ArpMap
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

Make sure nmap and Npcap are on the system `PATH` before launching.

---

## Usage

### GUI

```bash
sudo ./ArpMap.sh              # Linux / macOS
```

```powershell
python __main__.py            # Windows, from an Administrator terminal
```

Switch between dark and light with the sun/moon button in the top bar.

### CLI

```bash
sudo ./ArpMap.sh scan                        # scan the local subnet, table output
sudo ./ArpMap.sh scan -t 192.168.1.0/24      # scan a specific subnet
sudo ./ArpMap.sh scan -o json                # JSON output
sudo ./ArpMap.sh scan -o csv -f out.csv      # save CSV to a file
```

### Workflow

1. Pick the network interface in the toolbar
2. Press **Scan** to discover devices (each host is fingerprinted via TTL, port probing and SNMP)
3. Click a device for details and quick actions (ping, traceroute, port scan)
4. Open **Graph** to explore the topology: hover for details, double-click a node to label it
5. Use **Attack Surface** for a deep nmap + vulners scan and CVE review
6. Use **Traffic Analyzer** to capture and filter live packets
7. Enable **Live** or **Continuous** to keep the topology updated automatically

---

## Customising the theme

All colours live in [`ui/theme.py`](ui/theme.py). Stylesheets use `@token` placeholders (for example `color: @muted_foreground`) and Python code reads colours with `tc("token")`, so editing a value in `PALETTES["dark"]` or `PALETTES["light"]` re-skins the entire app, including the graph.

To regenerate the README screenshots (no root needed, uses mock data):

```bash
pip install -r requirements.txt
python tools/gen_screenshots.py
```

---

## Legal disclaimer

This tool is designed for **authorized network auditing only**. Only use ArpMap on networks you own or have explicit permission to test. Unauthorized scanning is illegal.

---

## Credits & license

- Original project: **[L0p4Map](https://github.com/HaxL0p4/L0p4Map)** by [HaxL0p4](https://github.com/HaxL0p4)
- Fork and UI redesign: [acardoso-dev](https://github.com/acardoso-dev)
- Topology graph: [vis-network](https://visjs.github.io/vis-network/) (Apache-2.0)
- Design inspiration: [shadcn/ui](https://ui.shadcn.com/)

Licensed under the GNU General Public License v3.0 or later. See [LICENSE](LICENSE).


## Detection suite (new)

ArpMap keeps a local history (SQLite in `~/.arpmap`, override with `ARPMAP_HOME`) and turns scans into alerts.

| Feature | How |
|---|---|
| Baseline + diff | first scan of a subnet is the baseline; later scans raise `new_device`, `device_gone`, `ip_changed`, `ports_opened`, ... |
| Allow-list / classification | mark devices `known`/`rogue`, owner, location, criticality (GUI right-click, `arpmap devices set`) |
| CMDB import | `arpmap import-inventory assets.csv` (mac, name, owner, location, criticality; `,` `;` or tab) |
| ARP spoofing / duplicate IP / gateway change | `arpmap watch` (passive) and scan diffs |
| Rogue DHCP + passive fingerprint | DHCP, mDNS observed without transmitting anything |
| OT/ICS awareness | passive Modbus, S7, OPC UA, DNP3, EtherNet/IP, BACnet, IEC-104, FINS, CODESYS detection |
| OT-safe scans | `arpmap scan --ot-safe` (or Settings): sequential, rate-limited, no ICMP/SNMP/banner probing |
| Alerts | webhook (generic/Slack/Teams), syslog (CEF/JSON, UDP/TCP), NDJSON file for Wazuh/Elastic |
| Reports | `arpmap report -o report.html` or `.pdf` |
| CVE cache | CVEs from Attack Surface scans are stored locally; search offline with `arpmap cves [query] --min-cvss 7` |
| History | `arpmap history`, `arpmap diff [old new]`, `arpmap events` |
| Default credentials | `arpmap creds-check IP --i-have-authorization` or the Attack Surface button (single IP, curated NSE scripts, asks for confirmation, disabled in OT-safe mode) |
| Scheduler | `arpmap daemon -i 15` scans periodically and alerts on changes |
| IP enrichment | local rDNS; ip-api / AbuseIPDB are opt-in and only ever receive public IPs |

```bash
sudo arpmap scan --save          # baseline, then diff + alerts on every run
sudo arpmap daemon -i 15         # same, every 15 min
sudo arpmap watch                # passive ARP/DHCP/mDNS/OT monitoring
arpmap events --min-severity high
```

![Detection](img/screenshots/dark-detection.png)

The graph marks rogue devices (red, thick border), unclassified ones (dashed) and OT hosts (`[OT] protocol`).

Config lives in `~/.arpmap/config.json` (mode 0600; may contain webhook URLs/API keys).
Run the tests with `python -m pytest tests`.

> Not included on purpose: a web panel / remote agent mode. ArpMap stays a local desktop + CLI tool.
