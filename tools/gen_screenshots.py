#!/usr/bin/env python3
"""Regenerate the README screenshots with mock data (no root, no network needed).

    pip install PyQt6 PyQt6-WebEngine scapy psutil requests
    python tools/gen_screenshots.py            # writes img/screenshots/*.png
"""
import json
import os
import tempfile
os.environ.setdefault("ARPMAP_HOME", tempfile.mkdtemp(prefix="arpmap-shots-"))
import sys
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_SCALE_FACTOR", "1.5")
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--no-sandbox --disable-gpu")

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "img", "screenshots")
sys.path.insert(0, ROOT)
sys.modules["__main__"].__version__ = "1.1.0"

from PyQt6.QtWebEngineWidgets import QWebEngineView  # noqa: E402,F401  (must precede QApplication)
from PyQt6.QtWidgets import QApplication  # noqa: E402

app = QApplication(sys.argv)

from ui.app import MainWindow  # noqa: E402
from ui.theme import set_theme  # noqa: E402

HOSTS = [
    ("192.168.1.1",   "f4:92:bf:10:20:01", "Ubiquiti Inc",             "_gateway",   "gateway",   [80, 443],  64),
    ("192.168.1.2",   "78:8a:20:aa:31:02", "Ubiquiti Inc",             "ap-office",  "ap",        [80],       64),
    ("192.168.1.3",   "78:8a:20:aa:31:03", "Ubiquiti Inc",             "ap-lab",     "ap",        [80],       64),
    ("192.168.1.10",  "3c:52:82:4b:17:10", "Dell Inc.",                "desktop-01", "pc",        [135, 445], 128),
    ("192.168.1.11",  "00:1e:c9:7a:92:11", "Dell Inc.",                "desktop-02", "pc",        [445],      128),
    ("192.168.1.20",  "a4:83:e7:2c:55:20", "Apple, Inc.",              "macbook",    "apple",     [],         64),
    ("192.168.1.21",  "f0:18:98:1d:44:21", "Apple, Inc.",              "iphone",     "apple",     [],         64),
    ("192.168.1.30",  "8c:85:90:6e:b1:30", "Samsung Electronics",      "galaxy-s24", "mobile",    [],         64),
    ("192.168.1.50",  "00:33:7a:31:29:50", "Tuya Smart Inc.",          "192.168.1.50", "unknown", [],         64),
    ("192.168.1.74",  "08:00:27:63:b0:74", "PCS Systemtechnik GmbH",   "lab-vm",     "vm",        [21, 22, 80], 64),
    ("192.168.1.80",  "88:a2:9e:36:06:80", "Raspberry Pi (Trading) Ltd", "raspberrypi", "raspberry", [22, 80], 64),
    ("192.168.1.90",  "00:20:00:ab:cd:90", "Lexmark International",    "printer-2f", "unknown",   [9100, 80], 64),
]


def hosts():
    return [dict(ip=i, mac=m, vendor=v, hostname=h, role=r, open_ports=p, ttl=t,
                 os_hint="Linux" if t == 64 else "Windows") for i, m, v, h, r, p, t in HOSTS]


def wait(seconds):
    end = time.time() + seconds
    while time.time() < end:
        app.processEvents()
        time.sleep(0.02)


def build():
    w = MainWindow()
    w.resize(1280, 780)
    w.iface_selector.clear()
    w.iface_selector.addItem("eno1 192.168.1.61")
    w.subnet_label.setText("192.168.1.0/24")
    w.show()
    wait(2.5)  # let the graph page load

    hs = hosts()
    # detection data: baseline without the last two hosts, most hosts allow-listed, one rogue
    from core.pipeline import process_scan
    from core.store import norm_mac
    w._resolve_subnet = lambda: "192.168.1.0/24"
    process_scan([dict(h) for h in hs[:-2]], "192.168.1.0/24", w.store, w.cfg, w.dispatcher)
    for h in hs[:-3]:
        w.store.set_device(h["mac"], status="known")
    w.store.set_device(hs[-1]["mac"], status="rogue")
    w.store.add_ot_protocol(hs[3]["mac"], "modbus")
    hs = w._run_pipeline(hs)
    w._populate_table(hs)
    w.last_hosts = hs
    w.statusBar().showMessage(f"{len(hs)} devices found.")
    w._update_graph(hs)

    # Home: selected device + ping output
    w.table.selectRow(10)
    w.output_box.setPlainText(
        "// ping 192.168.1.80\n\n"
        "PING 192.168.1.80 (192.168.1.80) 56(84) bytes of data.\n"
        "64 bytes from 192.168.1.80: icmp_seq=1 ttl=64 time=1.84 ms\n"
        "64 bytes from 192.168.1.80: icmp_seq=2 ttl=64 time=1.12 ms\n"
        "64 bytes from 192.168.1.80: icmp_seq=3 ttl=64 time=1.31 ms\n\n"
        "--- 192.168.1.80 ping statistics ---\n"
        "3 packets transmitted, 3 received, 0% packet loss\n\n// done.")

    # Port scan page
    w.scan_target.setText("192.168.1.80")
    for flag in ("-sS", "-sV", "-O", "--open", "-T4"):
        if flag in w._scan_checks:
            w._scan_checks[flag].setChecked(True)
    w.scan_cmd_label.setText("// nmap -sS -sV -O --open -T4 192.168.1.80")
    w.scan_output.setPlainText(
        "Starting Nmap 7.95 ( https://nmap.org )\n"
        "Nmap scan report for raspberrypi (192.168.1.80)\n"
        "Host is up (0.0012s latency).\n"
        "Not shown: 998 closed tcp ports (reset)\n"
        "PORT   STATE SERVICE VERSION\n"
        "22/tcp open  ssh     OpenSSH 9.2p1 Debian 2+deb12u3 (protocol 2.0)\n"
        "80/tcp open  http    nginx 1.22.1\n"
        "MAC Address: 88:A2:9E:36:06:80 (Raspberry Pi Trading)\n"
        "Device type: general purpose\n"
        "Running: Linux 5.X\n"
        "OS details: Linux 5.4 - 5.15\n\n"
        "Nmap done: 1 IP address (1 host up) scanned in 9.84 seconds\n\n// Done.")
    w.btn_export_scan.setDisabled(False)

    # Attack surface
    target = "192.168.1.74"
    w.as_target.setText(target)
    result = {
        "target": target, "os": "Linux 5.x",
        "ports": [
            {"port": "21",  "protocol": "tcp", "service": "ftp",  "version": "vsftpd 2.3.4",       "risk": "CRITICAL"},
            {"port": "22",  "protocol": "tcp", "service": "ssh",  "version": "OpenSSH 8.4p1",      "risk": "HIGH"},
            {"port": "80",  "protocol": "tcp", "service": "http", "version": "Apache httpd 2.4.49", "risk": "HIGH"},
        ],
        "cves": [
            {"id": "CVE-2011-2523",  "cvss": 9.8, "port": "21", "service": "ftp",  "detail": "vsftpd 2.3.4 backdoor command execution"},
            {"id": "CVE-2021-42013", "cvss": 9.8, "port": "80", "service": "http", "detail": "Apache 2.4.49/2.4.50 path traversal and RCE"},
            {"id": "CVE-2021-41773", "cvss": 7.5, "port": "80", "service": "http", "detail": "Apache 2.4.49 path traversal"},
            {"id": "CVE-2021-41617", "cvss": 7.0, "port": "22", "service": "ssh",  "detail": "OpenSSH privilege escalation with AuthorizedKeysCommand"},
        ],
    }
    w._as_results[target] = result
    w._as_display(result)
    w._as_update_history(target, result)
    w._as_update_history("192.168.1.80", {"cves": [], "ports": [{"risk": "LOW"}]})
    w.as_export_btn.setEnabled(True)
    w.as_scan_btn.setEnabled(True)

    # Traffic analyzer
    w._ta_packets, w._ta_packet_count, w._ta_device_stats = [], 0, {}
    w._ta_start_time = time.time()
    flows = [
        ("192.168.1.10", "192.168.1.1", "TCP", "443"), ("192.168.1.1", "192.168.1.10", "TCP", "50122"),
        ("192.168.1.20", "192.168.1.1", "UDP", "53"),  ("192.168.1.1", "192.168.1.20", "UDP", "53012"),
        ("192.168.1.10", "192.168.1.74", "TCP", "22"), ("192.168.1.80", "192.168.1.1", "ICMP", "-"),
        ("192.168.1.30", "192.168.1.1", "TCP", "443"), ("192.168.1.21", "192.168.1.1", "UDP", "5353"),
        ("192.168.1.11", "192.168.1.90", "TCP", "9100"), ("192.168.1.74", "192.168.1.10", "TCP", "50444"),
    ]
    sizes = [74, 1500, 86, 134, 66, 98, 1280, 102, 590, 54]
    for n in range(42):
        s, d, proto, port = flows[n % len(flows)]
        w._ta_start_time = time.time() - (0.012 * n + 0.1)
        w._ta_on_packet({"src": s, "dst": d, "proto": proto, "port": port, "size": sizes[(n * 3) % len(sizes)]})
    w._ta_update_device_list()
    w.ta_status.setText("// 42 packets captured — 0.6s")
    w.btn_start_capture.setEnabled(False)
    w.btn_stop_capture.setEnabled(True)
    w.btn_ta_export.setEnabled(True)
    return w


def shot(w, theme, name, page, extra_wait=0.3):
    w.stack.setCurrentIndex(page)
    w._set_active_nav(page)
    wait(extra_wait)
    if page == 2:  # graph: stop the physics, fit everything in view
        w.graph_view.page().runJavaScript("network.setOptions({physics:{enabled:false}}); network.fit({animation:false}); network.moveTo({offset:{x:170,y:-20}, scale: network.getScale()*0.75, animation:false});")
        wait(1.0)
    path = os.path.join(OUT, f"{theme}-{name}.png")
    w.grab().save(path)
    print("saved", os.path.relpath(path, ROOT))


def main():
    os.makedirs(OUT, exist_ok=True)
    w = build()
    for theme in ("dark", "light"):
        set_theme(theme, persist=False)
        w._refresh_theme_button()
        w.graph_view.page().runJavaScript(f"setTheme('{theme}')")
        wait(2.5)
        shot(w, theme, "home", 0)
        shot(w, theme, "scan", 1)
        shot(w, theme, "graph", 2, extra_wait=3.0)
        if theme == "dark":
            w.graph_view.page().runJavaScript("toggleLayout()")
            shot(w, theme, "graph-force", 2, extra_wait=4.0)
            w.graph_view.page().runJavaScript("toggleLayout()")
            wait(2.0)
        shot(w, theme, "attack-surface", 3)
        shot(w, theme, "traffic", 4)
        w.security_page.refresh()
        shot(w, theme, "detection", 5)


if __name__ == "__main__":
    main()
