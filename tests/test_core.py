import json
import pytest
from conftest import host
from core import config, inventory, ot, report
from core.alerts import AlertDispatcher, NdjsonSink, SyslogSink, make_alert, to_cef
from core.detectors import ArpWatcher, DhcpWatcher
from core.diff import diff_scans
from core.pipeline import process_scan
from core.store import norm_mac

A, B, C = "aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02", "aa:aa:aa:aa:aa:03"


def test_norm_mac():
    assert norm_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert norm_mac("aabb.ccdd.eeff") == "aa:bb:cc:dd:ee:ff"
    assert norm_mac("nope") == ""


def test_config_roundtrip_and_perms(tmp_path):
    p = tmp_path / "c.json"
    c = config.load(p)
    c["alerts"]["min_severity"] = "high"
    config.save(c, p)
    assert config.load(p)["alerts"]["min_severity"] == "high"
    assert oct(p.stat().st_mode & 0o777) == "0o600"
    p.write_text("{broken")
    assert config.load(p)["alerts"]["min_severity"] == "low"


def test_store_scans_and_devices(store):
    sid = store.add_scan("10.0.0.0/24", [host("10.0.0.2", A, open_ports=[22])])
    assert store.get_scan_hosts(sid)[0]["open_ports"] == [22]
    assert store.get_device(A)["status"] == "unknown"
    store.set_device(A, status="known", label="srv")
    assert store.get_device(A)["label"] == "srv"
    with pytest.raises(ValueError):
        store.set_device(A, status="bogus")
    with pytest.raises(ValueError):
        store.set_device("xx", status="known")


def test_diff_types():
    old = [host("10.0.0.1", A), host("10.0.0.2", B, open_ports=[22]), host("10.0.0.3", C)]
    new = [host("10.0.0.1", "aa:aa:aa:aa:aa:99"), host("10.0.0.2", B, open_ports=[22, 502]),
           host("10.0.0.9", C), host("10.0.0.7", "aa:aa:aa:aa:aa:77")]
    t = {c["type"] for c in diff_scans(old, new, gateway_ip="10.0.0.1")}
    assert {"gateway_mac_changed", "ports_opened", "ip_changed", "new_device"} <= t


def test_device_gone():
    out = diff_scans([host("10.0.0.2", B)], [])
    assert out[0]["type"] == "device_gone"


def test_arp_watcher():
    w = ArpWatcher(gateway_ip="10.0.0.1", many_ips_threshold=3)
    w.seed([host("10.0.0.1", A), host("10.0.0.2", B)])
    assert w.observe("10.0.0.1", A) == []
    assert w.observe("10.0.0.1", C)[0]["type"] == "gateway_mac_changed"
    w.observe("10.0.0.2", B, ts=100)
    assert w.observe("10.0.0.2", C, ts=105)[0]["type"] == "duplicate_ip"
    out = []
    for i in range(10, 15):
        out += w.observe(f"10.0.0.{i}", "aa:aa:aa:aa:aa:55")
    assert [a["type"] for a in out].count("arp_many_ips") == 1


def test_dhcp_watcher():
    w = DhcpWatcher(trusted=["10.0.0.1"])
    assert w.observe_server("10.0.0.1") == []
    assert w.observe_server("10.0.0.99")[0]["type"] == "rogue_dhcp"
    assert w.observe_server("10.0.0.99") == []
    w2 = DhcpWatcher()
    assert w2.observe_server("10.0.0.1") == []
    assert w2.observe_server("10.0.0.2")[0]["type"] == "rogue_dhcp"


def test_dispatcher_filters_and_suppression(store, cfg, tmp_path):
    f = tmp_path / "a.ndjson"
    cfg["alerts"]["min_severity"] = "medium"
    d = AlertDispatcher(cfg, store, sinks=[NdjsonSink(str(f))])
    assert not d.emit(make_alert("x", "low", "m"))
    store.set_device(A, status="known")
    assert not d.emit(make_alert("new_device", "medium", "m", mac=A))
    assert d.emit(make_alert("ip_mac_changed", "high", "m", mac=A))
    assert json.loads(f.read_text().splitlines()[0])["type"] == "ip_mac_changed"
    assert len(store.list_events()) == 1


def test_dedupe(store, cfg):
    cfg["alerts"]["dedupe_seconds"] = 60
    d = AlertDispatcher(cfg, store, sinks=[])
    a = make_alert("t", "high", "same")
    assert d.emit(a) and not d.emit(dict(a))


def test_sink_failure_is_swallowed(store, cfg):
    class Boom:
        def send(self, a): raise RuntimeError("down")
    d = AlertDispatcher(cfg, store, sinks=[Boom()])
    assert d.emit(make_alert("t", "high", "m")) and d.errors


def test_cef_escaping():
    a = make_alert("t", "high", "a=b|c\nd", ip="1.1.1.1")
    line = to_cef(a)
    assert "\n" not in line and "a\\=b" in line and line.startswith("CEF:0|ArpMap")


def test_syslog_frame():
    s = SyslogSink("127.0.0.1", 514)
    assert s._frame(make_alert("t", "critical", "m")).startswith(b"<34>")


def test_pipeline_baseline_then_alerts(store, cfg):
    d = AlertDispatcher(cfg, store, sinks=[])
    r1 = process_scan([host("10.0.0.1", A)], "10.0.0.0/24", store, cfg, d)
    assert r1["baseline"] and r1["alerts"] == []
    r2 = process_scan([host("10.0.0.1", A), host("10.0.0.5", B)], "10.0.0.0/24", store, cfg, d)
    assert [a["type"] for a in r2["alerts"]] == ["new_device"]
    store.set_device(C, status="rogue")
    r3 = process_scan([host("10.0.0.1", A), host("10.0.0.5", B), host("10.0.0.6", C)], "10.0.0.0/24", store, cfg, d)
    assert r3["alerts"][0]["severity"] == "critical"
    assert {h["status"] for h in r3["hosts"]} == {"unknown", "rogue"}


def test_inventory_import(store):
    csv_text = "MAC;Nome;Responsável;Criticidade\nAA-AA-AA-AA-AA-01;PLC-1;Ana;crítica\nbad;x;y;low\n"
    r = inventory.import_csv(store, csv_text)
    assert r["imported"] == 1 and r["skipped"] == 1
    d = store.get_device(A)
    assert d["status"] == "known" and d["criticality"] == "critical" and d["owner"] == "Ana"


def test_ot_classify_and_sanitize():
    assert ot.classify("tcp", 40000, 502) == ("modbus", "dst")
    assert ot.classify("udp", 47808, 40000) == ("bacnet", "src")
    assert ot.classify("tcp", 1, 2) is None
    flags, removed = ot.sanitize_flags(["-sS", "-A", "--script", "vuln", "-T4", "--open"])
    assert "-sT" in flags and "-T2" in flags and "--open" in flags
    assert "vuln" in removed and "-A" in removed and "-T4" in removed


def test_report_escapes_html(store):
    store.add_scan("10.0.0.0/24", [host("10.0.0.2", A, hostname="<script>alert(1)</script>")])
    store.set_device(A, label="<b>x</b>")
    html = report.build_report(store)
    assert "<script>alert" not in html and "&lt;b&gt;x" in html


def test_enrich_never_sends_private_ips(cfg, store, monkeypatch):
    from core import enrich
    cfg["enrich"].update(enabled=True, ipapi=True, abuseipdb_key="k")
    called = []
    monkeypatch.setattr(enrich.requests, "get", lambda *a, **k: called.append(a) or (_ for _ in ()).throw(AssertionError))
    monkeypatch.setattr(enrich.socket, "gethostbyaddr", lambda ip: ("h.local", [], [ip]))
    out = enrich.enrich_ip("192.168.1.5", cfg, store)
    assert not called and out["rdns"] == "h.local" and out["public"] is False


def test_passive_engine_crafted_packets(store):
    scapy = pytest.importorskip("scapy.all")
    from scapy.all import ARP, BOOTP, DHCP, IP, TCP, UDP, Ether
    from core.passive import PassiveEngine
    eng = PassiveEngine("10.0.0.1", ["10.0.0.1"], store=store)
    offer = (Ether(src="aa:aa:aa:aa:aa:66") / IP(src="10.0.0.66", dst="255.255.255.255") / UDP(sport=67, dport=68)
             / BOOTP(chaddr=b"\x00" * 6) / DHCP(options=[("message-type", "offer"), ("server_id", "10.0.0.66"), "end"]))
    assert eng.handle(offer)[0][0]["type"] == "rogue_dhcp"
    req = (Ether(src=B) / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67)
           / BOOTP(chaddr=bytes.fromhex(B.replace(":", ""))) / DHCP(options=[("message-type", "request"),
           ("vendor_class_id", b"MSFT 5.0"), "end"]))
    _, obs = eng.handle(req)
    assert obs and "Windows" in obs[0]["hint"] and "Windows" in store.get_device(B)["fingerprint"]
    plc = Ether(src=C) / IP(src="10.0.0.20", dst="10.0.0.5") / TCP(sport=502, dport=41000)
    al, obs = eng.handle(plc)
    assert al[0]["type"] == "ot_protocol_detected" and store.get_device(C)["ot_protocols"] == ["modbus"]
    assert eng.handle(plc)[0] == []
    arp = Ether() / ARP(psrc="10.0.0.1", hwsrc=C)
    eng.seed([host("10.0.0.1", A)])
    assert eng.handle(arp)[0][0]["type"] == "gateway_mac_changed"


def test_creds_guards_and_parse():
    from core import creds
    for bad in ("10.0.0.0/24", "10.0.0.1-5", "example.com", "127.0.0.1", "::1"):
        with pytest.raises(creds.CredsError):
            creds.validate_target(bad)
    with pytest.raises(creds.CredsError):
        creds.build_cmd("10.0.0.5", "/tmp/x.xml", ot_safe=True)
    assert creds.build_cmd("10.0.0.5", "/tmp/x.xml")[-1] == "10.0.0.5"
    xml = ('<nmaprun><host><ports><port portid="21"><script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/></port>'
           '<port portid="80"><script id="http-default-accounts" output="nothing found"/></port>'
           '<port portid="161"><script id="snmp-brute" output="  public - Valid credentials"/></port></ports></host></nmaprun>')
    f = creds.parse_findings(xml)
    assert {x["port"] for x in f} == {"21", "161"}
