"""Glue: persist a scan, diff against the previous one, dispatch alerts, annotate hosts."""
from __future__ import annotations

from core import config as cfgmod
from core.alerts import AlertDispatcher, make_alert
from core.detectors import check_gateway
from core.diff import diff_scans
from core.store import Store, norm_mac
from core.topology import find_gateway


def annotate_hosts(hosts: list[dict], store: Store) -> list[dict]:
    """Add status/label/owner/criticality/ot_protocols from the allow-list (in place)."""
    for h in hosts:
        dev = store.get_device(h.get("mac", "")) if h.get("mac") else None
        h["status"] = dev["status"] if dev else "unknown"
        h["label"] = dev["label"] if dev else ""
        h["owner"] = dev["owner"] if dev else ""
        h["criticality"] = dev["criticality"] if dev else "low"
        h["ot_protocols"] = dev["ot_protocols"] if dev else []
        h["fingerprint"] = dev["fingerprint"] if dev else ""
    return hosts


def process_scan(hosts: list[dict], subnet: str, store: Store, cfg: dict | None = None,
                 dispatcher: AlertDispatcher | None = None, gateway_ip: str | None = None) -> dict:
    """Returns {scan_id, baseline, alerts, hosts}. The first scan of a subnet becomes the baseline
    (no alerts); later scans are diffed against the previous one."""
    cfg = cfg or cfgmod.load()
    dispatcher = dispatcher or AlertDispatcher(cfg, store)
    gateway_ip = find_gateway(hosts, gateway_ip)
    prev_id = store.last_scan_id(subnet)
    prev_hosts = store.get_scan_hosts(prev_id) if prev_id else []
    scan_id = store.add_scan(subnet, hosts)
    result = {"scan_id": scan_id, "baseline": prev_id is None, "alerts": []}
    if prev_id is not None:
        changes = diff_scans(prev_hosts, hosts, gateway_ip)
        seen = {(c["type"], c["mac"], c["ip"]) for c in changes}
        for g in check_gateway(prev_hosts, hosts, gateway_ip):
            if ("gateway_mac_changed", g["mac"], g["ip"]) not in seen:
                changes.append(g)
        for c in changes:
            a = make_alert(c["type"], c["severity"], c["message"], c["ip"], c["mac"], c["data"])
            # devices flagged rogue always alert loudly
            dev = store.get_device(c["mac"]) if c["mac"] else None
            if dev and dev["status"] == "rogue" and c["type"] == "new_device":
                a["severity"], a["message"] = "critical", "ROGUE device present: " + a["message"]
            if dispatcher.emit(a, scan_id):
                result["alerts"].append(a)
    for h in hosts:
        dev = store.get_device(h.get("mac", "")) if h.get("mac") else None
        if dev and dev["status"] == "rogue" and prev_id is None:
            a = make_alert("rogue_present", "critical", f"ROGUE device {h['ip']} {norm_mac(h['mac'])} is on the network",
                           h["ip"], h["mac"])
            if dispatcher.emit(a, scan_id):
                result["alerts"].append(a)
    result["hosts"] = annotate_hosts(hosts, store)
    return result
