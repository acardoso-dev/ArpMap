"""Compare two scan snapshots and describe what changed."""
from __future__ import annotations

from core.store import norm_mac


def _index(hosts: list[dict]) -> tuple[dict, dict]:
    by_mac, by_ip = {}, {}
    for h in hosts:
        mac = norm_mac(h.get("mac"))
        if mac:
            by_mac[mac] = h
        if h.get("ip"):
            by_ip[h["ip"]] = h
    return by_mac, by_ip


def _label(h: dict) -> str:
    name = h.get("hostname") if h.get("hostname") and h.get("hostname") != h.get("ip") else ""
    return f"{h.get('ip', '?')}" + (f" ({name})" if name else "")


def diff_scans(old: list[dict], new: list[dict], gateway_ip: str | None = None) -> list[dict]:
    """Return a list of change dicts: {type, severity, ip, mac, message, data}.

    Types: new_device, device_gone, ip_changed, ip_mac_changed, gateway_mac_changed,
    ports_opened, ports_closed, hostname_changed, role_changed.
    """
    old_mac, old_ip = _index(old)
    new_mac, new_ip = _index(new)
    out: list[dict] = []

    def add(t, sev, h, msg, **data):
        out.append({"type": t, "severity": sev, "ip": h.get("ip", ""), "mac": norm_mac(h.get("mac")),
                    "message": msg, "data": data})

    for mac, h in new_mac.items():
        if mac not in old_mac:
            # same IP, different MAC is more serious than a plain new device
            prev = old_ip.get(h["ip"])
            if prev and norm_mac(prev.get("mac")) != mac:
                sev = "critical" if h["ip"] == gateway_ip else "high"
                t = "gateway_mac_changed" if h["ip"] == gateway_ip else "ip_mac_changed"
                add(t, sev, h, f"{h['ip']} changed owner: {norm_mac(prev.get('mac'))} -> {mac}",
                    old_mac=norm_mac(prev.get("mac")), new_mac=mac)
            else:
                add("new_device", "medium", h,
                    f"New device {_label(h)} {mac} ({h.get('vendor') or 'unknown vendor'})",
                    vendor=h.get("vendor", ""), role=h.get("role", ""))
            continue
        o = old_mac[mac]
        if o.get("ip") != h.get("ip"):
            add("ip_changed", "low", h, f"{mac} moved {o.get('ip')} -> {h.get('ip')}",
                old_ip=o.get("ip"), new_ip=h.get("ip"))
        opened = sorted(set(h.get("open_ports") or []) - set(o.get("open_ports") or []))
        closed = sorted(set(o.get("open_ports") or []) - set(h.get("open_ports") or []))
        if opened:
            add("ports_opened", "medium", h, f"{_label(h)} opened ports {opened}", ports=opened)
        if closed:
            add("ports_closed", "info", h, f"{_label(h)} closed ports {closed}", ports=closed)
        if o.get("role") and h.get("role") and o["role"] != h["role"] and "unknown" not in (o["role"], h["role"]):
            add("role_changed", "low", h, f"{_label(h)} role {o['role']} -> {h['role']}",
                old=o["role"], new=h["role"])

    for mac, h in old_mac.items():
        if mac not in new_mac and h.get("ip") not in {x.get("ip") for x in new if norm_mac(x.get("mac")) != mac}:
            add("device_gone", "info", h, f"Device {_label(h)} {mac} no longer seen")
    return out
