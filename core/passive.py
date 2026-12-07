"""Passive observation: ARP, DHCP, mDNS and OT protocols.

``PassiveEngine`` holds the logic (testable with crafted packets);
``PassiveSniffer`` wraps it in a scapy AsyncSniffer. Nothing is transmitted.
"""
from __future__ import annotations

import time

from core import ot
from core.alerts import make_alert
from core.detectors import ArpWatcher, DhcpWatcher
from core.store import norm_mac

DHCP_MSG = {1: "discover", 2: "offer", 3: "request", 4: "decline", 5: "ack", 6: "nak", 7: "release", 8: "inform"}

# Heuristics only: shown as hints, never as facts.
_PARAM_SIGNATURES = {
    (1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252): "Windows (DHCP fingerprint)",
    (1, 121, 3, 6, 15, 119, 252): "Apple iOS/macOS (DHCP fingerprint)",
    (1, 121, 3, 6, 15, 119, 252, 95, 44, 46, 47): "Apple macOS (DHCP fingerprint)",
    (1, 3, 6, 15, 26, 28, 51, 58, 59, 43): "Android (DHCP fingerprint)",
}

SERVICE_HINTS = {
    "_ipp._tcp": "Printer (IPP)", "_printer._tcp": "Printer", "_pdl-datastream._tcp": "Printer",
    "_airplay._tcp": "Apple AirPlay device", "_raop._tcp": "Apple AirPlay audio",
    "_googlecast._tcp": "Chromecast / Google Cast", "_hap._tcp": "HomeKit accessory",
    "_workstation._tcp": "Linux workstation", "_ssh._tcp": "SSH host", "_smb._tcp": "SMB file server",
    "_companion-link._tcp": "Apple device", "_spotify-connect._tcp": "Spotify Connect speaker",
}


def fingerprint_dhcp(vendor_class: str = "", params: list[int] | None = None, hostname: str = "") -> str:
    vc = (vendor_class or "").lower()
    if vc.startswith("msft"):
        return "Windows (DHCP vendor class)"
    if vc.startswith("android-dhcp"):
        return "Android (DHCP vendor class)"
    if vc.startswith("udhcp"):
        return "Embedded Linux / BusyBox (udhcp)"
    if vc.startswith("dhcpcd"):
        return "Linux (dhcpcd)"
    if "cisco" in vc:
        return "Cisco device"
    if params:
        sig = _PARAM_SIGNATURES.get(tuple(params))
        if sig:
            return sig
    h = (hostname or "").lower()
    for key, hint in (("iphone", "Apple iPhone"), ("ipad", "Apple iPad"), ("macbook", "Apple Mac"),
                      ("android", "Android"), ("galaxy", "Samsung Galaxy"), ("desktop-", "Windows PC")):
        if key in h:
            return hint
    return ""


def parse_dhcp(pkt) -> dict | None:
    from scapy.all import BOOTP, DHCP
    if not (pkt.haslayer(BOOTP) and pkt.haslayer(DHCP)):
        return None
    opts = {}
    for o in pkt[DHCP].options:
        if isinstance(o, tuple) and len(o) >= 2:
            opts[o[0]] = o[1]
    def txt(v):
        return v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else (v or "")
    params = opts.get("param_req_list") or []
    if isinstance(params, (bytes, bytearray)):
        params = list(params)
    return {"msg": DHCP_MSG.get(opts.get("message-type"), str(opts.get("message-type"))),
            "server_id": opts.get("server_id", ""), "hostname": txt(opts.get("hostname")),
            "vendor_class": txt(opts.get("vendor_class_id")), "params": list(params),
            "requested_ip": opts.get("requested_addr", ""),
            "client_mac": norm_mac(":".join(f"{b:02x}" for b in bytes(pkt[BOOTP].chaddr)[:6])),
            "yiaddr": pkt[BOOTP].yiaddr}


def parse_mdns(pkt) -> dict:
    """Extract advertised service types and host names from an mDNS packet."""
    from scapy.all import DNS
    if not pkt.haslayer(DNS):
        return {"services": [], "names": []}
    services, names = set(), set()
    d = pkt[DNS]
    for section in (d.an, d.ar, d.ns, d.qd):
        rr = section
        while rr and hasattr(rr, "fields"):
            raw = getattr(rr, "rrname", None) or getattr(rr, "qname", None)
            n = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw or "")
            n = n.rstrip(".")
            for key in SERVICE_HINTS:
                if n.endswith(key + ".local") or n == key + ".local":
                    services.add(key)
            if n.endswith(".local") and not n.startswith("_") and "._" not in n:
                names.add(n[:-6])
            rr = rr.payload if hasattr(rr, "payload") and rr.payload and hasattr(rr.payload, "fields") else None
    return {"services": sorted(services), "names": sorted(names)}


class PassiveEngine:
    def __init__(self, gateway_ip: str | None = None, trusted_dhcp: list[str] | None = None,
                 many_ips_threshold: int = 8, store=None):
        self.arp = ArpWatcher(gateway_ip, many_ips_threshold)
        self.dhcp = DhcpWatcher(trusted_dhcp)
        self.store = store
        self._ot_seen: set[tuple[str, str]] = set()
        self._fp_seen: dict[str, str] = {}

    def seed(self, hosts: list[dict]):
        self.arp.seed(hosts)

    def handle(self, pkt) -> tuple[list[dict], list[dict]]:
        """Process one packet; returns (alerts, observations)."""
        from scapy.all import ARP, DNS, IP, TCP, UDP, Ether
        alerts, obs = [], []
        if pkt.haslayer(ARP):
            a = pkt[ARP]
            alerts += self.arp.observe(a.psrc, a.hwsrc)
            return alerts, obs
        d = parse_dhcp(pkt)
        if d:
            src_mac = pkt[Ether].src if pkt.haslayer(Ether) else ""
            if d["msg"] in ("offer", "ack") and d["server_id"]:
                alerts += self.dhcp.observe_server(d["server_id"], src_mac)
            elif d["msg"] in ("discover", "request", "inform") and d["client_mac"]:
                hint = fingerprint_dhcp(d["vendor_class"], d["params"], d["hostname"])
                if hint and self._fp_seen.get(d["client_mac"]) != hint:
                    self._fp_seen[d["client_mac"]] = hint
                    obs.append({"kind": "fingerprint", "mac": d["client_mac"], "ip": d["requested_ip"] or "",
                                "hint": hint, "hostname": d["hostname"]})
                    if self.store:
                        self.store.set_device(d["client_mac"], fingerprint=hint)
            return alerts, obs
        if pkt.haslayer(UDP) and pkt.haslayer(DNS) and 5353 in (pkt[UDP].sport, pkt[UDP].dport):
            m = parse_mdns(pkt)
            if m["services"] and pkt.haslayer(Ether):
                hint = ", ".join(SERVICE_HINTS[s] for s in m["services"])
                mac = norm_mac(pkt[Ether].src)
                if self._fp_seen.get(mac) != hint:
                    self._fp_seen[mac] = hint
                    obs.append({"kind": "fingerprint", "mac": mac, "ip": pkt[IP].src if pkt.haslayer(IP) else "",
                                "hint": hint, "hostname": ", ".join(m["names"])})
                    if self.store:
                        self.store.set_device(mac, fingerprint=hint)
            return alerts, obs
        if pkt.haslayer(IP) and (pkt.haslayer(TCP) or pkt.haslayer(UDP)):
            l4, proto = (pkt[TCP], "tcp") if pkt.haslayer(TCP) else (pkt[UDP], "udp")
            hit = ot.classify(proto, l4.sport, l4.dport)
            if hit:
                name, side = hit
                ip = pkt[IP].src if side == "src" else pkt[IP].dst
                mac = norm_mac(pkt[Ether].src) if (side == "src" and pkt.haslayer(Ether)) else ""
                if (ip, name) not in self._ot_seen:
                    self._ot_seen.add((ip, name))
                    obs.append({"kind": "ot", "ip": ip, "mac": mac, "protocol": name})
                    alerts.append(make_alert(
                        "ot_protocol_detected", "low",
                        f"{ot.LABELS[name]} service observed on {ip}", ip, mac, {"protocol": name}))
                    if self.store and mac:
                        self.store.add_ot_protocol(mac, name)
        return alerts, obs


class PassiveSniffer:
    """Passive capture thread. Requires root; transmits nothing."""

    def __init__(self, iface: str | None, engine: PassiveEngine, on_alert=None, on_observation=None):
        self.iface, self.engine = iface, engine
        self.on_alert, self.on_observation = on_alert, on_observation
        self._sniffer = None
        self.packets = 0
        self.started_at = 0.0

    def _prn(self, pkt):
        self.packets += 1
        try:
            alerts, obs = self.engine.handle(pkt)
        except Exception:
            return
        for a in alerts:
            if self.on_alert:
                self.on_alert(a)
        for o in obs:
            if self.on_observation:
                self.on_observation(o)

    def start(self):
        from scapy.all import AsyncSniffer
        flt = f"arp or (udp and (port 67 or port 68 or port 5353)) or {ot.bpf_filter()}"
        self._sniffer = AsyncSniffer(iface=self.iface, filter=flt, prn=self._prn, store=False)
        self.started_at = time.time()
        self._sniffer.start()

    def stop(self):
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None

    @property
    def running(self) -> bool:
        return self._sniffer is not None
