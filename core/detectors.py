"""Stateful network-attack / misconfiguration detectors (pure logic, no sockets)."""
from __future__ import annotations

import time
from collections import defaultdict

from core.alerts import make_alert
from core.store import norm_mac

_BROADCAST = "ff:ff:ff:ff:ff:ff"


class ArpWatcher:
    """Feeds on (ip, mac) claims seen on the wire.

    Raises: duplicate_ip (two MACs for one IP within ``dup_window`` s), ip_mac_changed,
    gateway_mac_changed (critical), arp_many_ips (one MAC claiming many IPs).
    """

    def __init__(self, gateway_ip: str | None = None, many_ips_threshold: int = 8, dup_window: float = 60.0):
        self.gateway_ip = gateway_ip
        self.threshold = many_ips_threshold
        self.dup_window = dup_window
        self._ip_mac: dict[str, tuple[str, float]] = {}
        self._mac_ips: dict[str, set[str]] = defaultdict(set)
        self._many_alerted: set[str] = set()

    def seed(self, hosts: list[dict]):
        """Load the baseline: claims from a previous scan carry timestamp 0 (not 'live')."""
        for h in hosts:
            mac = norm_mac(h.get("mac"))
            if mac and h.get("ip"):
                self._ip_mac[h["ip"]] = (mac, 0.0)
                self._mac_ips[mac].add(h["ip"])

    def observe(self, ip: str, mac: str, ts: float | None = None) -> list[dict]:
        mac = norm_mac(mac)
        if not mac or mac == _BROADCAST or not ip or ip == "0.0.0.0":
            return []
        now = ts if ts is not None else time.time()
        out: list[dict] = []
        prev = self._ip_mac.get(ip)
        if prev and prev[0] != mac:
            old_mac, old_ts = prev
            if ip == self.gateway_ip:
                out.append(make_alert("gateway_mac_changed", "critical",
                                      f"Gateway {ip} now answered by {mac} (was {old_mac}) - possible ARP spoofing / MITM",
                                      ip, mac, {"old_mac": old_mac}))
            elif old_ts and now - old_ts <= self.dup_window:
                out.append(make_alert("duplicate_ip", "high",
                                      f"{ip} claimed by two MACs: {old_mac} and {mac}",
                                      ip, mac, {"old_mac": old_mac}))
            else:
                out.append(make_alert("ip_mac_changed", "medium",
                                      f"{ip} changed owner: {old_mac} -> {mac}", ip, mac, {"old_mac": old_mac}))
            self._mac_ips[old_mac].discard(ip)
        self._ip_mac[ip] = (mac, now)
        self._mac_ips[mac].add(ip)
        if (len(self._mac_ips[mac]) > self.threshold and mac not in self._many_alerted
                and not (self.gateway_ip and self.gateway_ip in self._mac_ips[mac])):
            self._many_alerted.add(mac)
            out.append(make_alert("arp_many_ips", "medium",
                                  f"{mac} is claiming {len(self._mac_ips[mac])} IP addresses (possible ARP poisoning)",
                                  ip, mac, {"ips": sorted(self._mac_ips[mac])}))
        return out


class DhcpWatcher:
    """Detects rogue DHCP servers from OFFER/ACK packets."""

    def __init__(self, trusted: list[str] | None = None):
        self.trusted = set(trusted or [])
        self._servers: dict[str, str] = {}
        self._alerted: set[str] = set()

    def observe_server(self, server_ip: str, server_mac: str = "") -> list[dict]:
        if not server_ip or server_ip in self._alerted:
            return []
        server_mac = norm_mac(server_mac)
        first = not self._servers
        self._servers.setdefault(server_ip, server_mac)
        if server_ip in self.trusted:
            return []
        if self.trusted or not first:
            self._alerted.add(server_ip)
            why = "not in the trusted list" if self.trusted else "second DHCP server on the network"
            return [make_alert("rogue_dhcp", "high", f"DHCP server {server_ip} {server_mac} answered ({why})",
                               server_ip, server_mac, {"servers": sorted(self._servers)})]
        return []


def check_gateway(prev_hosts: list[dict], new_hosts: list[dict], gateway_ip: str | None) -> list[dict]:
    """Gateway MAC differs between two snapshots."""
    if not gateway_ip:
        return []
    def mac_of(hs):
        return next((norm_mac(h.get("mac")) for h in hs if h.get("ip") == gateway_ip), "")
    a, b = mac_of(prev_hosts), mac_of(new_hosts)
    if a and b and a != b:
        return [make_alert("gateway_mac_changed", "critical",
                           f"Gateway {gateway_ip} MAC changed {a} -> {b}", gateway_ip, b, {"old_mac": a})]
    return []
