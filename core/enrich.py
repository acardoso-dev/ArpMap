"""IP enrichment. Local reverse DNS by default; external lookups are opt-in and only ever
receive PUBLIC addresses (private/loopback/link-local IPs never leave the machine)."""
from __future__ import annotations

import ipaddress
import socket

import requests

from core.store import Store


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def enrich_ip(ip: str, cfg: dict, store: Store | None = None) -> dict:
    ec = cfg["enrich"]
    out: dict = {"ip": ip, "public": is_public(ip)}
    if not ec.get("enabled"):
        return out
    ttl = float(ec.get("ttl_hours", 24)) * 3600
    if store:
        cached = store.get_enrich(ip, ttl)
        if cached is not None:
            return cached
    if ec.get("rdns", True):
        try:
            out["rdns"] = socket.gethostbyaddr(ip)[0]
        except (OSError, UnicodeError):
            pass
    if out["public"]:
        if ec.get("ipapi"):
            try:
                r = requests.get(f"http://ip-api.com/json/{ip}",
                                 params={"fields": "status,country,regionName,city,isp,org,as,hosting,proxy"}, timeout=5)
                j = r.json()
                if j.get("status") == "success":
                    out["geo"] = {k: j.get(k) for k in ("country", "regionName", "city", "isp", "org", "as", "hosting", "proxy")}
            except (requests.RequestException, ValueError):
                pass
        if ec.get("abuseipdb_key"):
            try:
                r = requests.get("https://api.abuseipdb.com/api/v2/check",
                                 params={"ipAddress": ip, "maxAgeInDays": 90},
                                 headers={"Key": ec["abuseipdb_key"], "Accept": "application/json"}, timeout=5)
                d = r.json().get("data", {})
                out["abuse"] = {"score": d.get("abuseConfidenceScore"), "reports": d.get("totalReports"),
                                "usage": d.get("usageType")}
            except (requests.RequestException, ValueError):
                pass
    if store:
        store.put_enrich(ip, out)
    return out
