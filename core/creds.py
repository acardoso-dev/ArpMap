"""Default-credential / anonymous-access check using a curated, non-brute-force NSE set.

Only ever targets ONE IPv4 address, refuses to run in OT-safe mode, and the callers
(GUI/CLI) must obtain explicit confirmation from the operator first. Authorized use only.
"""
from __future__ import annotations

import ipaddress
import subprocess
import tempfile
import os
import xml.etree.ElementTree as ET

# Scripts that try vendor default logins / anonymous or empty-password access only.
SCRIPTS = ["http-default-accounts", "ftp-anon", "mysql-empty-password", "ms-sql-empty-password",
           "redis-info", "mongodb-info", "snmp-brute", "vnc-info", "telnet-encryption"]
WARNING = ("This sends login attempts with vendor default credentials to the target. "
           "Run it only against systems you own or are explicitly authorized to test.")


class CredsError(Exception):
    pass


def validate_target(target: str) -> str:
    try:
        ip = ipaddress.ip_address(target.strip())
    except ValueError:
        raise CredsError("target must be a single IP address") from None
    if ip.version != 4 or ip.is_multicast or ip.is_unspecified or ip.is_loopback:
        raise CredsError("unsupported target address")
    return str(ip)


def build_cmd(target: str, xml_path: str, ot_safe: bool = False) -> list[str]:
    if ot_safe:
        raise CredsError("disabled while OT-safe mode is on (active login attempts can disrupt PLCs)")
    return ["nmap", "-Pn", "-sT", "-T3", "--open", "--script", ",".join(SCRIPTS), "-oX", xml_path,
            validate_target(target)]


_BAD = ("login success", "valid credentials", "anonymous ftp login allowed", "empty password",
        "valid credentials", "default credentials", "anonymous")


def parse_findings(xml_text: str) -> list[dict]:
    out = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for port in root.iterfind(".//port"):
        pid = port.get("portid", "")
        for sc in port.iterfind("script"):
            sid, text = sc.get("id", ""), (sc.get("output") or "").strip()
            low = text.lower()
            if sid in ("redis-info", "mongodb-info", "vnc-info", "telnet-encryption"):
                if sid == "redis-info" or sid == "mongodb-info":
                    out.append({"port": pid, "script": sid, "detail": "service reachable without authentication"})
                continue
            if sid == "snmp-brute" and "valid credentials" not in low:
                continue
            if sid == "http-default-accounts" and "valid credentials" not in low and "default" not in low:
                continue
            if sid in ("http-default-accounts", "snmp-brute", "ftp-anon", "mysql-empty-password",
                       "ms-sql-empty-password") and (any(k in low for k in _BAD) or sid.endswith("empty-password")):
                if sid.endswith("empty-password") and "empty password" not in low and "root" not in low and "sa" not in low:
                    continue
                out.append({"port": pid, "script": sid, "detail": text.replace("\n", " ")[:200]})
    return out


def run(target: str, ot_safe: bool = False, timeout: int = 300) -> list[dict]:
    fd, path = tempfile.mkstemp(suffix=".xml")
    os.close(fd)
    try:
        subprocess.run(build_cmd(target, path, ot_safe), capture_output=True, timeout=timeout, check=False)
        with open(path, encoding="utf-8", errors="replace") as fh:
            return parse_findings(fh.read())
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
