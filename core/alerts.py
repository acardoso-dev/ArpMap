"""Alerts: severity filtering, de-duplication, allow-list suppression and sinks
(webhook, syslog CEF/JSON, NDJSON file for Wazuh/Elastic)."""
from __future__ import annotations

import json
import socket
import time
from pathlib import Path
from urllib.parse import urlparse

import requests

SEVERITIES = ("info", "low", "medium", "high", "critical")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_SYSLOG_SEV = {"info": 6, "low": 5, "medium": 4, "high": 3, "critical": 2}
_CEF_SEV = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}

# alert types an allow-listed ("known") device should not raise
SUPPRESSIBLE_FOR_KNOWN = {"new_device", "device_gone", "ip_changed", "ports_closed", "role_changed"}


def make_alert(type_: str, severity: str, message: str, ip: str = "", mac: str = "",
               data: dict | None = None, ts: float | None = None) -> dict:
    if severity not in _SEV_RANK:
        raise ValueError(f"invalid severity: {severity}")
    return {"ts": ts or time.time(), "type": type_, "severity": severity, "ip": ip or "", "mac": mac or "",
            "message": message, "data": data or {}, "source": "arpmap"}


def at_least(severity: str, minimum: str) -> bool:
    return _SEV_RANK.get(severity, 0) >= _SEV_RANK.get(minimum, 0)


# ---- formatters ----------------------------------------------------------
def _cef_header(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def _cef_ext(v) -> str:
    return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")


def to_cef(a: dict) -> str:
    ext = [f"rt={int(a['ts'] * 1000)}", f"msg={_cef_ext(a['message'])}"]
    if a.get("ip"):
        ext.append(f"src={_cef_ext(a['ip'])}")
    if a.get("mac"):
        ext.append(f"smac={_cef_ext(a['mac'])}")
    return "CEF:0|ArpMap|ArpMap|1.1.0|{}|{}|{}|{}".format(
        _cef_header(a["type"]), _cef_header(a["message"][:120]), _CEF_SEV[a["severity"]], " ".join(ext))


def to_json(a: dict) -> str:
    return json.dumps(a, default=str, separators=(",", ":"))


def to_slack(a: dict) -> dict:
    icon = {"info": "ℹ️", "low": "🔹", "medium": "🟠", "high": "🔴", "critical": "🚨"}[a["severity"]]
    return {"text": f"{icon} *ArpMap {a['severity'].upper()}* `{a['type']}`: {a['message']}"}


def to_teams(a: dict) -> dict:
    return {"@type": "MessageCard", "@context": "https://schema.org/extensions",
            "summary": f"ArpMap {a['type']}", "title": f"ArpMap {a['severity'].upper()}: {a['type']}",
            "text": a["message"]}


# ---- sinks -----------------------------------------------------------------
class WebhookSink:
    def __init__(self, url: str, fmt: str = "generic", timeout: float = 5.0):
        u = urlparse(url)
        if u.scheme not in ("http", "https") or not u.netloc:
            raise ValueError("webhook url must be http(s)")
        self.url, self.fmt, self.timeout = url, fmt, timeout

    def send(self, a: dict):
        body = {"slack": to_slack, "teams": to_teams}.get(self.fmt, lambda x: x)(a)
        r = requests.post(self.url, json=body, timeout=self.timeout)
        r.raise_for_status()


class SyslogSink:
    def __init__(self, host: str, port: int = 514, proto: str = "udp", fmt: str = "cef"):
        if proto not in ("udp", "tcp"):
            raise ValueError("syslog proto must be udp or tcp")
        self.host, self.port, self.proto, self.fmt = host, int(port), proto, fmt

    def _frame(self, a: dict) -> bytes:
        pri = 4 * 8 + _SYSLOG_SEV[a["severity"]]      # facility auth(4)
        stamp = time.strftime("%b %d %H:%M:%S", time.localtime(a["ts"]))
        body = to_cef(a) if self.fmt == "cef" else to_json(a)
        msg = f"<{pri}>{stamp} {socket.gethostname()} arpmap: {body}"
        return msg.encode("utf-8", "replace")

    def send(self, a: dict):
        data = self._frame(a)
        if self.proto == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(data, (self.host, self.port))
        else:
            with socket.create_connection((self.host, self.port), timeout=5) as s:
                s.sendall(data + b"\n")


class NdjsonSink:
    def __init__(self, path: str):
        if not path:
            raise ValueError("file sink needs a path")
        self.path = Path(path)

    def send(self, a: dict):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(to_json(a) + "\n")


def build_sinks(cfg: dict) -> list:
    sinks = []
    w, s, f = cfg["webhook"], cfg["syslog"], cfg["file"]
    if w.get("enabled") and w.get("url"):
        sinks.append(WebhookSink(w["url"], w.get("format", "generic")))
    if s.get("enabled") and s.get("host"):
        sinks.append(SyslogSink(s["host"], s.get("port", 514), s.get("proto", "udp"), s.get("format", "cef")))
    if f.get("enabled") and f.get("path"):
        sinks.append(NdjsonSink(f["path"]))
    return sinks


# ---- dispatcher ----------------------------------------------------------
class AlertDispatcher:
    """Filters, de-duplicates, persists and fans out alerts. Never raises on sink failure."""

    def __init__(self, cfg: dict, store=None, sinks: list | None = None):
        self.cfg = cfg["alerts"] if "alerts" in cfg else cfg
        self.store = store
        self.sinks = sinks if sinks is not None else build_sinks(self.cfg)
        self._recent: dict[tuple, float] = {}
        self.errors: list[str] = []

    def _suppressed(self, a: dict) -> bool:
        if not self.cfg.get("ignore_known", True) or not self.store or not a.get("mac"):
            return False
        if a["type"] not in SUPPRESSIBLE_FOR_KNOWN:
            return False
        dev = self.store.get_device(a["mac"])
        return bool(dev and dev["status"] == "known")

    def _duplicate(self, a: dict) -> bool:
        window = float(self.cfg.get("dedupe_seconds", 300))
        if window <= 0:
            return False
        key = (a["type"], a.get("mac"), a.get("ip"), a["message"])
        now = time.time()
        self._recent = {k: t for k, t in self._recent.items() if now - t < window}
        if key in self._recent:
            return True
        self._recent[key] = now
        return False

    def emit(self, a: dict, scan_id: int | None = None, force: bool = False) -> bool:
        """Returns True when the alert was dispatched."""
        if not force:
            if not at_least(a["severity"], self.cfg.get("min_severity", "low")):
                return False
            if self._suppressed(a) or self._duplicate(a):
                return False
        if self.store:
            self.store.add_event(a, scan_id)
        for sink in self.sinks:
            try:
                sink.send(a)
            except Exception as exc:                       # network sinks must never break scanning
                self.errors.append(f"{type(sink).__name__}: {exc}")
        return True
