"""SQLite store: scan history (baseline), device allow-list, events, CVE cache."""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from pathlib import Path

STATUSES = ("unknown", "known", "rogue")
CRITICALITY = ("low", "medium", "high", "critical")

_MAC_RE = re.compile(r"[^0-9a-f]")


def norm_mac(mac: str | None) -> str:
    """Normalise any MAC notation to aa:bb:cc:dd:ee:ff ('' when invalid)."""
    digits = _MAC_RE.sub("", (mac or "").lower())
    if len(digits) != 12:
        return ""
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, subnet TEXT NOT NULL, host_count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS scan_hosts(
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip TEXT NOT NULL, mac TEXT NOT NULL, hostname TEXT, vendor TEXT, role TEXT, os_hint TEXT,
    open_ports TEXT, ttl INTEGER, embedded TEXT, snmp TEXT, extra TEXT);
CREATE INDEX IF NOT EXISTS idx_scan_hosts_scan ON scan_hosts(scan_id);
CREATE TABLE IF NOT EXISTS devices(
    mac TEXT PRIMARY KEY, label TEXT DEFAULT '', owner TEXT DEFAULT '', location TEXT DEFAULT '',
    criticality TEXT DEFAULT 'low', status TEXT DEFAULT 'unknown', notes TEXT DEFAULT '',
    first_seen REAL, last_seen REAL, ot_protocols TEXT DEFAULT '[]', fingerprint TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, type TEXT NOT NULL, severity TEXT NOT NULL,
    ip TEXT DEFAULT '', mac TEXT DEFAULT '', message TEXT DEFAULT '', data TEXT DEFAULT '{}', scan_id INTEGER);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS cves(
    id TEXT NOT NULL, service TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '',
    cvss REAL DEFAULT 0, detail TEXT DEFAULT '', first_seen REAL, last_seen REAL,
    PRIMARY KEY(id, service, version));
CREATE TABLE IF NOT EXISTS enrich(ip TEXT PRIMARY KEY, ts REAL NOT NULL, data TEXT NOT NULL);
"""

_HOST_FIELDS = ("ip", "mac", "hostname", "vendor", "role", "os_hint", "ttl")


class Store:
    def __init__(self, path: str | Path | None = None):
        if path is None:
            from core import config
            path = config.db_path()
        self.path = str(path)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys=ON")
        with self._lock:
            self._db.executescript(SCHEMA)
            self._db.commit()

    def close(self):
        with self._lock:
            self._db.close()

    # ---- scans -----------------------------------------------------------
    def add_scan(self, subnet: str, hosts: list[dict], ts: float | None = None) -> int:
        ts = ts or time.time()
        with self._lock:
            cur = self._db.execute("INSERT INTO scans(ts, subnet, host_count) VALUES(?,?,?)",
                                   (ts, subnet, len(hosts)))
            sid = cur.lastrowid
            for h in hosts:
                mac = norm_mac(h.get("mac"))
                extra = {k: v for k, v in h.items()
                         if k not in _HOST_FIELDS + ("open_ports", "embedded_device", "snmp_desc", "mac")}
                self._db.execute(
                    "INSERT INTO scan_hosts VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (sid, h.get("ip", ""), mac, h.get("hostname", ""), h.get("vendor", ""),
                     h.get("role", ""), h.get("os_hint", ""), json.dumps(h.get("open_ports") or []),
                     h.get("ttl"), h.get("embedded_device", ""), h.get("snmp_desc", ""),
                     json.dumps(extra, default=str)))
                if mac:
                    self._touch_device(mac, ts)
            self._db.commit()
        return sid

    def _touch_device(self, mac: str, ts: float):
        row = self._db.execute("SELECT mac FROM devices WHERE mac=?", (mac,)).fetchone()
        if row:
            self._db.execute("UPDATE devices SET last_seen=? WHERE mac=?", (ts, mac))
        else:
            self._db.execute("INSERT INTO devices(mac, first_seen, last_seen) VALUES(?,?,?)", (mac, ts, ts))

    def list_scans(self, limit: int = 50, subnet: str | None = None) -> list[dict]:
        q, args = "SELECT * FROM scans", []
        if subnet:
            q += " WHERE subnet=?"
            args.append(subnet)
        q += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            return [dict(r) for r in self._db.execute(q, args)]

    def last_scan_id(self, subnet: str | None = None, before: int | None = None) -> int | None:
        q, args = "SELECT id FROM scans WHERE 1=1", []
        if subnet:
            q += " AND subnet=?"
            args.append(subnet)
        if before:
            q += " AND id<?"
            args.append(before)
        q += " ORDER BY id DESC LIMIT 1"
        with self._lock:
            r = self._db.execute(q, args).fetchone()
        return r["id"] if r else None

    def get_scan(self, scan_id: int) -> dict | None:
        with self._lock:
            r = self._db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return dict(r) if r else None

    def get_scan_hosts(self, scan_id: int) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM scan_hosts WHERE scan_id=?", (scan_id,)).fetchall()
        out = []
        for r in rows:
            h = {"ip": r["ip"], "mac": r["mac"], "hostname": r["hostname"], "vendor": r["vendor"],
                 "role": r["role"], "os_hint": r["os_hint"], "ttl": r["ttl"],
                 "open_ports": json.loads(r["open_ports"] or "[]"),
                 "embedded_device": r["embedded"] or "", "snmp_desc": r["snmp"] or ""}
            try:
                h.update(json.loads(r["extra"] or "{}"))
            except ValueError:
                pass
            out.append(h)
        out.sort(key=lambda h: _ip_key(h["ip"]))
        return out

    def delete_scan(self, scan_id: int):
        with self._lock:
            self._db.execute("DELETE FROM scans WHERE id=?", (scan_id,))
            self._db.commit()

    # ---- devices (allow-list / classification) ---------------------------
    def get_device(self, mac: str) -> dict | None:
        with self._lock:
            r = self._db.execute("SELECT * FROM devices WHERE mac=?", (norm_mac(mac),)).fetchone()
        return _device(r) if r else None

    def list_devices(self, status: str | None = None) -> list[dict]:
        q, args = "SELECT * FROM devices", []
        if status:
            q += " WHERE status=?"
            args.append(status)
        q += " ORDER BY last_seen DESC"
        with self._lock:
            return [_device(r) for r in self._db.execute(q, args)]

    def set_device(self, mac: str, **fields) -> dict:
        mac = norm_mac(mac)
        if not mac:
            raise ValueError("invalid MAC address")
        allowed = {"label", "owner", "location", "criticality", "status", "notes", "fingerprint", "ot_protocols"}
        bad = set(fields) - allowed
        if bad:
            raise ValueError(f"unknown field(s): {', '.join(sorted(bad))}")
        if "status" in fields and fields["status"] not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        if "criticality" in fields and fields["criticality"] not in CRITICALITY:
            raise ValueError(f"criticality must be one of {CRITICALITY}")
        if "ot_protocols" in fields and not isinstance(fields["ot_protocols"], str):
            fields["ot_protocols"] = json.dumps(sorted(set(fields["ot_protocols"])))
        now = time.time()
        with self._lock:
            if not self._db.execute("SELECT 1 FROM devices WHERE mac=?", (mac,)).fetchone():
                self._db.execute("INSERT INTO devices(mac, first_seen, last_seen) VALUES(?,?,?)", (mac, now, now))
            if fields:
                sets = ", ".join(f"{k}=?" for k in fields)
                self._db.execute(f"UPDATE devices SET {sets} WHERE mac=?", (*fields.values(), mac))
            self._db.commit()
        return self.get_device(mac)

    def add_ot_protocol(self, mac: str, proto: str):
        dev = self.get_device(mac) or {}
        cur = set(dev.get("ot_protocols", []))
        if proto not in cur:
            cur.add(proto)
            self.set_device(mac, ot_protocols=sorted(cur))

    # ---- events ----------------------------------------------------------
    def add_event(self, alert: dict, scan_id: int | None = None) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO events(ts,type,severity,ip,mac,message,data,scan_id) VALUES(?,?,?,?,?,?,?,?)",
                (alert.get("ts") or time.time(), alert["type"], alert.get("severity", "info"),
                 alert.get("ip", ""), norm_mac(alert.get("mac")), alert.get("message", ""),
                 json.dumps(alert.get("data") or {}, default=str), scan_id))
            self._db.commit()
            return cur.lastrowid

    def list_events(self, limit: int = 200, since: float | None = None, types: list[str] | None = None) -> list[dict]:
        q, args = "SELECT * FROM events WHERE 1=1", []
        if since:
            q += " AND ts>=?"
            args.append(since)
        if types:
            q += f" AND type IN ({','.join('?' * len(types))})"
            args += types
        q += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self._db.execute(q, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["data"] = json.loads(d["data"] or "{}")
            except ValueError:
                d["data"] = {}
            out.append(d)
        return out

    # ---- CVE cache (offline lookups) -------------------------------------
    def cache_cves(self, service: str, version: str, cves: list[dict]):
        now = time.time()
        with self._lock:
            for c in cves:
                self._db.execute(
                    "INSERT INTO cves(id,service,version,cvss,detail,first_seen,last_seen) VALUES(?,?,?,?,?,?,?) "
                    "ON CONFLICT(id,service,version) DO UPDATE SET cvss=excluded.cvss, detail=excluded.detail, "
                    "last_seen=excluded.last_seen",
                    (c["id"], service or "", version or "", float(c.get("cvss") or 0), c.get("detail", ""), now, now))
            self._db.commit()

    def search_cves(self, query: str = "", min_cvss: float = 0.0, limit: int = 100) -> list[dict]:
        like = f"%{query}%"
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM cves WHERE (id LIKE ? OR service LIKE ? OR version LIKE ? OR detail LIKE ?) "
                "AND cvss>=? ORDER BY cvss DESC, id LIMIT ?", (like, like, like, like, min_cvss, limit)).fetchall()
        return [dict(r) for r in rows]

    # ---- enrichment cache ------------------------------------------------
    def get_enrich(self, ip: str, max_age: float) -> dict | None:
        with self._lock:
            r = self._db.execute("SELECT ts, data FROM enrich WHERE ip=?", (ip,)).fetchone()
        if r and time.time() - r["ts"] <= max_age:
            return json.loads(r["data"])
        return None

    def put_enrich(self, ip: str, data: dict):
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO enrich(ip, ts, data) VALUES(?,?,?)",
                             (ip, time.time(), json.dumps(data)))
            self._db.commit()


def _device(r) -> dict:
    d = dict(r)
    try:
        d["ot_protocols"] = json.loads(d.get("ot_protocols") or "[]")
    except ValueError:
        d["ot_protocols"] = []
    return d


def _ip_key(ip: str):
    try:
        return tuple(int(x) for x in ip.split("."))
    except ValueError:
        return (999,)
