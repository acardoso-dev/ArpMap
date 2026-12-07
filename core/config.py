"""ArpMap configuration (JSON, kept in ~/.arpmap or $ARPMAP_HOME)."""
from __future__ import annotations

import copy
import json
import os
import tempfile
from pathlib import Path

DEFAULTS: dict = {
    "alerts": {
        "min_severity": "low",          # info | low | medium | high | critical
        "ignore_known": True,           # suppress new/gone/ip-change alerts for allow-listed devices
        "dedupe_seconds": 300,
        "webhook": {"enabled": False, "url": "", "format": "generic"},   # generic | slack | teams
        "syslog": {"enabled": False, "host": "127.0.0.1", "port": 514, "proto": "udp", "format": "cef"},  # cef | json
        "file": {"enabled": False, "path": ""},                         # NDJSON, ready for Wazuh/Elastic
    },
    "schedule": {"enabled": False, "interval_minutes": 15},
    "ot": {"safe_scans": False},
    "passive": {"trusted_dhcp_servers": [], "arp_many_ips_threshold": 8},
    "enrich": {
        "enabled": False,
        "rdns": True,
        "ipapi": False,                 # sends PUBLIC ips to ip-api.com (opt-in)
        "abuseipdb_key": "",            # sends PUBLIC ips to AbuseIPDB (opt-in)
        "ttl_hours": 24,
    },
}


def home_dir() -> Path:
    env = os.environ.get("ARPMAP_HOME")
    p = Path(env) if env else Path.home() / ".arpmap"
    p.mkdir(parents=True, exist_ok=True)
    return p


def config_path() -> Path:
    return home_dir() / "config.json"


def db_path() -> Path:
    return home_dir() / "arpmap.db"


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if k in out and isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = _merge(out[k], v)
        elif k in out:
            out[k] = v
    return out


def load(path: Path | None = None) -> dict:
    path = Path(path) if path else config_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    return _merge(DEFAULTS, data if isinstance(data, dict) else {})


def save(cfg: dict, path: Path | None = None) -> None:
    """Atomic write, owner-only permissions (the file may hold webhook URLs and API keys)."""
    path = Path(path) if path else config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".cfg-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(_merge(DEFAULTS, cfg), fh, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
