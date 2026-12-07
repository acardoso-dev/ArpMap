"""Self-contained HTML report and PDF export (PyQt6 QTextDocument, no extra deps)."""
from __future__ import annotations

import html
import time
from pathlib import Path

from core import ot
from core.store import Store

_SEV_COLOR = {"info": "#71717a", "low": "#2563eb", "medium": "#d97706", "high": "#dc2626", "critical": "#991b1b"}


def _e(v) -> str:
    return html.escape("" if v is None else str(v))


def build_report(store: Store, scan_id: int | None = None, events_limit: int = 100) -> str:
    scan_id = scan_id or store.last_scan_id()
    scan = store.get_scan(scan_id) if scan_id else None
    hosts = store.get_scan_hosts(scan_id) if scan_id else []
    devices = {d["mac"]: d for d in store.list_devices()}
    events = store.list_events(limit=events_limit)
    counts = {s: sum(1 for e in events if e["severity"] == s) for s in _SEV_COLOR}

    rows = []
    for h in hosts:
        d = devices.get(h["mac"], {})
        protos = ", ".join(ot.LABELS.get(p, p) for p in d.get("ot_protocols", []))
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                _e(h["ip"]), _e(h["mac"]), _e(d.get("label") or h.get("hostname")), _e(h.get("vendor")),
                _e(h.get("role")), _e(d.get("status", "unknown")),
                _e(", ".join(map(str, h.get("open_ports") or []))), _e(protos)))
    ev_rows = []
    for e in events:
        c = _SEV_COLOR.get(e["severity"], "#71717a")
        ev_rows.append("<tr><td>{}</td><td><b style='color:{}'>{}</b></td><td>{}</td><td>{}</td></tr>".format(
            _e(time.strftime("%Y-%m-%d %H:%M", time.localtime(e["ts"]))), c, _e(e["severity"].upper()),
            _e(e["type"]), _e(e["message"])))
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(scan["ts"])) if scan else "-"
    summary = " &nbsp; ".join(f"<span style='color:{c}'>{s}: {counts[s]}</span>" for s, c in _SEV_COLOR.items())
    rogue = sum(1 for h in hosts if devices.get(h["mac"], {}).get("status") == "rogue")
    unknown = sum(1 for h in hosts if devices.get(h["mac"], {}).get("status", "unknown") == "unknown")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>ArpMap report</title>
<style>body{{font-family:system-ui,sans-serif;color:#18181b;margin:32px}}h1{{margin:0}}
table{{border-collapse:collapse;width:100%;font-size:12px;margin:8px 0 24px}}
th,td{{border:1px solid #e4e4e7;padding:4px 8px;text-align:left}}th{{background:#f4f4f5}}
.muted{{color:#71717a}}</style></head><body>
<h1>ArpMap - Network report</h1>
<p class="muted">Subnet {_e(scan['subnet'] if scan else '-')} &middot; scan #{_e(scan_id)} &middot; {_e(when)}
 &middot; {len(hosts)} hosts &middot; {unknown} unclassified &middot; {rogue} rogue</p>
<h2>Hosts</h2><table><tr><th>IP</th><th>MAC</th><th>Name</th><th>Vendor</th><th>Role</th><th>Status</th><th>Open ports</th><th>OT protocols</th></tr>{''.join(rows)}</table>
<h2>Recent events</h2><p>{summary}</p>
<table><tr><th>When</th><th>Severity</th><th>Type</th><th>Message</th></tr>{''.join(ev_rows)}</table>
</body></html>"""


def write_html(store: Store, path: str, **kw) -> str:
    Path(path).write_text(build_report(store, **kw), encoding="utf-8")
    return path


def write_pdf(store: Store, path: str, **kw) -> str:
    from PyQt6.QtCore import QMarginsF
    from PyQt6.QtGui import QPageLayout, QPageSize, QPdfWriter, QTextDocument
    w = QPdfWriter(path)
    w.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    w.setPageLayout(QPageLayout(QPageSize(QPageSize.PageSizeId.A4), QPageLayout.Orientation.Landscape,
                                QMarginsF(12, 12, 12, 12)))
    doc = QTextDocument()
    doc.setHtml(build_report(store, **kw))
    doc.print_(w)
    return path
