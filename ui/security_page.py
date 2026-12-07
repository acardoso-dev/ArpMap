"""Security page: events, scan history and detection settings."""
from __future__ import annotations

import time

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QFormLayout, QHBoxLayout, QHeaderView, QLabel,
                             QLineEdit, QMessageBox, QPushButton, QSpinBox, QTableWidget, QTableWidgetItem,
                             QTabWidget, QVBoxLayout, QWidget)

from core import config as cfgmod
from core import inventory, report
from core.alerts import SEVERITIES, AlertDispatcher, make_alert
from ui.theme import tc

_SEV_TOKEN = {"info": "muted_foreground", "low": "info", "medium": "warning", "high": "destructive",
              "critical": "critical"}


def _table(headers):
    t = QTableWidget()
    t.setColumnCount(len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    t.horizontalHeader().setStretchLastSection(True)
    t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    t.verticalHeader().setVisible(False)
    return t


class SecurityPage(QWidget):
    def __init__(self, store, cfg, parent=None):
        super().__init__(parent)
        self.store, self.cfg = store, cfg
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 16, 16, 16)
        title = QLabel("Detection & alerts")
        title.setStyleSheet("font-size: 18px; font-weight: 600;")
        lay.addWidget(title)
        self.tabs = QTabWidget()
        lay.addWidget(self.tabs)
        self.tabs.addTab(self._events_tab(), "Events")
        self.tabs.addTab(self._history_tab(), "History")
        self.tabs.addTab(self._settings_tab(), "Settings")
        self.refresh()

    # ---- tabs -----------------------------------------------------------
    def _events_tab(self):
        w = QWidget(); l = QVBoxLayout(w)
        self.ev_table = _table(["WHEN", "SEVERITY", "TYPE", "IP", "MESSAGE"])
        for c, wd in enumerate((150, 90, 150, 110)):
            self.ev_table.horizontalHeader().setSectionResizeMode(c, QHeaderView.ResizeMode.Fixed)
            self.ev_table.setColumnWidth(c, wd)
        l.addWidget(self.ev_table)
        return w

    def _history_tab(self):
        w = QWidget(); l = QVBoxLayout(w)
        self.hist_table = _table(["SCAN", "WHEN", "SUBNET", "HOSTS"])
        l.addWidget(self.hist_table)
        row = QHBoxLayout()
        b = QPushButton("Export report (HTML/PDF)"); b.clicked.connect(self._export_report)
        row.addWidget(b); row.addStretch()
        l.addLayout(row)
        return w

    def _settings_tab(self):
        w = QWidget(); f = QFormLayout(w)
        a = self.cfg["alerts"]
        self.min_sev = QComboBox(); self.min_sev.addItems(SEVERITIES); self.min_sev.setCurrentText(a["min_severity"])
        self.ign_known = QCheckBox("Do not alert on allow-listed (known) devices"); self.ign_known.setChecked(a["ignore_known"])
        self.wh_on = QCheckBox("Webhook"); self.wh_on.setChecked(a["webhook"]["enabled"])
        self.wh_url = QLineEdit(a["webhook"]["url"]); self.wh_url.setPlaceholderText("https://hooks.example.com/...")
        self.wh_fmt = QComboBox(); self.wh_fmt.addItems(["generic", "slack", "teams"]); self.wh_fmt.setCurrentText(a["webhook"]["format"])
        self.sl_on = QCheckBox("Syslog (CEF/JSON)"); self.sl_on.setChecked(a["syslog"]["enabled"])
        self.sl_host = QLineEdit(a["syslog"]["host"])
        self.sl_port = QSpinBox(); self.sl_port.setRange(1, 65535); self.sl_port.setValue(int(a["syslog"]["port"]))
        self.sl_proto = QComboBox(); self.sl_proto.addItems(["udp", "tcp"]); self.sl_proto.setCurrentText(a["syslog"]["proto"])
        self.sl_fmt = QComboBox(); self.sl_fmt.addItems(["cef", "json"]); self.sl_fmt.setCurrentText(a["syslog"]["format"])
        self.fl_on = QCheckBox("NDJSON file (Wazuh / Elastic)"); self.fl_on.setChecked(a["file"]["enabled"])
        self.fl_path = QLineEdit(a["file"]["path"])
        self.ot_safe = QCheckBox("OT-safe scans (slow, sequential, no active fingerprinting)")
        self.ot_safe.setChecked(self.cfg["ot"]["safe_scans"])
        f.addRow("Minimum severity", self.min_sev)
        f.addRow(self.ign_known)
        f.addRow(self.wh_on); f.addRow("URL", self.wh_url); f.addRow("Format", self.wh_fmt)
        f.addRow(self.sl_on); f.addRow("Host", self.sl_host); f.addRow("Port", self.sl_port)
        f.addRow("Protocol", self.sl_proto); f.addRow("Format", self.sl_fmt)
        f.addRow(self.fl_on); f.addRow("Path", self.fl_path)
        f.addRow(self.ot_safe)
        row = QHBoxLayout()
        for text, fn in (("Save", self._save), ("Send test alert", self._test_alert),
                         ("Import inventory (CSV)", self._import_csv)):
            b = QPushButton(text); b.clicked.connect(fn); row.addWidget(b)
        row.addStretch()
        f.addRow(row)
        return w

    # ---- actions --------------------------------------------------------
    def _save(self):
        a = self.cfg["alerts"]
        a["min_severity"], a["ignore_known"] = self.min_sev.currentText(), self.ign_known.isChecked()
        a["webhook"].update(enabled=self.wh_on.isChecked(), url=self.wh_url.text().strip(), format=self.wh_fmt.currentText())
        a["syslog"].update(enabled=self.sl_on.isChecked(), host=self.sl_host.text().strip(), port=self.sl_port.value(),
                           proto=self.sl_proto.currentText(), format=self.sl_fmt.currentText())
        a["file"].update(enabled=self.fl_on.isChecked(), path=self.fl_path.text().strip())
        self.cfg["ot"]["safe_scans"] = self.ot_safe.isChecked()
        cfgmod.save(self.cfg)
        QMessageBox.information(self, "ArpMap", "Settings saved.")

    def _test_alert(self):
        try:
            dp = AlertDispatcher(self.cfg, self.store)
        except ValueError as exc:
            QMessageBox.warning(self, "ArpMap", str(exc)); return
        dp.emit(make_alert("test", "medium", "ArpMap test alert"), force=True)
        QMessageBox.information(self, "ArpMap", f"Sent to {len(dp.sinks)} sink(s)." + (f"\nErrors: {dp.errors}" if dp.errors else ""))
        self.refresh()

    def _import_csv(self):
        path, _ = QFileDialog.getOpenFileName(self, "Inventory CSV", "", "CSV (*.csv *.txt)")
        if not path:
            return
        with open(path, encoding="utf-8-sig") as fh:
            r = inventory.import_csv(self.store, fh.read())
        QMessageBox.information(self, "ArpMap", f"Imported {r['imported']}, skipped {r['skipped']}.")

    def _export_report(self):
        path, _ = QFileDialog.getSaveFileName(self, "Report", "arpmap-report.html", "HTML (*.html);;PDF (*.pdf)")
        if not path:
            return
        (report.write_pdf if path.lower().endswith(".pdf") else report.write_html)(self.store, path)

    def refresh(self):
        evs = self.store.list_events(200)
        self.ev_table.setRowCount(0)
        for e in evs:
            r = self.ev_table.rowCount(); self.ev_table.insertRow(r)
            vals = [time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])), e["severity"].upper(), e["type"], e["ip"], e["message"]]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(v)
                if c == 1:
                    it.setForeground(QColor(tc(_SEV_TOKEN.get(e["severity"], "foreground"))))
                self.ev_table.setItem(r, c, it)
        scans = self.store.list_scans(100)
        self.hist_table.setRowCount(0)
        for s in scans:
            r = self.hist_table.rowCount(); self.hist_table.insertRow(r)
            for c, v in enumerate([f"#{s['id']}", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s["ts"])), s["subnet"], str(s["host_count"])]):
                self.hist_table.setItem(r, c, QTableWidgetItem(v))
