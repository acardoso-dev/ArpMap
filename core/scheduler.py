"""Headless periodic scanning (CLI `daemon`)."""
from __future__ import annotations

import threading

from core import config as cfgmod
from core.alerts import AlertDispatcher
from core.pipeline import process_scan
from core.store import Store


class Scheduler:
    def __init__(self, subnet: str, interval_s: float, scan_fn, store: Store, cfg: dict | None = None,
                 on_result=None):
        self.subnet, self.interval = subnet, max(5.0, float(interval_s))
        self.scan_fn, self.store = scan_fn, store
        self.cfg = cfg or cfgmod.load()
        self.dispatcher = AlertDispatcher(self.cfg, store)
        self.on_result = on_result
        self._stop = threading.Event()

    def run_once(self) -> dict:
        hosts = self.scan_fn(self.subnet)
        res = process_scan(hosts, self.subnet, self.store, self.cfg, self.dispatcher)
        if self.on_result:
            self.on_result(res)
        return res

    def run_forever(self):
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception as exc:                       # keep the daemon alive
                self.dispatcher.errors.append(f"scan: {exc}")
            self._stop.wait(self.interval)

    def stop(self):
        self._stop.set()
