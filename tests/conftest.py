import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
from core.store import Store
from core import config

@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "t.db")
    yield s
    s.close()

@pytest.fixture
def cfg():
    c = config.load(path="/nonexistent")
    c["alerts"]["dedupe_seconds"] = 0
    return c

def host(ip, mac, **kw):
    h = {"ip": ip, "mac": mac, "hostname": ip, "vendor": "Acme", "role": "workstation", "open_ports": [], "ttl": 64}
    h.update(kw)
    return h
