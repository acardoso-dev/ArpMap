"""Import a CMDB / asset inventory (CSV) into the device allow-list."""
from __future__ import annotations

import csv
import io

from core.store import CRITICALITY, Store, norm_mac

ALIASES = {
    "mac": ("mac", "mac_address", "macaddress", "endereco_mac", "hwaddr"),
    "label": ("label", "name", "hostname", "asset", "asset_name", "nome", "ativo"),
    "owner": ("owner", "responsavel", "responsável", "dono", "custodian"),
    "location": ("location", "local", "localizacao", "localização", "site", "rack"),
    "criticality": ("criticality", "criticidade", "criticial", "priority"),
    "notes": ("notes", "notas", "obs", "observacao", "observação", "description", "descricao"),
}
_CRIT_MAP = {"baixa": "low", "media": "medium", "média": "medium", "alta": "high", "critica": "critical", "crítica": "critical"}


def _pick(row: dict, field: str) -> str:
    for k in ALIASES[field]:
        if row.get(k) not in (None, ""):
            return str(row[k]).strip()
    return ""


def import_csv(store: Store, text: str, status: str = "known") -> dict:
    """Rows with a valid MAC become allow-listed devices. Returns {imported, skipped, errors}."""
    sample = text[:2048]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    imported = skipped = 0
    errors: list[str] = []
    for n, raw in enumerate(reader, start=2):
        row = {(k or "").strip().lower(): v for k, v in raw.items()}
        mac = norm_mac(_pick(row, "mac"))
        if not mac:
            skipped += 1
            errors.append(f"line {n}: invalid or missing MAC")
            continue
        crit = _pick(row, "criticality").lower()
        crit = _CRIT_MAP.get(crit, crit)
        fields = {"status": status, "label": _pick(row, "label"), "owner": _pick(row, "owner"),
                  "location": _pick(row, "location"), "notes": _pick(row, "notes")}
        if crit in CRITICALITY:
            fields["criticality"] = crit
        store.set_device(mac, **{k: v for k, v in fields.items() if v or k == "status"})
        imported += 1
    return {"imported": imported, "skipped": skipped, "errors": errors}
