"""Small topology helpers shared by GUI, CLI and the pipeline."""
from __future__ import annotations


def find_gateway(hosts: list[dict], hint: str | None = None) -> str | None:
    """Best-effort gateway guess (same heuristic the graph uses). ``hint`` wins when present."""
    if hint and any(h.get("ip") == hint for h in hosts):
        return hint
    cands = []
    for h in hosts:
        ip = h.get("ip", "")
        if (h.get("hostname") or "").lower() in ("router", "gateway", "_gateway", "default-gateway"):
            return ip
        if ip.endswith(".1"):
            cands.insert(0, ip)
        elif ip.endswith(".254"):
            cands.append(ip)
    return cands[0] if cands else hint
