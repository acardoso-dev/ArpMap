"""OT/ICS awareness: passive protocol identification and conservative scan profiles."""
from __future__ import annotations

# name -> (tcp ports, udp ports)
PROTOCOLS: dict[str, tuple[tuple[int, ...], tuple[int, ...]]] = {
    "modbus":  ((502,), ()),
    "s7comm":  ((102,), ()),
    "opcua":   ((4840,), ()),
    "dnp3":    ((20000,), (20000,)),
    "enip":    ((44818,), (2222, 44818)),
    "bacnet":  ((), (47808,)),
    "iec104":  ((2404,), ()),
    "fins":    ((), (9600,)),
    "codesys": ((1217,), ()),
}

LABELS = {
    "modbus": "Modbus/TCP", "s7comm": "Siemens S7comm", "opcua": "OPC UA", "dnp3": "DNP3",
    "enip": "EtherNet/IP", "bacnet": "BACnet/IP", "iec104": "IEC 60870-5-104",
    "fins": "Omron FINS", "codesys": "CODESYS",
}


def all_tcp_ports() -> list[int]:
    return sorted({p for t, _ in PROTOCOLS.values() for p in t})


def all_udp_ports() -> list[int]:
    return sorted({p for _, u in PROTOCOLS.values() for p in u})


def bpf_filter() -> str:
    parts = [f"tcp port {p}" for p in all_tcp_ports()] + [f"udp port {p}" for p in all_udp_ports()]
    return " or ".join(parts)


def classify(proto: str, sport: int, dport: int) -> tuple[str, str] | None:
    """Identify an OT protocol from a transport tuple.

    Returns (protocol, server_side) where server_side is 'src' or 'dst', or None.
    The side owning the well-known port is the server (e.g. the PLC).
    """
    idx = 0 if proto == "tcp" else 1 if proto == "udp" else None
    if idx is None:
        return None
    for name, ports in PROTOCOLS.items():
        if dport in ports[idx]:
            return name, "dst"
        if sport in ports[idx]:
            return name, "src"
    return None


# ---- conservative scanning --------------------------------------------------
OT_SAFE_FLAGS = ["-T2", "--max-rate", "10", "--max-retries", "1", "--scan-delay", "100ms"]

_RISKY_EXACT = {"-A", "-O", "--osscan-guess", "--osscan-limit", "-sU", "-sV", "-sC", "-sS", "-sN", "-sX",
                "-sF", "-sA", "-sW", "-sM", "-T3", "-T4", "-T5", "-p-", "-F", "--traceroute", "-sI", "-b"}
_RISKY_PREFIX = ("--script", "--version-", "--min-rate", "--min-parallelism")
_TAKES_VALUE = {"--script", "--script-args", "--min-rate", "--min-parallelism", "-b", "-sI"}


def sanitize_flags(flags: list[str]) -> tuple[list[str], list[str]]:
    """Strip flags that can crash fragile PLC/RTU network stacks and add a gentle profile.

    Returns (safe_flags, removed). Enforces a TCP connect scan, slow timing and a rate cap.
    """
    safe, removed, skip = [], [], False
    for i, f in enumerate(flags):
        if skip:
            skip = False
            removed.append(f)
            continue
        if f in _RISKY_EXACT or f.startswith(_RISKY_PREFIX):
            removed.append(f)
            if f in _TAKES_VALUE and i + 1 < len(flags) and not flags[i + 1].startswith("-"):
                skip = True
        else:
            safe.append(f)
    if "-sT" not in safe:
        safe.append("-sT")
    if not any(len(f) == 3 and f.startswith("-T") for f in safe):
        safe.append("-T2")
    for flag, val in (("--max-rate", "10"), ("--max-retries", "1"), ("--scan-delay", "100ms")):
        if flag not in safe:
            safe += [flag, val]
    return safe, removed
