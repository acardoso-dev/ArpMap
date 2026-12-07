"""CLI sub-commands for the detection suite (no root needed except scan/daemon/watch)."""
from __future__ import annotations

import json
import sys
import time

from core import config as cfgmod
from core.alerts import SEVERITIES, AlertDispatcher, make_alert
from core.store import Store


def _ts(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))


def register(sub):
    p = sub.add_parser("history", help="list saved scans")
    p.add_argument("-n", type=int, default=20)
    p = sub.add_parser("diff", help="compare two saved scans (default: last two)")
    p.add_argument("old", nargs="?", type=int)
    p.add_argument("new", nargs="?", type=int)
    p = sub.add_parser("events", help="list alerts/events")
    p.add_argument("-n", type=int, default=50)
    p.add_argument("--min-severity", choices=SEVERITIES, default="info")
    p = sub.add_parser("devices", help="allow-list / device classification")
    d = p.add_subparsers(dest="devcmd")
    d.add_parser("list")
    s = d.add_parser("set")
    s.add_argument("mac")
    for f in ("status", "label", "owner", "location", "criticality", "notes"):
        s.add_argument(f"--{f}")
    p = sub.add_parser("import-inventory", help="import a CMDB CSV (mac,name,owner,location,criticality)")
    p.add_argument("csv")
    p.add_argument("--status", default="known", choices=("known", "unknown", "rogue"))
    p = sub.add_parser("report", help="generate an HTML or PDF report")
    p.add_argument("-o", "--out", required=True, help="output file (.html or .pdf)")
    p.add_argument("--scan", type=int)
    p = sub.add_parser("alerts-test", help="send a test alert to the configured sinks")
    p = sub.add_parser("daemon", help="scan periodically and alert on changes (root)")
    p.add_argument("-t", "--target")
    p.add_argument("-i", "--interval", type=int, help="minutes (default: config schedule)")
    p.add_argument("--ot-safe", action="store_true")
    p = sub.add_parser("watch", help="passive ARP/DHCP/mDNS/OT monitoring, nothing transmitted (root)")
    p.add_argument("-I", "--iface")
    p = sub.add_parser("creds-check", help="check ONE host for default/anonymous credentials (authorized use only)")
    p.add_argument("target")
    p.add_argument("--i-have-authorization", action="store_true", help="required: confirms you may test this host")
    p = sub.add_parser("cves", help="search the offline CVE cache")
    p.add_argument("query", nargs="?", default="")
    p.add_argument("--min-cvss", type=float, default=0.0)


def run(args) -> bool:
    """Returns True when the command was handled here."""
    c = args.command
    if c not in {"history", "diff", "events", "devices", "import-inventory", "report", "alerts-test",
                 "daemon", "watch", "cves", "creds-check"}:
        return False
    cfg, store = cfgmod.load(), Store()
    try:
        _dispatch(c, args, cfg, store)
    finally:
        store.close()
    return True


def _dispatch(c, args, cfg, store):
    if c == "history":
        for s in store.list_scans(args.n):
            print(f"#{s['id']:<5} {_ts(s['ts'])}  {s['subnet']:<18} {s['host_count']} hosts")
    elif c == "diff":
        from core.diff import diff_scans
        new = args.new or store.last_scan_id()
        old = args.old or (store.last_scan_id(before=new) if new else None)
        if not (old and new):
            sys.exit("need at least two saved scans")
        for ch in diff_scans(store.get_scan_hosts(old), store.get_scan_hosts(new)):
            print(f"[{ch['severity']:<8}] {ch['type']:<20} {ch['message']}")
    elif c == "events":
        from core.alerts import at_least
        for e in reversed(store.list_events(args.n)):
            if at_least(e["severity"], args.min_severity):
                print(f"{_ts(e['ts'])} [{e['severity']:<8}] {e['type']:<20} {e['message']}")
    elif c == "devices":
        if getattr(args, "devcmd", None) == "set":
            f = {k: getattr(args, k) for k in ("status", "label", "owner", "location", "criticality", "notes")
                 if getattr(args, k) is not None}
            try:
                print(json.dumps(store.set_device(args.mac, **f), indent=2))
            except ValueError as exc:
                sys.exit(f"error: {exc}")
        else:
            for d in store.list_devices():
                print(f"{d['mac']}  {d['status']:<8} {d['criticality']:<8} {d['label'] or '-':<24} {d['owner']}")
    elif c == "import-inventory":
        from core.inventory import import_csv
        with open(args.csv, encoding="utf-8-sig") as fh:
            r = import_csv(store, fh.read(), args.status)
        print(f"imported {r['imported']}, skipped {r['skipped']}")
        for err in r["errors"][:20]:
            print("  " + err)
    elif c == "report":
        from core import report
        (report.write_pdf if args.out.lower().endswith(".pdf") else report.write_html)(store, args.out, scan_id=args.scan)
        print(f"wrote {args.out}")
    elif c == "alerts-test":
        dp = AlertDispatcher(cfg, store)
        dp.emit(make_alert("test", "medium", "ArpMap test alert"), force=True)
        print(f"sinks: {len(dp.sinks)}; errors: {dp.errors or 'none'}")
    elif c == "creds-check":
        from core import creds
        from core.alerts import make_alert
        if not args.i_have_authorization:
            sys.exit(creds.WARNING + "\nRe-run with --i-have-authorization to proceed.")
        try:
            found = creds.run(args.target, cfg["ot"]["safe_scans"])
        except creds.CredsError as exc:
            sys.exit(f"error: {exc}")
        dp = AlertDispatcher(cfg, store)
        for f in found:
            print(f"{args.target}:{f['port']}  {f['script']}  {f['detail']}")
            dp.emit(make_alert("default_credentials", "critical", f"{args.target}:{f['port']} {f['script']}: {f['detail']}",
                               args.target, data=f), force=True)
        if not found:
            print("nothing found")
    elif c == "cves":
        for r in store.search_cves(args.query, args.min_cvss):
            print(f"{r['cvss']:>4}  {r['id']}  {r['service']} {r['version']}")
    elif c in ("daemon", "watch"):
        from core.scanner import check_root, get_default_gateway, get_local_subnet
        if not check_root():
            sys.exit("error: root privileges required")
        if c == "daemon":
            from core.scanner import scan_network
            from core.scheduler import Scheduler
            subnet = args.target or get_local_subnet()
            mins = args.interval or cfg["schedule"]["interval_minutes"]
            ot_safe = args.ot_safe or cfg["ot"]["safe_scans"]
            sch = Scheduler(subnet, mins * 60, lambda s: scan_network(s, ot_safe=ot_safe), store, cfg,
                            on_result=lambda r: print(f"scan #{r['scan_id']}: {len(r['alerts'])} alert(s)"
                                                      + (" (baseline)" if r["baseline"] else ""), flush=True))
            try:
                sch.run_forever()
            except KeyboardInterrupt:
                sch.stop()
        else:
            from core.passive import PassiveEngine, PassiveSniffer
            dp = AlertDispatcher(cfg, store)
            eng = PassiveEngine(get_default_gateway(), cfg["passive"]["trusted_dhcp_servers"],
                                cfg["passive"]["arp_many_ips_threshold"], store)
            last = store.last_scan_id()
            if last:
                eng.seed(store.get_scan_hosts(last))
            sn = PassiveSniffer(args.iface, eng,
                                on_alert=lambda a: (dp.emit(a), print(f"[{a['severity']}] {a['message']}", flush=True)),
                                on_observation=lambda o: print(f"  seen: {o}", flush=True))
            sn.start()
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                sn.stop()
