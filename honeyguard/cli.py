"""CLI: python -m honeyguard {setup|monitor|check|integrity|report|test-alert}"""
import argparse, json, sys
from .core import HoneyGuard

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="honeyguard",
        description="Local honeytoken decoy monitoring (stdlib only, no uploads).")
    ap.add_argument("--dir", default="honeyguard-data",
                    help="base folder for decoys + state (default: ./honeyguard-data)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup", help="create decoys + baseline hashes")
    s.add_argument("--force", action="store_true", help="recreate decoy files")
    sub.add_parser("check", help="one polling pass; print alerts as JSON")
    m = sub.add_parser("monitor", help="poll in a loop (Ctrl+C to stop)")
    m.add_argument("--interval", type=float, default=5.0)
    m.add_argument("--cycles", type=int, default=None,
                   help="stop after N cycles (default: run until Ctrl+C)")
    sub.add_parser("integrity", help="verify decoy hashes vs baseline")
    r = sub.add_parser("report", help="write HTML dashboard/report")
    r.add_argument("--out", default=None)
    sub.add_parser("test-alert", help="fire a test alert into the log")
    args = ap.parse_args(argv)
    hg = HoneyGuard(args.dir)
    try:
        if args.cmd == "setup":
            print(json.dumps(hg.setup(force=args.force), indent=2))
        elif args.cmd == "check":
            alerts = hg.check_once()
            print(json.dumps(alerts, indent=2))
            return 2 if any(a["severity"] in ("HIGH", "CRITICAL") for a in alerts) else 0
        elif args.cmd == "monitor":
            print(f"Monitoring {hg.decoy_dir} every {args.interval}s (Ctrl+C to stop)")
            try:
                total = hg.monitor_loop(interval=args.interval, cycles=args.cycles,
                    on_alert=lambda a: print(json.dumps(a), flush=True))
            except KeyboardInterrupt:
                print("\nStopped."); return 0
            print(f"Done. {total} alert(s).")
        elif args.cmd == "integrity":
            result = hg.integrity_check()
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 2
        elif args.cmd == "report":
            print("Report written:", hg.report_html(args.out))
        elif args.cmd == "test-alert":
            print(json.dumps(hg.test_alert(), indent=2))
    except FileNotFoundError as e:
        print("Error:", e, file=sys.stderr); return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
