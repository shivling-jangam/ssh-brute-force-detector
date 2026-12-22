"""Command line entry point: python -m app.cli sample_data/auth.log --year 2026"""

import argparse
import json
from pathlib import Path

from app.detector import detect
from app.parser import parse_log


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Detect SSH brute-force patterns in an auth log.")
    parser.add_argument("logfile")
    parser.add_argument("--year", type=int, help="Year for syslog timestamps (they have none)")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window", type=int, default=60)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    path = Path(args.logfile)
    if not path.is_file():
        print(f"File not found: {path}")
        return 1
    with path.open(encoding="utf-8", errors="replace") as handle:
        events = parse_log(handle, args.year)
    report = detect(events, threshold=args.threshold, window_seconds=args.window)

    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(f"Events: {report['summary']['events']}  Alerts: {report['alert_count']}")
    for alert in report["alerts"]:
        print(f"[{alert['severity'].upper():8}] {alert['type']:22} {alert['ip']:15} {alert['mitre']}")
    print(report["interpretation"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
