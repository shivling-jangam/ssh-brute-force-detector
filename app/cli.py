"""CLI: python -m app.cli sample_data/auth.log --year 2026"""

import argparse
import json
import sys
from pathlib import Path

from app.detector import detect
from app.parser import parse_log


def positive_integer(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc

    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")

    return number


def valid_year(value):
    try:
        year = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("year must be an integer") from exc

    if not 2000 <= year <= 2100:
        raise argparse.ArgumentTypeError("year must be between 2000 and 2100")

    return year


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Detect SSH brute-force and username-spraying patterns."
    )

    parser.add_argument("logfile", help="Path to the SSH authentication log")
    parser.add_argument("--year", type=valid_year, help="Year for syslog timestamps")
    parser.add_argument("--threshold", type=positive_integer, default=5)
    parser.add_argument("--window", type=positive_integer, default=60)
    parser.add_argument("--spray-users", type=positive_integer, default=5)
    parser.add_argument("--lookback", type=positive_integer, default=600)
    parser.add_argument("--json", action="store_true", help="Print JSON report")

    args = parser.parse_args(argv)
    path = Path(args.logfile).expanduser()

    if not path.exists():
        print(f"Error: File not found: {path}", file=sys.stderr)
        return 1

    if not path.is_file():
        print(f"Error: Not a file: {path}", file=sys.stderr)
        return 1

    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            events = parse_log(handle, args.year)

        report = detect(
            events,
            threshold=args.threshold,
            window_seconds=args.window,
            spray_users=args.spray_users,
            lookback_seconds=args.lookback,
        )

    except (OSError, UnicodeError, ValueError) as exc:
        print(f"Error processing log: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    summary = report["summary"]

    print("\n========== SSH DETECTION REPORT ==========")
    print(f"Log file:             {path.name}")
    print(f"Events analysed:      {summary['events']}")
    print(f"Failed logins:        {summary['failed']}")
    print(f"Accepted logins:      {summary['accepted']}")
    print(f"Unique failing IPs:   {summary['unique_failing_ips']}")
    print(f"Total alerts:         {report['alert_count']}")
    print("------------------------------------------")

    if not report["alerts"]:
        print("No alerts detected.")
    else:
        for index, alert in enumerate(report["alerts"], start=1):
            print(f"\nAlert #{index}")
            print(f"Severity:  {alert['severity'].upper()}")
            print(f"Type:      {alert['type']}")
            print(f"Source IP: {alert['ip']}")
            print(f"MITRE:     {alert['mitre']}")

            if alert.get("username"):
                print(f"Username:  {alert['username']}")

            if alert.get("evidence"):
                print(f"Evidence:  {alert['evidence']}")

            if alert.get("recommended_action"):
                print(f"Action:    {alert['recommended_action']}")

    print("\n==========================================")
    print(report["interpretation"])

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
