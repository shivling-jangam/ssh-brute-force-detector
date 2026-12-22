"""Parse OpenSSH auth log lines (syslog and ISO timestamps) into events."""

import ipaddress
import re
from datetime import datetime, timezone

MAX_USER_LEN = 64
_PREFIX = [
    re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s(?P<host>\S+)\ssshd\[\d+\]:\s(?P<msg>.*)$"),
    re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s(?P<host>\S+)\ssshd(?:\[\d+\])?:\s(?P<msg>.*)$"),
]
_TAIL = r"from (?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)"
_MESSAGES = [
    ("failed", re.compile(rf"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) {_TAIL}")),
    ("accepted", re.compile(rf"^Accepted (?P<method>\S+) for (?P<user>\S+) {_TAIL}")),
    ("invalid_user", re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>[0-9A-Fa-f:.]+)(?: port (?P<port>\d+))?")),
]


def _parse_time(text: str, year: int) -> datetime | None:
    try:
        if "T" in text:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if parsed.tzinfo:
                parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
            return parsed
        return datetime.strptime(f"{year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_line(line: object, year: int | None = None) -> dict | None:
    """Return an event dict for one SSH log line, or None if it is not relevant."""
    if not isinstance(line, str) or len(line) > 2000:
        return None
    year = year or datetime.now().year
    for prefix in _PREFIX:
        head = prefix.match(line.strip())
        if head:
            break
    else:
        return None

    for event_type, pattern in _MESSAGES:
        match = pattern.match(head["msg"])
        if not match:
            continue
        try:
            ip = str(ipaddress.ip_address(match["ip"]))
        except ValueError:
            return None
        timestamp = _parse_time(head["ts"], year)
        if timestamp is None:
            return None
        return {
            "timestamp": timestamp,
            "host": head["host"],
            "event_type": event_type,
            "username": match["user"][:MAX_USER_LEN],
            "ip": ip,
            "method": match.groupdict().get("method"),
        }
    return None


def parse_log(lines, year: int | None = None) -> list[dict]:
    """Parse many lines, silently skipping anything that is not an SSH auth event."""
    events = [parse_line(line, year) for line in lines]
    return sorted((e for e in events if e), key=lambda e: e["timestamp"])
