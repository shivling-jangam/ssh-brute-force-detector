"""Shared analysis helpers used by the API and the dashboard."""

from collections import Counter

from app.detector import detect
from app.parser import parse_log


def analyze_text(text: str, year: int | None = None, threshold: int = 5,
                 window_seconds: int = 60, spray_users: int = 5):
    """Parse log text and run detection. Returns (events, report)."""
    events = parse_log(text.splitlines(), year)
    report = detect(events, threshold=threshold, window_seconds=window_seconds,
                    spray_users=spray_users)
    report["timeline"] = timeline(events)
    return events, report


def timeline(events: list[dict]) -> list[dict]:
    """Failed attempts per minute, oldest first."""
    counts = Counter(e["timestamp"].replace(second=0, microsecond=0).isoformat()
                     for e in events if e["event_type"] == "failed")
    return [{"minute": minute, "failures": counts[minute]} for minute in sorted(counts)]
