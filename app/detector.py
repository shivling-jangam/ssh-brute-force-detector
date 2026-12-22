"""Rule-based SSH brute-force detection (deterministic, no machine learning)."""

from collections import defaultdict
from datetime import timedelta

INTERPRETATION = (
    "Rule-based detection flags patterns for analyst review. Shared NAT addresses, "
    "scripts or forgotten passwords can look similar, and slow attacks can be missed."
)
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}


def _best_window(failures: list[dict], window: timedelta):
    """Return (max_attempts, max_distinct_users, window_start, window_end)."""
    best = (0, 0, None, None)
    left = 0
    for right, event in enumerate(failures):
        while event["timestamp"] - failures[left]["timestamp"] > window:
            left += 1
        chunk = failures[left:right + 1]
        users = {e["username"] for e in chunk}
        if len(chunk) > best[0]:
            best = (len(chunk), best[1], chunk[0]["timestamp"], event["timestamp"])
        best = (best[0], max(best[1], len(users)), best[2], best[3])
    return best


def detect(events: list[dict], threshold: int = 5, window_seconds: int = 60,
           spray_users: int = 5, lookback_seconds: int = 600) -> dict:
    """Analyse parsed events and return a JSON-compatible report."""
    window = timedelta(seconds=window_seconds)
    failed_by_ip, accepted = defaultdict(list), []
    for event in events:
        if event["event_type"] == "failed":
            failed_by_ip[event["ip"]].append(event)
        elif event["event_type"] == "accepted":
            accepted.append(event)

    alerts = []
    for ip, failures in failed_by_ip.items():
        failures.sort(key=lambda e: e["timestamp"])
        attempts, distinct, start, end = _best_window(failures, window)
        users = sorted({e["username"] for e in failures})[:10]
        base = {
            "ip": ip, "total_failures": len(failures), "usernames": users,
            "first_seen": failures[0]["timestamp"].isoformat(),
            "last_seen": failures[-1]["timestamp"].isoformat(),
        }
        if distinct >= spray_users:
            alerts.append({**base, "type": "username_spraying", "severity": "high",
                           "attempts_in_window": attempts, "distinct_users_in_window": distinct,
                           "mitre": "T1110.003"})
        if attempts >= threshold:
            alerts.append({**base, "type": "brute_force",
                           "severity": "high" if attempts >= 20 else "medium",
                           "attempts_in_window": attempts, "window_seconds": window_seconds,
                           "mitre": "T1110.001"})

    for success in accepted:
        recent = [e for e in failed_by_ip.get(success["ip"], [])
                  if timedelta(0) <= success["timestamp"] - e["timestamp"] <= timedelta(seconds=lookback_seconds)]
        if len(recent) >= threshold:
            alerts.append({
                "type": "success_after_failures", "severity": "critical", "ip": success["ip"],
                "username": success["username"], "failures_before_success": len(recent),
                "success_time": success["timestamp"].isoformat(), "mitre": "T1110",
            })

    alerts.sort(key=lambda a: (_SEVERITY_ORDER[a["severity"]], a["ip"], a["type"]))
    return {
        "status": "completed",
        "method": "rule_based_threshold",
        "parameters": {"threshold": threshold, "window_seconds": window_seconds,
                       "spray_users": spray_users, "lookback_seconds": lookback_seconds},
        "summary": {
            "events": len(events),
            "failed": sum(len(v) for v in failed_by_ip.values()),
            "accepted": len(accepted),
            "unique_failing_ips": len(failed_by_ip),
        },
        "alert_count": len(alerts),
        "alerts": alerts,
        "interpretation": INTERPRETATION,
    }
