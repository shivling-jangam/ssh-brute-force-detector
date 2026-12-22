"""Rule-based SSH brute-force detection (deterministic, no machine learning)."""

from collections import defaultdict
from datetime import timedelta


INTERPRETATION = (
    "Rule-based detection flags patterns for analyst review. Shared NAT addresses, "
    "scripts or forgotten passwords can look similar, and slow attacks can be missed."
)

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}


def _validate_parameters(threshold, window_seconds, spray_users, lookback_seconds):
    """Reject invalid detection thresholds and time windows."""
    parameters = {
        "threshold": threshold,
        "window_seconds": window_seconds,
        "spray_users": spray_users,
        "lookback_seconds": lookback_seconds,
    }

    for name, value in parameters.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{name} must be a positive integer")
        if value <= 0:
            raise ValueError(f"{name} must be a positive integer")


def _best_window(failures: list[dict], window: timedelta):
    """Return the highest-volume window and its own distinct-user count."""
    best = (0, 0, None, None)
    left = 0

    for right, event in enumerate(failures):
        while (
            left <= right
            and event["timestamp"] - failures[left]["timestamp"] > window
        ):
            left += 1

        chunk = failures[left:right + 1]
        users = {item["username"] for item in chunk}

        candidate = (
            len(chunk),
            len(users),
            chunk[0]["timestamp"],
            event["timestamp"],
        )

        if candidate[:2] > best[:2]:
            best = candidate

    return best


def _best_spray_window(failures: list[dict], window: timedelta):
    """Find the window containing the most distinct usernames."""
    best = (0, 0, None, None)
    left = 0

    for right, event in enumerate(failures):
        while (
            left <= right
            and event["timestamp"] - failures[left]["timestamp"] > window
        ):
            left += 1

        chunk = failures[left:right + 1]
        users = {item["username"] for item in chunk}

        candidate = (
            len(users),
            len(chunk),
            chunk[0]["timestamp"],
            event["timestamp"],
        )

        if candidate[:2] > best[:2]:
            best = candidate

    return best


def detect(
    events: list[dict],
    threshold: int = 5,
    window_seconds: int = 60,
    spray_users: int = 5,
    lookback_seconds: int = 600,
) -> dict:
    """Analyse parsed SSH authentication events and return a JSON-compatible report."""
    _validate_parameters(
        threshold, window_seconds, spray_users, lookback_seconds
    )

    window = timedelta(seconds=window_seconds)
    lookback = timedelta(seconds=lookback_seconds)

    failed_by_ip = defaultdict(list)
    failed_by_ip_user = defaultdict(list)
    accepted = []

    for event in events:
        if event["event_type"] == "failed":
            failed_by_ip[event["ip"]].append(event)
            failed_by_ip_user[(event["ip"], event["username"])].append(event)

        elif event["event_type"] == "accepted":
            accepted.append(event)

    alerts = []

    for ip, failures in failed_by_ip.items():
        failures.sort(key=lambda item: item["timestamp"])

        attempts, distinct, start, end = _best_window(failures, window)
        spray_distinct, spray_attempts, spray_start, spray_end = (
            _best_spray_window(failures, window)
        )

        usernames = sorted({item["username"] for item in failures})[:10]

        base = {
            "ip": ip,
            "total_failures": len(failures),
            "usernames": usernames,
            "first_seen": failures[0]["timestamp"].isoformat(),
            "last_seen": failures[-1]["timestamp"].isoformat(),
        }

        if spray_distinct >= spray_users:
            alerts.append({
                **base,
                "type": "username_spraying",
                "severity": "high",
                "attempts_in_window": spray_attempts,
                "distinct_users_in_window": spray_distinct,
                "window_start": spray_start.isoformat(),
                "window_end": spray_end.isoformat(),
                "window_seconds": window_seconds,
                "mitre": "T1110.003",
                "evidence": (
                    f"{spray_attempts} failed login attempts against "
                    f"{spray_distinct} distinct usernames within "
                    f"{window_seconds} seconds."
                ),
                "recommended_action": (
                    "Review the source IP, targeted accounts and authentication "
                    "history. Check for legitimate shared infrastructure before "
                    "blocking the source."
                ),
            })

        if attempts >= threshold:
            alerts.append({
                **base,
                "type": "brute_force",
                "severity": "high" if attempts >= 20 else "medium",
                "attempts_in_window": attempts,
                "distinct_users_in_window": distinct,
                "window_start": start.isoformat(),
                "window_end": end.isoformat(),
                "window_seconds": window_seconds,
                "mitre": "T1110.001",
                "evidence": (
                    f"{attempts} failed login attempts within "
                    f"{window_seconds} seconds."
                ),
                "recommended_action": (
                    "Investigate the source IP and targeted account. Review "
                    "authentication logs and consider appropriate access controls."
                ),
            })

    accepted.sort(key=lambda item: item["timestamp"])

    for success in accepted:
        ip = success["ip"]
        username = success["username"]

        # Correlate failures for this exact source IP and username only.
        matching_failures = failed_by_ip_user.get((ip, username), [])

        recent = [
            failure
            for failure in matching_failures
            if timedelta(0) <= success["timestamp"] - failure["timestamp"] <= lookback
        ]

        if len(recent) >= threshold:
            alerts.append({
                "type": "success_after_failures",
                "severity": "critical",
                "ip": ip,
                "username": username,
                "failures_before_success": len(recent),
                "success_time": success["timestamp"].isoformat(),
                "first_failure": recent[0]["timestamp"].isoformat(),
                "last_failure": recent[-1]["timestamp"].isoformat(),
                "lookback_seconds": lookback_seconds,
                "mitre": "T1110",
                "evidence": (
                    f"{len(recent)} failed login attempts for username "
                    f"'{username}' from {ip}, followed by a successful login."
                ),
                "recommended_action": (
                    "Prioritize investigation. Verify whether the successful "
                    "login was authorized, review the account activity and "
                    "source host, and follow your incident response process."
                ),
            })

    alerts.sort(
        key=lambda alert: (
            _SEVERITY_ORDER[alert["severity"]],
            alert["ip"],
            alert["type"],
        )
    )

    return {
        "status": "completed",
        "method": "rule_based_threshold",
        "parameters": {
            "threshold": threshold,
            "window_seconds": window_seconds,
            "spray_users": spray_users,
            "lookback_seconds": lookback_seconds,
        },
        "summary": {
            "events": len(events),
            "failed": sum(len(items) for items in failed_by_ip.values()),
            "accepted": len(accepted),
            "unique_failing_ips": len(failed_by_ip),
        },
        "alert_count": len(alerts),
        "alerts": alerts,
        "interpretation": INTERPRETATION,
    }
