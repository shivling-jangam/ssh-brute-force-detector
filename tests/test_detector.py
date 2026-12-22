from datetime import datetime, timedelta
from pathlib import Path

from app.detector import detect
from app.parser import parse_log

T0 = datetime(2026, 12, 20, 9, 0, 0)


def ev(sec, ip="203.0.113.5", user="root", kind="failed"):
    return {"timestamp": T0 + timedelta(seconds=sec), "host": "h", "event_type": kind,
            "username": user, "ip": ip, "method": "password"}


def types(report):
    return {a["type"] for a in report["alerts"]}


def test_empty_input():
    report = detect([])
    assert report["alerts"] == [] and report["summary"]["events"] == 0


def test_below_threshold_not_flagged():
    assert detect([ev(i) for i in range(4)])["alert_count"] == 0


def test_burst_flagged():
    alert = detect([ev(i) for i in range(5)])["alerts"][0]
    assert alert["type"] == "brute_force" and alert["mitre"] == "T1110.001" and alert["severity"] == "medium"


def test_slow_attempts_outside_window_not_flagged():
    assert detect([ev(i * 30) for i in range(10)])["alert_count"] == 0


def test_window_boundary_inclusive():
    assert "brute_force" in types(detect([ev(i * 15) for i in range(5)]))


def test_high_severity_for_large_burst():
    assert detect([ev(i) for i in range(25)])["alerts"][0]["severity"] == "high"


def test_two_ips_alert_separately():
    events = [ev(i, "203.0.113.5") for i in range(5)] + [ev(i, "203.0.113.6") for i in range(5)]
    assert {a["ip"] for a in detect(events)["alerts"]} == {"203.0.113.5", "203.0.113.6"}


def test_username_spraying():
    report = detect([ev(i * 5, user=f"user{i}") for i in range(6)])
    assert "username_spraying" in types(report)


def test_success_after_failures_is_critical_and_first():
    events = [ev(i) for i in range(6)] + [ev(30, kind="accepted", user="deploy")]
    report = detect(events)
    assert report["alerts"][0]["type"] == "success_after_failures"
    assert report["alerts"][0]["severity"] == "critical"


def test_success_for_other_ip_or_without_failures_ignored():
    events = [ev(i) for i in range(6)] + [ev(30, ip="192.0.2.1", kind="accepted")]
    assert "success_after_failures" not in types(detect(events))
    assert detect([ev(0, kind="accepted")])["alert_count"] == 0


def test_sample_log_expected_alerts():
    path = Path(__file__).resolve().parents[1] / "sample_data" / "auth.log"
    report = detect(parse_log(path.read_text().splitlines(), 2026))
    found = {(a["ip"], a["type"]) for a in report["alerts"]}
    assert found == {
        ("203.0.113.50", "brute_force"), ("198.51.100.23", "username_spraying"),
        ("198.51.100.23", "brute_force"),  # 8 failures in 35 s also meets the volume rule
        ("192.0.2.77", "brute_force"), ("192.0.2.77", "success_after_failures"),
    }
    assert not any(ip in ("192.0.2.10", "192.0.2.20") for ip, _ in found)
