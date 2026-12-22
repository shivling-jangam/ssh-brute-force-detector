from app.parser import parse_line, parse_log

IP = "203.0.113.5"


def line(msg, ts="Dec 20 09:00:01"):
    return f"{ts} host sshd[123]: {msg}"


def test_failed_password():
    e = parse_line(line(f"Failed password for root from {IP} port 22 ssh2"), 2026)
    assert (e["event_type"], e["username"], e["ip"], e["method"]) == ("failed", "root", IP, "password")
    assert e["timestamp"].year == 2026 and e["timestamp"].day == 20


def test_failed_invalid_user_keeps_real_name():
    assert parse_line(line(f"Failed password for invalid user admin from {IP} port 22 ssh2"), 2026)["username"] == "admin"


def test_accepted_and_invalid_user_events():
    assert parse_line(line(f"Accepted publickey for alice from {IP} port 22 ssh2"), 2026)["event_type"] == "accepted"
    assert parse_line(line(f"Invalid user test from {IP} port 22"), 2026)["event_type"] == "invalid_user"


def test_ipv6_and_iso_timestamp():
    e = parse_line("2026-12-20T09:00:01.5+00:00 h sshd[1]: Failed password for a from 2001:db8::1 port 22 ssh2")
    assert e["ip"] == "2001:db8::1" and e["timestamp"].hour == 9


def test_single_digit_day():
    assert parse_line(line(f"Failed password for a from {IP} port 22", "Dec  5 09:00:01"), 2026)["timestamp"].day == 5


def test_irrelevant_and_malformed_lines():
    bad = [None, 5, "", "garbage", line("Connection closed by 1.2.3.4"),
           line("Failed password for a from 999.1.1.1 port 22"),
           "Feb 30 99:99:99 h sshd[1]: Failed password for a from 1.2.3.4 port 22", "x" * 5000]
    assert all(parse_line(x, 2026) is None for x in bad)


def test_long_username_truncated_and_log_sorted():
    long = "u" * 200
    events = parse_log([line(f"Failed password for {long} from {IP} port 1", "Dec 20 09:00:09"),
                        line(f"Failed password for b from {IP} port 1", "Dec 20 09:00:01")], 2026)
    assert [e["username"][:1] for e in events] == ["b", "u"] and len(events[1]["username"]) == 64
