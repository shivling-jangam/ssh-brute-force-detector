from app import db
from app.service import analyze_text

LOG = "".join(f"Dec 20 09:00:{i:02d} h sshd[1]: Failed password for root from 203.0.113.5 port {i} ssh2\n"
               for i in range(6))


def report():
    return analyze_text(LOG, 2026)[1]


def test_save_and_get_roundtrip():
    run_id = db.save_run(report(), "a.log")
    run = db.get_run(run_id)
    assert run["filename"] == "a.log" and run["report"]["alert_count"] == 1


def test_missing_run_and_empty_state():
    assert db.get_run(999) is None
    assert db.list_runs() == [] and db.top_attackers() == []


def test_list_order_and_limit():
    for _ in range(3):
        db.save_run(report(), "a.log")
    runs = db.list_runs(2)
    assert [r["id"] for r in runs] == [3, 2]


def test_top_attackers_aggregates_runs():
    db.save_run(report(), "a.log")
    db.save_run(report(), "b.log")
    assert db.top_attackers() == [
        {"ip": "203.0.113.5", "alert_count": 2, "runs": 2, "worst_severity": "medium"}]


def test_sql_injection_in_filename_is_stored_as_text():
    run_id = db.save_run(report(), "x'); DROP TABLE runs;--")
    assert db.get_run(run_id)["filename"].startswith("x')")
    assert len(db.list_runs()) == 1
