from pathlib import Path
from unittest.mock import patch
import sqlite3

from fastapi.testclient import TestClient

from app.api import MAX_UPLOAD_BYTES, app

client = TestClient(app)
SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "auth.log"


def upload(content=None, name="auth.log", **params):
    data = SAMPLE.read_bytes() if content is None else content
    return client.post("/analyze", files={"file": (name, data)}, params={"year": 2026, **params})


def test_health():
    assert client.get("/health").json() == {"status": "healthy"}


def test_analyze_sample_and_store():
    body = upload().json()
    assert body["status"] == "completed" and body["alert_count"] == 5 and body["run_id"] == 1
    assert body["timeline"] and "interpretation" in body


def test_parameters_change_results():
    assert upload(threshold=40).json()["alert_count"] < 5


def test_save_false_skips_storage():
    body = upload(save="false").json()
    assert "run_id" not in body and client.get("/runs").json() == {"runs": []}


def test_runs_detail_and_top_attackers():
    upload()
    assert client.get("/runs").json()["runs"][0]["alert_count"] == 5
    assert client.get("/runs/1").json()["report"]["alert_count"] == 5
    assert client.get("/top-attackers").json()["top_attackers"][0]["worst_severity"] == "critical"


def test_unknown_run_is_404():
    assert client.get("/runs/42").status_code == 404


def test_bad_input_rejected():
    assert upload(b"   ").status_code == 400
    assert upload(threshold=0).status_code == 422
    assert upload(year=1800).status_code == 422
    assert client.post("/analyze").status_code == 422
    assert upload(b"x" * (MAX_UPLOAD_BYTES + 1)).status_code == 413


def test_binary_and_unrelated_files_are_safe():
    assert upload(bytes(range(256)) * 50).json()["alert_count"] == 0


def test_filename_is_sanitised():
    upload(name="../../etc/<script>.log")
    assert client.get("/runs").json()["runs"][0]["filename"] == "_script_.log"


def test_storage_errors_do_not_leak_details():
    with patch("app.db.save_run", side_effect=sqlite3.OperationalError("/secret/path")):
        response = upload()
    assert response.status_code == 503 and "secret" not in response.text
