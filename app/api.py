"""FastAPI service: upload an SSH auth log, get alerts, review stored runs."""

import re
import sqlite3
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Query, UploadFile

from app import db
from app.service import analyze_text

MAX_UPLOAD_BYTES = 5_000_000
app = FastAPI(title="SSH Brute Force Detector", version="1.0.0")


def _safe_name(name: str | None) -> str:
    cleaned = re.sub(r"[^\w.\- ]", "_", Path(name or "").name)[:100]
    return cleaned or "upload.log"


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/analyze")
async def analyze(
    file: UploadFile = File(...),
    year: int | None = Query(None, ge=2000, le=2100),
    threshold: int = Query(5, ge=2, le=1000),
    window_seconds: int = Query(60, ge=1, le=86400),
    spray_users: int = Query(5, ge=2, le=1000),
    save: bool = True,
):
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File is too large (limit 5 MB).")
    if not data.strip():
        raise HTTPException(status_code=400, detail="File is empty.")

    _, report = analyze_text(data.decode("utf-8", errors="replace"), year, threshold,
                             window_seconds, spray_users)
    if save:
        try:
            report["run_id"] = db.save_run(report, _safe_name(file.filename))
        except (sqlite3.Error, OSError):
            raise HTTPException(status_code=503, detail="Storage is unavailable.")
    return report


def _storage_call(function, *args):
    try:
        return function(*args)
    except (sqlite3.Error, OSError):
        raise HTTPException(status_code=503, detail="Storage is unavailable.")


@app.get("/runs")
def runs(limit: int = Query(50, ge=1, le=200)):
    return {"runs": _storage_call(db.list_runs, limit)}


@app.get("/runs/{run_id}")
def run_detail(run_id: int):
    run = _storage_call(db.get_run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    return run


@app.get("/top-attackers")
def top_attackers(limit: int = Query(10, ge=1, le=100)):
    return {"top_attackers": _storage_call(db.top_attackers, limit)}
