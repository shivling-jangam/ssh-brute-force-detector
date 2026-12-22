"""Streamlit dashboard: python -m streamlit run dashboard/app.py"""

import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from app import db  # noqa: E402
from app.service import analyze_text  # noqa: E402

SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "auth.log"
MAX_BYTES = 5_000_000

st.set_page_config(page_title="SSH Brute Force Detector", layout="wide")
st.title("SSH Brute Force Detector")
st.caption("Rule-based detection on synthetic or your own auth logs. Alerts are for analyst review, not proof of compromise.")

with st.sidebar:
    st.header("Settings")
    year = st.number_input("Log year (syslog has none)", 2000, 2100, datetime.now().year)
    threshold = st.slider("Failures to alert", 2, 50, 5)
    window = st.slider("Window (seconds)", 5, 600, 60)
    spray = st.slider("Distinct users for spraying", 2, 20, 5)
    source = st.radio("Log source", ["Sample log", "Upload log"])

text, name = None, "sample auth.log"
if source == "Sample log":
    text = SAMPLE.read_text(encoding="utf-8")
else:
    upload = st.file_uploader("Upload an auth.log file", type=["log", "txt"])
    if upload is not None:
        if upload.size > MAX_BYTES:
            st.error("File is too large (limit 5 MB).")
        else:
            text, name = upload.getvalue().decode("utf-8", errors="replace"), upload.name

if text:
    _, report = analyze_text(text, int(year), threshold, window, spray)
    s = report["summary"]
    cols = st.columns(4)
    cols[0].metric("Events", s["events"])
    cols[1].metric("Failed logins", s["failed"])
    cols[2].metric("Failing IPs", s["unique_failing_ips"])
    cols[3].metric("Alerts", report["alert_count"])

    st.subheader("Alerts")
    if report["alerts"]:
        table = pd.DataFrame(report["alerts"])
        keep = [c for c in ["severity", "type", "ip", "mitre", "attempts_in_window", "total_failures",
                            "failures_before_success", "username", "first_seen"] if c in table]
        st.dataframe(table[keep], use_container_width=True, hide_index=True)
    else:
        st.success("No alerts with the current settings.")

    left, right = st.columns(2)
    with left:
        st.subheader("Failed logins per minute")
        if report["timeline"]:
            st.line_chart(pd.DataFrame(report["timeline"]).set_index("minute"))
    with right:
        st.subheader("Failures by IP")
        counts = {}
        for alert in report["alerts"]:
            if "total_failures" in alert:
                counts[alert["ip"]] = alert["total_failures"]
        if counts:
            st.bar_chart(pd.Series(counts, name="failures"))

    if st.button("Save this run to the database"):
        run_id = db.save_run(report, name)
        st.success(f"Saved as run {run_id}.")
else:
    st.info("Choose the sample log or upload a file to begin.")

st.subheader("Stored runs and top attackers")
history, top = st.columns(2)
history.dataframe(pd.DataFrame(db.list_runs(20)), use_container_width=True, hide_index=True)
top.dataframe(pd.DataFrame(db.top_attackers(10)), use_container_width=True, hide_index=True)
