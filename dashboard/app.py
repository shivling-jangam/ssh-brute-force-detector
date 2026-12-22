"""Streamlit dashboard for SSH authentication threat detection."""

import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd
import streamlit as st

from app import db
from app.service import analyze_text


SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "auth.log"
MAX_BYTES = 5_000_000

st.set_page_config(
    page_title="SSH Detection | SOC Analyst Console",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ SSH Detection Console")
st.caption(
    "SOC analyst workspace | Rule-based SSH authentication monitoring | "
    "Alerts require analyst validation."
)

with st.sidebar:
    st.header("Detection configuration")

    year = st.number_input(
        "Log year (syslog has no year)",
        min_value=2000,
        max_value=2100,
        value=datetime.now().year,
    )

    threshold = st.slider("Failed attempts threshold", 2, 50, 5)
    window = st.slider("Detection window (seconds)", 5, 600, 60)
    spray = st.slider("Distinct usernames for spraying", 2, 20, 5)

    st.divider()
    st.subheader("Log source")

    source = st.radio("Choose input", ["Sample log", "Upload log"])

text = None
name = "sample auth.log"

if source == "Sample log":
    try:
        text = SAMPLE.read_text(encoding="utf-8")
    except OSError as exc:
        st.error(f"Unable to read sample log: {exc}")

else:
    upload = st.file_uploader(
        "Upload SSH authentication log",
        type=["log", "txt"],
        help="Maximum upload size: 5 MB.",
    )

    if upload is not None:
        if upload.size > MAX_BYTES:
            st.error("File is too large. The maximum allowed size is 5 MB.")
        else:
            try:
                text = upload.getvalue().decode("utf-8", errors="replace")
                name = Path(upload.name).name
            except Exception as exc:
                st.error(f"Unable to process uploaded file: {exc}")

if text is not None:
    if not text.strip():
        st.warning("The selected log file is empty.")
    else:
        try:
            _, report = analyze_text(
                text,
                int(year),
                int(threshold),
                int(window),
                int(spray),
            )
        except (ValueError, OSError, KeyError) as exc:
            st.error(f"Analysis failed: {exc}")
        else:
            summary = report["summary"]
            alerts = report["alerts"]

            st.divider()
            st.subheader("Security overview")

            critical = sum(a["severity"] == "critical" for a in alerts)
            high = sum(a["severity"] == "high" for a in alerts)
            medium = sum(a["severity"] == "medium" for a in alerts)

            metrics = st.columns(4)
            metrics[0].metric("Events analysed", summary["events"])
            metrics[1].metric("Failed logins", summary["failed"])
            metrics[2].metric("Successful logins", summary["accepted"])
            metrics[3].metric("Unique failing IPs", summary["unique_failing_ips"])

            st.divider()
            st.subheader("Alert severity")

            severity_cols = st.columns(4)
            severity_cols[0].metric("Critical", critical)
            severity_cols[1].metric("High", high)
            severity_cols[2].metric("Medium", medium)
            severity_cols[3].metric("Total alerts", report["alert_count"])

            st.divider()
            st.subheader("Detection results")

            if alerts:
                table = pd.DataFrame(alerts)

                display_columns = [
                    column
                    for column in [
                        "severity",
                        "type",
                        "ip",
                        "username",
                        "attempts_in_window",
                        "distinct_users_in_window",
                        "failures_before_success",
                        "mitre",
                    ]
                    if column in table.columns
                ]

                st.dataframe(
                    table[display_columns],
                    width="stretch",
                    hide_index=True,
                )

                st.subheader("Alert investigation")

                for index, alert in enumerate(alerts, start=1):
                    severity = alert["severity"].upper()

                    with st.expander(
                        f"{index}. [{severity}] {alert['type']} — {alert['ip']}",
                        expanded=(severity == "CRITICAL"),
                    ):
                        details_left, details_right = st.columns(2)

                        with details_left:
                            st.markdown("**Alert information**")
                            st.write(f"Severity: {severity}")
                            st.write(f"Detection type: {alert['type']}")
                            st.write(f"Source IP: {alert['ip']}")
                            st.write(f"MITRE ATT&CK: {alert['mitre']}")

                            if alert.get("username"):
                                st.write(f"Username: {alert['username']}")

                            if alert.get("usernames"):
                                st.write(
                                    "Affected usernames: "
                                    + ", ".join(alert["usernames"])
                                )

                        with details_right:
                            st.markdown("**Detection evidence**")

                            for field in [
                                "total_failures",
                                "attempts_in_window",
                                "distinct_users_in_window",
                                "failures_before_success",
                                "window_seconds",
                                "lookback_seconds",
                                "first_seen",
                                "last_seen",
                                "success_time",
                            ]:
                                if field in alert:
                                    st.write(
                                        f"{field.replace('_', ' ').title()}: "
                                        f"{alert[field]}"
                                    )

                        if alert.get("evidence"):
                            st.markdown("**Why this alert was generated**")
                            st.info(alert["evidence"])

                        if alert.get("recommended_action"):
                            st.markdown("**Suggested analyst action**")
                            st.warning(alert["recommended_action"])

            else:
                st.success("No alerts detected with the current settings.")

            st.divider()
            st.subheader("Authentication activity")

            left, right = st.columns(2)

            with left:
                st.markdown("**Failed logins per minute**")

                if report.get("timeline"):
                    timeline_df = pd.DataFrame(report["timeline"])
                    st.line_chart(timeline_df.set_index("minute"))
                else:
                    st.info("No failed authentication events to chart.")

            with right:
                st.markdown("**Alert distribution by source IP**")

                counts = {}

                for alert in alerts:
                    if "total_failures" in alert:
                        ip = alert["ip"]
                        counts[ip] = max(
                            counts.get(ip, 0),
                            alert["total_failures"],
                        )

                if counts:
                    st.bar_chart(
                        pd.Series(counts, name="Failed attempts")
                    )
                else:
                    st.info("No source-IP alert data available.")

            st.divider()
            st.subheader("Analysis record")

            st.write(f"Input file: `{name}`")
            st.write(f"Detection method: `{report['method']}`")

            if st.button("Save this analysis to SQLite", type="primary"):
                try:
                    run_id = db.save_run(report, name)
                    st.success(f"Saved as run {run_id}")
                except (OSError, ValueError, KeyError) as exc:
                    st.error(f"Unable to save analysis: {exc}")

            st.caption(report["interpretation"])

else:
    st.info("Choose the sample log or upload an authentication log to begin.")

st.divider()
st.subheader("Historical investigation records")

history, top = st.columns(2)

with history:
    st.markdown("**Recent analysis runs**")
    runs = db.list_runs(20)

    if runs:
        st.dataframe(
            pd.DataFrame(runs),
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No saved analysis runs yet.")

with top:
    st.markdown("**Top alerting source IPs**")
    attackers = db.top_attackers(10)

    if attackers:
        st.dataframe(
            pd.DataFrame(attackers),
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No historical attacker records yet.")

st.divider()
st.caption(
    "Educational SOC detection lab. IP addresses in sample data are reserved "
    "documentation addresses. Do not expose the development dashboard publicly."
)
