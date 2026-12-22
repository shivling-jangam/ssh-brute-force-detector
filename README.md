# SSH Brute Force Detector

A defensive SOC portfolio project. It parses OpenSSH `auth.log` files, flags brute-force
patterns mapped to MITRE ATT&CK T1110, stores runs in SQLite, and shows them in a
Streamlit dashboard. It is rule-based and deterministic, and uses synthetic sample data only.

## Architecture
```text
auth.log -> parser -> detector -> service -> FastAPI (/analyze) -> SQLite
                                      \-> Streamlit dashboard -> SQLite
```

## Setup (macOS)
```bash
brew install python@3.12
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
```

## Run
```bash
python -m app.cli sample_data/auth.log --year 2026        # command line
uvicorn app.api:app --reload                               # API, docs at /docs
python -m streamlit run dashboard/app.py                   # dashboard
```

## API
| Method | Path | Purpose |
|---|---|---|
| GET | /health | Liveness check |
| POST | /analyze | Upload a log (multipart `file`); params: `year`, `threshold`, `window_seconds`, `spray_users`, `save` |
| GET | /runs, /runs/{id} | Stored runs and full reports |
| GET | /top-attackers | IPs ranked by alert count |

```bash
curl -s -X POST "http://127.0.0.1:8000/analyze?year=2026" -F "file=@sample_data/auth.log" | python -m json.tool
curl -s http://127.0.0.1:8000/top-attackers
```

## Detection rules
| Alert | Rule | MITRE |
|---|---|---|
| brute_force | >= threshold failures from one IP in the window (default 5 in 60 s); high severity at 20+ | T1110.001 |
| username_spraying | >= 5 distinct usernames from one IP in the window | T1110.003 |
| success_after_failures | A login succeeds after >= threshold failures from the same IP in the last 10 minutes (critical) | T1110 |

Regenerate the sample log with `python scripts/generate_sample_log.py`. It uses
documentation-only IP ranges (RFC 5737) and contains no real data.

## Security notes
Uploads are limited to 5 MB and parameters are range-checked. Filenames are sanitised, SQL is
parameterised, and storage errors return a generic 503. The database is at `data/detector.db`
(override with `SSHD_DB_PATH`) and is git-ignored.

## Limitations
- Slow, distributed or low-and-slow attacks and shared NAT addresses are not handled well.
- Alerts are for analyst review, not proof of compromise.
- Only OpenSSH `sshd` password and publickey messages are parsed. Syslog lines have no year, so you set it.
- No authentication, so run it locally. Uploads are buffered by the server before the size check.
- Verified on Linux with Python 3.12; not yet tested on macOS.

## Future improvements
Live log tailing, IP allow-lists, GeoIP enrichment, email or Slack alerts, Windows RDP logs.

## Deploy the dashboard (optional)
Push to GitHub, then create an app on Streamlit Community Cloud with main file `dashboard/app.py`.
Stored runs live on temporary disk there and reset on restart.
