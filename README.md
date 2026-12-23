# SSH Brute Force Detector

[![SSH Detector CI](https://github.com/shivling-jangam/ssh-brute-force-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/shivling-jangam/ssh-brute-force-detector/actions/workflows/ci.yml)





A defensive cybersecurity and SOC portfolio project for detecting suspicious SSH authentication activity from OpenSSH authentication logs.

The tool identifies:
- SSH brute-force attempts from a source IP.
- Password spraying across multiple usernames.
- Successful authentication following repeated failures.
- Suspicious activity with supporting evidence and recommended investigation actions.

It provides a command-line interface, REST API, SQLite-backed analysis history, and an interactive Streamlit dashboard.

Detection is rule-based and deterministic. Sample logs are synthetic and intended for safe testing.

## Project Overview

| Component | Purpose |
|---|---|
| Log parser | Extracts SSH authentication events |
| Detection engine | Identifies brute-force and password-spraying patterns |
| CLI | Runs log analysis from the terminal |
| FastAPI | Exposes analysis and history endpoints |
| Streamlit | Provides an interactive SOC dashboard |
| SQLite | Stores analysis history |
| Pytest | Tests application behavior |

## Architecture

```text
OpenSSH auth.log
       |
       v
     Parser
       |
       v
   Detection Engine
       |
       v
     Service
      /   \
     v     v
   CLI   FastAPI
            |
            v
          SQLite
            ^
            |
       Streamlit
       Dashboard

```

## Detection Capabilities

### 1. SSH Brute-Force Detection
- Groups failed authentication attempts by source IP.
- Evaluates attempts within a configurable sliding time window.
- Generates alerts when the configured threshold is reached.
- Uses MITRE ATT&CK technique T1110.001 (Password Guessing).

### 2. SSH Password-Spraying Detection
- Identifies attempts involving multiple usernames from a source IP.
- Evaluates distinct usernames within a sliding time window.
- Uses MITRE ATT&CK technique T1110.003 (Password Spraying).

### 3. Successful Login After Repeated Failures
- Correlates failed and successful authentication events.
- Requires the same source IP and username.
- Checks failures within the configured lookback period.
- Generates a critical alert when the correlation condition is met.
- Maps to MITRE ATT&CK technique T1110 (Brute Force).

### Default Detection Parameters

| Parameter | Default |
|---|---:|
| Failed-attempt threshold | 5 |
| Detection window | 60 seconds |
| Password-spraying username threshold | 5 |
| Success-correlation lookback | 600 seconds |

The detector supports configurable thresholds and time windows. These rules are heuristic detections, not proof that an account or system has been compromised.

## SOC Investigation Workflow

1. Review the alert severity and detection type.
2. Identify the source IP and targeted username.
3. Examine timestamps and supporting event evidence.
4. Check whether a successful login followed repeated failures.
5. Review related authentication activity and investigate the source.
6. Follow organizational incident-response procedures before taking containment action.

Alerts include evidence, MITRE ATT&CK mapping, and recommended investigation actions.


## 🚀 Live Dashboard

[Open Live Dashboard](https://ssh-brute-force-detector-ccpeuhw3yeeac2vxntp9ga.streamlit.app)


## Dashboard Preview

![SSH Brute Force Detector Dashboard](screenshots/dashboard-overview.png) 


## Author

**Shivling Jangam**  
B.Tech AI & ML Student | Aspiring SOC Analyst

- GitHub: [shivling-jangam](https://github.com/shivling-jangam)
- LinkedIn: [Shivling Jangam](https://www.linkedin.com/in/shivling-jangam-55a37a415/)
