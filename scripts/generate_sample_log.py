"""Create a synthetic auth.log. Uses documentation-only IP ranges; no real data."""

import random
from datetime import datetime, timedelta
from pathlib import Path

rng = random.Random(7)
lines = []


def add(time, text):
    lines.append((time, f"{time:%b %e %H:%M:%S} lab-server sshd[{rng.randint(1000, 9999)}]: {text}"))


base = datetime(2026, 12, 20, 9, 0, 0)
for i in range(6):  # normal logins
    add(base + timedelta(minutes=i * 17), f"Accepted publickey for alice from 192.0.2.10 port {40000 + i} ssh2")
t = base + timedelta(hours=1)  # harmless typo
for i in range(2):
    add(t + timedelta(seconds=i * 6), f"Failed password for bob from 192.0.2.20 port 5100{i} ssh2")
add(t + timedelta(seconds=20), "Accepted password for bob from 192.0.2.20 port 51002 ssh2")
t = base + timedelta(hours=2)  # brute force
for i in range(30):
    user = rng.choice(["root", "admin"])
    prefix = "invalid user " if user == "admin" else ""
    add(t + timedelta(seconds=i + i // 3), f"Failed password for {prefix}{user} from 203.0.113.50 port {50000 + i} ssh2")
t = base + timedelta(hours=3)  # username spraying
for i, user in enumerate(["test", "oracle", "ubuntu", "pi", "git", "ftp", "postgres", "guest"]):
    add(t + timedelta(seconds=i * 5), f"Failed password for invalid user {user} from 198.51.100.23 port {42000 + i} ssh2")
t = base + timedelta(hours=4)  # success after failures
for i in range(10):
    add(t + timedelta(seconds=i * 3), f"Failed password for deploy from 192.0.2.77 port {43000 + i} ssh2")
add(t + timedelta(seconds=40), "Accepted password for deploy from 192.0.2.77 port 43010 ssh2")

Path(__file__).resolve().parents[1].joinpath("sample_data/auth.log").write_text(
    "\n".join(text for _, text in sorted(lines)) + "\n")
