import csv

from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

CSV_FILE = Path(__file__).parent / "logons.csv"
FAILED_LIMIT = 5
WINDOW = timedelta(minutes=10)
ADMIN_GROUPS = {"administrators","domain admins"}

failures = defaultdict(list)
findings = []

with open(CSV_FILE, newline="", encoding="utf-8-sig") as f: 
    for row in csv.DictReader(f): 
        time = datetime.fromisoformat(row["Time"])
        event, user = row["Id"], row["User"]
        if event == "4625":
            failures[user].append(time)
        elif event == "4720":
            findings.append(("MEDIUM", f"{time} new account created: {user}"))
        elif event == "4732" and row["Group"].lower() in ADMIN_GROUPS:
            findings.append(("HIGH", f"{time} {user} added to {row['Group']}"))
        elif event == "4624" and row["IP"] not in ("", "-", "127.0.0.1", "::1"):
            findings.append(("LOW", f"{time} {user} signed in from {row['IP']}"))
for user, times in failures.items():
    times.sort()
    for i in range(len(times) - FAILED_LIMIT + 1):
        if times[i + FAILED_LIMIT - 1] - times[i] <= WINDOW:
            findings.append(("HIGH", f"{times[i]} possible brute force attack on {user}: "
                            f"{FAILED_LIMIT}+ failed logins in {WINDOW}"))
            break
order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
findings.sort(key=lambda x: order[x[0]])
print(f"Identity log report: {len(findings)} findings")
for severity, message in findings: 
    print(f"[{severity}] {message}")
if not findings:
    print("No suspicious identity events found")
