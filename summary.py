from collections import Counter
from pathlib import Path

log_file = "honeypot.log"
Path(log_file).touch(exist_ok=True)

page_visits = 0
login_attempts = 0
suspicious_paths = 0
alerts = 0

usernames = []
paths = []
alert_messages = []

with open(log_file, "r") as file:
    for line in file:
        parts = line.strip().split(" | ")

        if len(parts) < 3:
            continue

        event = parts[1]

        if event == "PAGE VISIT":
            page_visits += 1

        elif event == "LOGIN ATTEMPT":
            login_attempts += 1

            for part in parts[3:]:
                if part.startswith("USER="):
                    usernames.append(part[5:])
                    break

        elif event == "SUSPICIOUS PATH":
            suspicious_paths += 1

            for part in parts[3:]:
                if part.startswith("PATH="):
                    paths.append(part[5:])
                    break

        elif event == "ALERT":
            alerts += 1

            ip = parts[2].removeprefix("IP=")
            reason = "Unknown reason"

            for part in parts[3:]:
                if part.startswith("REASON="):
                    reason = part[7:]
                    break

            alert_messages.append(f"{reason} from {ip}")

print()
print("HONEYPOT ACTIVITY SUMMARY")
print("-------------------------")
print(f"Page Visits: {page_visits}")
print(f"Login Attempts: {login_attempts}")
print(f"Suspicious Paths: {suspicious_paths}")
print(f"Alerts Triggered: {alerts}")

print()
print("Top Usernames Attempted:")

for username, count in Counter(usernames).most_common():
    print(f"{username} - {count}")

print()
print("Suspicious Paths Detected:")

for path in sorted(set(paths)):
    print(path)

print()
print("Alerts:")

for alert in alert_messages:
    print(alert)

print()
