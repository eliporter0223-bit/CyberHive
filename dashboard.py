from flask import Flask, render_template, jsonify
from threat_scoring import calculate_threat_score
from collections import Counter
from pathlib import Path
app = Flask(__name__)
Path("honeypot.log").touch(exist_ok=True)
Path("alerts.log").touch(exist_ok=True)

def get_security_data():
    stats = {
        "page_visits": 0,
        "login_attempts": 0,
        "suspicious_paths": 0,
        "alerts": 0
    }

    events = []
    usernames = Counter()
    source_ips = Counter()

    with open("honeypot.log", "r") as log:
        for line in log:
            parts = line.strip().split(" | ")

            if len(parts) < 3:
                continue

            timestamp = parts[0]
            event = parts[1]
            ip = parts[2].replace("IP=", "")
            severity = "Low"

            if event == "PAGE VISIT":
                stats["page_visits"] += 1

            elif event == "LOGIN ATTEMPT":
                stats["login_attempts"] += 1
                severity = "Medium"

                for part in parts:
                    if part.startswith("USER="):
                        usernames[part[5:]] += 1
                        break

            elif event == "SUSPICIOUS PATH":
                stats["suspicious_paths"] += 1
                severity = "Medium"

            elif event == "ALERT":
                stats["alerts"] += 1
                severity = "High"

            else:
                continue

            source_ips[ip] += 1

            events.append({
                "timestamp": timestamp,
                "event": event,
                "ip": ip,
                "severity": severity
            })

    return {
        "stats": stats,
        "recent_events": events[-15:][::-1],
        "top_usernames": usernames.most_common(5),
        "top_ips": source_ips.most_common(5)
    }


@app.route("/")
def dashboard():
    data = get_security_data()

    return render_template(
        "dashboard.html",
        **data["stats"],
        recent_events=data["recent_events"]
    )


@app.route("/api/stats")
def api_stats():
    return jsonify(get_security_data())

@app.route("/api/investigate/<ip>")
def investigate(ip):
    events = []
    usernames = Counter()
    counts = Counter()

    with open("honeypot.log", "r") as log:
        for line in log:
            parts = line.strip().split(" | ")

            if len(parts) < 3:
                continue

            if parts[2] != "IP=" + ip:
                continue

            timestamp = parts[0]
            event = parts[1]

            counts[event] += 1

            events.append({
                "timestamp": timestamp,
                "event": event
            })

            if event == "LOGIN ATTEMPT":
                for part in parts[3:]:
                    if part.startswith("USER="):
                        usernames[part[5:]] += 1
                        break
    if not events:
        return jsonify({"error": "No activity found"}), 404

    score, risk = calculate_threat_score(
        counts["LOGIN ATTEMPT"],
        counts["SUSPICIOUS PATH"],
        counts["ALERT"]
    )

    return jsonify({
        "ip": ip,
        "risk": risk,
        "threat_score": score,
        "total_events": len(events),
        "login_attempts": counts["LOGIN ATTEMPT"],
        "suspicious_paths": counts["SUSPICIOUS PATH"],
        "alerts": counts["ALERT"],
        "first_seen": events[0]["timestamp"],
        "last_seen": events[-1]["timestamp"],
        "usernames": usernames.most_common(),
        "history": events[::-1]
    })
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8081)
