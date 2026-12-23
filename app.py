from flask import Flask, render_template, request
from datetime import datetime

app = Flask(__name__)

LOG_FILE = "honeypot.log"

login_attempts = {}
ALERT_THRESHOLD = 3
def sanitize(value):
    return value.replace("\r", " ").replace("\n", " ").replace("|", " ")[:500]

def write_log(message):
    with open(LOG_FILE, "a") as log:
        log.write(message + "\n")

    if message.split(" | ", 2)[1:2] == ["ALERT"]:
        with open("alerts.log", "a") as alert_log:
            alert_log.write(message + "\n")


@app.route("/", methods=["GET", "POST"])
def login():
    ip_address = request.remote_addr
    user_agent = sanitize(request.headers.get("User-Agent", "Unknown"))
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if request.method == "POST":
        username = sanitize(request.form.get("username", "unknown"))

        write_log(
            f"{timestamp} | LOGIN ATTEMPT | "
            f"IP={ip_address} | USER={username} | "
            f"USER_AGENT={user_agent}"
        )

        login_attempts[ip_address] = login_attempts.get(ip_address, 0) + 1

        if login_attempts[ip_address] == ALERT_THRESHOLD:
            write_log(
                f"{timestamp} | ALERT | "
                f"IP={ip_address} | "
                f"REASON=Multiple login attempts | "
                f"COUNT={login_attempts[ip_address]}"
            )

        return render_template(
            "login.html",
            message="Invalid username or password."
        )

    write_log(
        f"{timestamp} | PAGE VISIT | "
        f"IP={ip_address} | USER_AGENT={user_agent}"
    )

    return render_template("login.html")


@app.route("/admin")
@app.route("/wp-login.php")
@app.route("/phpmyadmin")
def suspicious_path():
    ip_address = request.remote_addr
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    write_log(
        f"{timestamp} | SUSPICIOUS PATH | "
        f"IP={ip_address} | PATH={request.path}"
    )

    return "404 Not Found", 404


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)
