# Eli's CyberHive

**Observe. Detect. Defend.**

## About

CyberHive is a honeypot and security monitoring platform that I'm building to learn more about cybersecurity, threat detection, and how security teams investigate suspicious activity.

The project uses a fake login portal to simulate suspicious activity and displays the collected data on a live dashboard.

## Features

- Live security dashboard
- Login attempt monitoring
- Suspicious path detection
- Automated security alerts
- Live threat radar
- IP address investigations
- Threat scoring (0–100)
- Security event history
- Username activity tracking
- Security reports

## Tools Used

- Python
- Flask
- JavaScript
- HTML and CSS
- Ubuntu Server
- SSH
- Git

## Why I Built This

I wanted to challenge myself and build something that would allow me to apply what I've been learning as an Information Systems and Cybersecurity student.

I also wanted to better understand how suspicious activity is detected, monitored, and investigated instead of just learning about it in class.

## Future Plans

- Improve threat detection
- Add database storage
- Add more investigation features
- Improve dashboard security
- Add downloadable reports
- Add Docker support

## Project Status

**Version: 0.1.0**

This project is still in development. I'll continue adding features, fixing issues, and improving it as I learn more.

## Disclaimer

This project is intended for educational purposes and authorized lab environments. It does not store submitted passwords and is not intended for production use.

## How to Run CyberHive

CyberHive was developed and tested using Ubuntu Server and Python 3.12.

Clone the repository:

```bash
git clone https://github.com/eliporter0223-bit/CyberHive.git
cd CyberHive
```

Set up the Python environment:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Start the honeypot:

```bash
python app.py
```

Open another terminal in the same project folder and run:

```bash
source venv/bin/activate
python dashboard.py
```

Open these addresses in your browser on the same machine:

- Honeypot: http://127.0.0.1:8080
- Dashboard: http://127.0.0.1:8081

Use fictional usernames and passwords to test the honeypot and watch the dashboard update.

Both services run locally by default. Do not expose them to the public internet.

To view a security report, run:

```bash
python summary.py
```
