# 🛡️ CyberSentinel — Unified Security Suite

Combines your **IDS (Intrusion Detection System)** and **Phishing URL Detector** into a single Flask web dashboard.

## Features

### 🔍 Intrusion Detection System
- Live packet capture (or built-in traffic simulator for demo/dev)
- Rule-based detection: Brute Force, Port Scan, DDoS, Suspicious Ports, Blacklisted IPs
- ML anomaly detection (Random Forest)
- Real-time alerts via Server-Sent Events (SSE)
- Charts: Threat types, Top source IPs, Alert timeline
- Block IPs directly from the dashboard
- SQLite alert logging

### 🎣 Phishing URL Detector
- 10-point URL analysis (no network request made to target)
- Checks: HTTPS, IP host, TLD, subdomains, keywords, length, obfuscation, entropy, hyphens, punycode
- Risk score (0–100) with verdict: Likely Safe / Suspicious / Likely Phishing
- Scan history with color-coded results

## Setup

```bash
pip install -r requirements.txt
python app.py
```

Then open: **http://localhost:5000**

## Project Structure

```
cybersentinel/
├── app.py               # Main Flask app (combined)
├── ids_detector.py      # IDS detection engine (rules + ML)
├── capture.py           # Packet capture / traffic simulator
├── database.py          # SQLite alert storage
├── phishing_detector.py # Phishing URL analyzer
├── model.pkl            # Pre-trained Random Forest model
├── requirements.txt
└── templates/
    └── dashboard.html   # Unified web dashboard
```

## Usage

- **IDS tab**: Alerts appear automatically from the live simulator. Use filters to view by severity. Click **Block** on any alert to block that IP.
- **Phishing tab**: Paste any URL and press **Scan URL** (or Enter). Results show failed/passed checks with details and risk score.
