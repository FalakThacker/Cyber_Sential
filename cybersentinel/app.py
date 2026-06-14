"""
app.py — CyberSentinel: Unified Security Suite
Combines IDS (Intrusion Detection System) + Phishing URL Detector
"""

import json
import logging
import queue
import threading
import time

from flask import Flask, Response, jsonify, render_template, request, stream_with_context
from flask_cors import CORS

import database as db
import ids_detector
import phishing_detector
import capture

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("CyberSentinel")

app = Flask(__name__)
CORS(app)

# SSE queue for live IDS alerts
_sse_queue: queue.Queue = queue.Queue(maxsize=200)


def push_event(data: dict):
    try:
        _sse_queue.put_nowait(data)
    except queue.Full:
        pass


# ─── IDS background processing loop ──────────────────────────────────────────

def ids_processing_loop():
    logger.info("IDS processing loop started.")
    while True:
        pkt = capture.get_packet()
        if pkt:
            result = ids_detector.analyze_packet(
                src_ip=pkt["src_ip"],
                dst_ip=pkt["dst_ip"],
                src_port=pkt["src_port"],
                dst_port=pkt["dst_port"],
                protocol=pkt["protocol"],
                packet_size=pkt["packet_size"],
            )
            if result.detected:
                db.insert_alert(
                    src_ip=pkt["src_ip"],
                    dst_ip=pkt["dst_ip"],
                    src_port=pkt["src_port"],
                    dst_port=pkt["dst_port"],
                    protocol=pkt["protocol"],
                    packet_size=pkt["packet_size"],
                    threat_type=result.threat_type,
                    severity=result.severity,
                    description=result.description,
                )
                push_event({
                    "src_ip": pkt["src_ip"],
                    "dst_ip": pkt["dst_ip"],
                    "src_port": pkt["src_port"],
                    "dst_port": pkt["dst_port"],
                    "protocol": pkt["protocol"],
                    "threat_type": result.threat_type,
                    "severity": result.severity,
                    "description": result.description,
                })
        else:
            time.sleep(0.05)


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("dashboard.html")


# ── IDS API ──

@app.route("/api/alerts")
def api_alerts():
    severity = request.args.get("severity", "ALL")
    limit = int(request.args.get("limit", 200))
    return jsonify(db.fetch_alerts(limit=limit, severity_filter=severity))


@app.route("/api/stats")
def api_stats():
    return jsonify(db.fetch_stats())


@app.route("/api/blocked")
def api_blocked():
    return jsonify(db.fetch_blocked_ips())


@app.route("/api/block", methods=["POST"])
def api_block():
    body = request.get_json(force=True)
    ip = body.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "ip required"}), 400
    db.block_ip(ip, reason="Blocked via dashboard")
    return jsonify({"status": "blocked", "ip": ip})


@app.route("/api/clear", methods=["POST"])
def api_clear():
    db.clear_alerts()
    return jsonify({"status": "cleared"})


@app.route("/stream")
def stream():
    def event_generator():
        yield "data: {}\n\n"
        while True:
            try:
                data = _sse_queue.get(timeout=15)
                yield f"data: {json.dumps(data)}\n\n"
            except queue.Empty:
                yield ": heartbeat\n\n"

    return Response(
        stream_with_context(event_generator()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ── Phishing API ──

@app.route("/api/analyze-url", methods=["POST"])
def api_analyze_url():
    data = request.get_json(force=True)
    url = (data.get("url") or "").strip()
    if not url:
        return jsonify({"error": "No URL provided"}), 400

    report = phishing_detector.analyze_url(url)
    return jsonify({
        "url": report.url,
        "score": report.score,
        "verdict": report.verdict,
        "color": report.color,
        "checks": [
            {
                "name": c.name,
                "passed": c.passed,
                "severity": c.severity,
                "detail": c.detail,
            }
            for c in report.checks
        ],
    })


# ─── Startup ──────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    db.init_db()
    capture.start_capture(simulate=True, packets_per_second=4.0)

    processor = threading.Thread(target=ids_processing_loop, daemon=True)
    processor.start()

    logger.info("CyberSentinel starting on http://localhost:5000")
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True, use_reloader=False)
