"""
detector.py — Rule-based + ML detection engine
Detects: Brute Force, Port Scan, DDoS, Suspicious Ports, Blacklisted IPs
Also trains/loads a Scikit-learn Random Forest classifier
"""

import time
import os
import pickle
import logging
from collections import defaultdict
import numpy as np

logger = logging.getLogger("IDS.detector")

# ─── Known malicious / suspicious IPs ─────────────────────────────────────────
BLACKLISTED_IPS = {
    "192.168.1.666",  # placeholder examples
    "10.0.0.254",
    "172.16.0.100",
}

# Sensitive ports
SENSITIVE_PORTS = {21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
                   443, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080}

# ─── Thresholds ────────────────────────────────────────────────────────────────
BRUTE_FORCE_THRESHOLD  = 20     # attempts per window
BRUTE_FORCE_WINDOW     = 10     # seconds
PORT_SCAN_THRESHOLD    = 10     # distinct ports
PORT_SCAN_WINDOW       = 1      # seconds
DDOS_THRESHOLD         = 1000   # packets per second from one IP

# ─── Time-bucketed counters ────────────────────────────────────────────────────
# { src_ip: [(timestamp, dst_port), ...] }
_connection_log: dict = defaultdict(list)
# { src_ip: [timestamp, ...] }
_packet_rate:    dict = defaultdict(list)


def _purge_old(records: list, window: float) -> list:
    """Remove entries older than `window` seconds."""
    cutoff = time.time() - window
    return [r for r in records if r[0] > cutoff]


class DetectionResult:
    __slots__ = ("threat_type", "severity", "description", "detected")

    def __init__(self, threat_type="Normal Traffic", severity="LOW",
                 description="", detected=False):
        self.threat_type  = threat_type
        self.severity     = severity
        self.description  = description
        self.detected     = detected

    def __repr__(self):
        return (f"DetectionResult(threat={self.threat_type!r}, "
                f"sev={self.severity!r}, detected={self.detected})")


# ─── Rule-based detection ──────────────────────────────────────────────────────

def check_brute_force(src_ip: str, dst_port: int) -> DetectionResult:
    """Flag if same source hammers the same dest port rapidly."""
    now = time.time()
    key = (src_ip, dst_port)
    _connection_log[key] = _purge_old(_connection_log[key], BRUTE_FORCE_WINDOW)
    _connection_log[key].append((now, dst_port))
    count = len(_connection_log[key])
    if count >= BRUTE_FORCE_THRESHOLD:
        return DetectionResult(
            threat_type="Brute Force",
            severity="HIGH",
            description=(f"{count} connection attempts from {src_ip} "
                         f"to port {dst_port} in {BRUTE_FORCE_WINDOW}s"),
            detected=True,
        )
    return DetectionResult()


def check_port_scan(src_ip: str, dst_port: int) -> DetectionResult:
    """Flag if one source probes many different ports quickly."""
    now = time.time()
    _connection_log[src_ip] = _purge_old(_connection_log[src_ip], PORT_SCAN_WINDOW)
    _connection_log[src_ip].append((now, dst_port))
    distinct_ports = len({r[1] for r in _connection_log[src_ip]})
    if distinct_ports >= PORT_SCAN_THRESHOLD:
        return DetectionResult(
            threat_type="Port Scan",
            severity="HIGH",
            description=(f"{src_ip} probed {distinct_ports} distinct ports "
                         f"within {PORT_SCAN_WINDOW}s"),
            detected=True,
        )
    return DetectionResult()


def check_ddos(src_ip: str) -> DetectionResult:
    """Flag if packet rate from one IP exceeds threshold."""
    now = time.time()
    _packet_rate[src_ip] = _purge_old(
        [(t, 0) for t in [r[0] for r in _packet_rate[src_ip]]], 1
    )
    _packet_rate[src_ip].append((now, 0))
    rate = len(_packet_rate[src_ip])
    if rate >= DDOS_THRESHOLD:
        return DetectionResult(
            threat_type="DDoS Pattern",
            severity="HIGH",
            description=(f"{src_ip} sending {rate} packets/sec — "
                         "possible volumetric attack"),
            detected=True,
        )
    return DetectionResult()


def check_suspicious_port(dst_port: int, src_ip: str) -> DetectionResult:
    if dst_port in SENSITIVE_PORTS:
        return DetectionResult(
            threat_type="Suspicious Port Access",
            severity="MEDIUM",
            description=f"{src_ip} accessed sensitive port {dst_port}",
            detected=True,
        )
    return DetectionResult()


def check_blacklist(src_ip: str) -> DetectionResult:
    if src_ip in BLACKLISTED_IPS:
        return DetectionResult(
            threat_type="Unknown IP Traffic",
            severity="MEDIUM",
            description=f"Traffic from blacklisted IP {src_ip}",
            detected=True,
        )
    return DetectionResult()


# ─── ML model ─────────────────────────────────────────────────────────────────

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")

_ml_model = None


def _feature_vector(src_port, dst_port, protocol, packet_size):
    """Convert packet fields to a numeric feature vector."""
    proto_map = {"TCP": 6, "UDP": 17, "ICMP": 1, "OTHER": 0}
    proto_num = proto_map.get(str(protocol).upper(), 0)
    is_sensitive = int(dst_port in SENSITIVE_PORTS) if dst_port else 0
    return [
        int(src_port or 0),
        int(dst_port or 0),
        proto_num,
        int(packet_size or 0),
        is_sensitive,
    ]


def train_and_save_model():
    """
    Train a simple Random Forest on synthetic traffic data and save to disk.
    In a real deployment you'd use a labeled dataset (e.g., NSL-KDD, CICIDS).
    """
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import train_test_split

    rng = np.random.default_rng(42)

    # Synthetic "normal" traffic — random ports, reasonable sizes
    normal_size  = 2000
    normal_X = np.column_stack([
        rng.integers(1024, 65535, normal_size),          # src_port
        rng.choice([80, 443, 53, 8080], normal_size),    # dst_port
        rng.choice([6, 17], normal_size),                # protocol
        rng.integers(40, 1500, normal_size),             # packet_size
        np.zeros(normal_size, dtype=int),                # is_sensitive=0
    ])
    normal_y = np.zeros(normal_size, dtype=int)          # label: 0 = normal

    # Synthetic "anomalous" traffic
    anom_size = 500
    anom_X = np.column_stack([
        rng.integers(1, 1024, anom_size),
        rng.choice([22, 21, 3389, 445, 3306], anom_size),
        rng.choice([6, 17, 1], anom_size),
        rng.integers(1, 9000, anom_size),
        np.ones(anom_size, dtype=int),
    ])
    anom_y = np.ones(anom_size, dtype=int)               # label: 1 = anomalous

    X = np.vstack([normal_X, anom_X])
    y = np.concatenate([normal_y, anom_y])

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42
    )

    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X_train, y_train)
    accuracy = clf.score(X_test, y_test)
    logger.info(f"ML model trained — test accuracy: {accuracy:.2%}")

    with open(MODEL_PATH, "wb") as f:
        pickle.dump(clf, f)

    return clf, accuracy


def load_model():
    global _ml_model
    if _ml_model is not None:
        return _ml_model
    if os.path.exists(MODEL_PATH):
        with open(MODEL_PATH, "rb") as f:
            _ml_model = pickle.load(f)
        logger.info("ML model loaded from disk.")
    else:
        logger.info("No model found — training now...")
        _ml_model, _ = train_and_save_model()
    return _ml_model


def ml_classify(src_port, dst_port, protocol, packet_size) -> DetectionResult:
    """Use the trained RF model to label a packet as normal/anomalous."""
    try:
        model = load_model()
        fv = _feature_vector(src_port, dst_port, protocol, packet_size)
        pred = model.predict([fv])[0]
        prob = model.predict_proba([fv])[0][pred]
        if pred == 1:
            return DetectionResult(
                threat_type="ML Anomaly",
                severity="MEDIUM",
                description=(f"ML model flagged packet as anomalous "
                             f"(confidence {prob:.0%})"),
                detected=True,
            )
    except Exception as e:
        logger.debug(f"ML classify error: {e}")
    return DetectionResult()


# ─── Master analysis function ──────────────────────────────────────────────────

def analyze_packet(src_ip, dst_ip, src_port, dst_port,
                   protocol, packet_size) -> DetectionResult:
    """
    Run all detection rules in priority order.
    Returns the first (highest-severity) match, or a Normal result.
    """
    checks = [
        check_blacklist(src_ip),
        check_brute_force(src_ip, dst_port or 0),
        check_port_scan(src_ip, dst_port or 0),
        check_ddos(src_ip),
        check_suspicious_port(dst_port or 0, src_ip),
        ml_classify(src_port, dst_port, protocol, packet_size),
    ]
    for result in checks:
        if result.detected:
            return result

    return DetectionResult(
        threat_type="Normal Traffic",
        severity="LOW",
        description="No threats detected",
        detected=False,
    )
