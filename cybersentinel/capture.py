"""
capture.py — Live packet sniffer using Scapy + feature extractor
Falls back to a traffic simulator when Scapy/root access is unavailable
(useful for development / demo on non-root systems).
"""

import threading
import logging
import random
import time
import queue
from typing import Callable

logger = logging.getLogger("IDS.capture")

# Thread-safe queue — capture thread pushes, app thread pops
packet_queue: queue.Queue = queue.Queue(maxsize=1000)

_capture_thread: threading.Thread | None = None
_running = False

# ─── Feature extraction ────────────────────────────────────────────────────────

def extract_features(pkt) -> dict | None:
    """Pull meaningful fields out of a Scapy packet."""
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP

        if not pkt.haslayer(IP):
            return None

        ip   = pkt[IP]
        proto = "OTHER"
        src_port = dst_port = None

        if pkt.haslayer(TCP):
            proto    = "TCP"
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
        elif pkt.haslayer(UDP):
            proto    = "UDP"
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
        elif pkt.haslayer(ICMP):
            proto = "ICMP"

        return {
            "src_ip":      ip.src,
            "dst_ip":      ip.dst,
            "src_port":    src_port,
            "dst_port":    dst_port,
            "protocol":    proto,
            "packet_size": len(pkt),
        }
    except Exception as e:
        logger.debug(f"Feature extraction error: {e}")
        return None


# ─── Live capture (requires Scapy + root) ─────────────────────────────────────

def _scapy_callback(pkt):
    features = extract_features(pkt)
    if features:
        try:
            packet_queue.put_nowait(features)
        except queue.Full:
            pass  # drop if queue is full


def start_live_capture(interface: str = None, bpf_filter: str = "ip"):
    """Start sniffing on `interface` (None = auto-detect)."""
    global _running, _capture_thread
    try:
        from scapy.all import sniff
        _running = True

        def _run():
            logger.info(f"Live capture started on interface: {interface or 'auto'}")
            sniff(
                iface=interface,
                filter=bpf_filter,
                prn=_scapy_callback,
                store=False,
                stop_filter=lambda _: not _running,
            )

        _capture_thread = threading.Thread(target=_run, daemon=True)
        _capture_thread.start()
        return True
    except Exception as e:
        logger.warning(f"Live capture unavailable: {e}. Using simulator.")
        return False


# ─── Traffic simulator (no root / no Scapy needed) ────────────────────────────

_NORMAL_PORTS    = [80, 443, 53, 8080, 8443, 3000, 5000]
_SENSITIVE_PORTS = [22, 21, 23, 3389, 3306, 1433, 5432, 445]
_PRIVATE_SUBNETS = ["192.168.1", "10.0.0", "172.16.0"]
_ATTACKER_IPS    = [
    "198.51.100.42", "203.0.113.77", "185.220.101.5",
    "45.33.32.156",  "192.168.1.200",
]


def _random_local_ip():
    subnet = random.choice(_PRIVATE_SUBNETS)
    return f"{subnet}.{random.randint(2, 254)}"


def _simulate_normal():
    return {
        "src_ip":      _random_local_ip(),
        "dst_ip":      f"93.184.{random.randint(1,254)}.{random.randint(1,254)}",
        "src_port":    random.randint(49152, 65535),
        "dst_port":    random.choice(_NORMAL_PORTS),
        "protocol":    random.choice(["TCP", "UDP", "TCP", "TCP"]),
        "packet_size": random.randint(64, 1500),
    }


def _simulate_brute_force():
    attacker = random.choice(_ATTACKER_IPS)
    return {
        "src_ip":      attacker,
        "dst_ip":      _random_local_ip(),
        "src_port":    random.randint(40000, 60000),
        "dst_port":    22,
        "protocol":    "TCP",
        "packet_size": random.randint(60, 200),
    }


def _simulate_port_scan():
    attacker = random.choice(_ATTACKER_IPS)
    return {
        "src_ip":      attacker,
        "dst_ip":      _random_local_ip(),
        "src_port":    random.randint(40000, 60000),
        "dst_port":    random.randint(1, 1024),
        "protocol":    "TCP",
        "packet_size": 60,
    }


def _simulate_ddos():
    attacker = random.choice(_ATTACKER_IPS)
    return {
        "src_ip":      attacker,
        "dst_ip":      _random_local_ip(),
        "src_port":    random.randint(1024, 65535),
        "dst_port":    80,
        "protocol":    "UDP",
        "packet_size": random.randint(40, 1500),
    }


def _simulate_suspicious_port():
    return {
        "src_ip":      random.choice(_ATTACKER_IPS),
        "dst_ip":      _random_local_ip(),
        "src_port":    random.randint(40000, 65535),
        "dst_port":    random.choice(_SENSITIVE_PORTS),
        "protocol":    "TCP",
        "packet_size": random.randint(60, 400),
    }


# Weighted scenario table: (generator_fn, weight)
_SCENARIOS = [
    (_simulate_normal,          70),
    (_simulate_brute_force,      8),
    (_simulate_port_scan,        8),
    (_simulate_ddos,             5),
    (_simulate_suspicious_port, 9),
]
_WEIGHTS = [w for _, w in _SCENARIOS]
_FUNCS   = [f for f, _ in _SCENARIOS]


def _simulator_loop(packets_per_second: float = 5.0):
    global _running
    delay = 1.0 / packets_per_second
    logger.info(f"Traffic simulator running at ~{packets_per_second} pkt/s")
    while _running:
        pkt = random.choices(_FUNCS, weights=_WEIGHTS, k=1)[0]()
        try:
            packet_queue.put_nowait(pkt)
        except queue.Full:
            pass
        time.sleep(delay + random.uniform(-delay * 0.3, delay * 0.3))


def start_simulator(packets_per_second: float = 5.0):
    global _running, _capture_thread
    _running = True
    _capture_thread = threading.Thread(
        target=_simulator_loop,
        args=(packets_per_second,),
        daemon=True,
    )
    _capture_thread.start()


# ─── Public API ────────────────────────────────────────────────────────────────

def start_capture(interface: str = None, simulate: bool = False,
                  packets_per_second: float = 5.0):
    """
    Start capture.  If simulate=True or live capture fails, use the simulator.
    """
    if not simulate:
        success = start_live_capture(interface)
        if success:
            return
    start_simulator(packets_per_second)


def stop_capture():
    global _running
    _running = False
    logger.info("Capture stopped.")


def get_packet() -> dict | None:
    """Non-blocking pop from the queue. Returns None if empty."""
    try:
        return packet_queue.get_nowait()
    except queue.Empty:
        return None
