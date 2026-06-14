"""
database.py — SQLite alert logging for the IDS
Handles: create table, insert alert, fetch alerts, stats queries
"""

import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "ids_logs.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create the alerts table if it doesn't exist."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT    NOT NULL,
            src_ip      TEXT    NOT NULL,
            dst_ip      TEXT    NOT NULL,
            src_port    INTEGER,
            dst_port    INTEGER,
            protocol    TEXT,
            packet_size INTEGER,
            threat_type TEXT    NOT NULL,
            severity    TEXT    NOT NULL,
            description TEXT,
            blocked     INTEGER DEFAULT 0
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            ip        TEXT UNIQUE NOT NULL,
            blocked_at TEXT NOT NULL,
            reason    TEXT
        )
    """)
    conn.commit()
    conn.close()


def insert_alert(src_ip, dst_ip, src_port, dst_port, protocol,
                 packet_size, threat_type, severity, description=""):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO alerts
            (timestamp, src_ip, dst_ip, src_port, dst_port,
             protocol, packet_size, threat_type, severity, description)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        src_ip, dst_ip, src_port, dst_port,
        protocol, packet_size, threat_type, severity, description
    ))
    conn.commit()
    conn.close()


def fetch_alerts(limit=200, severity_filter=None):
    conn = get_connection()
    cur = conn.cursor()
    if severity_filter and severity_filter != "ALL":
        cur.execute("""
            SELECT * FROM alerts
            WHERE severity = ?
            ORDER BY id DESC LIMIT ?
        """, (severity_filter, limit))
    else:
        cur.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def fetch_stats():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) as total FROM alerts")
    total = cur.fetchone()["total"]
    cur.execute("SELECT COUNT(*) as c FROM alerts WHERE severity='HIGH'")
    high = cur.fetchone()["c"]
    cur.execute("SELECT COUNT(*) as c FROM alerts WHERE severity='MEDIUM'")
    medium = cur.fetchone()["c"]
    cur.execute("SELECT COUNT(*) as c FROM alerts WHERE severity='LOW'")
    low = cur.fetchone()["c"]
    cur.execute("""
        SELECT threat_type, COUNT(*) as cnt
        FROM alerts
        GROUP BY threat_type
        ORDER BY cnt DESC
    """)
    by_type = [dict(r) for r in cur.fetchall()]
    cur.execute("""
        SELECT src_ip, COUNT(*) as cnt
        FROM alerts
        GROUP BY src_ip
        ORDER BY cnt DESC
        LIMIT 10
    """)
    top_ips = [dict(r) for r in cur.fetchall()]
    cur.execute("""
        SELECT strftime('%H:%M', timestamp) as t, COUNT(*) as cnt
        FROM alerts
        GROUP BY t
        ORDER BY t ASC
        LIMIT 30
    """)
    timeline = [dict(r) for r in cur.fetchall()]
    conn.close()
    return {
        "total": total, "high": high,
        "medium": medium, "low": low,
        "by_type": by_type, "top_ips": top_ips,
        "timeline": timeline
    }


def block_ip(ip, reason="Manual block"):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        INSERT OR IGNORE INTO blocked_ips (ip, blocked_at, reason)
        VALUES (?, ?, ?)
    """, (ip, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), reason))
    cur.execute("UPDATE alerts SET blocked=1 WHERE src_ip=?", (ip,))
    conn.commit()
    conn.close()


def is_blocked(ip):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT 1 FROM blocked_ips WHERE ip=?", (ip,))
    result = cur.fetchone() is not None
    conn.close()
    return result


def fetch_blocked_ips():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM blocked_ips ORDER BY id DESC")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def clear_alerts():
    conn = get_connection()
    conn.execute("DELETE FROM alerts")
    conn.commit()
    conn.close()
