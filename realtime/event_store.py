"""Durable structured event store for real-time NetSentry telemetry."""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any

from realtime.events import NetworkEvent, DetectionFinding, SEVERITY_ORDER

DB_PATH = "data/db/cybershield.db"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _conn() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=20, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_realtime_schema() -> None:
    conn = _conn()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS network_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE,
        session_id INTEGER NOT NULL,
        timestamp TEXT NOT NULL,
        src_ip TEXT NOT NULL,
        dst_ip TEXT NOT NULL,
        src_port INTEGER,
        dst_port INTEGER,
        protocol TEXT NOT NULL,
        packet_length INTEGER NOT NULL DEFAULT 0,
        tcp_flags TEXT,
        event_type TEXT NOT NULL DEFAULT 'packet',
        severity TEXT NOT NULL DEFAULT 'info',
        rule_id TEXT,
        confidence REAL NOT NULL DEFAULT 0,
        message TEXT,
        metadata_json TEXT NOT NULL DEFAULT '{}'
    );
    CREATE INDEX IF NOT EXISTS idx_events_session_time ON network_events(session_id, timestamp);
    CREATE INDEX IF NOT EXISTS idx_events_severity_time ON network_events(severity, timestamp);
    CREATE INDEX IF NOT EXISTS idx_events_src_time ON network_events(src_ip, timestamp);

    CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id INTEGER NOT NULL,
        dedupe_key TEXT NOT NULL UNIQUE,
        rule_id TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence REAL NOT NULL DEFAULT 0,
        src_ip TEXT,
        dst_ip TEXT,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        occurrence_count INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL DEFAULT 'open',
        message TEXT NOT NULL,
        evidence_json TEXT NOT NULL DEFAULT '{}',
        acknowledged_by INTEGER,
        acknowledged_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_incidents_session ON incidents(session_id, last_seen);
    CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, severity);
    """)
    conn.commit()
    conn.close()


def record_event(event: NetworkEvent, findings: list[DetectionFinding] | None = None) -> list[int]:
    """Write one packet event and correlate any findings into incidents."""
    init_realtime_schema()
    conn = _conn()
    conn.execute("""INSERT OR IGNORE INTO network_events
        (event_id, session_id, timestamp, src_ip, dst_ip, src_port, dst_port,
         protocol, packet_length, tcp_flags, event_type, severity, rule_id,
         confidence, message, metadata_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", (
        event.event_id, event.session_id, event.timestamp, event.src_ip, event.dst_ip,
        event.src_port, event.dst_port, event.protocol, event.packet_length,
        event.tcp_flags, event.event_type, event.severity, event.rule_id,
        event.confidence, event.message, json.dumps(event.metadata, default=str),
    ))
    incident_ids: list[int] = []
    for finding in findings or []:
        dedupe_key = f"{event.session_id}:{finding.rule_id}:{event.src_ip}:{event.dst_ip}"
        current = conn.execute("SELECT * FROM incidents WHERE dedupe_key = ?", (dedupe_key,)).fetchone()
        if current:
            old_rank = SEVERITY_ORDER.get(current["severity"], 0)
            new_rank = SEVERITY_ORDER.get(finding.severity, 0)
            severity = finding.severity if new_rank > old_rank else current["severity"]
            cur = conn.execute("""UPDATE incidents SET last_seen = ?, occurrence_count = occurrence_count + 1,
                              severity = ?, confidence = ?, message = ?, evidence_json = ? WHERE id = ?""", (
                event.timestamp, severity, max(current["confidence"], finding.confidence),
                finding.message, json.dumps(finding.evidence, default=str), current["id"],
            ))
            incident_ids.append(int(current["id"]))
        else:
            cur = conn.execute("""INSERT INTO incidents
                (session_id, dedupe_key, rule_id, severity, confidence, src_ip, dst_ip,
                 first_seen, last_seen, message, evidence_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", (
                event.session_id, dedupe_key, finding.rule_id, finding.severity,
                finding.confidence, event.src_ip, event.dst_ip, event.timestamp,
                event.timestamp, finding.message, json.dumps(finding.evidence, default=str),
            ))
            incident_ids.append(int(cur.lastrowid))
    conn.commit()
    conn.close()
    return incident_ids


def fetch_events(session_id: int, limit: int = 250) -> list[dict[str, Any]]:
    init_realtime_schema()
    conn = _conn()
    rows = conn.execute("SELECT * FROM network_events WHERE session_id = ? ORDER BY id DESC LIMIT ?", (session_id, limit)).fetchall()
    conn.close()
    return [dict(row) for row in reversed(rows)]


def fetch_incidents(session_id: int, limit: int = 100) -> list[dict[str, Any]]:
    init_realtime_schema()
    conn = _conn()
    rows = conn.execute("SELECT * FROM incidents WHERE session_id = ? ORDER BY last_seen DESC LIMIT ?", (session_id, limit)).fetchall()
    conn.close()
    return [dict(row) for row in rows]


def update_incident_status(incident_id: int, status: str, user_id: int | None = None) -> None:
    if status not in {"open", "acknowledged", "resolved", "suppressed"}:
        raise ValueError("Unsupported incident status")
    conn = _conn()
    if status == "acknowledged":
        conn.execute("UPDATE incidents SET status = ?, acknowledged_by = ?, acknowledged_at = ? WHERE id = ?", (status, user_id, _now(), incident_id))
    else:
        conn.execute("UPDATE incidents SET status = ? WHERE id = ?", (status, incident_id))
    conn.commit()
    conn.close()


def session_metrics(session_id: int, window_seconds: int = 60) -> dict[str, Any]:
    init_realtime_schema()
    conn = _conn()
    rows = conn.execute("SELECT protocol, src_ip, packet_length, severity, event_type FROM network_events WHERE session_id = ?", (session_id,)).fetchall()
    incidents = conn.execute("SELECT severity, status, occurrence_count FROM incidents WHERE session_id = ?", (session_id,)).fetchall()
    conn.close()
    protocols: dict[str, int] = {}
    sources: dict[str, int] = {}
    total_bytes = 0
    for row in rows:
        protocols[row["protocol"]] = protocols.get(row["protocol"], 0) + 1
        sources[row["src_ip"]] = sources.get(row["src_ip"], 0) + 1
        total_bytes += row["packet_length"] or 0
    severity_counts: dict[str, int] = {}
    open_count = 0
    for row in incidents:
        severity_counts[row["severity"]] = severity_counts.get(row["severity"], 0) + 1
        if row["status"] in {"open", "acknowledged"}:
            open_count += 1
    return {
        "packets": len(rows),
        "bytes": total_bytes,
        "protocols": protocols,
        "sources": sources,
        "incidents": len(incidents),
        "open_incidents": open_count,
        "severity": severity_counts,
        "window_seconds": window_seconds,
    }
