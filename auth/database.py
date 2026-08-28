"""
auth/database.py
─────────────────────────────────────────────────────────────────────────────
Secure SQLite Database Manager
Author  : NetSentry v3.2 — M.Rohail 043 — Production Security Layer

SECURITY FEATURES:
  ✔ Parameterized queries only → Zero SQL Injection risk
  ✔ No raw string formatting in ANY query
  ✔ Failed login attempt tracking → Brute-force protection
  ✔ Account lockout after 5 failed attempts
  ✔ Session token storage
  ✔ All timestamps in UTC
─────────────────────────────────────────────────────────────────────────────
"""

import sqlite3
import os
from datetime import datetime, timezone

DB_PATH = "data/db/cybershield.db"


# ──────────────────────────────────────────────────────────────────────────────
#  CONNECTION
# ──────────────────────────────────────────────────────────────────────────────

def get_connection() -> sqlite3.Connection:
    """
    Returns a secure SQLite connection.
    check_same_thread=False is safe here because Streamlit
    uses one thread per user session.
    """
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row  # Access columns by name
    # Enable WAL mode for better concurrent read performance
    conn.execute("PRAGMA journal_mode=WAL")
    # Enable foreign key enforcement
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


# ──────────────────────────────────────────────────────────────────────────────
#  SCHEMA SETUP
# ──────────────────────────────────────────────────────────────────────────────

def init_database():
    """
    Creates all tables if they don't exist.
    Safe to call multiple times — uses IF NOT EXISTS.
    """
    conn = get_connection()
    cursor = conn.cursor()

    # Users table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            username        TEXT    NOT NULL UNIQUE,
            email           TEXT    NOT NULL UNIQUE,
            password_hash   TEXT    NOT NULL,
            created_at      TEXT    NOT NULL,
            last_login      TEXT,
            is_active       INTEGER NOT NULL DEFAULT 1,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until    TEXT
        )
    """)

    # Sessions table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER NOT NULL,
            token       TEXT    NOT NULL UNIQUE,
            created_at  TEXT    NOT NULL,
            expires_at  TEXT    NOT NULL,
            ip_address  TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Sniff sessions table — audit trail
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sniff_sessions (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id      INTEGER NOT NULL,
            target_ip    TEXT,
            filter_proto TEXT,
            started_at   TEXT    NOT NULL,
            ended_at     TEXT,
            packet_count INTEGER DEFAULT 0,
            alert_count  INTEGER DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Realtime event and incident tables are initialized separately to keep the
    # authentication schema backward-compatible.
    from realtime.event_store import init_realtime_schema
    init_realtime_schema()
    conn.commit()
    conn.close()


# ──────────────────────────────────────────────────────────────────────────────
#  USER OPERATIONS (all use parameterized queries)
# ──────────────────────────────────────────────────────────────────────────────

def create_user(username: str, email: str, password_hash: str) -> bool:
    """
    Creates a new user. Returns True on success, False if username/email exists.
    Uses parameterized query — no SQL injection possible.
    """
    try:
        conn   = get_connection()
        now    = datetime.now(timezone.utc).isoformat()
        # PARAMETERIZED QUERY — values passed as tuple, never concatenated
        conn.execute(
            "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (username, email, password_hash, now)
        )
        conn.commit()
        conn.close()
        return True
    except sqlite3.IntegrityError:
        # Username or email already exists
        return False
    except Exception:
        return False


def get_user_by_username(username: str) -> sqlite3.Row | None:
    """
    Fetches user by username using parameterized query.
    Returns Row object or None.
    """
    conn    = get_connection()
    # PARAMETERIZED — username passed as parameter, never in query string
    cursor  = conn.execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)
    )
    user = cursor.fetchone()
    conn.close()
    return user


def get_user_by_email(email: str) -> sqlite3.Row | None:
    """Fetches user by email using parameterized query."""
    conn   = get_connection()
    cursor = conn.execute(
        "SELECT * FROM users WHERE email = ?",
        (email,)
    )
    user = cursor.fetchone()
    conn.close()
    return user


def update_last_login(user_id: int):
    """Updates last login timestamp and resets failed attempts."""
    conn = get_connection()
    now  = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "UPDATE users SET last_login = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?",
        (now, user_id)
    )
    conn.commit()
    conn.close()


def increment_failed_attempts(username: str) -> int:
    """
    Increments failed login counter.
    Locks account for 15 minutes after 5 failed attempts.
    Returns current failed attempt count.
    """
    conn = get_connection()
    # Get current count
    cursor = conn.execute(
        "SELECT failed_attempts FROM users WHERE username = ?",
        (username,)
    )
    row = cursor.fetchone()
    if not row:
        conn.close()
        return 0

    new_count = row["failed_attempts"] + 1
    locked_until = None

    if new_count >= 5:
        # Lock for 15 minutes
        from datetime import timedelta
        lock_time    = datetime.now(timezone.utc) + timedelta(minutes=15)
        locked_until = lock_time.isoformat()

    conn.execute(
        "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE username = ?",
        (new_count, locked_until, username)
    )
    conn.commit()
    conn.close()
    return new_count


def is_account_locked(username: str) -> tuple[bool, str]:
    """
    Checks if account is locked due to too many failed attempts.
    Returns (is_locked, reason_message)
    """
    conn   = get_connection()
    cursor = conn.execute(
        "SELECT locked_until, failed_attempts FROM users WHERE username = ?",
        (username,)
    )
    row = cursor.fetchone()
    conn.close()

    if not row or not row["locked_until"]:
        return False, ""

    lock_time = datetime.fromisoformat(row["locked_until"])
    now       = datetime.now(timezone.utc)

    if now < lock_time:
        remaining = int((lock_time - now).total_seconds() / 60)
        return True, f"Account locked. Try again in {remaining} minute(s)."

    return False, ""


def log_sniff_session(user_id: int, target_ip: str, filter_proto: str, interface: str = "", scope: str = "") -> int:
    """Creates a sniff session audit log. Returns session ID."""
    conn = get_connection()
    now  = datetime.now(timezone.utc).isoformat()
    cursor = conn.execute(
        """INSERT INTO sniff_sessions
           (user_id, target_ip, filter_proto, started_at)
           VALUES (?, ?, ?, ?)""",
        (user_id, target_ip, filter_proto, now)
    )
    session_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return session_id


def end_sniff_session(session_id: int, packet_count: int, alert_count: int):
    """Updates sniff session with end time and stats."""
    conn = get_connection()
    now  = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """UPDATE sniff_sessions
           SET ended_at = ?, packet_count = ?, alert_count = ?
           WHERE id = ?""",
        (now, packet_count, alert_count, session_id)
    )
    conn.commit()
    conn.close()
