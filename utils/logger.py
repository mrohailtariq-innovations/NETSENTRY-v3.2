"""utils/logger.py — Session-aware logger (Windows UTF-8 compatible)"""
import datetime
import os

LOG_FILE = "data/logs/network_log.txt"


def log_packet(data: str):
    _ensure_log_dir()
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{timestamp}] {data}\n")


def log_session_start():
    _ensure_log_dir()
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{timestamp}] [SESSION_START]\n")


def log_session_end():
    _ensure_log_dir()
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{timestamp}] [SESSION_END]\n")


def get_session_packets() -> list:
    if not os.path.exists(LOG_FILE):
        return []
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()
    last_start_idx = -1
    for i, line in enumerate(lines):
        if "[SESSION_START]" in line:
            last_start_idx = i
    if last_start_idx == -1:
        return []
    result = []
    for line in lines[last_start_idx + 1:]:
        clean = line.strip()
        if clean and "[SESSION_START]" not in clean and "[SESSION_END]" not in clean:
            result.append(clean)
    return result


def _ensure_log_dir():
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
