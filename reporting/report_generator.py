"""reporting/report_generator.py — Session-aware report generator"""
import os
from datetime import datetime
from collections import Counter

LOG_FILE   = "data/logs/network_log.txt"
REPORT_DIR = "data/reports"


def generate_text_report() -> str:
    if not os.path.exists(LOG_FILE):
        return ""
    os.makedirs(REPORT_DIR, exist_ok=True)
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            all_lines = f.readlines()
    except Exception as e:
        print(f"[!] Could not read log: {e}")
        return ""

    last_start = -1
    for i, line in enumerate(all_lines):
        if "[SESSION_START]" in line:
            last_start = i

    if last_start == -1:
        session_lines = [l.strip() for l in all_lines if l.strip()]
    else:
        session_lines = [
            l.strip() for l in all_lines[last_start + 1:]
            if l.strip() and "[SESSION_START]" not in l and "[SESSION_END]" not in l
        ]

    total     = len(session_lines)
    alerts    = [l for l in session_lines if "[!!!]" in l]
    protocols = Counter()
    src_ips   = Counter()

    for line in session_lines:
        if any(tag in line for tag in ["[!!!]", "[INFO]", "[ERROR]"]):
            continue
        parts = line.split("]", 1)
        if len(parts) == 2:
            entry = parts[1].strip()
            for proto in ["TCP", "UDP", "ICMP", "OTHER"]:
                if entry.startswith(proto + ":"):
                    protocols[proto] += 1
                    try:
                        src = entry.split(": ")[1].split(" ->")[0].strip()
                        src_ips[src] += 1
                    except IndexError:
                        pass
                    break

    now         = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total_proto = sum(protocols.values()) or 1

    proto_lines = "\n".join(
        f"  {p:<8}: {c:>5} ({c*100//total_proto}%)"
        for p, c in protocols.most_common()
    ) or "  No data."

    top_ips = "\n".join(
        f"  {ip:<20}: {c} packets"
        for ip, c in src_ips.most_common(5)
    ) or "  No data."

    alert_text = "\n".join(f"  {a}" for a in alerts) or "  None."

    content = (
        "\n=====================================================\n"
        "         NETSENTRY - SECURITY REPORT\n"
        "=====================================================\n"
        f"  Generated : {now}\n"
        "-----------------------------------------------------\n"
        f"  Total Packets : {total}\n"
        f"  Alerts Found  : {len(alerts)}\n\n"
        "  PROTOCOLS\n"
        f"{proto_lines}\n\n"
        "  TOP SOURCE IPs\n"
        f"{top_ips}\n\n"
        "  ALERTS\n"
        f"{alert_text}\n"
        "=====================================================\n"
    )

    fname       = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    report_path = os.path.join(REPORT_DIR, fname)
    latest_path = os.path.join(REPORT_DIR, "summary_report.txt")

    try:
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(content)
        with open(latest_path, "w", encoding="utf-8") as f:
            f.write(content)
    except Exception as e:
        print(f"[!] Report write error: {e}")
        return ""

    print(f"[OK] Report saved: {report_path}")
    return report_path
