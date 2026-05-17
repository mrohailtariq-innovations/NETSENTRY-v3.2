"""detection/detector.py — Threat detection engine"""
from scapy.all import IP, TCP, UDP, ICMP
from collections import defaultdict
import time

SUSPICIOUS_PORTS = {
    22: "SSH (Brute-force target)", 23: "Telnet (Unencrypted)",
    445: "SMB (EternalBlue target)", 1433: "MSSQL (DB attack target)",
    3306: "MySQL (DB attack target)", 3389: "RDP (Ransomware vector)",
    4444: "Metasploit default listener", 5555: "Android Debug / Malware C2",
    6666: "Common malware backdoor", 8080: "Alt-HTTP / Open proxy",
    8888: "Jupyter / info disclosure", 9001: "Tor relay / Malware C2",
}

_port_tracker: dict = defaultdict(set)
_icmp_tracker: dict = defaultdict(list)
SCAN_WINDOW_SEC  = 10
SCAN_PORT_THRESH = 10
ICMP_FLOOD_THRESH = 20


def analyze_threats(packet) -> str:
    if not packet.haslayer(IP):
        return ""
    src_ip = packet[IP].src
    now    = time.time()
    alert  = ""

    if packet.haslayer(TCP):
        dst_port = packet[TCP].dport
        if dst_port in SUSPICIOUS_PORTS:
            alert = (f"[!!!] SECURITY ALERT: Suspicious TCP -> Port {dst_port} "
                     f"({SUSPICIOUS_PORTS[dst_port]}) from {src_ip}")
        _port_tracker[src_ip].add(dst_port)
        if len(_port_tracker[src_ip]) > SCAN_PORT_THRESH:
            alert = (f"[!!!] PORT SCAN DETECTED: {src_ip} probed "
                     f"{len(_port_tracker[src_ip])} unique ports")
            _port_tracker[src_ip].clear()

    elif packet.haslayer(UDP):
        dst_port = packet[UDP].dport
        if dst_port in SUSPICIOUS_PORTS:
            alert = (f"[!!!] SECURITY ALERT: Suspicious UDP -> Port {dst_port} "
                     f"({SUSPICIOUS_PORTS[dst_port]}) from {src_ip}")

    elif packet.haslayer(ICMP):
        timestamps = _icmp_tracker[src_ip]
        timestamps.append(now)
        recent = [t for t in timestamps if now - t < SCAN_WINDOW_SEC]
        _icmp_tracker[src_ip] = recent
        if len(recent) > ICMP_FLOOD_THRESH:
            alert = (f"[!!!] ICMP FLOOD: {src_ip} sent {len(recent)} pings in {SCAN_WINDOW_SEC}s")
            _icmp_tracker[src_ip].clear()

    return alert
