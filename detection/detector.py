"""Fast, explainable rolling-window network detections."""
from __future__ import annotations

from collections import defaultdict, deque
import time

from scapy.all import IP, TCP, UDP, ICMP
from realtime.events import DetectionFinding

SUSPICIOUS_PORTS = {
    22: "SSH", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 3306: "MySQL",
    3389: "RDP", 4444: "Metasploit listener", 5555: "Android Debug/Malware C2",
    6666: "Common malware backdoor", 8080: "Alt-HTTP/Open proxy",
    8888: "Jupyter/info disclosure", 9001: "Tor relay/Malware C2",
}

WINDOW_SEC = 10.0
PORT_SCAN_THRESHOLD = 10
ICMP_FLOOD_THRESHOLD = 20
SYN_BURST_THRESHOLD = 40
_MAX_TRACKED = 4096
_port_tracker: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
_icmp_tracker: dict[str, deque[float]] = defaultdict(deque)
_syn_tracker: dict[str, deque[float]] = defaultdict(deque)
_last_alert: dict[tuple[str, str], float] = {}
ALERT_COOLDOWN_SEC = 15.0


def _trim(q: deque, now: float) -> None:
    while q and now - q[0][0 if isinstance(q[0], tuple) else 0] > WINDOW_SEC:
        q.popleft()
    while len(q) > _MAX_TRACKED:
        q.popleft()


def _allow_alert(src_ip: str, rule_id: str, now: float) -> bool:
    key = (src_ip, rule_id)
    if now - _last_alert.get(key, 0) < ALERT_COOLDOWN_SEC:
        return False
    _last_alert[key] = now
    return True


def analyze_threats(packet) -> list[DetectionFinding]:
    """Return all findings for a packet; never emits terminal/log formatting."""
    if not packet.haslayer(IP):
        return []
    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    now = time.time()
    findings: list[DetectionFinding] = []

    if packet.haslayer(TCP):
        dst_port = int(packet[TCP].dport)
        flags = str(packet[TCP].flags)
        if dst_port in SUSPICIOUS_PORTS and _allow_alert(src_ip, "SUSPICIOUS_PORT", now):
            findings.append(DetectionFinding(
                "SUSPICIOUS_PORT", "medium", 0.72,
                f"{src_ip} contacted suspicious TCP port {dst_port} ({SUSPICIOUS_PORTS[dst_port]})",
                {"dst_port": dst_port, "service": SUSPICIOUS_PORTS[dst_port]},
            ))
        q = _port_tracker[src_ip]
        q.append((now, dst_port))
        _trim(q, now)
        unique_ports = {port for _, port in q}
        if len(unique_ports) >= PORT_SCAN_THRESHOLD and _allow_alert(src_ip, "TCP_PORT_SCAN", now):
            findings.append(DetectionFinding(
                "TCP_PORT_SCAN", "high", 0.90,
                f"{src_ip} probed {len(unique_ports)} unique TCP ports in {int(WINDOW_SEC)} seconds",
                {"unique_ports": sorted(unique_ports), "window_seconds": WINDOW_SEC},
            ))
        if "S" in flags and "A" not in flags:
            sq = _syn_tracker[src_ip]
            sq.append(now)
            while sq and now - sq[0] > WINDOW_SEC:
                sq.popleft()
            if len(sq) >= SYN_BURST_THRESHOLD and _allow_alert(src_ip, "SYN_BURST", now):
                findings.append(DetectionFinding(
                    "SYN_BURST", "high", 0.86,
                    f"{src_ip} sent {len(sq)} TCP SYN packets in {int(WINDOW_SEC)} seconds",
                    {"syn_count": len(sq), "window_seconds": WINDOW_SEC},
                ))
    elif packet.haslayer(UDP):
        dst_port = int(packet[UDP].dport)
        if dst_port in SUSPICIOUS_PORTS and _allow_alert(src_ip, "SUSPICIOUS_PORT", now):
            findings.append(DetectionFinding(
                "SUSPICIOUS_PORT", "medium", 0.68,
                f"{src_ip} contacted suspicious UDP port {dst_port} ({SUSPICIOUS_PORTS[dst_port]})",
                {"dst_port": dst_port, "service": SUSPICIOUS_PORTS[dst_port]},
            ))
    elif packet.haslayer(ICMP):
        q = _icmp_tracker[src_ip]
        q.append(now)
        while q and now - q[0] > WINDOW_SEC:
            q.popleft()
        if len(q) >= ICMP_FLOOD_THRESHOLD and _allow_alert(src_ip, "ICMP_FLOOD", now):
            findings.append(DetectionFinding(
                "ICMP_FLOOD", "high", 0.88,
                f"{src_ip} sent {len(q)} ICMP packets in {int(WINDOW_SEC)} seconds",
                {"icmp_count": len(q), "window_seconds": WINDOW_SEC},
            ))
    return findings


def reset_state() -> None:
    _port_tracker.clear(); _icmp_tracker.clear(); _syn_tracker.clear(); _last_alert.clear()
