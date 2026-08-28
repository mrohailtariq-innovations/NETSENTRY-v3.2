"""Real-time packet capture worker for NetSentry."""
from __future__ import annotations

import threading
from scapy.all import sniff, IP, TCP, UDP, ICMP

from detection.detector import analyze_threats, reset_state
from realtime.events import NetworkEvent, max_severity
from realtime.event_store import record_event, init_realtime_schema
from utils.network_check import is_network_available, get_network_summary
from utils.input_validator import build_safe_bpf_filter


def _packet_event(packet, session_id: int) -> NetworkEvent | None:
    if not packet.haslayer(IP):
        return None
    src_ip, dst_ip = packet[IP].src, packet[IP].dst
    src_port = dst_port = None
    tcp_flags = ""
    if packet.haslayer(TCP):
        protocol = "TCP"; src_port = int(packet[TCP].sport); dst_port = int(packet[TCP].dport); tcp_flags = str(packet[TCP].flags)
    elif packet.haslayer(UDP):
        protocol = "UDP"; src_port = int(packet[UDP].sport); dst_port = int(packet[UDP].dport)
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
    else:
        protocol = "OTHER"
    findings = analyze_threats(packet)
    highest = max_severity([finding.severity for finding in findings])
    message = findings[0].message if findings else f"{protocol}: {src_ip} -> {dst_ip}"
    event = NetworkEvent(
        session_id=session_id, src_ip=src_ip, dst_ip=dst_ip, protocol=protocol,
        packet_length=len(packet), src_port=src_port, dst_port=dst_port,
        tcp_flags=tcp_flags, event_type="detection" if findings else "packet",
        severity=highest, rule_id=",".join(f.rule_id for f in findings),
        confidence=max([f.confidence for f in findings] or [0.0]), message=message,
        metadata={"finding_count": len(findings), "findings": [f.evidence for f in findings]},
    )
    record_event(event, findings)
    return event


def start_sniffing(filter_choice: str = "5", target_ip: str = "", session_id: int = 0,
                   stop_event=None, interface: str | None = None) -> None:
    """Run capture until stopped or the host loses its active network."""
    init_realtime_schema(); reset_state()
    if not is_network_available():
        return
    net = get_network_summary()
    iface = interface or net.get("primary_iface")
    bpf_filter = build_safe_bpf_filter(filter_choice, target_ip)
    local_stop = stop_event or threading.Event()

    def callback(packet):
        try:
            _packet_event(packet, session_id)
        except Exception:
            # A malformed packet must never terminate the capture worker.
            return

    def should_stop(_packet) -> bool:
        return local_stop.is_set()

    try:
        sniff(filter=bpf_filter or None, iface=iface, prn=callback, store=False,
              stop_filter=should_stop, timeout=1)
        while not local_stop.is_set() and is_network_available():
            sniff(filter=bpf_filter or None, iface=iface, prn=callback, store=False,
                  stop_filter=should_stop, timeout=1)
    except (PermissionError, OSError):
        return
