"""
backend/sniffer.py — Packet capture with IP filtering & full error handling
"""
from scapy.all import sniff, IP, TCP, UDP, ICMP
from utils.logger import log_packet, log_session_start, log_session_end
from detection.detector import analyze_threats
from utils.network_check import is_network_available, get_network_summary
from utils.input_validator import build_safe_bpf_filter


def packet_callback(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        length = len(packet)
        if packet.haslayer(TCP):
            proto = "TCP"
            dport = packet[TCP].dport
        elif packet.haslayer(UDP):
            proto = "UDP"
            dport = packet[UDP].dport
        elif packet.haslayer(ICMP):
            proto = "ICMP"
            dport = 0
        else:
            proto = "OTHER"
            dport = 0

        alert = analyze_threats(packet)
        if alert:
            print(f"\033[1;31m{alert}\033[0m")
            log_packet(alert)
        else:
            msg = f"{proto}: {src_ip} -> {dst_ip} | Port:{dport} | Size:{length}B"
            print(f"[+] {msg}")
            log_packet(msg)


def start_sniffing(filter_choice: str = "5", target_ip: str = ""):
    """
    Start packet capture.
    filter_choice: protocol selector
    target_ip    : validated public IP to filter by (empty = capture all)
    """
    if not is_network_available():
        msg = "[ERROR] No network interface available."
        print(msg)
        log_packet(msg)
        return

    net = get_network_summary()
    log_session_start()
    log_packet(
        f"[INFO] Sniffing started | Interface: {net['primary_iface']} "
        f"| IP: {net['primary_ip']} | Target filter: {target_ip or 'ALL'}"
    )

    # Build safe BPF filter from validated inputs
    bpf_filter = build_safe_bpf_filter(filter_choice, target_ip)
    print(f"[*] Capture started | Filter: '{bpf_filter or 'ALL'}' | Iface: {net['primary_iface']}")

    try:
        sniff(filter=bpf_filter, prn=packet_callback, store=False)
    except PermissionError:
        msg = "[ERROR] Permission denied. Run as Administrator/root."
        print(msg)
        log_packet(msg)
    except OSError as e:
        msg = f"[ERROR] Network error: {e}"
        print(msg)
        log_packet(msg)
    except Exception as e:
        msg = f"[ERROR] Unexpected error: {e}"
        print(msg)
        log_packet(msg)
    finally:
        log_session_end()
        print("[*] Sniffing session ended.")
