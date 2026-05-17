"""utils/network_check.py — Cross-platform network detection (psutil)"""
import socket
import psutil


def get_active_interfaces() -> list:
    try:
        stats  = psutil.net_if_stats()
        addrs  = psutil.net_if_addrs()
        active = []
        for iface_name, iface_stat in stats.items():
            if not iface_stat.isup:
                continue
            if "loopback" in iface_name.lower() or iface_name == "lo":
                continue
            if iface_name in addrs:
                for addr in addrs[iface_name]:
                    if addr.family == socket.AF_INET:
                        ip = addr.address
                        if not ip.startswith("127.") and not ip.startswith("169.254."):
                            active.append(iface_name)
                            break
        return active
    except Exception:
        return []


def get_interface_ip(iface: str):
    try:
        addrs = psutil.net_if_addrs()
        if iface not in addrs:
            return None
        for addr in addrs[iface]:
            if addr.family == socket.AF_INET:
                ip = addr.address
                if not ip.startswith("127.") and not ip.startswith("169.254."):
                    return ip
        return None
    except Exception:
        return None


def is_network_available() -> bool:
    return len(get_active_interfaces()) > 0


def get_network_summary() -> dict:
    interfaces = get_active_interfaces()
    summary = {"available": False, "interfaces": interfaces,
                "primary_ip": None, "primary_iface": None}
    for iface in interfaces:
        ip = get_interface_ip(iface)
        if ip:
            summary.update({"available": True, "primary_ip": ip, "primary_iface": iface})
            break
    return summary
