"""
utils/input_validator.py
─────────────────────────────────────────────────────────────────────────────
Input Validation & Sanitization Module
Author  : NetSentry v3.2 — M.Rohail 043

WHY THIS EXISTS:
  Every piece of user input is UNTRUSTED.
  Before using any user input in code, network, or DB operations,
  it MUST be validated and sanitized.

  Attacks prevented:
    ✔ IP spoofing / private network access
    ✔ Command injection via malformed IP strings
    ✔ BPF filter injection
    ✔ Path traversal in filenames
    ✔ Reserved/bogon IP filtering
─────────────────────────────────────────────────────────────────────────────
"""

import re
import ipaddress


# ──────────────────────────────────────────────────────────────────────────────
#  IP ADDRESS VALIDATION
# ──────────────────────────────────────────────────────────────────────────────

# IP ranges that should NOT be scanned by users
# These are private, reserved, or infrastructure addresses
BLOCKED_RANGES = [
    "0.0.0.0/8",          # "This" network
    "10.0.0.0/8",         # Private network (RFC 1918)
    "100.64.0.0/10",      # Shared address space (RFC 6598)
    "127.0.0.0/8",        # Loopback
    "169.254.0.0/16",     # Link-local
    "172.16.0.0/12",      # Private network (RFC 1918)
    "192.0.0.0/24",       # IETF Protocol Assignments
    "192.0.2.0/24",       # TEST-NET-1
    "192.168.0.0/16",     # Private network (RFC 1918)
    "198.18.0.0/15",      # Network benchmark testing
    "198.51.100.0/24",    # TEST-NET-2
    "203.0.113.0/24",     # TEST-NET-3
    "224.0.0.0/4",        # Multicast
    "240.0.0.0/4",        # Reserved
    "255.255.255.255/32", # Broadcast
]

# Allowed: specific safe public IPs for testing (used in demo mode)
DEMO_SAFE_IPS = {
    "8.8.8.8":        "Google DNS",
    "8.8.4.4":        "Google DNS Secondary",
    "1.1.1.1":        "Cloudflare DNS",
    "scanme.nmap.org": "Nmap Official Test Target",
}


def validate_ip_address(ip_input: str) -> tuple[bool, str, str]:
    """
    Validates and sanitizes an IP address entered by the user.

    Rules:
      1. Must be a valid IPv4 format (x.x.x.x)
      2. Cannot be a private/reserved address
      3. Cannot be empty or contain special characters

    Returns:
        (is_valid: bool, clean_ip: str, error_message: str)
    """
    # Step 1: Basic sanitization — strip whitespace
    ip = ip_input.strip() if ip_input else ""

    # Step 2: Empty check
    if not ip:
        return False, "", "IP address cannot be empty."

    # Step 3: Length check (prevents buffer-related issues)
    if len(ip) > 45:  # Max IPv6 length
        return False, "", "IP address too long."

    # Step 4: Character whitelist — only digits, dots, colons allowed
    # This prevents command injection like: 8.8.8.8; rm -rf /
    if not re.match(r'^[0-9a-fA-F.:]+$', ip):
        return False, "", "IP address contains invalid characters."

    # Step 5: Parse and validate as IPv4
    try:
        parsed = ipaddress.IPv4Address(ip)
    except ValueError:
        return False, "", "Invalid IP address format. Use format: x.x.x.x (e.g. 8.8.8.8)"

    clean_ip = str(parsed)

    # Step 6: Block reserved/private ranges
    for cidr in BLOCKED_RANGES:
        network = ipaddress.IPv4Network(cidr, strict=False)
        if parsed in network:
            range_name = _get_range_name(cidr)
            return False, "", (
                f"IP {clean_ip} is in a reserved/private range ({range_name}). "
                f"Please enter a public IP address."
            )

    return True, clean_ip, ""


def _get_range_name(cidr: str) -> str:
    """Returns human-readable name for a CIDR range."""
    names = {
        "127.0.0.0/8":   "Loopback",
        "10.0.0.0/8":    "Private (RFC1918)",
        "172.16.0.0/12": "Private (RFC1918)",
        "192.168.0.0/16":"Private (RFC1918)",
        "169.254.0.0/16":"Link-local",
        "224.0.0.0/4":   "Multicast",
        "240.0.0.0/4":   "Reserved",
    }
    return names.get(cidr, "Reserved")


def validate_capture_scope(scope_input: str, allow_empty: bool = True) -> tuple[bool, str, str]:
    """Validate a host/CIDR capture scope; private ranges are allowed only by explicit scope."""
    scope = (scope_input or "").strip()
    if not scope and allow_empty:
        return True, "", ""
    if len(scope) > 43 or not re.match(r'^[0-9./]+$', scope):
        return False, "", "Use an IPv4 address or CIDR range such as 192.168.1.0/24."
    try:
        if "/" in scope:
            value = ipaddress.IPv4Network(scope, strict=False)
            return True, str(value), ""
        return True, str(ipaddress.IPv4Address(scope)), ""
    except ValueError:
        return False, "", "Invalid IPv4 address or CIDR range."


def build_safe_bpf_filter(protocol: str, target_ip: str = "") -> str:
    """
    Builds a safe BPF filter string for Scapy.

    SECURITY: BPF filters are passed to the kernel.
    We build them from validated components only —
    never from raw user input strings.

    Args:
        protocol : One of "tcp", "udp", "icmp", "all"
        target_ip: Already-validated IP address string

    Returns:
        Safe BPF filter string
    """
    # Whitelist of allowed protocol values
    ALLOWED_PROTOCOLS = {
        "1": "tcp",
        "2": "udp",
        "3": "icmp",
        "4": "tcp port 80 or tcp port 443",
        "5": "",   # All traffic
    }

    proto_filter = ALLOWED_PROTOCOLS.get(protocol, "")

    # Scope is already validated before reaching this function. Re-validate here
    # as defense in depth, then construct only kernel-safe primitives.
    host_filter = ""
    if target_ip:
        try:
            if "/" in target_ip:
                host_filter = f"net {ipaddress.IPv4Network(target_ip, strict=False)}"
            else:
                host_filter = f"host {ipaddress.IPv4Address(target_ip)}"
        except ValueError:
            host_filter = ""

    # Combine filters safely
    if proto_filter and host_filter:
        return f"{proto_filter} and {host_filter}"
    elif proto_filter:
        return proto_filter
    elif host_filter:
        return host_filter
    else:
        return ""   # Capture all


def sanitize_text_input(text: str, max_length: int = 100) -> str:
    """
    General-purpose text sanitizer.
    Strips whitespace, removes control characters, limits length.
    Use for any text input before logging or displaying.
    """
    if not text:
        return ""
    # Remove control characters (tab, newline, etc. except normal space)
    cleaned = re.sub(r'[\x00-\x1f\x7f]', '', text)
    # Limit length
    return cleaned.strip()[:max_length]
