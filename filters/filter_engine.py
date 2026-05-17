"""filters/filter_engine.py — BPF filter selector"""

FILTER_MAP = {
    "1": "tcp",
    "2": "udp",
    "3": "icmp",
    "4": "tcp port 80 or tcp port 443",
    "5": "",
}


def get_filter_string(choice: str) -> str:
    return FILTER_MAP.get(choice, "")
