"""Structured events shared by capture, detection, storage, and dashboard layers."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
import json
import uuid


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(slots=True)
class NetworkEvent:
    session_id: int
    src_ip: str
    dst_ip: str
    protocol: str
    packet_length: int
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str = ""
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: str = field(default_factory=utc_now)
    event_type: str = "packet"
    severity: str = "info"
    rule_id: str = ""
    confidence: float = 0.0
    message: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), default=str)


@dataclass(slots=True)
class DetectionFinding:
    rule_id: str
    severity: str
    confidence: float
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

def max_severity(values: list[str]) -> str:
    return max(values or ["info"], key=lambda item: SEVERITY_ORDER.get(item.lower(), 0)).lower()
