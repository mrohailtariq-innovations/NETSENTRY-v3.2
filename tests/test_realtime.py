import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from utils.input_validator import validate_capture_scope, build_safe_bpf_filter
from detection.detector import analyze_threats, reset_state
from realtime.events import NetworkEvent, DetectionFinding


class FakeLayer:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class FakePacket:
    def __init__(self, kind="TCP", dport=443, sport=50000, flags="S"):
        self.ip = FakeLayer(src="10.0.0.2", dst="10.0.0.3")
        self.tcp = FakeLayer(sport=sport, dport=dport, flags=flags)
        self.udp = FakeLayer(sport=sport, dport=dport)
        self.kind = kind
    def haslayer(self, value):
        name = getattr(value, "__name__", "")
        return name == "IP" or (name == self.kind)
    def __getitem__(self, value):
        name = getattr(value, "__name__", "")
        return self.ip if name == "IP" else (self.tcp if name == "TCP" else self.udp)
    def __len__(self):
        return 64


class RealtimeTests(unittest.TestCase):
    def setUp(self):
        reset_state()

    def test_scope_validation_and_safe_bpf(self):
        ok, scope, error = validate_capture_scope("192.168.1.10/24")
        self.assertTrue(ok, error)
        self.assertEqual(scope, "192.168.1.0/24")
        self.assertEqual(build_safe_bpf_filter("1", scope), "tcp and net 192.168.1.0/24")
        self.assertFalse(validate_capture_scope("192.168.1.0/24; rm -rf /")[0])

    def test_suspicious_port_is_structured(self):
        findings = analyze_threats(FakePacket(dport=4444, flags="A"))
        self.assertTrue(findings)
        self.assertEqual(findings[0].rule_id, "SUSPICIOUS_PORT")
        self.assertIn("4444", findings[0].message)

    def test_tcp_scan_uses_rolling_unique_ports(self):
        for port in range(1000, 1010):
            findings = analyze_threats(FakePacket(dport=port, flags="A"))
        self.assertTrue(any(f.rule_id == "TCP_PORT_SCAN" for f in findings))

    def test_event_serializes(self):
        event = NetworkEvent(session_id=1, src_ip="1.1.1.1", dst_ip="2.2.2.2", protocol="TCP", packet_length=64)
        payload = event.to_json()
        self.assertIn('"session_id":1', payload)
        self.assertIn('"protocol":"TCP"', payload)


if __name__ == "__main__":
    unittest.main()
