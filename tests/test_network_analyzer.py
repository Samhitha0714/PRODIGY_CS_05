"""Automated test suite for PRODIGY_CS_05 (Network Packet Analyzer).

All tests use synthetic Scapy packets and require zero administrator privileges.
"""

import csv
import io
from pathlib import Path

import pytest
from scapy.all import DNS, DNSQR, ICMP, IP, Raw, TCP, UDP

from main import create_app
from network_analyzer import (
    PacketAnalyzerError,
    PacketCaptureManager,
    build_synthetic_demo_packets,
    compute_statistics,
    export_packets_csv,
    filter_packets,
    identify_protocol,
    parse_packet,
    redact_payload,
)


class TestPacketParsingAndSecurity:
    def test_identifies_all_supported_protocols(self):
        http_pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=50000, dport=80) / Raw(load=b"GET / HTTP/1.1\r\n")
        tls_pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=50001, dport=443) / Raw(load=b"\x16\x03\x01Hello")
        dns_pkt = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=51000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
        icmp_pkt = IP(src="10.0.0.1", dst="10.0.0.2") / ICMP()
        tcp_pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=50002, dport=22)
        udp_pkt = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=40000, dport=9000)

        assert identify_protocol(http_pkt) == "HTTP"
        assert identify_protocol(tls_pkt) == "HTTPS/TLS"
        assert identify_protocol(dns_pkt) == "DNS"
        assert identify_protocol(icmp_pkt) == "ICMP"
        assert identify_protocol(tcp_pkt) == "TCP"
        assert identify_protocol(udp_pkt) == "UDP"

    def test_extracts_ips_ports_size_and_timestamp(self):
        pkt = IP(src="192.168.10.5", dst="172.16.0.10") / TCP(sport=54321, dport=8080) / Raw(load=b"GET /api HTTP/1.1")
        parsed = parse_packet(pkt, index=1)

        assert parsed["src_ip"] == "192.168.10.5"
        assert parsed["dst_ip"] == "172.16.0.10"
        assert parsed["src_port"] == 54321
        assert parsed["dst_port"] == 8080
        assert parsed["protocol"] == "HTTP"
        assert parsed["size_bytes"] == len(pkt)
        assert parsed["timestamp"].endswith("+00:00")

    def test_redacts_sensitive_payload_and_never_decrypts_tls(self):
        http_payload = b"POST /login HTTP/1.1\r\nAuthorization: Bearer mysecrettoken\r\nCookie: session=abc\r\n\r\npassword=hunter2&token=xyz"
        redacted = redact_payload(http_payload, "HTTP")
        assert "mysecrettoken" not in redacted
        assert "hunter2" not in redacted
        assert "[REDACTED]" in redacted

        tls_redacted = redact_payload(b"\x16\x03\x01secretbytes", "HTTPS/TLS")
        assert "decryption disabled" in tls_redacted.lower()
        assert "secretbytes" not in tls_redacted

    def test_filtering_statistics_and_csv_export(self, tmp_path: Path):
        parsed = [parse_packet(p, index=i + 1) for i, p in enumerate(build_synthetic_demo_packets())]
        assert len(parsed) == 6

        dns_only = filter_packets(parsed, protocol="DNS")
        assert len(dns_only) == 1
        assert dns_only[0]["dst_ip"] == "8.8.8.8"

        src_filtered = filter_packets(parsed, src_ip="10.0.0.5")
        assert len(src_filtered) == 1
        assert src_filtered[0]["protocol"] == "UDP"

        stats = compute_statistics(parsed)
        assert stats["total_packets"] == 6
        assert stats["total_bytes"] > 0
        assert stats["protocol_counts"]["HTTP"] == 1
        assert stats["protocol_counts"]["HTTPS/TLS"] == 1

        csv_path = export_packets_csv(parsed, tmp_path / "outputs", "test_export.csv")
        assert csv_path.exists()
        rows = list(csv.DictReader(io.StringIO(csv_path.read_text(encoding="utf-8"))))
        assert len(rows) == 6
        assert rows[0]["protocol"] == "HTTP"

    def test_rejects_empty_interface_and_out_of_bounds_limits(self, tmp_path: Path):
        mgr = PacketCaptureManager(tmp_path / "outputs")
        with pytest.raises(PacketAnalyzerError):
            mgr.start_capture(interface="")
        with pytest.raises(PacketAnalyzerError):
            mgr.start_capture(interface="nonexistent_iface_999", max_packets=9999)


class TestPacketAnalyzerWebApp:
    @pytest.fixture
    def client(self, tmp_path: Path):
        app = create_app(output_dir=tmp_path / "outputs")
        app.config["TESTING"] = True
        with app.test_client() as c:
            yield c

    def test_demo_filter_stats_export_and_clear_endpoints(self, client):
        demo = client.post("/api/demo")
        assert demo.status_code == 200
        state = demo.get_json()["state"]
        assert state["total_captured"] == 6

        filtered = client.get("/api/packets?protocol=HTTPS/TLS")
        assert filtered.status_code == 200
        assert filtered.get_json()["filtered_count"] == 1

        export_resp = client.get("/api/export?protocol=DNS")
        assert export_resp.status_code == 200
        rows = list(csv.DictReader(io.StringIO(export_resp.data.decode("utf-8"))))
        assert len(rows) == 1
        assert rows[0]["protocol"] == "DNS"

        cleared = client.post("/api/clear")
        assert cleared.status_code == 200
        assert cleared.get_json()["state"]["total_captured"] == 0

    def test_start_capture_requires_interface(self, client):
        resp = client.post("/api/start", json={"interface": "", "max_packets": 10, "duration_seconds": 5})
        assert resp.status_code == 400
        assert "error" in resp.get_json()
