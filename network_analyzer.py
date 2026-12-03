"""Passive, authorized network packet parser, filter, statistics, and CSV exporter.

Security & ethical safeguards:
- Passive capture only on an explicitly selected authorized interface.
- Zero packet injection, ARP spoofing, or MitM functionality.
- Never attempts to decrypt HTTPS/TLS traffic.
- Redacts sensitive payload patterns (credentials, tokens, cookies, auth headers).
- Enforces strict packet-count and capture-duration limits.
"""

from __future__ import annotations

import csv
import io
import re
import threading
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scapy.all import DNS, DNSQR, ICMP, IP, Raw, TCP, UDP, get_if_list
from scapy.layers.inet6 import IPv6

try:
    from scapy.all import AsyncSniffer
except ImportError:  # pragma: no cover
    AsyncSniffer = None

MAX_PACKETS_CAP = 500
MAX_DURATION_CAP = 120

_HTTP_PREFIXES = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"HTTP/1.",
)

_SENSITIVE_HEADER_RE = re.compile(
    r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*.*$"
)
_SENSITIVE_KV_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|access_token|api_key|apikey|sessionid)\s*=\s*[^&\s;]+"
)
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*")


class PacketAnalyzerError(ValueError):
    """Raised on invalid capture configuration, interface, or export errors."""


def list_network_interfaces() -> list[dict[str, str]]:
    """Return available network interface names and friendly descriptions."""
    interfaces: list[dict[str, str]] = []
    try:
        from scapy.interfaces import ifaces

        for iface_obj in ifaces.values():
            name = getattr(iface_obj, "network_name", None) or getattr(iface_obj, "name", "")
            desc = getattr(iface_obj, "description", "") or getattr(iface_obj, "name", name)
            if name:
                interfaces.append({"id": str(name), "label": f"{desc} ({name})" if desc != name else str(name)})
    except Exception:
        pass

    if not interfaces:
        try:
            for name in get_if_list():
                interfaces.append({"id": str(name), "label": str(name)})
        except Exception:
            pass

    return interfaces


def redact_payload(raw_bytes: bytes, protocol: str) -> str:
    """Safely format and redact sensitive tokens/credentials from packet payloads."""
    if protocol == "HTTPS/TLS":
        return "[Encrypted HTTPS/TLS payload — decryption disabled by design]"
    if not raw_bytes:
        return ""

    text = raw_bytes[:240].decode("utf-8", errors="replace")
    text = _SENSITIVE_HEADER_RE.sub(lambda m: f"{m.group(1)}: [REDACTED]", text)
    text = _SENSITIVE_KV_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)
    text = _BEARER_RE.sub("Bearer [REDACTED]", text)
    # Collapse control chars except spaces/newlines for clean display
    cleaned = "".join(ch if (32 <= ord(ch) <= 126 or ch in "\n\r\t") else "." for ch in text)
    if len(cleaned) > 160:
        cleaned = cleaned[:157] + "..."
    return cleaned


def identify_protocol(packet: Any) -> str:
    """Identify high-level protocol (TCP, UDP, ICMP, DNS, HTTP, HTTPS/TLS)."""
    if packet.haslayer(ICMP):
        return "ICMP"

    if packet.haslayer(DNS):
        return "DNS"

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        sport = int(tcp.sport)
        dport = int(tcp.dport)
        payload = bytes(packet[Raw].load) if packet.haslayer(Raw) else b""

        if 53 in (sport, dport):
            return "DNS"
        if 443 in (sport, dport) or (len(payload) >= 3 and payload[0] == 0x16 and payload[1] == 0x03):
            return "HTTPS/TLS"
        if 80 in (sport, dport) or 8080 in (sport, dport) or payload.startswith(_HTTP_PREFIXES):
            return "HTTP"
        return "TCP"

    if packet.haslayer(UDP):
        udp = packet[UDP]
        if 53 in (int(udp.sport), int(udp.dport)):
            return "DNS"
        return "UDP"

    if packet.haslayer(IPv6) and getattr(packet[IPv6], "nh", None) == 58:
        return "ICMP"

    return "OTHER"


def parse_packet(packet: Any, index: int = 1) -> dict[str, Any]:
    """Extract normalized metadata from a Scapy packet with redacted payload preview."""
    src_ip = "N/A"
    dst_ip = "N/A"
    if packet.haslayer(IP):
        src_ip = str(packet[IP].src)
        dst_ip = str(packet[IP].dst)
    elif packet.haslayer(IPv6):
        src_ip = str(packet[IPv6].src)
        dst_ip = str(packet[IPv6].dst)

    src_port: int | None = None
    dst_port: int | None = None
    flags = ""
    if packet.haslayer(TCP):
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
        flags = str(packet[TCP].flags)
    elif packet.haslayer(UDP):
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)

    protocol = identify_protocol(packet)
    raw_bytes = bytes(packet[Raw].load) if packet.haslayer(Raw) else b""
    payload_preview = redact_payload(raw_bytes, protocol)

    dns_query = ""
    if packet.haslayer(DNS) and packet.haslayer(DNSQR):
        try:
            qname = packet[DNSQR].qname
            dns_query = qname.decode("utf-8", errors="replace").rstrip(".") if isinstance(qname, bytes) else str(qname)
        except Exception:
            dns_query = ""

    ts = datetime.now(timezone.utc).isoformat()
    size_bytes = len(packet)

    detail_parts = [f"Protocol={protocol}", f"Size={size_bytes}B"]
    if flags:
        detail_parts.append(f"TCPFlags={flags}")
    if dns_query:
        detail_parts.append(f"DNSQuery={dns_query}")
    if payload_preview:
        detail_parts.append(f"Payload={payload_preview}")

    return {
        "index": index,
        "timestamp": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "size_bytes": size_bytes,
        "flags": flags,
        "dns_query": dns_query,
        "payload_preview": payload_preview,
        "summary": " | ".join(detail_parts),
    }


def filter_packets(
    packets: list[dict[str, Any]],
    *,
    protocol: str = "",
    src_ip: str = "",
    dst_ip: str = "",
) -> list[dict[str, Any]]:
    """Filter parsed packet dictionaries by protocol, source IP, and destination IP."""
    proto_filter = protocol.strip().upper()
    src_filter = src_ip.strip().lower()
    dst_filter = dst_ip.strip().lower()

    results: list[dict[str, Any]] = []
    for pkt in packets:
        if proto_filter and proto_filter != "ALL":
            if str(pkt.get("protocol", "")).upper() != proto_filter:
                continue
        if src_filter and src_filter not in str(pkt.get("src_ip", "")).lower():
            continue
        if dst_filter and dst_filter not in str(pkt.get("dst_ip", "")).lower():
            continue
        results.append(pkt)
    return results


def compute_statistics(packets: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute packet counts, byte totals, and protocol distribution summary."""
    proto_counter = Counter(str(p.get("protocol", "OTHER")) for p in packets)
    total_bytes = sum(int(p.get("size_bytes", 0)) for p in packets)
    return {
        "total_packets": len(packets),
        "total_bytes": total_bytes,
        "protocol_counts": dict(sorted(proto_counter.items())),
    }


def packets_to_csv_string(packets: list[dict[str, Any]]) -> str:
    """Serialize parsed packet summaries into CSV text."""
    fieldnames = [
        "index",
        "timestamp",
        "src_ip",
        "dst_ip",
        "protocol",
        "src_port",
        "dst_port",
        "size_bytes",
        "summary",
        "payload_preview",
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for pkt in packets:
        writer.writerow({k: pkt.get(k, "") for k in fieldnames})
    return buf.getvalue()


def export_packets_csv(
    packets: list[dict[str, Any]],
    output_dir: str | Path,
    filename: str | None = None,
) -> Path:
    """Save parsed packet summaries to a CSV file inside output_dir."""
    out_path_dir = Path(output_dir)
    out_path_dir.mkdir(parents=True, exist_ok=True)
    name = filename or f"capture_{uuid.uuid4().hex[:10]}.csv"
    safe_name = Path(name).name
    if not safe_name.endswith(".csv"):
        safe_name += ".csv"
    target = out_path_dir / safe_name
    target.write_text(packets_to_csv_string(packets), encoding="utf-8", newline="")
    return target


def build_synthetic_demo_packets() -> list[Any]:
    """Construct representative synthetic Scapy packets for offline demos and unit tests."""
    return [
        IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=51512, dport=80, flags="PA")
        / Raw(load=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer topsecret123\r\n\r\n"),
        IP(src="192.168.1.10", dst="1.1.1.1")
        / TCP(sport=51514, dport=443, flags="PA")
        / Raw(load=b"\x16\x03\x01\x00\x20EncryptedTLSClientHelloPayload"),
        IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=53421, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="prodigyinfotech.dev")),
        IP(src="192.168.1.10", dst="192.168.1.1")
        / ICMP(type=8, code=0),
        IP(src="10.0.0.5", dst="10.0.0.20")
        / UDP(sport=40000, dport=9000)
        / Raw(load=b"status=ok&token=abc999xyz"),
        IP(src="172.16.0.8", dst="172.16.0.1")
        / TCP(sport=60210, dport=22, flags="S"),
    ]


class PacketCaptureManager:
    """Thread-safe passive Scapy capture manager with strict bounds and safe stop."""

    def __init__(self, output_dir: str | Path) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.packets: list[dict[str, Any]] = []
        self.capturing: bool = False
        self.selected_interface: str = ""
        self.last_error: str = ""
        self._sniffer: Any = None
        self._timer: threading.Timer | None = None

    def start_capture(
        self,
        interface: str,
        max_packets: int = 100,
        duration_seconds: int = 30,
    ) -> dict[str, Any]:
        """Start bounded passive packet capture on the explicitly selected interface."""
        iface_clean = str(interface or "").strip()
        if not iface_clean:
            raise PacketAnalyzerError("Please select an authorized network interface first.")

        available = {item["id"] for item in list_network_interfaces()}
        if available and iface_clean not in available:
            raise PacketAnalyzerError(
                f"Interface '{iface_clean}' is not among currently available local interfaces."
            )

        if not isinstance(max_packets, int) or max_packets < 1 or max_packets > MAX_PACKETS_CAP:
            raise PacketAnalyzerError(
                f"Max packets must be an integer between 1 and {MAX_PACKETS_CAP}."
            )
        if not isinstance(duration_seconds, int) or duration_seconds < 1 or duration_seconds > MAX_DURATION_CAP:
            raise PacketAnalyzerError(
                f"Capture duration must be between 1 and {MAX_DURATION_CAP} seconds."
            )
        if AsyncSniffer is None:
            raise PacketAnalyzerError("Scapy AsyncSniffer is unavailable in this environment.")

        with self._lock:
            if self.capturing:
                raise PacketAnalyzerError("A capture session is already running. Stop it first.")
            self.last_error = ""
            self.selected_interface = iface_clean

            def _on_packet(pkt: Any) -> None:
                with self._lock:
                    if not self.capturing or len(self.packets) >= max_packets:
                        return
                    parsed = parse_packet(pkt, index=len(self.packets) + 1)
                    self.packets.append(parsed)
                    if len(self.packets) >= max_packets:
                        self._stop_locked()

            try:
                self._sniffer = AsyncSniffer(
                    iface=iface_clean,
                    prn=_on_packet,
                    store=False,
                    count=max_packets,
                )
                self._sniffer.start()
                time.sleep(0.05)
                if hasattr(self._sniffer, "exception") and self._sniffer.exception:
                    raise self._sniffer.exception
                self.capturing = True
                self._timer = threading.Timer(duration_seconds, self.stop_capture)
                self._timer.daemon = True
                self._timer.start()
            except PermissionError as exc:
                self.capturing = False
                self._sniffer = None
                msg = (
                    "Administrator / elevated privileges are required for live packet capture. "
                    "On Windows, install Npcap and run PowerShell as Administrator."
                )
                self.last_error = msg
                raise PacketAnalyzerError(msg) from exc
            except Exception as exc:
                self.capturing = False
                self._sniffer = None
                msg = (
                    f"Unable to capture on '{iface_clean}': {exc}. "
                    "Ensure Npcap is installed and run with Administrator privileges."
                )
                self.last_error = msg
                raise PacketAnalyzerError(msg) from exc

        return self.get_state()

    def _stop_locked(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self._sniffer is not None:
            try:
                if getattr(self._sniffer, "running", False):
                    self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None
        self.capturing = False

    def stop_capture(self) -> dict[str, Any]:
        """Safely stop any active capture session."""
        with self._lock:
            self._stop_locked()
        return self.get_state()

    def load_synthetic_demo(self) -> dict[str, Any]:
        """Load offline synthetic packets for safe non-privileged demonstration."""
        with self._lock:
            if self.capturing:
                self._stop_locked()
            demo_pkts = build_synthetic_demo_packets()
            start_idx = len(self.packets) + 1
            for offset, raw_pkt in enumerate(demo_pkts):
                self.packets.append(parse_packet(raw_pkt, index=start_idx + offset))
            self.last_error = ""
        return self.get_state()

    def clear_packets(self) -> dict[str, Any]:
        """Clear captured packet list."""
        with self._lock:
            self.packets.clear()
            self.last_error = ""
        return self.get_state()

    def get_state(
        self,
        *,
        protocol: str = "",
        src_ip: str = "",
        dst_ip: str = "",
    ) -> dict[str, Any]:
        """Return capture status, filtered packets, and summary statistics."""
        with self._lock:
            all_packets = list(self.packets)
            capturing = self.capturing
            iface = self.selected_interface
            last_error = self.last_error

        filtered = filter_packets(all_packets, protocol=protocol, src_ip=src_ip, dst_ip=dst_ip)
        stats = compute_statistics(filtered)
        return {
            "capturing": capturing,
            "selected_interface": iface,
            "total_captured": len(all_packets),
            "filtered_count": len(filtered),
            "packets": filtered,
            "statistics": stats,
            "last_error": last_error,
        }
