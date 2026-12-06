from __future__ import annotations

from datetime import datetime
from typing import Any, Dict


class PacketAnalyzer:
    """Helper used to normalize captured packets into a consistent shape."""

    @staticmethod
    def safe_get(packet: Dict[str, Any], *keys: str, default: Any = None) -> Any:
        current = packet
        for key in keys:
            if not isinstance(current, dict) or key not in current:
                return default
            current = current[key]
        return current

    @staticmethod
    def analyze_packet(packet: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(packet, dict):
            packet = {}

        timestamp = PacketAnalyzer.safe_get(packet, "timestamp") or datetime.utcnow().isoformat()
        protocol = PacketAnalyzer.safe_get(packet, "protocol") or PacketAnalyzer.safe_get(packet, "summary") or "UNKNOWN"
        payload = {
            "timestamp": timestamp,
            "src_ip": PacketAnalyzer.safe_get(packet, "src_ip") or PacketAnalyzer.safe_get(packet, "src") or "Unknown",
            "dst_ip": PacketAnalyzer.safe_get(packet, "dst_ip") or PacketAnalyzer.safe_get(packet, "dst") or "Unknown",
            "src_port": PacketAnalyzer.safe_get(packet, "src_port") or PacketAnalyzer.safe_get(packet, "sport") or None,
            "dst_port": PacketAnalyzer.safe_get(packet, "dst_port") or PacketAnalyzer.safe_get(packet, "dport") or None,
            "protocol": str(protocol).upper(),
            "length": int(PacketAnalyzer.safe_get(packet, "length") or PacketAnalyzer.safe_get(packet, "len") or 0),
            "ttl": PacketAnalyzer.safe_get(packet, "ttl") or None,
            "flags": PacketAnalyzer.safe_get(packet, "flags") or None,
            "details": {},
        }

        payload["details"]["payload_summary"] = PacketAnalyzer.safe_get(packet, "payload_summary")
        if PacketAnalyzer.safe_get(packet, "dns_qname") is not None:
            payload["details"]["dns_qname"] = PacketAnalyzer.safe_get(packet, "dns_qname")
        if PacketAnalyzer.safe_get(packet, "icmp_type") is not None:
            payload["details"]["icmp_type"] = PacketAnalyzer.safe_get(packet, "icmp_type")
        if PacketAnalyzer.safe_get(packet, "ether_src") is not None:
            payload["details"]["ether_src"] = PacketAnalyzer.safe_get(packet, "ether_src")
        if PacketAnalyzer.safe_get(packet, "ether_dst") is not None:
            payload["details"]["ether_dst"] = PacketAnalyzer.safe_get(packet, "ether_dst")

        if payload["src_port"] is None and PacketAnalyzer.safe_get(packet, "src_port") is not None:
            payload["src_port"] = PacketAnalyzer.safe_get(packet, "src_port")
        if payload["dst_port"] is None and PacketAnalyzer.safe_get(packet, "dst_port") is not None:
            payload["dst_port"] = PacketAnalyzer.safe_get(packet, "dst_port")

        return payload
