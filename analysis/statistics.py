from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any, Dict, List


class StatisticsEngine:
    @staticmethod
    def _packets_per_second(packets: List[Dict[str, Any]]) -> int:
        timestamps = []
        for packet in packets:
            value = packet.get("timestamp")
            if not isinstance(value, str):
                continue
            try:
                timestamps.append(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())
            except ValueError:
                continue

        if not timestamps:
            return 0

        latest = max(timestamps)
        return sum(latest - timestamp < 1 for timestamp in timestamps)

    @staticmethod
    def build_summary(packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        total_packets = len(packets)
        total_bytes = sum(int(packet.get("length", 0) or 0) for packet in packets)
        protocol_counts = Counter()
        for packet in packets:
            protocol = str(packet.get("protocol") or "UNKNOWN").upper()
            protocol_counts[protocol] += 1

        if total_packets:
            average_packet_size = total_bytes / total_packets
        else:
            average_packet_size = 0.0

        return {
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "average_packet_size": average_packet_size,
            "protocol_counts": dict(protocol_counts),
            "max_packet_size": max((int(packet.get("length", 0) or 0) for packet in packets), default=0),
            "min_packet_size": min((int(packet.get("length", 0) or 0) for packet in packets), default=0),
        }

    @staticmethod
    def summarize_for_ui(packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        summary = StatisticsEngine.build_summary(packets)
        counts = summary["protocol_counts"]
        total = max(summary["total_packets"], 1)
        return {
            **summary,
            "tcp_count": counts.get("TCP", 0),
            "udp_count": counts.get("UDP", 0),
            "icmp_count": counts.get("ICMP", 0),
            "packets_per_second": StatisticsEngine._packets_per_second(packets),
            "protocol_percentages": {k: round((v / total) * 100, 2) for k, v in counts.items()},
        }
