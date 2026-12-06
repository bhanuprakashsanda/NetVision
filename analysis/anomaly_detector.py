from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List


class AnomalyDetector:
    @staticmethod
    def _parse_time(value: Any) -> float:
        if value is None:
            return 0.0
        try:
            return float(value)
        except (TypeError, ValueError):
            try:
                if isinstance(value, str):
                    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
            except ValueError:
                return 0.0
        return 0.0

    @staticmethod
    def detect(packets: List[Dict[str, Any]], threshold_per_second: int = 5, port_scan_threshold: int = 10,
               traffic_spike_threshold: int = 2000, traffic_window_seconds: int = 10) -> List[Dict[str, Any]]:
        alerts: List[Dict[str, Any]] = []
        if not packets:
            return alerts

        by_source: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for packet in packets:
            src = packet.get("src_ip") or "Unknown"
            by_source[src].append(packet)

        for source, source_packets in by_source.items():
            source_packets = sorted(source_packets, key=lambda item: AnomalyDetector._parse_time(item.get("timestamp")))
            per_second = len(source_packets)
            if per_second > threshold_per_second:
                alerts.append({
                    "source_ip": source,
                    "type": "High packet rate",
                    "description": f"High packet rate detected from {source}.",
                    "severity": "WARNING",
                    "timestamp": source_packets[-1].get("timestamp") or datetime.utcnow().isoformat(),
                })

            ports = {packet.get("dst_port") for packet in source_packets if packet.get("dst_port") is not None}
            if len(ports) >= port_scan_threshold:
                alerts.append({
                    "source_ip": source,
                    "type": "Possible Port Scan",
                    "description": f"{source} contacted many destination ports in a short period.",
                    "severity": "HIGH",
                    "timestamp": source_packets[-1].get("timestamp") or datetime.utcnow().isoformat(),
                })

        timestamped = sorted(packets, key=lambda item: AnomalyDetector._parse_time(item.get("timestamp")))
        if timestamped:
            for index in range(4, len(timestamped)):
                recent_window = timestamped[index - 4:index + 1]
                baseline_window = timestamped[max(0, index - 8):index]
                current_bytes = sum(int(item.get("length", 0) or 0) for item in recent_window)
                baseline_bytes = sum(int(item.get("length", 0) or 0) for item in baseline_window)

                if current_bytes > traffic_spike_threshold and baseline_bytes > 0 and current_bytes > baseline_bytes * 1.2:
                    packet = recent_window[-1]
                    alerts.append({
                        "source_ip": packet.get("src_ip") or "Unknown",
                        "type": "Traffic Spike",
                        "description": "Unusual traffic spike detected compared with recent baseline.",
                        "severity": "WARNING",
                        "timestamp": packet.get("timestamp") or datetime.utcnow().isoformat(),
                    })
                    break

        unique_alerts: List[Dict[str, Any]] = []
        seen = set()
        for alert in alerts:
            key = (alert.get("source_ip"), alert.get("type"), alert.get("timestamp"))
            if key not in seen:
                seen.add(key)
                unique_alerts.append(alert)
        return unique_alerts
