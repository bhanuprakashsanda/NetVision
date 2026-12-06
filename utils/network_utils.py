import socket
import uuid
from typing import Dict, List, Optional


def get_local_network_info() -> Dict[str, Optional[str]]:
    hostname = socket.gethostname()
    try:
        local_ip = socket.gethostbyname(hostname)
    except Exception:
        local_ip = None

    try:
        mac = ':'.join(f'{byte:02x}' for byte in uuid.getnode().to_bytes(6, 'big'))
    except Exception:
        mac = None

    return {
        "hostname": hostname,
        "local_ip": local_ip,
        "mac_address": mac,
        "default_gateway": None,
        "network_interface": "System",
        "capture_status": "UNKNOWN",
    }


def normalize_protocol(protocol: Optional[str]) -> str:
    if not protocol:
        return "UNKNOWN"
    normalized = str(protocol).upper()
    if normalized in {"TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS", "ARP", "IP", "IPV4", "IPV6"}:
        return normalized
    return normalized


def sanitize_packet(packet: Dict) -> Dict:
    return {
        "timestamp": packet.get("timestamp"),
        "src_ip": packet.get("src_ip") or "Unknown",
        "dst_ip": packet.get("dst_ip") or "Unknown",
        "src_port": packet.get("src_port"),
        "dst_port": packet.get("dst_port"),
        "protocol": normalize_protocol(packet.get("protocol")),
        "length": int(packet.get("length") or 0),
        "ttl": packet.get("ttl"),
        "flags": packet.get("flags"),
        "details": packet.get("details") or {},
    }
