from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional

from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, get_if_list, sniff


class PacketCapture:
    def __init__(self, max_packets: int = 5000, on_packet=None):
        self.max_packets = max_packets
        self.on_packet = on_packet
        self._packets: Deque[Dict[str, Any]] = deque(maxlen=max_packets)
        self._next_packet_id = 0
        self._lock = threading.Lock()
        self._capture_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._running = False
        self._demo_mode = False

    @staticmethod
    def get_interfaces():
        try:
            return get_if_list()
        except Exception:
            return []

    def start(self, interface: str = None, demo: bool = False):
        if self._running:
            return False
        self._demo_mode = demo
        self._stop_event.clear()
        self._running = True

        if demo:
            self._capture_thread = threading.Thread(target=self._run_demo, daemon=True)
            self._capture_thread.start()
            return True

        self._capture_thread = threading.Thread(target=self._sniff_loop, args=(interface,), daemon=True)
        self._capture_thread.start()
        return True

    def stop(self):
        self._stop_event.set()
        self._running = False
        self._demo_mode = False
        if self._capture_thread is not None and self._capture_thread.is_alive():
            self._capture_thread.join(timeout=1)
        self._capture_thread = None

    @property
    def running(self):
        return self._running

    @property
    def demo_mode(self):
        return self._demo_mode

    def _sniff_loop(self, interface: str = None):
        try:
            sniff(iface=interface, store=False, prn=self._handle_packet, stop_filter=lambda pkt: self._stop_event.is_set(), timeout=1)
        except Exception:
            self._running = False
            self._stop_event.set()

    def _handle_packet(self, packet):
        if packet is None:
            return
        try:
            record = self._packet_to_record(packet)
        except Exception:
            return
        self._store_packet(record)

    def _store_packet(self, record: Dict[str, Any]):
        with self._lock:
            self._next_packet_id += 1
            record["id"] = self._next_packet_id
            self._packets.append(record)
        if self.on_packet is not None:
            self.on_packet(record)

    def _packet_to_record(self, packet) -> Dict[str, Any]:
        ip_layer = packet.getlayer(IP)
        tcp_layer = packet.getlayer(TCP)
        udp_layer = packet.getlayer(UDP)
        icmp_layer = packet.getlayer(ICMP)
        dns_layer = packet.getlayer(DNS)
        arp_layer = packet.getlayer(ARP)

        record = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            "src_ip": getattr(ip_layer, "src", None) or getattr(arp_layer, "psrc", None) or "Unknown",
            "dst_ip": getattr(ip_layer, "dst", None) or getattr(arp_layer, "pdst", None) or "Unknown",
            "src_port": getattr(tcp_layer, "sport", None) or getattr(udp_layer, "sport", None) or None,
            "dst_port": getattr(tcp_layer, "dport", None) or getattr(udp_layer, "dport", None) or None,
            "protocol": self._protocol_name(packet),
            "length": len(packet),
            "ttl": getattr(ip_layer, "ttl", None),
            "flags": getattr(tcp_layer, "flags", None),
            "details": {
                "dns_qname": getattr(dns_layer, "qd", None).qname.decode() if getattr(dns_layer, "qd", None) else None,
                "icmp_type": getattr(icmp_layer, "type", None),
                "ether_src": getattr(packet, "src", None),
                "ether_dst": getattr(packet, "dst", None),
            },
        }

        if record["protocol"] == "TCP":
            record["flags"] = str(getattr(tcp_layer, "flags", ""))
        if record["protocol"] == "UDP":
            record["flags"] = None
        if record["protocol"] == "ICMP":
            record["flags"] = None
        return record

    @staticmethod
    def _protocol_name(packet) -> str:
        if packet.haslayer(TCP):
            return "TCP"
        if packet.haslayer(UDP):
            return "UDP"
        if packet.haslayer(ICMP):
            return "ICMP"
        if packet.haslayer(DNS):
            return "DNS"
        if packet.haslayer(ARP):
            return "ARP"
        if packet.haslayer(IP):
            return "IP"
        return "UNKNOWN"

    def _run_demo(self):
        import random

        sample_ips = ["192.168.1.10", "10.0.0.5", "8.8.8.8", "1.1.1.1", "172.16.0.30"]
        demo_protocols = ["TCP", "UDP", "ICMP", "DNS"]
        while not self._stop_event.is_set():
            packet = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
                "src_ip": random.choice(sample_ips),
                "dst_ip": random.choice(sample_ips),
                "src_port": random.choice([1000, 12345, 80, 443, 53, 5000]),
                "dst_port": random.choice([80, 443, 53, 8080, 22]),
                "protocol": random.choice(demo_protocols),
                "length": random.randint(40, 300),
                "ttl": random.choice([32, 64, 128]),
                "flags": random.choice(["SYN", "ACK", "RST", "None"]),
                "details": {
                    "dns_qname": random.choice(["example.com", "google.com", "college.edu"]),
                    "icmp_type": random.choice([8, 0]),
                },
            }
            self._store_packet(packet)
            time.sleep(0.7)

    def get_packets(self):
        with self._lock:
            return list(self._packets)

    def clear_packets(self):
        with self._lock:
            self._packets.clear()
