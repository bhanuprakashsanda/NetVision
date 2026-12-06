from analysis.packet_analyzer import PacketAnalyzer


def test_tcp_packet_analysis():
    packet = {
        "timestamp": "2024-01-01T00:00:00Z",
        "src_ip": "192.168.1.10",
        "dst_ip": "8.8.8.8",
        "src_port": 50000,
        "dst_port": 443,
        "protocol": "TCP",
        "length": 128,
        "ttl": 64,
        "flags": "SYN",
    }
    result = PacketAnalyzer.analyze_packet(packet)
    assert result["protocol"] == "TCP"
    assert result["src_ip"] == "192.168.1.10"
    assert result["dst_port"] == 443
    assert result["length"] == 128


def test_udp_packet_analysis():
    packet = {
        "timestamp": "2024-01-01T00:00:01Z",
        "src_ip": "10.0.0.2",
        "dst_ip": "8.8.8.8",
        "src_port": 5353,
        "dst_port": 53,
        "protocol": "UDP",
        "length": 84,
        "ttl": 128,
    }
    result = PacketAnalyzer.analyze_packet(packet)
    assert result["protocol"] == "UDP"
    assert result["dst_port"] == 53
    assert result["length"] == 84


def test_icmp_packet_analysis():
    packet = {
        "timestamp": "2024-01-01T00:00:02Z",
        "src_ip": "192.168.1.5",
        "dst_ip": "1.1.1.1",
        "protocol": "ICMP",
        "length": 40,
        "ttl": 64,
    }
    result = PacketAnalyzer.analyze_packet(packet)
    assert result["protocol"] == "ICMP"
    assert result["src_ip"] == "192.168.1.5"
    assert result["ttl"] == 64


def test_dns_packet_analysis():
    packet = {
        "timestamp": "2024-01-01T00:00:03Z",
        "src_ip": "10.0.0.5",
        "dst_ip": "8.8.8.8",
        "src_port": 12345,
        "dst_port": 53,
        "protocol": "DNS",
        "length": 100,
        "ttl": 64,
        "dns_qname": "example.com",
    }
    result = PacketAnalyzer.analyze_packet(packet)
    assert result["protocol"] == "DNS"
    assert result["details"]["dns_qname"] == "example.com"


def test_missing_fields_are_handled():
    packet = {"timestamp": "2024-01-01T00:00:04Z"}
    result = PacketAnalyzer.analyze_packet(packet)
    assert result["src_ip"] in (None, "Unknown")
    assert result["protocol"] in ("UNKNOWN", "None")
    assert result["length"] >= 0
