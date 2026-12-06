from analysis.anomaly_detector import AnomalyDetector


def test_normal_traffic_has_no_alerts():
    packets = [
        {"src_ip": "192.168.1.10", "length": 80, "timestamp": "2024-01-01T00:00:00Z"},
        {"src_ip": "192.168.1.10", "length": 80, "timestamp": "2024-01-01T00:00:01Z"},
        {"src_ip": "192.168.1.11", "length": 90, "timestamp": "2024-01-01T00:00:02Z"},
    ]
    alerts = AnomalyDetector.detect(packets)
    assert alerts == []


def test_high_packet_rate_alert():
    packets = [
        {"src_ip": "10.0.0.5", "length": 80, "timestamp": "2024-01-01T00:00:00Z"},
        {"src_ip": "10.0.0.5", "length": 80, "timestamp": "2024-01-01T00:00:00.1Z"},
        {"src_ip": "10.0.0.5", "length": 80, "timestamp": "2024-01-01T00:00:00.2Z"},
        {"src_ip": "10.0.0.5", "length": 80, "timestamp": "2024-01-01T00:00:00.3Z"},
        {"src_ip": "10.0.0.5", "length": 80, "timestamp": "2024-01-01T00:00:00.4Z"},
    ]
    alerts = AnomalyDetector.detect(packets, threshold_per_second=3)
    assert any(alert["type"] == "High packet rate" for alert in alerts)


def test_multiple_ports_from_one_source():
    packets = []
    for port in range(20, 35):
        packets.append({"src_ip": "192.168.1.25", "dst_port": port, "timestamp": "2024-01-01T00:00:00Z"})
    alerts = AnomalyDetector.detect(packets, port_scan_threshold=5)
    assert any(alert["type"] == "Possible Port Scan" for alert in alerts)


def test_traffic_spike_alert():
    packets = [
        {"src_ip": "192.168.1.50", "length": 500, "timestamp": "2024-01-01T00:00:00Z"},
        {"src_ip": "192.168.1.50", "length": 500, "timestamp": "2024-01-01T00:00:01Z"},
        {"src_ip": "192.168.1.50", "length": 500, "timestamp": "2024-01-01T00:00:02Z"},
        {"src_ip": "192.168.1.50", "length": 500, "timestamp": "2024-01-01T00:00:03Z"},
        {"src_ip": "192.168.1.50", "length": 500, "timestamp": "2024-01-01T00:00:04Z"},
    ]
    alerts = AnomalyDetector.detect(packets, traffic_spike_threshold=1000)
    assert any(alert["type"] == "Traffic Spike" for alert in alerts)
