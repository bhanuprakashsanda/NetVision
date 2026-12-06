from analysis.statistics import StatisticsEngine


def test_statistics_summary():
    packets = [
        {"length": 100, "protocol": "TCP"},
        {"length": 200, "protocol": "UDP"},
        {"length": 300, "protocol": "TCP"},
        {"length": 400, "protocol": "ICMP"},
    ]

    summary = StatisticsEngine.build_summary(packets)
    assert summary["total_packets"] == 4
    assert summary["total_bytes"] == 1000
    assert summary["protocol_counts"]["TCP"] == 2
    assert summary["average_packet_size"] == 250.0


def test_ui_summary_calculates_recent_packets_per_second():
    packets = [
        {"timestamp": "2025-01-01T00:00:00.000"},
        {"timestamp": "2025-01-01T00:00:00.500"},
        {"timestamp": "2025-01-01T00:00:01.200"},
    ]

    summary = StatisticsEngine.summarize_for_ui(packets)

    assert summary["packets_per_second"] == 2
