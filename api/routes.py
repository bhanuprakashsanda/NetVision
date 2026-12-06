from __future__ import annotations

from flask import Blueprint, jsonify, request

from analysis.anomaly_detector import AnomalyDetector
from analysis.statistics import StatisticsEngine
from capture.packet_capture import PacketCapture
from utils.network_utils import get_local_network_info

api_bp = Blueprint("api_bp", __name__)

capture = PacketCapture(max_packets=5000)


@api_bp.route("/api/interfaces", methods=["GET"])
def get_interfaces():
    interfaces = PacketCapture.get_interfaces()
    return jsonify({"interfaces": interfaces})


@api_bp.route("/api/status", methods=["GET"])
def get_status():
    return jsonify({
        "running": capture.running,
        "demo_mode": capture.demo_mode,
        "message": "DEMO MODE" if capture.demo_mode else "LIVE CAPTURE",
        "interface": "System",
    })


@api_bp.route("/api/capture/start", methods=["POST"])
def start_capture():
    payload = request.get_json(silent=True) or {}
    interface = payload.get("interface")
    demo_mode = bool(payload.get("demo_mode"))

    if capture.running:
        return jsonify({"success": False, "error": "Capture already running."}), 400

    try:
        started = capture.start(interface=interface, demo=demo_mode)
        if started:
            return jsonify({"success": True, "message": "Capture started", "demo_mode": demo_mode})
        return jsonify({"success": False, "error": "Unable to start capture."}), 500
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 500


@api_bp.route("/api/capture/stop", methods=["POST"])
def stop_capture():
    if not capture.running:
        return jsonify({"success": False, "error": "Capture is not running."}), 400
    capture.stop()
    return jsonify({"success": True, "message": "Capture stopped."})


@api_bp.route("/api/packets", methods=["GET"])
def get_packets():
    packets = capture.get_packets()
    return jsonify({"packets": packets[-200:]})


@api_bp.route("/api/statistics", methods=["GET"])
def get_statistics():
    packets = capture.get_packets()
    summary = StatisticsEngine.summarize_for_ui(packets)
    summary["alerts_count"] = len(AnomalyDetector.detect(packets))
    return jsonify(summary)


@api_bp.route("/api/alerts", methods=["GET"])
def get_alerts():
    packets = capture.get_packets()
    alerts = AnomalyDetector.detect(packets)
    return jsonify({"alerts": alerts})


@api_bp.route("/api/alerts", methods=["DELETE"])
def clear_alerts():
    capture.clear_packets()
    return jsonify({"success": True, "message": "Alerts cleared."})


@api_bp.route("/api/network-info", methods=["GET"])
def get_network_info():
    info = get_local_network_info()
    info["capture_status"] = "RUNNING" if capture.running else "STOPPED"
    return jsonify(info)
