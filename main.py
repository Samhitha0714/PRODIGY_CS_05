"""PRODIGY_CS_05 - Network Packet Analyzer Flask Application."""

from __future__ import annotations

from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

from network_analyzer import (
    PacketAnalyzerError,
    PacketCaptureManager,
    export_packets_csv,
    filter_packets,
    list_network_interfaces,
    packets_to_csv_string,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT_DIR = BASE_DIR / "outputs"


def create_app(output_dir: Path | None = None) -> Flask:
    """Create and configure the Flask application for PRODIGY_CS_05."""
    app = Flask(__name__)
    out_path = Path(output_dir) if output_dir else DEFAULT_OUTPUT_DIR
    manager = PacketCaptureManager(out_path)
    app.config["CAPTURE_MANAGER"] = manager

    @app.route("/", methods=["GET"])
    def index():
        return render_template("index.html")

    @app.route("/api/interfaces", methods=["GET"])
    def api_interfaces():
        return jsonify({"interfaces": list_network_interfaces()})

    @app.route("/api/packets", methods=["GET"])
    def api_packets():
        protocol = request.args.get("protocol", "")
        src_ip = request.args.get("src_ip", "")
        dst_ip = request.args.get("dst_ip", "")
        return jsonify(manager.get_state(protocol=protocol, src_ip=src_ip, dst_ip=dst_ip))

    @app.route("/api/start", methods=["POST"])
    def api_start():
        payload = request.get_json(silent=True) or {}
        interface = str(payload.get("interface", "")).strip()
        try:
            max_packets = int(payload.get("max_packets", 100))
            duration = int(payload.get("duration_seconds", 30))
        except (TypeError, ValueError):
            return jsonify({"error": "Packet limit and duration must be valid integers."}), 400

        try:
            state = manager.start_capture(
                interface=interface,
                max_packets=max_packets,
                duration_seconds=duration,
            )
            return jsonify({"message": f"Capture started on '{interface}'.", "state": state})
        except PacketAnalyzerError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/stop", methods=["POST"])
    def api_stop():
        state = manager.stop_capture()
        return jsonify({"message": "Packet capture stopped safely.", "state": state})

    @app.route("/api/demo", methods=["POST"])
    def api_demo():
        state = manager.load_synthetic_demo()
        return jsonify(
            {
                "message": "Loaded 6 synthetic demo packets (offline test mode).",
                "state": state,
            }
        )

    @app.route("/api/clear", methods=["POST"])
    def api_clear():
        state = manager.clear_packets()
        return jsonify({"message": "Cleared captured packet table.", "state": state})

    @app.route("/api/export", methods=["GET"])
    def api_export():
        protocol = request.args.get("protocol", "")
        src_ip = request.args.get("src_ip", "")
        dst_ip = request.args.get("dst_ip", "")
        filtered = filter_packets(
            manager.packets, protocol=protocol, src_ip=src_ip, dst_ip=dst_ip
        )
        export_packets_csv(filtered, manager.output_dir)
        csv_body = packets_to_csv_string(filtered)
        return Response(
            csv_body,
            mimetype="text/csv",
            headers={"Content-Disposition": 'attachment; filename="packet_summary.csv"'},
        )

    return app


def main() -> None:
    """Launch the PRODIGY_CS_05 Network Packet Analyzer."""
    app = create_app()
    print("Starting PRODIGY_CS_05 Network Packet Analyzer at http://127.0.0.1:5005")
    app.run(host="127.0.0.1", port=5005, debug=False)


if __name__ == "__main__":
    main()
