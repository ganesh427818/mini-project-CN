"""
===============================================================================
Real-Time Interactive Cyber Operations Center (SOC) Dashboard & Controller
===============================================================================
Technology Stack:
  - Backend: Flask 3.x + Flask-SocketIO (WebSocket streaming)
  - Concurrency: Background worker thread for 1Hz metrics telemetry
  - Packet Ingestion: Decoupled Scapy SnifferController (sniffer_thread.py)
  - REST & WebSocket APIs for real-time control, threshold tuning, and audit exports
===============================================================================
"""

import csv
import io
import os
import sys
import threading
import time
from typing import Any, Dict

from flask import Flask, Response, jsonify, render_template, request, send_file
from flask_socketio import SocketIO, emit

from sniffer_thread import SnifferController, is_admin
from target_server import TargetServer
from real_attack_simulator import (
    send_real_credential_post,
    run_real_dos_flood,
    run_real_port_scan,
    run_all_attacks,
)

# Initialize Flask Application
app = Flask(__name__, static_folder="static", template_folder="templates")
app.config["SECRET_KEY"] = os.urandom(24).hex()

# Initialize Flask-SocketIO with threading mode for high-concurrency cross-platform stability
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# Shared Sniffer Controller Instance
LOG_FILE_PATH = "ids_alerts.log"
controller: SnifferController = None  # type: ignore[assignment]


def on_alert_dispatched(alert: Dict[str, Any]) -> None:
    """Dispatches high-priority alert directly to all connected WebSocket clients."""
    try:
        socketio.emit("new_alert", alert)
    except Exception as e:
        print(f"[!] WebSocket alert emission error: {e}")


def on_packet_captured(packet: Dict[str, Any]) -> None:
    """Pushes every captured packet instantly to the browser (Wireshark-style live stream)."""
    try:
        socketio.emit("new_packet", packet)
    except Exception:
        pass


# Initialize global controller
controller = SnifferController(
    dos_threshold=500,
    scan_threshold=15,
    window_duration=10.0,
    log_file=LOG_FILE_PATH,
    on_alert_callback=on_alert_dispatched,
    on_packet_callback=on_packet_captured,
)

# Target Server for Live Interactive Testing on Real Port
target_server = TargetServer(host="127.0.0.1", port=9999, controller=controller)
try:
    target_server.start()
except Exception as e:
    print(f"[!] Target server auto-start notice: {e}")


# =============================================================================
# Background Telemetry Broadcaster (1Hz Heartbeat)
# =============================================================================
def background_telemetry_loop() -> None:
    """
    Asynchronous telemetry loop pushing rolling metrics and chart updates
    to connected SOC dashboard clients at a steady 1-second cadence.
    """
    print("[+] SOC Telemetry broadcaster started (1Hz cadence).")
    while True:
        try:
            time.sleep(1.0)
            metrics_snapshot = controller.get_dashboard_metrics()
            socketio.emit("metrics_update", metrics_snapshot)
        except Exception as e:
            print(f"[!] Telemetry broadcast loop warning: {e}")
            time.sleep(2.0)


# =============================================================================
# Web Dashboard HTTP Routes
# =============================================================================
@app.route("/")
def index():
    """Renders the Dark SOC Cyber Operations Center Dashboard."""
    return render_template(
        "index.html",
        is_admin=is_admin(),
        dos_threshold=controller.dos_threshold,
        scan_threshold=controller.scan_threshold,
    )


@app.route("/api/status", methods=["GET"])
def get_status():
    """REST endpoint returning current capture status and metrics snapshot."""
    return jsonify(controller.get_dashboard_metrics())


@app.route("/api/interfaces", methods=["GET"])
def get_interfaces():
    """REST endpoint listing all discovered network adapters."""
    interfaces = SnifferController.get_available_interfaces()
    return jsonify({"interfaces": interfaces, "is_admin": is_admin()})


@app.route("/api/export-alerts", methods=["GET"])
def export_alerts_csv():
    """Generates and serves a dynamic CSV file containing all flagged threat alerts."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Alert ID",
        "Timestamp",
        "Alert Type",
        "Severity",
        "Attacker IP",
        "Victim Endpoint",
        "Evidence / Payload Details",
    ])

    alerts = list(controller.threat_alerts)
    for a in alerts:
        writer.writerow([
            a.get("id"),
            a.get("timestamp"),
            a.get("alert_type"),
            a.get("severity"),
            a.get("attacker_ip"),
            a.get("victim"),
            a.get("evidence"),
        ])

    csv_data = output.getvalue()
    output.close()

    filename = f"ids_threat_alerts_{int(time.time())}.csv"
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/api/export-log", methods=["GET"])
def export_log_file():
    """Streams the raw persistent audit log file (ids_alerts.log)."""
    if os.path.exists(LOG_FILE_PATH):
        return send_file(
            LOG_FILE_PATH,
            as_attachment=True,
            download_name="ids_alerts.log",
            mimetype="text/plain",
        )
    return jsonify({"error": "No audit log file exists yet."}), 404


@app.route("/api/clear", methods=["POST"])
def clear_dashboard_api():
    """REST endpoint to reset dashboard metrics and clear memory buffers."""
    controller.clear_dashboard_data()
    socketio.emit("data_cleared")
    return jsonify({"status": "success", "message": "Dashboard data cleared."})


@app.route("/api/target/status", methods=["GET"])
def get_target_status():
    """Returns real-time status of the local HTTP target server."""
    return jsonify(target_server.get_status())


@app.route("/api/target/start", methods=["POST"])
def start_target_server_api():
    """Starts the real HTTP target server on port 9999."""
    data = request.get_json(silent=True) or {}
    port = int(data.get("port", 9999))
    target_server.port = port
    success, msg = target_server.start()
    status = target_server.get_status()
    socketio.emit("target_server_changed", status)
    return jsonify({"success": success, "message": msg, "target_server": status})


@app.route("/api/target/stop", methods=["POST"])
def stop_target_server_api():
    """Stops the real HTTP target server."""
    success, msg = target_server.stop()
    status = target_server.get_status()
    socketio.emit("target_server_changed", status)
    return jsonify({"success": success, "message": msg, "target_server": status})


# =============================================================================
# WebSocket Event Handlers
# =============================================================================
@socketio.on("connect")
def handle_connect():
    """Client connection event: sends initial state, active interfaces, and target status."""
    interfaces = SnifferController.get_available_interfaces()
    initial_metrics = controller.get_dashboard_metrics()
    emit("init_state", {
        "interfaces": interfaces,
        "is_admin": is_admin(),
        "metrics": initial_metrics,
        "target_server": target_server.get_status(),
    })


@socketio.on("start_capture")
def handle_start_capture(data: Dict[str, Any]):
    """Activates the background packet capture thread on the chosen interface."""
    iface = data.get("interface", "default")
    success, message = controller.start_sniffing(iface=iface)
    emit("capture_status_change", {
        "success": success,
        "message": message,
        "is_running": controller.is_running(),
        "interface": iface,
    }, broadcast=True)


@socketio.on("stop_capture")
def handle_stop_capture():
    """Halts the background packet capture thread."""
    success, message = controller.stop_sniffing()
    emit("capture_status_change", {
        "success": success,
        "message": message,
        "is_running": controller.is_running(),
    }, broadcast=True)


@socketio.on("update_thresholds")
def handle_update_thresholds(data: Dict[str, Any]):
    """Dynamically tunes IDS heuristic thresholds in real time."""
    dos_t = data.get("dos_threshold")
    scan_t = data.get("scan_threshold")
    controller.update_thresholds(dos_threshold=dos_t, scan_threshold=scan_t)
    emit("thresholds_updated", {
        "dos_threshold": controller.dos_threshold,
        "scan_threshold": controller.scan_threshold,
    }, broadcast=True)


@socketio.on("clear_data")
def handle_clear_data():
    """Resets memory buffers, graphs, and metric counters."""
    controller.clear_dashboard_data()
    emit("data_cleared", broadcast=True)


@socketio.on("target_server_toggle")
def handle_target_server_toggle(data: Dict[str, Any]):
    """Toggles target server start/stop from the dashboard."""
    port = int(data.get("port", 9999))
    if target_server.is_running():
        success, msg = target_server.stop()
    else:
        target_server.port = port
        success, msg = target_server.start()
    status = target_server.get_status()
    emit("target_server_changed", status, broadcast=True)


@socketio.on("trigger_real_attack")
def handle_trigger_real_attack(data: Dict[str, Any]):
    """
    Executes real network socket and HTTP requests against the live target server.
    All packets are real TCP packets transmitted across local network sockets!
    """
    mode = data.get("mode", "creds")
    target_port = target_server.port if target_server.is_running() else int(data.get("port", 9999))
    target_host = "127.0.0.1"

    def run_real_attack_task():
        print(f"[*] Starting real socket attack: mode={mode} against {target_host}:{target_port}")
        if mode in ["all", "creds"]:
            send_real_credential_post(host=target_host, port=target_port)
            time.sleep(0.5)

        if mode in ["all", "scan"]:
            run_real_port_scan(host=target_host, start_port=1, end_port=30, controller=controller)
            time.sleep(0.5)

        if mode in ["all", "dos"]:
            count = controller.dos_threshold + 60
            run_real_dos_flood(host=target_host, port=target_port, packet_count=count, controller=controller)

        print("[+] Real attack task completed.")
        socketio.emit("real_attack_completed", {"mode": mode})

    threading.Thread(target=run_real_attack_task, daemon=True).start()
    emit("real_attack_started", {"mode": mode, "port": target_port})





# =============================================================================
# Main Entry Point
# =============================================================================
def main():
    """Launches the Flask-SocketIO SOC Dashboard Web Application."""
    # Spawn background telemetry heartbeat
    socketio.start_background_task(background_telemetry_loop)

    port = 5000
    host = "0.0.0.0"

    print("=" * 70)
    print("   CYBER OPERATIONS CENTER (SOC) - REAL-TIME IDS DASHBOARD")
    print("=" * 70)
    print(f" Local Web Access   : http://127.0.0.1:{port}")
    print(f" Network Web Access : http://localhost:{port}")
    print(f" Administrator Mode : {'ENABLED' if is_admin() else 'DISABLED (Live Simulation Ready)'}")
    print(f" Default DoS Limit  : {controller.dos_threshold} pkts / 10s")
    print(f" Default Scan Limit : {controller.scan_threshold} ports / 10s")
    print("=" * 70)

    try:
        socketio.run(app, host=host, port=port, debug=False, allow_unsafe_werkzeug=True)
    except KeyboardInterrupt:
        print("\n[!] Shutting down SOC Dashboard server...")
        controller.stop_sniffing()
        sys.exit(0)


if __name__ == "__main__":
    main()
