# -*- coding: utf-8 -*-
"""
================================================================================
NetSentry IDS — Interactive Wireshark-Style Real-Time CLI Terminal
================================================================================
Provides a live terminal-based packet stream, real-time IDS heuristic evaluation,
target port management, and real network attack triggers.
================================================================================
"""

import datetime
import os
import sys
import threading
import time
from typing import Any, Dict

# Ensure UTF-8 output on Windows
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sniffer_thread import SnifferController, is_admin
from target_server import TargetServer
from real_attack_simulator import (
    send_real_credential_post,
    run_real_dos_flood,
    run_real_port_scan,
)

# ── ANSI Color Codes ────────────────────────────────────────────────────────
RST = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GRN = "\033[92m"
YLW = "\033[93m"
BLU = "\033[94m"
MAG = "\033[95m"
CYN = "\033[96m"
WHT = "\033[97m"
BRED = "\033[101m\033[97m"

PROTO_COLORS = {
    "TCP": CYN,
    "UDP": MAG,
    "ICMP": GRN,
    "Other": DIM,
}

controller: SnifferController = None  # type: ignore
target_server: TargetServer = None    # type: ignore
packet_counter = 0
print_lock = threading.Lock()
stream_enabled = True


def on_packet(pkt: Dict[str, Any]) -> None:
    """Callback fired on every single captured packet (Wireshark-style stream)."""
    global packet_counter, stream_enabled
    if not stream_enabled:
        return

    packet_counter += 1
    proto = pkt.get("proto", "Other")
    color = PROTO_COLORS.get(proto, RST)
    t = pkt.get("time", datetime.datetime.now().strftime("%H:%M:%S"))
    src = f"{pkt.get('src')}:{pkt.get('sport')}" if pkt.get("sport") and pkt.get("sport") != "-" else str(pkt.get("src"))
    dst = f"{pkt.get('dst')}:{pkt.get('dport')}" if pkt.get("dport") and pkt.get("dport") != "-" else str(pkt.get("dst"))
    length = pkt.get("length", 0)
    info = pkt.get("info", "")[:45]

    with print_lock:
        print(f" {DIM}#{packet_counter:<5}{RST} {DIM}{t}{RST} {color}{BOLD}{proto:<5}{RST} {src:<21} -> {dst:<21} {DIM}{length:>5}B{RST}  {color}{info}{RST}")


def on_alert(alert: Dict[str, Any]) -> None:
    """Callback fired instantly whenever an IDS rule triggers."""
    with print_lock:
        print(f"\n{BRED} [!] ALERT [{alert['alert_type']}] [{alert['severity']}] {RST}")
        print(f" {RED}Attacker : {BOLD}{alert['attacker_ip']}{RST} -> {RED}Victim: {alert['victim']}{RST}")
        print(f" {RED}Evidence : {alert['evidence']}{RST}\n")


def print_status_bar():
    """Prints single-line KPI telemetry snapshot."""
    m = controller.get_dashboard_metrics()
    k = m["kpis"]
    tgt = target_server.get_status()
    tgt_status = f"{GRN}RUNNING (:{tgt['port']}){RST}" if tgt["running"] else f"{DIM}STOPPED{RST}"
    sniff_status = f"{GRN}CAPTURING{RST}" if controller.is_running() else f"{DIM}IDLE{RST}"

    with print_lock:
        print(f"\n{CYN}{'=' * 78}{RST}")
        print(f" {BOLD}NetSentry IDS Status:{RST} Sniffer: {sniff_status} | Target Port: {tgt_status}")
        print(f" Total Pkts: {GRN}{k['total_packets']:,}{RST} | PPS: {CYN}{k['traffic_velocity']}{RST} | BW: {CYN}{k['bandwidth_kbps']} KB/s{RST} | Threats: {RED}{k['total_threats']}{RST} | Risk: {YLW}{k['risk_score']}% [{k['threat_level']}]{RST}")
        print(f"{CYN}{'=' * 78}{RST}")


def print_menu():
    """Displays user interactive menu options."""
    print(f"""
 {BOLD}--- Interactive Commands ---{RST}
  {CYN}[1]{RST} Start/Stop Live Packet Sniffer
  {CYN}[2]{RST} Start/Stop Target Server on Port 9999
  {CYN}[3]{RST} Send REAL Credential Leak (HTTP POST /login with password)
  {CYN}[4]{RST} Send REAL TCP Port Scan (Ports 1-30)
  {CYN}[5]{RST} Send REAL DoS Flood (560 TCP SYN packets)
  {CYN}[6]{RST} Run All 3 Real Attacks Sequentially
  {CYN}[7]{RST} Toggle Packet Stream Display (Currently: {'ON' if stream_enabled else 'OFF'})
  {CYN}[s]{RST} View Current KPI Snapshot
  {CYN}[c]{RST} Clear Memory & Reset Counters
  {CYN}[q]{RST} Quit
""")


def main():
    global controller, target_server, stream_enabled

    print("\033[2J\033[H", end="")  # Clear terminal
    print(f"{CYN}{'=' * 78}{RST}")
    print(f"{CYN}{BOLD}    NetSentry IDS // Real-Time Wireshark-Style Live Packet Analyzer    {RST}")
    print(f"{CYN}{'=' * 78}{RST}")
    print(f" Admin Mode    : {'ENABLED (Full Raw Capture)' if is_admin() else 'STANDARD (Target Server & Socket Mode)'}")
    print(f" DoS Limit     : 500 pkts / 10s")
    print(f" Scan Limit    : 15 ports / 10s")
    print(f" Target Server : Configured on http://127.0.0.1:9999")
    print(f"{CYN}{'=' * 78}{RST}\n")

    controller = SnifferController(
        dos_threshold=500,
        scan_threshold=15,
        window_duration=10.0,
        log_file="ids_alerts.log",
        on_alert_callback=on_alert,
        on_packet_callback=on_packet,
    )

    target_server = TargetServer(host="127.0.0.1", port=9999, controller=controller)

    # Automatically start target server on startup so it's ready to receive traffic
    ok, msg = target_server.start()
    if ok:
        print(f"{GRN}[+] Target Server auto-started on http://127.0.0.1:9999{RST}")
    else:
        print(f"{YLW}[!] Target Server note: {msg}{RST}")

    print_menu()

    while True:
        try:
            cmd = input(f"{BOLD}IDS> {RST}").strip().lower()
            if not cmd:
                continue

            if cmd == "1":
                if controller.is_running():
                    controller.stop_sniffing()
                    print(f"{YLW}[-] Sniffer stopped.{RST}")
                else:
                    success, msg = controller.start_sniffing()
                    if success:
                        print(f"{GRN}[+] Sniffer started! Streaming live packets...{RST}")
                    else:
                        print(f"{RED}[!] Failed to start sniffer: {msg}{RST}")

            elif cmd == "2":
                if target_server.is_running():
                    target_server.stop()
                    print(f"{YLW}[-] Target server stopped.{RST}")
                else:
                    ok, msg = target_server.start()
                    if ok:
                        print(f"{GRN}[+] Target server running on http://127.0.0.1:9999{RST}")
                    else:
                        print(f"{RED}[!] {msg}{RST}")

            elif cmd == "3":
                print(f"{CYN}[*] Sending real cleartext credentials to Target Server...{RST}")
                threading.Thread(
                    target=send_real_credential_post,
                    kwargs={"host": "127.0.0.1", "port": 9999, "username": "admin", "password": "SecretPassword123!"},
                    daemon=True,
                ).start()

            elif cmd == "4":
                print(f"{CYN}[*] Running real port scan (1-30)...{RST}")
                threading.Thread(
                    target=run_real_port_scan,
                    kwargs={"host": "127.0.0.1", "start_port": 1, "end_port": 30},
                    daemon=True,
                ).start()

            elif cmd == "5":
                print(f"{CYN}[*] Running real DoS flood against target server...{RST}")
                threading.Thread(
                    target=run_real_dos_flood,
                    kwargs={"host": "127.0.0.1", "port": 9999, "packet_count": 560},
                    daemon=True,
                ).start()

            elif cmd == "6":
                print(f"{CYN}[*] Running all real attacks against target server...{RST}")
                def _run_all():
                    send_real_credential_post(host="127.0.0.1", port=9999)
                    time.sleep(1.0)
                    run_real_port_scan(host="127.0.0.1", start_port=1, end_port=30)
                    time.sleep(1.0)
                    run_real_dos_flood(host="127.0.0.1", port=9999, packet_count=560)
                threading.Thread(target=_run_all, daemon=True).start()

            elif cmd == "7":
                stream_enabled = not stream_enabled
                print(f"[i] Packet streaming is now {'ENABLED' if stream_enabled else 'MUTED'}.")

            elif cmd == "s":
                print_status_bar()

            elif cmd == "c":
                controller.clear_dashboard_data()
                print(f"{GRN}[+] Metrics and packet counters reset.{RST}")

            elif cmd == "m":
                print_menu()

            elif cmd in ("q", "exit"):
                print("[*] Halting IDS and Target Server...")
                if target_server.is_running():
                    target_server.stop()
                if controller.is_running():
                    controller.stop_sniffing()
                print("[+] Exited cleanly.")
                break

            else:
                print(f"[!] Unknown command '{cmd}'. Type 'm' for menu.")

        except (KeyboardInterrupt, EOFError):
            print("\n[*] Exiting NetSentry IDS...")
            if target_server.is_running():
                target_server.stop()
            if controller.is_running():
                controller.stop_sniffing()
            break


if __name__ == "__main__":
    main()
