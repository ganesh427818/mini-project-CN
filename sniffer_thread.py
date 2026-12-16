"""
===============================================================================
Production-Grade Multithreaded Scapy Packet Sniffer & IDS State Manager
===============================================================================
Architecture:
  - Dedicated background worker daemon thread (Scapy sniff())
  - Thread-safe ring buffers with bounded memory guardrails:
      * Max 100 recent dissected packets (prevents RAM bloat)
      * Max 50 threat alerts (prevents RAM bloat)
  - Rolling 60-second time-bucket aggregation for real-time Traffic Velocity (PPS)
  - Live protocol distribution (TCP/UDP/ICMP/Other) and top 5 destination ports
  - Stateful sliding-window IDS heuristic rules:
      1. Volumetric Traffic Anomaly ([DOS_FLOOD])
      2. Reconnaissance Heuristic ([PORT_SCAN])
      3. Deep Packet Inspection ([CLEARTEXT_CREDENTIAL])
  - Thread-safe dynamic threshold tuning (DoS limit, Port Scan limit)
  - Graceful start/stop via threading.Event and Scapy stop_filter
  - Dual audit logging (stdout + ids_alerts.log) and CSV export support
===============================================================================
"""

import collections
import ctypes
import datetime
import logging
import os
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

try:
    from scapy.all import Ether, IP, TCP, UDP, ICMP, Raw, sniff, conf
    from scapy.arch.windows import get_windows_if_list
    SCAPY_AVAILABLE = True
except ImportError:
    Ether = IP = TCP = UDP = ICMP = Raw = sniff = conf = None
    get_windows_if_list = None
    SCAPY_AVAILABLE = False


# =============================================================================
# Helper: Well-Known Port Service Mapping
# =============================================================================
COMMON_PORTS: Dict[int, str] = {
    20: "FTP-Data",
    21: "FTP-Ctrl",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP-S",
    68: "DHCP-C",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    137: "NetBIOS",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    514: "Syslog",
    587: "SMTP-Sub",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9000: "Sonar/PHP",
    27017: "MongoDB",
}


def get_port_label(port: int) -> str:
    """Returns friendly port and service name (e.g., '80 (HTTP)')."""
    service = COMMON_PORTS.get(port)
    return f"{port} ({service})" if service else str(port)


def is_admin() -> bool:
    """Checks whether the process has Administrator privileges on Windows."""
    try:
        if os.name == "nt":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:
        return False


# =============================================================================
# Logging Formatter & Configuration
# =============================================================================
class IDSLogFormatter(logging.Formatter):
    """Ensures %(alert_type)s is always populated in audit logs."""
    def format(self, record: logging.LogRecord) -> str:
        if not hasattr(record, "alert_type"):
            record.alert_type = "IDS_INFO"
        return super().format(record)


def configure_audit_logger(log_file: str = "ids_alerts.log") -> logging.Logger:
    """Configures dual-channel audit logger (console & file)."""
    logger = logging.getLogger("SOC_IDS_Audit")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        fmt = IDSLogFormatter(
            fmt="%(asctime)s [%(levelname)s] [%(alert_type)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        # File handler
        fh = logging.FileHandler(log_file, mode="a", encoding="utf-8")
        fh.setLevel(logging.INFO)
        fh.setFormatter(fmt)
        logger.addHandler(fh)

        # Stream handler
        sh = logging.StreamHandler(sys.stdout)
        sh.setLevel(logging.INFO)
        sh.setFormatter(fmt)
        logger.addHandler(sh)
    return logger


# =============================================================================
# SnifferController Class
# =============================================================================
class SnifferController:
    """
    Decoupled Multithreaded Scapy Packet Sniffer & IDS State Manager.
    
    Responsibilities:
      - Runs Scapy sniff() in background daemon thread.
      - Maintains bounded memory deques (100 packets, 50 alerts).
      - Computes rolling 60s traffic velocity (packets per second).
      - Executes heuristic IDS rules with dynamic thresholds.
      - Dispatches real-time alerts to registered callbacks.
    """

    PLAINTEXT_PORTS: Set[int] = {21, 23, 80, 8000, 8080, 9999, 5000, 3000}
    CREDS_KEYWORDS: List[str] = [
        "user=",
        "username=",
        "login=",
        "passwd=",
        "password=",
        "user ",
        "pass ",
        "authorization: basic",
    ]

    def __init__(
        self,
        dos_threshold: int = 500,
        scan_threshold: int = 15,
        window_duration: float = 10.0,
        log_file: str = "ids_alerts.log",
        on_alert_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
        on_packet_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.dos_threshold: int = dos_threshold
        self.scan_threshold: int = scan_threshold
        self.window_duration: float = window_duration
        self.log_file: str = log_file
        self.on_alert_callback: Optional[Callable[[Dict[str, Any]], None]] = on_alert_callback
        self.on_packet_callback: Optional[Callable[[Dict[str, Any]], None]] = on_packet_callback
        self.logger = configure_audit_logger(log_file)

        # Thread synchronization primitives
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._capture_thread: Optional[threading.Thread] = None
        self._selected_iface: Optional[str] = None
        self._status_message: str = "Idle"
        self._is_running: bool = False
        self._last_error: Optional[str] = None

        # Memory Guardrails: Bounded deques
        self.recent_packets: collections.deque = collections.deque(maxlen=100)
        self.threat_alerts: collections.deque = collections.deque(maxlen=50)

        # Cumulative Metrics
        self.total_packets_captured: int = 0
        self.total_bytes_captured: int = 0
        self.total_threats_flagged: int = 0
        self.active_source_ips: Set[str] = set()
        self.session_start_time: float = time.time()

        # Protocol Split Counters
        self.protocol_counts: Dict[str, int] = {
            "TCP": 0,
            "UDP": 0,
            "ICMP": 0,
            "Other": 0,
        }

        # Port Activity Map: dst_port -> count
        self.port_activity: collections.Counter = collections.Counter()

        # Rolling 60-Second Traffic Velocity Ring Buffer (second -> packet count & byte count)
        self._velocity_buckets: Dict[int, int] = collections.defaultdict(int)
        self._byte_velocity_buckets: Dict[int, int] = collections.defaultdict(int)
        self.peak_pps: int = 0
        self.peak_bandwidth_kbps: float = 0.0

        # Stateful Sliding-Window IDS Trackers
        self.window_start_time: float = time.time()
        self.window_packet_counts: Dict[str, int] = collections.defaultdict(int)
        self.window_port_scans: Dict[str, Set[int]] = collections.defaultdict(set)
        self.flagged_dos_ips: Set[str] = set()
        self.flagged_scan_ips: Set[str] = set()
        self.flagged_cred_flows: Set[Tuple[str, str, int]] = set()

    @staticmethod
    def format_bytes(num_bytes: int) -> str:
        """Helper to format byte count into human-readable B, KB, MB, or GB string."""
        if num_bytes < 1024:
            return f"{num_bytes} B"
        elif num_bytes < 1024 * 1024:
            return f"{num_bytes / 1024.0:.2f} KB"
        elif num_bytes < 1024 * 1024 * 1024:
            return f"{num_bytes / (1024.0 * 1024.0):.2f} MB"
        return f"{num_bytes / (1024.0 * 1024.0 * 1024.0):.2f} GB"

    # -------------------------------------------------------------------------
    # System Interfaces Introspection
    # -------------------------------------------------------------------------
    @staticmethod
    def get_available_interfaces() -> List[Dict[str, str]]:
        """
        Discovers and normalizes available network interfaces on the host.
        Returns a list of dicts with 'id', 'name', 'desc', 'ip'.
        """
        interfaces: List[Dict[str, str]] = []
        seen_ids = set()

        if SCAPY_AVAILABLE and os.name == "nt" and get_windows_if_list:
            try:
                win_list = get_windows_if_list()
                for item in win_list:
                    iface_id = item.get("name") or item.get("guid")
                    desc = item.get("description", "Network Adapter")
                    ips = item.get("ips", [])
                    ip_str = ips[0] if ips else "No IP"
                    if iface_id and iface_id not in seen_ids:
                        seen_ids.add(iface_id)
                        interfaces.append({
                            "id": iface_id,
                            "name": desc[:36],
                            "desc": f"{desc} ({ip_str})",
                            "ip": ip_str,
                        })
            except Exception as e:
                print(f"[!] Warning discovering Windows interfaces: {e}")

        # Fallback / standard interface enumeration
        if SCAPY_AVAILABLE:
            try:
                from scapy.all import get_if_list
                for iface in get_if_list():
                    if iface not in seen_ids:
                        seen_ids.add(iface)
                        interfaces.append({
                            "id": iface,
                            "name": iface,
                            "desc": f"Interface {iface}",
                            "ip": "Unknown",
                        })
            except Exception:
                pass

        # Always offer default and loopback options
        if not any(i["id"] == "default" for i in interfaces):
            interfaces.insert(0, {
                "id": "default",
                "name": "Default Interface (Scapy Conf)",
                "desc": "Primary system network interface",
                "ip": "Auto",
            })
        return interfaces

    # -------------------------------------------------------------------------
    # Packet Info Summary Builder (Wireshark-style one-liner)
    # -------------------------------------------------------------------------
    @staticmethod
    def _build_packet_info(proto: str, sport: Any, dport: Any, flags: str, payload_str: str) -> str:
        """Builds a Wireshark-style single-line info summary for a packet."""
        sport_s = str(sport) if sport != "-" else ""
        dport_s = str(dport) if dport != "-" else ""

        KNOWN_PORTS = {
            80: "HTTP", 443: "HTTPS", 53: "DNS", 22: "SSH", 23: "Telnet",
            21: "FTP", 25: "SMTP", 110: "POP3", 143: "IMAP", 3306: "MySQL",
            5432: "PostgreSQL", 6379: "Redis", 3389: "RDP", 8080: "HTTP-Alt",
            8443: "HTTPS-Alt", 8888: "HTTP-Dev", 9999: "Target-SRV",
            67: "DHCP", 68: "DHCP", 123: "NTP", 445: "SMB", 1433: "MSSQL",
        }

        try:
            dport_int = int(dport) if dport not in ("-", "") else None
            sport_int = int(sport) if sport not in ("-", "") else None
        except (ValueError, TypeError):
            dport_int = sport_int = None

        app_proto = (
            KNOWN_PORTS.get(dport_int) or KNOWN_PORTS.get(sport_int) or ""
        )

        if proto == "TCP":
            # Decode TCP flags to names
            flag_map = {"S": "SYN", "F": "FIN", "R": "RST", "P": "PSH",
                        "A": "ACK", "U": "URG", "SA": "SYN-ACK", "PA": "PSH-ACK",
                        "FA": "FIN-ACK", "RA": "RST-ACK"}
            flag_str = flag_map.get(str(flags), str(flags))
            prefix = f"{app_proto} " if app_proto else ""
            if sport_s and dport_s:
                return f"{prefix}[{flag_str}] {sport_s} → {dport_s}"
            return f"{prefix}[{flag_str}]"

        elif proto == "UDP":
            prefix = f"{app_proto} " if app_proto else "UDP "
            if sport_s and dport_s:
                return f"{prefix}{sport_s} → {dport_s}"
            return f"UDP datagram"

        elif proto == "ICMP":
            return "ICMP Echo / Ping"

        return f"{proto} packet"

    # -------------------------------------------------------------------------
    # Dynamic Threshold Tuning
    # -------------------------------------------------------------------------
    def update_thresholds(self, dos_threshold: Optional[int] = None, scan_threshold: Optional[int] = None) -> None:

        """Dynamically adjusts IDS detection thresholds safely while running."""
        with self._lock:
            if dos_threshold is not None and dos_threshold > 0:
                self.dos_threshold = int(dos_threshold)
            if scan_threshold is not None and scan_threshold > 0:
                self.scan_threshold = int(scan_threshold)

    # -------------------------------------------------------------------------
    # Reset & Memory Clearance
    # -------------------------------------------------------------------------
    def clear_dashboard_data(self) -> None:
        """Resets all real-time counters, buffers, and alert histories."""
        with self._lock:
            self.recent_packets.clear()
            self.threat_alerts.clear()
            self.total_packets_captured = 0
            self.total_bytes_captured = 0
            self.total_threats_flagged = 0
            self.active_source_ips.clear()
            self.protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}
            self.port_activity.clear()
            self._velocity_buckets.clear()
            self._byte_velocity_buckets.clear()
            self.peak_pps = 0
            self.peak_bandwidth_kbps = 0.0
            self.window_packet_counts.clear()
            self.window_port_scans.clear()
            self.flagged_dos_ips.clear()
            self.flagged_scan_ips.clear()
            self.flagged_cred_flows.clear()
            self.window_start_time = time.time()
            self.session_start_time = time.time()
            self._last_error = None

    # -------------------------------------------------------------------------
    # Sliding Temporal Window Validator
    # -------------------------------------------------------------------------
    def _check_sliding_window(self) -> None:
        """Resets short-term heuristic counters when the temporal window expires."""
        now = time.time()
        if now - self.window_start_time >= self.window_duration:
            self.window_packet_counts.clear()
            self.window_port_scans.clear()
            self.flagged_dos_ips.clear()
            self.flagged_scan_ips.clear()
            self.flagged_cred_flows.clear()
            self.window_start_time = now

        # Prune velocity buckets older than 75 seconds to prevent memory drift
        current_second = int(now)
        stale_seconds = [s for s in self._velocity_buckets if current_second - s > 75]
        for s in stale_seconds:
            self._velocity_buckets.pop(s, None)
            self._byte_velocity_buckets.pop(s, None)

    # -------------------------------------------------------------------------
    # Threat Alert Dispatcher
    # -------------------------------------------------------------------------
    def _trigger_alert(
        self,
        alert_type: str,
        severity: str,
        attacker_ip: str,
        victim_ip: str,
        victim_port: Any,
        evidence: str,
    ) -> None:
        """Records an intrusion alert, logs to file, and dispatches to listeners."""
        timestamp_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        alert_obj: Dict[str, Any] = {
            "id": self.total_threats_flagged + 1,
            "timestamp": timestamp_str,
            "alert_type": alert_type,
            "severity": severity,
            "attacker_ip": attacker_ip,
            "victim": f"{victim_ip}:{victim_port}" if victim_port else victim_ip,
            "evidence": evidence,
        }

        self.threat_alerts.append(alert_obj)
        self.total_threats_flagged += 1

        # Audit file logging
        log_msg = (
            f"[{severity}] Attacker: {attacker_ip} -> Victim: {victim_ip}:{victim_port} | "
            f"Evidence: {evidence}"
        )
        self.logger.warning(log_msg, extra={"alert_type": alert_type})

        # Real-time WebSocket callback if registered
        if self.on_alert_callback:
            try:
                self.on_alert_callback(alert_obj)
            except Exception:
                pass

    # -------------------------------------------------------------------------
    # Packet Processing & IDS Heuristic Engine
    # -------------------------------------------------------------------------
    def process_packet(self, packet: Any) -> None:
        """
        Dissects ingested packet, updates rolling statistics, and evaluates IDS rules.
        Thread-safe execution callback.
        """
        with self._lock:
            self._check_sliding_window()
            self.total_packets_captured += 1

            pkt_len = len(packet) if packet else 0
            self.total_bytes_captured += pkt_len

            now = time.time()
            sec_bucket = int(now)
            self._velocity_buckets[sec_bucket] += 1
            self._byte_velocity_buckets[sec_bucket] += pkt_len

            # Real-time peak tracking
            cur_pps = self._velocity_buckets[sec_bucket]
            if cur_pps > self.peak_pps:
                self.peak_pps = cur_pps

            cur_bw_kbps = round(self._byte_velocity_buckets[sec_bucket] / 1024.0, 2)
            if cur_bw_kbps > self.peak_bandwidth_kbps:
                self.peak_bandwidth_kbps = cur_bw_kbps

            # Default packet attributes
            proto = "Other"
            src_ip = "Unknown"
            dst_ip = "Unknown"
            sport: Any = "-"
            dport: Any = "-"
            flags = "-"
            payload_str = ""

            # Layer 3 IPv4 Inspection
            if IP and packet.haslayer(IP):
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                pkt_len = getattr(packet[IP], "len", len(packet))
                self.active_source_ips.add(src_ip)

                # Track temporal packet count per source IP
                self.window_packet_counts[src_ip] += 1

                # Rule 1: Volumetric Flooding (DoS)
                if (
                    self.window_packet_counts[src_ip] > self.dos_threshold
                    and src_ip not in self.flagged_dos_ips
                ):
                    self.flagged_dos_ips.add(src_ip)
                    self._trigger_alert(
                        alert_type="DOS_FLOOD",
                        severity="CRITICAL",
                        attacker_ip=src_ip,
                        victim_ip=dst_ip,
                        victim_port=dport,
                        evidence=f"Anomalous Volume: {self.window_packet_counts[src_ip]} pkts within {self.window_duration:.0f}s (Threshold: {self.dos_threshold})",
                    )

                # Layer 4 Transport Inspection
                if TCP and packet.haslayer(TCP):
                    proto = "TCP"
                    self.protocol_counts["TCP"] += 1
                    sport = packet[TCP].sport
                    dport = packet[TCP].dport
                    flags = str(packet[TCP].flags)
                    self.port_activity[dport] += 1

                    # Rule 2: Reconnaissance Port Scanning
                    self.window_port_scans[src_ip].add(dport)
                    distinct_ports = len(self.window_port_scans[src_ip])
                    if (
                        distinct_ports > self.scan_threshold
                        and src_ip not in self.flagged_scan_ips
                    ):
                        self.flagged_scan_ips.add(src_ip)
                        self._trigger_alert(
                            alert_type="PORT_SCAN",
                            severity="HIGH",
                            attacker_ip=src_ip,
                            victim_ip=dst_ip,
                            victim_port=dport,
                            evidence=f"Reconnaissance: Probed {distinct_ports} distinct TCP ports in {self.window_duration:.0f}s (Threshold: {self.scan_threshold})",
                        )

                    # Rule 3: Deep Packet Inspection for Cleartext Credentials
                    if dport in self.PLAINTEXT_PORTS:
                        flow_key = (src_ip, dst_ip, dport)
                        if flow_key not in self.flagged_cred_flows:
                            if Raw and packet.haslayer(Raw):
                                try:
                                    payload_raw = packet[Raw].load.decode("utf-8", errors="ignore").lower()
                                    for kw in self.CREDS_KEYWORDS:
                                        if kw in payload_raw:
                                            self.flagged_cred_flows.add(flow_key)
                                            # Extract snippet for evidence
                                            idx = payload_raw.find(kw)
                                            snippet = payload_raw[idx : idx + 45].replace("\r", " ").replace("\n", " ").strip()
                                            self._trigger_alert(
                                                alert_type="CLEARTEXT_CREDENTIAL",
                                                severity="HIGH",
                                                attacker_ip=src_ip,
                                                victim_ip=dst_ip,
                                                victim_port=dport,
                                                evidence=f"Plaintext Credential Keyword '{kw}' exposed: '{snippet}'",
                                            )
                                            break
                                except Exception:
                                    pass

                elif UDP and packet.haslayer(UDP):
                    proto = "UDP"
                    self.protocol_counts["UDP"] += 1
                    sport = packet[UDP].sport
                    dport = packet[UDP].dport
                    self.port_activity[dport] += 1

                    # UDP Port Scanning Heuristic
                    self.window_port_scans[src_ip].add(dport)
                    distinct_ports = len(self.window_port_scans[src_ip])
                    if (
                        distinct_ports > self.scan_threshold
                        and src_ip not in self.flagged_scan_ips
                    ):
                        self.flagged_scan_ips.add(src_ip)
                        self._trigger_alert(
                            alert_type="PORT_SCAN",
                            severity="HIGH",
                            attacker_ip=src_ip,
                            victim_ip=dst_ip,
                            victim_port=dport,
                            evidence=f"UDP Reconnaissance: Probed {distinct_ports} distinct UDP ports in {self.window_duration:.0f}s (Threshold: {self.scan_threshold})",
                        )

                elif ICMP and packet.haslayer(ICMP):
                    proto = "ICMP"
                    self.protocol_counts["ICMP"] += 1
                else:
                    self.protocol_counts["Other"] += 1
            else:
                self.protocol_counts["Other"] += 1

            # Format packet record for bounded stream table
            packet_record = {
                "num": self.total_packets_captured,
                "time": datetime.datetime.fromtimestamp(now).strftime("%H:%M:%S.%f")[:-3],
                "proto": proto,
                "src": src_ip,
                "dst": dst_ip,
                "sport": sport,
                "dport": dport,
                "len": pkt_len,
                "flags": flags,
                "info": self._build_packet_info(proto, sport, dport, flags, payload_str),
            }
            self.recent_packets.append(packet_record)

        # Per-packet real-time callback (outside lock to avoid blocking capture loop)
        if self.on_packet_callback:
            try:
                self.on_packet_callback(packet_record)
            except Exception:
                pass

    # -------------------------------------------------------------------------
    # Threaded Capture Loop (Decoupled Worker)
    # -------------------------------------------------------------------------
    def _capture_loop(self) -> None:
        """Dedicated background capture thread invoking Scapy sniff()."""
        print(f"[+] Sniffer thread started on interface: {self._selected_iface or 'Default'}")
        self._is_running = True
        self._status_message = "Active Sniffing"
        self._last_error = None

        def stop_check(pkt: Any) -> bool:
            return self._stop_event.is_set()

        try:
            sniff_kwargs: Dict[str, Any] = {
                "prn": self.process_packet,
                "store": False,  # Strict: Do NOT store packets in Scapy's internal list
                "stop_filter": stop_check,
            }
            if self._selected_iface and self._selected_iface != "default":
                sniff_kwargs["iface"] = self._selected_iface

            try:
                sniff(**sniff_kwargs)
            except (RuntimeError, Exception) as re:
                if "winpcap" in str(re).lower() and conf and hasattr(conf, "L3socket") and conf.L3socket:
                    print("[!] WinPcap/Npcap missing; attempting Layer 3 L3WinSocket fallback...")
                    opened_sock = conf.L3socket()
                    sniff_kwargs.pop("iface", None)
                    sniff_kwargs["opened_socket"] = opened_sock
                    sniff(**sniff_kwargs)
                else:
                    raise

        except PermissionError:
            err = "Permission Denied: Administrator privileges required for raw packet sniffing."
            print(f"[!] {err}")
            self._last_error = err
            self._status_message = "Permission Denied (Run as Administrator)"
        except Exception as e:
            err = f"Capture Exception: {str(e)}"
            print(f"[!] {err}")
            self._last_error = err
            self._status_message = f"Error: {str(e)[:40]}"
        finally:
            self._is_running = False
            self._status_message = "Stopped"
            print("[-] Sniffer thread terminated cleanly.")

    # -------------------------------------------------------------------------
    # Public Thread Control Interface
    # -------------------------------------------------------------------------
    def start_sniffing(self, iface: Optional[str] = None) -> Tuple[bool, str]:
        """Starts background packet capture thread."""
        with self._lock:
            if self._is_running:
                return False, "Sniffer is already actively capturing."

            if not SCAPY_AVAILABLE:
                return False, "Scapy is not installed in the Python environment."

            self._selected_iface = iface if iface != "default" else None
            self._stop_event.clear()
            self._last_error = None
            self._status_message = "Initializing..."

            self._capture_thread = threading.Thread(
                target=self._capture_loop,
                name="ScapySnifferWorker",
                daemon=True,
            )
            self._capture_thread.start()
            return True, f"Sniffer activated on {iface or 'default interface'}."

    def stop_sniffing(self) -> Tuple[bool, str]:
        """Signals background packet capture thread to halt."""
        if not self._is_running:
            return False, "Sniffer is not currently running."

        self._stop_event.set()
        self._status_message = "Stopping..."
        # Wait up to 1.5 seconds for thread to join without freezing caller
        if self._capture_thread and self._capture_thread.is_alive():
            self._capture_thread.join(timeout=1.5)

        self._is_running = False
        self._status_message = "Stopped"
        return True, "Sniffer successfully stopped."

    def is_running(self) -> bool:
        """Returns True if background worker thread is active."""
        return self._is_running

    # -------------------------------------------------------------------------
    # Metrics Snapshot Aggregator for Real-Time UI
    # -------------------------------------------------------------------------
    def get_dashboard_metrics(self) -> Dict[str, Any]:
        """
        Thread-safe snapshot of all real-time SOC metrics, charts data,
        bounded packet feed, and threat alerts.
        """
        with self._lock:
            now = time.time()
            current_sec = int(now)

            # 1. Traffic Velocity & Bandwidth (Packets and KB/s over last 60 seconds)
            # Create a 60-point timeline for Chart.js
            velocity_labels: List[str] = []
            velocity_values: List[int] = []
            bandwidth_values: List[float] = []
            for i in range(59, -1, -1):
                sec = current_sec - i
                t_label = datetime.datetime.fromtimestamp(sec).strftime("%H:%M:%S")
                velocity_labels.append(t_label)
                velocity_values.append(self._velocity_buckets.get(sec, 0))
                bw_kb = round(self._byte_velocity_buckets.get(sec, 0) / 1024.0, 2)
                bandwidth_values.append(bw_kb)

            current_pps = velocity_values[-1] if velocity_values else 0
            bytes_in_sec = self._byte_velocity_buckets.get(current_sec, 0)
            current_bandwidth_kbps = round(bytes_in_sec / 1024.0, 2)
            current_bandwidth_mbps = round((bytes_in_sec * 8.0) / (1024.0 * 1024.0), 3)

            # 2. Protocol Distribution
            total_proto = sum(self.protocol_counts.values()) or 1
            proto_dist = {
                "labels": ["TCP", "UDP", "ICMP", "Other"],
                "counts": [
                    self.protocol_counts["TCP"],
                    self.protocol_counts["UDP"],
                    self.protocol_counts["ICMP"],
                    self.protocol_counts["Other"],
                ],
                "percentages": [
                    round((self.protocol_counts["TCP"] / total_proto) * 100, 1),
                    round((self.protocol_counts["UDP"] / total_proto) * 100, 1),
                    round((self.protocol_counts["ICMP"] / total_proto) * 100, 1),
                    round((self.protocol_counts["Other"] / total_proto) * 100, 1),
                ],
            }

            # 3. Top 5 Probed Destination Ports
            top_ports = self.port_activity.most_common(5)
            if top_ports:
                port_labels = [get_port_label(p) for p, _ in top_ports]
                port_values = [count for _, count in top_ports]
            else:
                port_labels = ["No Data"]
                port_values = [0]

            port_chart = {
                "labels": port_labels,
                "values": port_values,
            }

            # 4. Threat Velocity and Dynamic Heuristic Risk Score (0-100%)
            threat_velocity = (
                len(self.flagged_dos_ips)
                + len(self.flagged_scan_ips)
                + len(self.flagged_cred_flows)
            )
            max_pkts = max(self.window_packet_counts.values(), default=0)
            max_ports = max((len(p) for p in self.window_port_scans.values()), default=0)
            dos_ratio = min(1.0, max_pkts / max(1, self.dos_threshold))
            scan_ratio = min(1.0, max_ports / max(1, self.scan_threshold))
            threat_factor = min(1.0, threat_velocity / 3.0)

            risk_score = int(round((dos_ratio * 40.0) + (scan_ratio * 35.0) + (threat_factor * 25.0)))
            risk_score = min(100, max(0, risk_score))

            if risk_score >= 80 or threat_velocity >= 3:
                threat_level = "CRITICAL"
            elif risk_score >= 50 or threat_velocity >= 1:
                threat_level = "HIGH"
            elif risk_score >= 25:
                threat_level = "ELEVATED"
            else:
                threat_level = "NORMAL"

            # 5. Snapshot of recent packets and alerts (bounded deques)
            packets_snapshot = list(self.recent_packets)
            # Send latest 20 for scrolling table
            latest_20_packets = packets_snapshot[-20:] if packets_snapshot else []

            alerts_snapshot = list(self.threat_alerts)

            return {
                "status": {
                    "is_running": self._is_running,
                    "message": self._status_message,
                    "interface": self._selected_iface or "Default",
                    "is_admin": is_admin(),
                    "last_error": self._last_error,
                },
                "kpis": {
                    "total_packets": self.total_packets_captured,
                    "total_bytes": self.total_bytes_captured,
                    "total_data_formatted": self.format_bytes(self.total_bytes_captured),
                    "traffic_velocity": current_pps,
                    "peak_pps": self.peak_pps,
                    "bandwidth_kbps": current_bandwidth_kbps,
                    "bandwidth_mbps": current_bandwidth_mbps,
                    "peak_bandwidth_kbps": self.peak_bandwidth_kbps,
                    "total_threats": self.total_threats_flagged,
                    "threat_velocity": threat_velocity,
                    "risk_score": risk_score,
                    "threat_level": threat_level,
                    "active_sources": len(self.active_source_ips),
                },
                "thresholds": {
                    "dos_threshold": self.dos_threshold,
                    "scan_threshold": self.scan_threshold,
                },
                "charts": {
                    "velocity": {
                        "labels": velocity_labels,
                        "data": velocity_values,
                        "bandwidth_data": bandwidth_values,
                    },
                    "protocols": proto_dist,
                    "ports": port_chart,
                },
                "recent_packets": latest_20_packets,
                "alerts": alerts_snapshot,
            }

    # -------------------------------------------------------------------------
    # Synthetic Packet Generator for Live Validation
    # -------------------------------------------------------------------------
    def inject_synthetic_packet(
        self,
        src_ip: str,
        dst_ip: str,
        proto: str = "TCP",
        sport: int = 12345,
        dport: int = 80,
        flags: str = "PA",
        payload: Optional[bytes] = None,
    ) -> None:
        """Allows injecting synthetic packets directly into the engine for live testing."""
        if not SCAPY_AVAILABLE:
            return

        pkt = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:AA:BB") / IP(src=src_ip, dst=dst_ip)
        if proto == "TCP":
            pkt = pkt / TCP(sport=sport, dport=dport, flags=flags)
        elif proto == "UDP":
            pkt = pkt / UDP(sport=sport, dport=dport)
        elif proto == "ICMP":
            pkt = pkt / ICMP()

        if payload:
            pkt = pkt / Raw(load=payload)

        self.process_packet(pkt)
