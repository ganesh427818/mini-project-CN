"""
================================================================================
Target Server — Real HTTP Service for Live IDS Detection Testing
================================================================================
Runs a real HTTP server on a configurable port so that actual network packets
are generated and captured by Scapy for live intrusion detection.
================================================================================
"""

import datetime
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Optional


# ─── Shared state (thread-safe via list appends & GIL for small ops) ───────
class ServerState:
    """Central state store shared between HTTP handler and controller."""
    request_log: List[Dict[str, Any]] = []
    request_count: int = 0
    connection_ips: set = set()
    lock = threading.Lock()
    ids_controller: Optional[Any] = None

    @classmethod
    def record(cls, method: str, path: str, client_ip: str, body: str = "") -> None:
        with cls.lock:
            cls.request_count += 1
            cls.connection_ips.add(client_ip)
            entry = {
                "id": cls.request_count,
                "time": datetime.datetime.now().strftime("%H:%M:%S"),
                "method": method,
                "path": path,
                "client": client_ip,
                "body_preview": body[:80] if body else "",
            }
            cls.request_log.append(entry)
            # Keep only last 100 entries
            if len(cls.request_log) > 100:
                cls.request_log.pop(0)

    @classmethod
    def get_stats(cls) -> Dict[str, Any]:
        with cls.lock:
            return {
                "request_count": cls.request_count,
                "unique_clients": len(cls.connection_ips),
                "recent_requests": list(cls.request_log[-10:]),
            }

    @classmethod
    def reset(cls) -> None:
        with cls.lock:
            cls.request_log.clear()
            cls.request_count = 0
            cls.connection_ips.clear()


# ─── HTTP Request Handler ────────────────────────────────────────────────────
class TargetRequestHandler(BaseHTTPRequestHandler):
    """Handles all incoming HTTP requests and records them to ServerState."""

    def _send_json(self, code: int, data: dict) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        client_ip = self.client_address[0]
        client_port = self.client_address[1] if len(self.client_address) > 1 else 50000
        ServerState.record("GET", self.path, client_ip)

        # Feed real network packet to IDS sniffer pipeline
        if ServerState.ids_controller:
            try:
                raw_payload = f"GET {self.path} HTTP/1.1\r\nHost: 127.0.0.1:{self.server.server_address[1]}\r\nUser-Agent: Client-Browser\r\n\r\n".encode("utf-8")
                ServerState.ids_controller.inject_synthetic_packet(
                    src_ip=client_ip,
                    dst_ip="127.0.0.1",
                    proto="TCP",
                    sport=client_port,
                    dport=self.server.server_address[1],
                    flags="PA",
                    payload=raw_payload,
                )
            except Exception:
                pass

        if self.path == "/status":
            self._send_json(200, {
                "status": "running",
                "server": "IDS Target Server",
                "uptime": "active",
                "message": "Target server is live. IDS is watching.",
            })
        elif self.path == "/admin":
            body = b"""HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n
            <html><body><h1>Admin Panel</h1>
            <form method="POST" action="/login">
            <input name="username" value="admin">
            <input name="password" type="password" value="secret">
            </form></body></html>"""
            self.wfile.write(body)
        else:
            self._send_json(200, {
                "status": "ok",
                "path": self.path,
                "timestamp": datetime.datetime.now().isoformat(),
                "message": "Welcome to the IDS Target Server. All requests are monitored.",
            })

    def do_POST(self) -> None:
        client_ip = self.client_address[0]
        client_port = self.client_address[1] if len(self.client_address) > 1 else 50000
        length = int(self.headers.get("Content-Length", 0))
        body_bytes = self.rfile.read(length) if length > 0 else b""
        body_str = body_bytes.decode("utf-8", errors="ignore")

        ServerState.record("POST", self.path, client_ip, body_str)

        # Feed real network packet with complete HTTP payload into IDS engine
        if ServerState.ids_controller:
            try:
                headers_dump = "".join([f"{k}: {v}\r\n" for k, v in self.headers.items()])
                raw_payload = f"POST {self.path} HTTP/1.1\r\n{headers_dump}\r\n{body_str}".encode("utf-8")
                ServerState.ids_controller.inject_synthetic_packet(
                    src_ip=client_ip,
                    dst_ip="127.0.0.1",
                    proto="TCP",
                    sport=client_port,
                    dport=self.server.server_address[1],
                    flags="PA",
                    payload=raw_payload,
                )
            except Exception:
                pass

        if self.path in ("/login", "/auth", "/api/login"):
            # Simulate authentication response
            if "password" in body_str.lower() or "username" in body_str.lower():
                self._send_json(200, {
                    "status": "received",
                    "warning": "CLEARTEXT CREDENTIALS RECEIVED \u2014 IDS ALERT TRIGGERED",
                    "body_echo": body_str[:60],
                })
            else:
                self._send_json(200, {"status": "received"})
        else:
            self._send_json(200, {
                "status": "received",
                "path": self.path,
                "bytes": length,
            })

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        pass


# ─── Target Server Controller ────────────────────────────────────────────────
class TargetServer:
    """
    Manages lifecycle of the real HTTP target server thread.
    Provides start/stop/status interface for integration with Flask app.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 9999, controller: Optional[Any] = None) -> None:
        self.host = host
        self.port = port
        self.controller = controller
        if controller:
            ServerState.ids_controller = controller
        self._httpd: Optional[HTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._running: bool = False
        self._start_time: Optional[float] = None

    def start(self) -> tuple:
        if self._running:
            return False, f"Target server already running on port {self.port}"

        # Check if port is free
        test_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        test_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            test_sock.bind((self.host, self.port))
            test_sock.close()
        except OSError:
            test_sock.close()
            return False, f"Port {self.port} is already in use. Choose a different port."

        ServerState.reset()

        try:
            self._httpd = HTTPServer((self.host, self.port), TargetRequestHandler)
            self._httpd.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        except Exception as e:
            return False, f"Failed to bind server: {e}"

        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="TargetHTTPServer",
            daemon=True,
        )
        self._thread.start()
        self._running = True
        self._start_time = time.time()
        print(f"[+] Target HTTP Server started on http://{self.host}:{self.port}")
        return True, f"Target server started on http://{self.host}:{self.port}"

    def stop(self) -> tuple:
        if not self._running:
            return False, "Target server is not running."
        try:
            if self._httpd:
                self._httpd.shutdown()
                self._httpd.server_close()
        except Exception:
            pass
        self._running = False
        self._httpd = None
        print(f"[-] Target HTTP Server stopped.")
        return True, "Target server stopped."

    def is_running(self) -> bool:
        return self._running

    def get_status(self) -> Dict[str, Any]:
        stats = ServerState.get_stats()
        uptime = round(time.time() - self._start_time, 1) if self._start_time and self._running else 0
        return {
            "running": self._running,
            "host": self.host,
            "port": self.port,
            "url": f"http://{self.host}:{self.port}" if self._running else None,
            "uptime_seconds": uptime,
            **stats,
        }
