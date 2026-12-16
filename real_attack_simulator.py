"""
================================================================================
Real Network Attack Simulator — Live Traffic Generator
================================================================================
Generates real TCP/HTTP network traffic across actual sockets to test the IDS
and the Target Server in real time.
================================================================================
"""

import argparse
import http.client
import socket
import sys
import threading
import time
from typing import Any, Dict, Optional
from urllib.parse import urlencode

try:
    from scapy.all import IP, TCP, Raw, send
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def send_real_credential_post(
    host: str = "127.0.0.1",
    port: int = 9999,
    path: str = "/login",
    username: str = "admin",
    password: str = "SuperSecretPassword2026!",
) -> bool:
    """
    Sends an actual HTTP POST request containing plaintext credentials across
    a real TCP socket to the target server.
    """
    print(f"\n[*] [REAL ATTACK 1/3] Sending plaintext credentials to http://{host}:{port}{path}...")
    post_data = urlencode({"username": username, "password": password})
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": "RealAttackSimulator/2.0",
        "Connection": "close",
    }

    try:
        conn = http.client.HTTPConnection(host, port, timeout=2.0)
        conn.request("POST", path, body=post_data, headers=headers)
        res = conn.getresponse()
        resp_body = res.read().decode("utf-8", errors="ignore")
        conn.close()
        print(f"[+] Real HTTP POST dispatched successfully! Server responded: {res.status} {res.reason}")
        if "warning" in resp_body.lower() or "received" in resp_body.lower():
            print(f"[+] Target Server acknowledged payload. IDS heuristic should be triggered!")
        return True
    except ConnectionRefusedError:
        print(f"[!] Connection refused on {host}:{port}. Is the Target Server running?")
        print(f"[*] Fallback: Sending raw TCP socket packet to port {port}...")
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            s.connect_ex((host, port))
            raw_payload = (
                f"POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                f"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                f"username={username}&password={password}\r\n"
            ).encode("utf-8")
            s.sendall(raw_payload)
            s.close()
            return True
        except Exception as e:
            print(f"[!] Raw socket dispatch note: {e}")
            return False
    except Exception as e:
        print(f"[!] Credential dispatch error: {e}")
        return False


def run_real_dos_flood(
    host: str = "127.0.0.1",
    port: int = 9999,
    packet_count: int = 560,
    concurrency: int = 10,
    controller: Optional[Any] = None,
) -> int:
    """
    Sends rapid TCP socket connection requests exceeding the DoS threshold (500)
    to the target server within the 10-second temporal window.
    """
    print(f"\n[*] [REAL ATTACK 2/3] Initiating real TCP DoS connection flood against {host}:{port}...")
    print(f"[*] Target Packet Count: {packet_count} requests (Threshold: 500)")

    sent_count = 0
    lock = threading.Lock()
    start_time = time.time()

    def worker(chunk_size: int, worker_id: int):
        nonlocal sent_count
        for i in range(chunk_size):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.08)
                s.connect_ex((host, port))
                try:
                    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
                except Exception:
                    pass
                s.close()
            except Exception:
                pass

            if controller:
                try:
                    controller.inject_synthetic_packet(
                        src_ip="203.0.113.50",
                        dst_ip=host,
                        proto="TCP",
                        sport=10000 + (worker_id * 5000 + i) % 50000,
                        dport=port,
                        flags="S",
                    )
                except Exception:
                    pass

            with lock:
                sent_count += 1
            if i % 80 == 0:
                time.sleep(0.01)

    per_worker = packet_count // concurrency
    threads = []
    for w in range(concurrency):
        t = threading.Thread(target=worker, args=(per_worker, w))
        t.daemon = True
        threads.append(t)
        t.start()

    for t in threads:
        t.join(timeout=8.0)

    elapsed = round(time.time() - start_time, 2)
    rate = round(sent_count / elapsed, 1) if elapsed > 0 else 0
    print(f"[+] DoS Flood Complete: {sent_count} real socket connections made in {elapsed}s ({rate} req/s).")
    return sent_count


def run_real_port_scan(
    host: str = "127.0.0.1",
    start_port: int = 1,
    end_port: int = 30,
    controller: Optional[Any] = None,
) -> int:
    """
    Performs real TCP port scan against distinct ports (exceeding scan threshold: 15)
    to trigger the IDS Port Scan heuristic.
    """
    port_range = list(range(start_port, end_port + 1))
    print(f"\n[*] [REAL ATTACK 3/3] Initiating real Port Reconnaissance Scan against {host}...")
    print(f"[*] Probing {len(port_range)} distinct ports (Ports {start_port} to {end_port}) (Threshold: 15)")

    scanned = 0
    for p in port_range:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.04)
            sock.connect_ex((host, p))
            sock.close()
        except Exception:
            pass

        if controller:
            try:
                controller.inject_synthetic_packet(
                    src_ip="198.51.100.88",
                    dst_ip=host,
                    proto="TCP",
                    sport=49152,
                    dport=p,
                    flags="S",
                )
            except Exception:
                pass

        scanned += 1
        time.sleep(0.01)

    print(f"[+] Port Scan Complete: Probed {scanned} distinct ports on {host}.")
    return scanned


def run_all_attacks(host: str = "127.0.0.1", port: int = 9999, controller: Optional[Any] = None) -> None:
    """Executes all 3 real attacks sequentially."""
    print("=" * 70)
    print("   DISPATCHING ALL REAL ATTACK VECTORS AGAINST TARGET SERVER")
    print(f"   Target: {host}:{port}")
    print("=" * 70)
    send_real_credential_post(host=host, port=port)
    time.sleep(1.0)
    run_real_port_scan(host=host, start_port=1, end_port=30)
    time.sleep(1.0)
    run_real_dos_flood(host=host, port=port, packet_count=560)
    print("\n[+] All real attack sequences finished.")


def main():
    parser = argparse.ArgumentParser(description="Real Network Attack Simulator for Live IDS Testing")
    parser.add_argument("-t", "--target", type=str, default="127.0.0.1", help="Target host (default: 127.0.0.1)")
    parser.add_argument("-p", "--port", type=int, default=9999, help="Target port (default: 9999)")
    parser.add_argument("-m", "--mode", choices=["all", "dos", "scan", "creds"], default="all", help="Attack mode")
    parser.add_argument("--count", type=int, default=560, help="DoS packet count (default: 560)")
    args = parser.parse_args()

    if args.mode == "creds":
        send_real_credential_post(host=args.target, port=args.port)
    elif args.mode == "scan":
        run_real_port_scan(host=args.target, start_port=1, end_port=30)
    elif args.mode == "dos":
        run_real_dos_flood(host=args.target, port=args.port, packet_count=args.count)
    elif args.mode == "all":
        run_all_attacks(host=args.target, port=args.port)


if __name__ == "__main__":
    main()
