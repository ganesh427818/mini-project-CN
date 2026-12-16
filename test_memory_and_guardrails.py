"""
Verification of memory guardrails and decoupled sniffer thread.
"""
import time
from sniffer_thread import SnifferController

def test_guardrails():
    controller = SnifferController(dos_threshold=10, scan_threshold=5, window_duration=5.0)

    # 1. Test packet queue limit (150 packets -> maxlen 100)
    for i in range(150):
        controller.inject_synthetic_packet(
            src_ip=f"10.0.0.{i % 20 + 1}",
            dst_ip="192.168.1.1",
            proto="TCP",
            sport=10000 + i,
            dport=80,
        )

    assert len(controller.recent_packets) == 100, f"Expected 100 packets, got {len(controller.recent_packets)}"
    print(f"[PASS] Bounded packet buffer strictly capped at {len(controller.recent_packets)} items.")

    # 2. Test threat alert limit
    # Cause DoS alerts and scan alerts
    for i in range(60):
        attacker_ip = f"192.168.100.{i}"
        for p in range(15):
            controller.inject_synthetic_packet(
                src_ip=attacker_ip,
                dst_ip="192.168.1.1",
                proto="TCP",
                sport=50000,
                dport=p + 1,
            )

    assert len(controller.threat_alerts) <= 50, f"Expected <= 50 alerts, got {len(controller.threat_alerts)}"
    print(f"[PASS] Bounded alert buffer strictly capped at {len(controller.threat_alerts)} items.")

    # 3. Dynamic threshold updates
    controller.update_thresholds(dos_threshold=750, scan_threshold=25)
    assert controller.dos_threshold == 750
    assert controller.scan_threshold == 25
    print("[PASS] Dynamic threshold tuning successfully updated thresholds to 750 / 25.")

    metrics = controller.get_dashboard_metrics()
    assert len(metrics["charts"]["velocity"]["labels"]) == 60
    assert len(metrics["charts"]["velocity"]["data"]) == 60
    print("[PASS] Rolling 60-second velocity timeline has exactly 60 data points.")

    controller.clear_dashboard_data()
    assert len(controller.recent_packets) == 0
    assert len(controller.threat_alerts) == 0
    assert controller.total_packets_captured == 0
    print("[PASS] Clear dashboard data cleanly flushed all metrics and buffers.")

if __name__ == "__main__":
    test_guardrails()
