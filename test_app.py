"""
Comprehensive integration test for Flask + SocketIO app endpoints.
"""
from app import app, controller

def test_endpoints():
    client = app.test_client()

    # 1. Test Home page
    resp = client.get("/")
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"
    assert b"NetSentry IDS" in resp.data
    print("[PASS] GET / renders NetSentry IDS Dashboard template successfully.")

    # 2. Test /api/interfaces
    resp = client.get("/api/interfaces")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "interfaces" in data
    assert len(data["interfaces"]) > 0
    print(f"[PASS] GET /api/interfaces returned {len(data['interfaces'])} network adapters.")

    # 3. Test /api/status
    resp = client.get("/api/status")
    assert resp.status_code == 200
    status_data = resp.get_json()
    assert "kpis" in status_data
    assert "charts" in status_data
    assert "recent_packets" in status_data
    assert "alerts" in status_data
    print("[PASS] GET /api/status returned full telemetry and chart datasets.")

    # 4. Inject synthetic packet and alert, then verify /api/export-alerts
    controller.inject_synthetic_packet("192.168.1.50", "192.168.1.1", "TCP", 54321, 80)
    # Trigger credential alert
    http_payload = b"POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nusername=admin&password=TestPassword123\r\n"
    controller.inject_synthetic_packet("192.168.1.50", "192.168.1.1", "TCP", 54321, 80, payload=http_payload)

    resp = client.get("/api/export-alerts")
    assert resp.status_code == 200
    assert resp.mimetype == "text/csv"
    assert b"Alert ID,Timestamp,Alert Type" in resp.data
    assert b"CLEARTEXT_CREDENTIAL" in resp.data
    print("[PASS] GET /api/export-alerts generated valid CSV with threat evidence.")

    # 5. Test /api/clear
    resp = client.post("/api/clear")
    assert resp.status_code == 200
    assert controller.total_packets_captured == 0
    print("[PASS] POST /api/clear successfully reset engine telemetry.")

if __name__ == "__main__":
    test_endpoints()
