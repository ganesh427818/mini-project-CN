/**
 * ==============================================================================
 * Cyber Operations Center (SOC) - Real-Time Dashboard Client Controller
 * ==============================================================================
 * Handles:
 *   - Socket.IO bi-directional streaming & telemetry synchronization
 *   - Chart.js real-time charts (Traffic Velocity, Protocol Donut, Port Bar)
 *   - Live Threat Alert ingestion with color-coded classification badges
 *   - Bounded Scrolling Packet Feed with Protocol Highlighting
 *   - Dynamic Threshold Tuning Sliders & Test Bench Attack Simulators
 * ==============================================================================
 */

// Global State & Chart References
let socket = null;
let velocityChart = null;
let protocolChart = null;
let portChart = null;
let isSniffingActive = false;
let allAlerts = [];

// ==============================================================================
// Web Audio API: High-Tech SOC Threat Chime
// ==============================================================================
function playAlertChime(severity) {
    try {
        const AudioContext = window.AudioContext || window.webkitAudioContext;
        if (!AudioContext) return;
        const ctx = new AudioContext();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();

        osc.connect(gain);
        gain.connect(ctx.destination);

        const freq = severity === "CRITICAL" ? 880 : 587.33;
        osc.frequency.setValueAtTime(freq, ctx.currentTime);
        osc.type = "sawtooth";

        gain.gain.setValueAtTime(0.08, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.35);

        osc.start();
        osc.stop(ctx.currentTime + 0.35);
    } catch (e) {
        // Audio playback restricted by browser policy before user interaction
    }
}

// ==============================================================================
// Toast Notifications
// ==============================================================================
function showToast(message, type = "info") {
    const container = document.getElementById("toastContainer");
    if (!container) return;

    const toast = document.createElement("div");
    toast.className = `soc-toast ${type === "danger" ? "toast-danger" : type === "success" ? "toast-success" : ""}`;
    toast.innerHTML = `<span>${message}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
        toast.style.opacity = "0";
        toast.style.transform = "translateX(100%)";
        setTimeout(() => toast.remove(), 300);
    }, 4000);
}

// ==============================================================================
// Chart.js Setup & Configurations
// ==============================================================================
function initCharts() {
    Chart.defaults.color = "#64748b";
    Chart.defaults.font.family = "'Inter', sans-serif";

    // 1. Traffic Velocity Line Chart (60-second rolling window)
    const velCtx = document.getElementById("velocityChart").getContext("2d");
    const velGradient = velCtx.createLinearGradient(0, 0, 0, 220);
    velGradient.addColorStop(0, "rgba(0, 242, 254, 0.35)");
    velGradient.addColorStop(1, "rgba(0, 242, 254, 0.0)");

    const bwGradient = velCtx.createLinearGradient(0, 0, 0, 220);
    bwGradient.addColorStop(0, "rgba(168, 85, 247, 0.25)");
    bwGradient.addColorStop(1, "rgba(168, 85, 247, 0.0)");

    velocityChart = new Chart(velCtx, {
        type: "line",
        data: {
            labels: Array(60).fill("00:00:00"),
            datasets: [
                {
                    label: "Throughput (pkts/sec)",
                    data: Array(60).fill(0),
                    borderColor: "#00f2fe",
                    borderWidth: 2,
                    backgroundColor: velGradient,
                    fill: true,
                    tension: 0.35,
                    pointRadius: 0,
                    pointHoverRadius: 5,
                    pointHoverBackgroundColor: "#00f2fe",
                    yAxisID: "y",
                },
                {
                    label: "Bandwidth (KB/s)",
                    data: Array(60).fill(0),
                    borderColor: "#a855f7",
                    borderWidth: 2,
                    backgroundColor: bwGradient,
                    fill: false,
                    tension: 0.35,
                    pointRadius: 0,
                    pointHoverRadius: 5,
                    pointHoverBackgroundColor: "#a855f7",
                    yAxisID: "y1",
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: false, // Smooth zero-latency streaming
            interaction: { mode: "index", intersect: false },
            plugins: {
                legend: {
                    display: true,
                    position: "top",
                    align: "end",
                    labels: {
                        color: "#94a3b8",
                        font: { family: "'JetBrains Mono', monospace", size: 10 },
                        boxWidth: 12,
                        padding: 10,
                    }
                },
                tooltip: {
                    backgroundColor: "#0d1526",
                    borderColor: "rgba(56, 189, 248, 0.3)",
                    borderWidth: 1,
                    titleFont: { family: "'JetBrains Mono', monospace" },
                    bodyFont: { family: "'JetBrains Mono', monospace" },
                }
            },
            scales: {
                x: {
                    grid: { color: "rgba(255, 255, 255, 0.04)" },
                    ticks: {
                        font: { family: "'JetBrains Mono', monospace", size: 10 },
                        maxTicksLimit: 8,
                    }
                },
                y: {
                    type: "linear",
                    display: true,
                    position: "left",
                    beginAtZero: true,
                    title: { display: true, text: "pkts/s", color: "#00f2fe", font: { size: 10 } },
                    grid: { color: "rgba(255, 255, 255, 0.05)" },
                    ticks: {
                        font: { family: "'JetBrains Mono', monospace", size: 10 },
                        precision: 0,
                    }
                },
                y1: {
                    type: "linear",
                    display: true,
                    position: "right",
                    beginAtZero: true,
                    title: { display: true, text: "KB/s", color: "#a855f7", font: { size: 10 } },
                    grid: { drawOnChartArea: false },
                    ticks: {
                        font: { family: "'JetBrains Mono', monospace", size: 10 },
                    }
                }
            }
        }
    });

    // 2. Protocol Distribution Donut Chart
    const protoCtx = document.getElementById("protocolChart").getContext("2d");
    protocolChart = new Chart(protoCtx, {
        type: "doughnut",
        data: {
            labels: ["TCP", "UDP", "ICMP", "Other"],
            datasets: [{
                data: [0, 0, 0, 0],
                backgroundColor: ["#00f2fe", "#a855f7", "#10b981", "#64748b"],
                borderColor: "#0c1220",
                borderWidth: 2,
                hoverOffset: 4,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: "70%",
            plugins: {
                legend: {
                    position: "right",
                    labels: {
                        boxWidth: 12,
                        padding: 12,
                        font: { size: 11, weight: "bold" },
                        color: "#94a3b8",
                    }
                },
                tooltip: {
                    backgroundColor: "#0d1526",
                    borderColor: "rgba(56, 189, 248, 0.3)",
                    borderWidth: 1,
                }
            }
        }
    });

    // 3. Port Reconnaissance Bar Chart (Top 5 Probed Ports)
    const portCtx = document.getElementById("portChart").getContext("2d");
    portChart = new Chart(portCtx, {
        type: "bar",
        data: {
            labels: ["No Data"],
            datasets: [{
                label: "Hits",
                data: [0],
                backgroundColor: "rgba(56, 189, 248, 0.75)",
                borderRadius: 4,
                borderColor: "#38bdf8",
                borderWidth: 1,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                tooltip: {
                    backgroundColor: "#0d1526",
                    borderColor: "rgba(56, 189, 248, 0.3)",
                    borderWidth: 1,
                }
            },
            scales: {
                x: {
                    grid: { display: false },
                    ticks: {
                        font: { family: "'JetBrains Mono', monospace", size: 10 },
                    }
                },
                y: {
                    beginAtZero: true,
                    grid: { color: "rgba(255, 255, 255, 0.05)" },
                    ticks: {
                        font: { family: "'JetBrains Mono', monospace", size: 10 },
                        precision: 0,
                    }
                }
            }
        }
    });
}

// ==============================================================================
// UI Render Helpers: Tables & Badges
// ==============================================================================
function getProtocolBadgeClass(proto) {
    switch (proto.toUpperCase()) {
        case "TCP": return "proto-tcp";
        case "UDP": return "proto-udp";
        case "ICMP": return "proto-icmp";
        default: return "proto-other";
    }
}

function renderPacketRows(packets) {
    const tbody = document.getElementById("packetTableBody");
    if (!tbody) return;

    if (!packets || packets.length === 0) {
        tbody.innerHTML = `
            <tr class="empty-row">
                <td colspan="7" class="empty-state">Waiting for network packets... Click "Start Sniffing" or run a simulation.</td>
            </tr>
        `;
        return;
    }

    let html = "";
    packets.forEach(p => {
        const protoClass = getProtocolBadgeClass(p.proto);
        html += `
            <tr>
                <td class="mono">#${p.num}</td>
                <td class="mono">${p.time}</td>
                <td><span class="proto-pill ${protoClass}">${p.proto}</span></td>
                <td class="mono">${p.src}${p.sport !== "-" ? `:${p.sport}` : ""}</td>
                <td class="mono">${p.dst}${p.dport !== "-" ? `:${p.dport}` : ""}</td>
                <td class="mono">${p.len} B</td>
                <td class="mono">${p.flags}</td>
            </tr>
        `;
    });

    tbody.innerHTML = html;

    // Auto-scroll to bottom of packet feed if enabled
    const autoScroll = document.getElementById("autoScrollToggle").checked;
    if (autoScroll) {
        const container = document.getElementById("packetStreamContainer");
        if (container) container.scrollTop = container.scrollHeight;
    }
}

function renderAlertRow(alert, prepend = false) {
    const tbody = document.getElementById("alertsTableBody");
    if (!tbody) return;

    // Remove empty placeholder row if present
    const emptyRow = tbody.querySelector(".empty-row");
    if (emptyRow) emptyRow.remove();

    let badgeClass = "badge-dos";
    let rowClass = "alert-row-dos";
    let badgeText = "DoS Flood";

    if (alert.alert_type === "PORT_SCAN") {
        badgeClass = "badge-scan";
        rowClass = "alert-row-scan";
        badgeText = "Port Recon";
    } else if (alert.alert_type === "CLEARTEXT_CREDENTIAL") {
        badgeClass = "badge-creds";
        rowClass = "alert-row-creds";
        badgeText = "Creds Leak";
    }

    const sevBadge = alert.severity === "CRITICAL"
        ? '<span class="badge-severity-critical">CRITICAL</span>'
        : '<span class="badge-severity-high">HIGH</span>';

    const row = document.createElement("tr");
    row.className = rowClass;
    row.dataset.alertType = alert.alert_type;
    row.dataset.attacker = alert.attacker_ip;
    row.innerHTML = `
        <td class="mono">${alert.timestamp}</td>
        <td><span class="badge-alert ${badgeClass}">${badgeText}</span></td>
        <td>${sevBadge}</td>
        <td class="mono" style="color: #fca5a5; font-weight: 700;">${alert.attacker_ip}</td>
        <td class="mono">${alert.victim}</td>
        <td class="evidence-text">${alert.evidence}</td>
    `;

    if (prepend && tbody.firstChild) {
        tbody.insertBefore(row, tbody.firstChild);
    } else {
        tbody.appendChild(row);
    }

    // Limit visible rows to 50
    while (tbody.children.length > 50) {
        tbody.removeChild(tbody.lastChild);
    }
}

function renderAllAlerts(alerts) {
    const tbody = document.getElementById("alertsTableBody");
    if (!tbody) return;
    allAlerts = alerts || [];

    if (!alerts || alerts.length === 0) {
        tbody.innerHTML = `
            <tr class="empty-row">
                <td colspan="6" class="empty-state">
                    <svg class="empty-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
                        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                    </svg>
                    <span>No security threats flagged yet. System monitoring network telemetry...</span>
                </td>
            </tr>
        `;
        document.getElementById("threatsCounterBadge").textContent = "0 Alerts";
        return;
    }

    tbody.innerHTML = "";
    // Render in reverse so latest alert is at top
    alerts.slice().reverse().forEach(a => renderAlertRow(a, false));
    document.getElementById("threatsCounterBadge").textContent = `${alerts.length} Alerts`;
}

// Filter alerts by search query
function filterAlerts(query) {
    const q = query.toLowerCase().trim();
    const rows = document.querySelectorAll("#alertsTableBody tr:not(.empty-row)");
    rows.forEach(row => {
        const text = row.textContent.toLowerCase();
        row.style.display = text.includes(q) ? "" : "none";
    });
}

// ==============================================================================
// WebSocket Real-Time Event Handlers
// ==============================================================================
function initWebSocket() {
    socket = io();

    socket.on("connect", () => {
        console.log("[SOC] WebSocket link established.");
        updateStatusPill(isSniffingActive ? "MONITORING" : "CONNECTED", isSniffingActive);
    });

    socket.on("disconnect", () => {
        console.warn("[SOC] WebSocket link disconnected.");
        updateStatusPill("DISCONNECTED", false, true);
    });

    // Initial state received on connect
    socket.on("init_state", (data) => {
        populateInterfaces(data.interfaces);
        if (data.metrics) {
            handleMetricsUpdate(data.metrics);
        }
    });

    // 1Hz Telemetry Heartbeat Broadcast
    socket.on("metrics_update", (metrics) => {
        handleMetricsUpdate(metrics);
    });

    // High-Priority Instant Threat Alert Push
    socket.on("new_alert", (alert) => {
        console.warn("[SOC THREAT DETECTED]", alert);
        allAlerts.push(alert);
        renderAlertRow(alert, true);
        document.getElementById("threatsCounterBadge").textContent = `${allAlerts.length} Alerts`;

        // Sound alert chime & show toast
        playAlertChime(alert.severity);
        showToast(`[${alert.alert_type}] ${alert.evidence}`, "danger");

        // Flash Threat Card
        const threatCard = document.getElementById("kpiThreatsCard");
        if (threatCard) {
            threatCard.style.boxShadow = "0 0 30px rgba(239, 68, 68, 0.8)";
            setTimeout(() => {
                threatCard.style.boxShadow = "";
            }, 1000);
        }
    });

    // Sniffer state transition events
    socket.on("capture_status_change", (data) => {
        isSniffingActive = data.is_running;
        document.getElementById("startCaptureBtn").disabled = isSniffingActive;
        document.getElementById("stopCaptureBtn").disabled = !isSniffingActive;

        if (data.success) {
            updateStatusPill(isSniffingActive ? "MONITORING" : "STOPPED", isSniffingActive);
            showToast(data.message, isSniffingActive ? "success" : "info");
        } else {
            updateStatusPill("ERROR", false, true);
            showToast(data.message, "danger");
        }
    });

    // Thresholds updated
    socket.on("thresholds_updated", (data) => {
        document.getElementById("dosSlider").value = data.dos_threshold;
        document.getElementById("dosSliderValue").textContent = `${data.dos_threshold} pkts / 10s`;
        document.getElementById("scanSlider").value = data.scan_threshold;
        document.getElementById("scanSliderValue").textContent = `${data.scan_threshold} ports / 10s`;
        showToast("Threshold limits successfully applied.", "success");
    });

    // Dashboard reset
    socket.on("data_cleared", () => {
        allAlerts = [];
        renderAllAlerts([]);
        renderPacketRows([]);
        if (velocityChart) {
            velocityChart.data.datasets[0].data = Array(60).fill(0);
            if (velocityChart.data.datasets[1]) {
                velocityChart.data.datasets[1].data = Array(60).fill(0);
            }
            velocityChart.update();
        }
        if (protocolChart) {
            protocolChart.data.datasets[0].data = [0, 0, 0, 0];
            protocolChart.update();
        }
        if (portChart) {
            portChart.data.labels = ["No Data"];
            portChart.data.datasets[0].data = [0];
            portChart.update();
        }
        document.getElementById("kpiTotalPackets").textContent = "0";
        document.getElementById("kpiTotalData").textContent = "0.00 B payload";
        document.getElementById("kpiTrafficVelocity").textContent = "0";
        document.getElementById("kpiPeakVelocity").textContent = "0";
        document.getElementById("kpiBandwidth").textContent = "0.0";
        document.getElementById("kpiBandwidthMbps").textContent = "0.000 Mbps";
        document.getElementById("kpiPeakBandwidth").textContent = "0.0";
        document.getElementById("bandwidthBarFill").style.width = "5%";
        document.getElementById("kpiRiskScore").textContent = "0%";
        const riskBadge = document.getElementById("kpiThreatLevel");
        riskBadge.textContent = "NORMAL";
        riskBadge.className = "risk-badge risk-normal";
        document.getElementById("riskBarFill").style.width = "5%";
        document.getElementById("kpiTotalThreats").textContent = "0";
        document.getElementById("kpiThreatVelocity").textContent = "0";
        document.getElementById("kpiActiveSources").textContent = "0";
        document.getElementById("kpiDominantProto").textContent = "TCP (0%)";
        document.getElementById("threatBarFill").style.width = "0%";
        showToast("Dashboard metrics and buffers reset.", "info");
    });
}

// ==============================================================================
// Metrics State Handler
// ==============================================================================
function handleMetricsUpdate(metrics) {
    if (!metrics) return;

    // 1. Update Top KPI Cards
    const kpis = metrics.kpis || {};
    document.getElementById("kpiTotalPackets").textContent = (kpis.total_packets || 0).toLocaleString();
    if (kpis.total_data_formatted) {
        document.getElementById("kpiTotalData").textContent = `${kpis.total_data_formatted} payload`;
    }
    
    const pps = kpis.traffic_velocity || 0;
    document.getElementById("kpiTrafficVelocity").textContent = pps;
    document.getElementById("kpiPeakVelocity").textContent = kpis.peak_pps || 0;
    
    const velocityTag = document.getElementById("velocityStatusTag");
    if (pps > 100) {
        velocityTag.textContent = "High Velocity Spike";
        velocityTag.style.color = "#ef4444";
    } else if (pps > 25) {
        velocityTag.textContent = "Elevated Traffic";
        velocityTag.style.color = "#f59e0b";
    } else {
        velocityTag.textContent = "Normal Flow";
        velocityTag.style.color = "#10b981";
    }

    // Bandwidth
    const kbps = kpis.bandwidth_kbps || 0;
    document.getElementById("kpiBandwidth").textContent = kbps.toFixed(1);
    document.getElementById("kpiBandwidthMbps").textContent = `${(kpis.bandwidth_mbps || 0).toFixed(3)} Mbps`;
    document.getElementById("kpiPeakBandwidth").textContent = (kpis.peak_bandwidth_kbps || 0).toFixed(1);
    const bwBarPct = Math.min(100, Math.max(5, (kbps / 200.0) * 100));
    document.getElementById("bandwidthBarFill").style.width = `${bwBarPct}%`;

    // Real-Time Risk Index
    const riskScore = kpis.risk_score || 0;
    const threatLevel = (kpis.threat_level || "NORMAL").toUpperCase();
    document.getElementById("kpiRiskScore").textContent = `${riskScore}%`;
    const riskBadge = document.getElementById("kpiThreatLevel");
    riskBadge.textContent = threatLevel;
    riskBadge.className = `risk-badge risk-${threatLevel.toLowerCase()}`;
    const riskBar = document.getElementById("riskBarFill");
    riskBar.style.width = `${Math.max(5, riskScore)}%`;
    if (threatLevel === "CRITICAL") riskBar.className = "kpi-bar-fill crimson";
    else if (threatLevel === "HIGH") riskBar.className = "kpi-bar-fill amber";
    else if (threatLevel === "ELEVATED") riskBar.className = "kpi-bar-fill yellow";
    else riskBar.className = "kpi-bar-fill emerald";

    // Threats & Window Velocity
    const threatsCount = kpis.total_threats || 0;
    document.getElementById("kpiTotalThreats").textContent = threatsCount;
    document.getElementById("kpiThreatVelocity").textContent = kpis.threat_velocity || 0;
    const threatPct = Math.min(threatsCount * 10, 100);
    document.getElementById("threatBarFill").style.width = `${threatPct}%`;

    document.getElementById("kpiActiveSources").textContent = kpis.active_sources || 0;

    // Dominant protocol
    if (metrics.charts && metrics.charts.protocols) {
        const pCounts = metrics.charts.protocols.counts || [];
        const pLabels = metrics.charts.protocols.labels || [];
        const pPcts = metrics.charts.protocols.percentages || [];
        let maxIdx = 0;
        for (let i = 1; i < pCounts.length; i++) {
            if (pCounts[i] > pCounts[maxIdx]) maxIdx = i;
        }
        if (pCounts[maxIdx] > 0) {
            document.getElementById("kpiDominantProto").textContent = `${pLabels[maxIdx]} (${pPcts[maxIdx]}%)`;
        }
    }

    // 2. Update Charts
    if (metrics.charts) {
        // Velocity Line Chart
        if (velocityChart && metrics.charts.velocity) {
            velocityChart.data.labels = metrics.charts.velocity.labels;
            velocityChart.data.datasets[0].data = metrics.charts.velocity.data;
            if (velocityChart.data.datasets[1] && metrics.charts.velocity.bandwidth_data) {
                velocityChart.data.datasets[1].data = metrics.charts.velocity.bandwidth_data;
            }
            velocityChart.update();
        }

        // Protocol Donut Chart
        if (protocolChart && metrics.charts.protocols) {
            protocolChart.data.datasets[0].data = metrics.charts.protocols.counts;
            protocolChart.update();
        }

        // Port Bar Chart
        if (portChart && metrics.charts.ports) {
            portChart.data.labels = metrics.charts.ports.labels;
            portChart.data.datasets[0].data = metrics.charts.ports.values;
            portChart.update();
        }
    }

    // 3. Update Recent Packet Stream Table
    if (metrics.recent_packets) {
        renderPacketRows(metrics.recent_packets);
    }

    // 4. Update Alerts Table (initial sync if empty)
    if (metrics.alerts && allAlerts.length === 0 && metrics.alerts.length > 0) {
        renderAllAlerts(metrics.alerts);
    }

    // 5. Update Status Pill
    if (metrics.status) {
        isSniffingActive = metrics.status.is_running;
        document.getElementById("startCaptureBtn").disabled = isSniffingActive;
        document.getElementById("stopCaptureBtn").disabled = !isSniffingActive;
        const msg = isSniffingActive ? "MONITORING" : metrics.status.last_error ? "ERROR" : "IDLE";
        updateStatusPill(msg, isSniffingActive, !!metrics.status.last_error);
    }
}

function updateStatusPill(text, isActive, isError = false) {
    const textEl = document.getElementById("captureStatusText");
    const pill = document.getElementById("livePill");
    const dot = pill.querySelector(".status-dot");

    textEl.textContent = text;
    dot.className = "status-dot";
    if (isActive) {
        dot.classList.add("active", "pulsating");
    } else if (isError) {
        dot.classList.add("error");
    }
}

function populateInterfaces(interfaces) {
    const select = document.getElementById("ifaceSelect");
    if (!select || !interfaces) return;

    select.innerHTML = "";
    interfaces.forEach(iface => {
        const opt = document.createElement("option");
        opt.value = iface.id;
        opt.textContent = `${iface.name} - ${iface.desc}`;
        select.appendChild(opt);
    });
}

// ==============================================================================
// Attack Simulation Trigger
// ==============================================================================
function triggerSimulation(mode) {
    if (!socket) return;
    socket.emit("trigger_simulation", { mode: mode });
    showToast(`Dispatched simulated attack: [${mode.toUpperCase()}]`, "info");
}

// ==============================================================================
// DOM Ready Event Listeners & Setup
// ==============================================================================
document.addEventListener("DOMContentLoaded", () => {
    // 1. Initialize Charts
    initCharts();

    // 2. Initialize WebSocket
    initWebSocket();

    // 3. Start & Stop Capture Buttons
    document.getElementById("startCaptureBtn").addEventListener("click", () => {
        const iface = document.getElementById("ifaceSelect").value;
        socket.emit("start_capture", { interface: iface });
    });

    document.getElementById("stopCaptureBtn").addEventListener("click", () => {
        socket.emit("stop_capture");
    });

    // 4. Settings Modal Handlers
    const modal = document.getElementById("settingsModal");
    const settingsBtn = document.getElementById("settingsBtn");
    const closeSettingsBtn = document.getElementById("closeSettingsBtn");
    const saveSettingsBtn = document.getElementById("saveSettingsBtn");

    settingsBtn.addEventListener("click", () => modal.classList.add("open"));
    closeSettingsBtn.addEventListener("click", () => modal.classList.remove("open"));
    modal.addEventListener("click", (e) => {
        if (e.target === modal) modal.classList.remove("open");
    });

    // Sliders Live Value Labels
    const dosSlider = document.getElementById("dosSlider");
    const dosVal = document.getElementById("dosSliderValue");
    dosSlider.addEventListener("input", () => {
        dosVal.textContent = `${dosSlider.value} pkts / 10s`;
    });

    const scanSlider = document.getElementById("scanSlider");
    const scanVal = document.getElementById("scanSliderValue");
    scanSlider.addEventListener("input", () => {
        scanVal.textContent = `${scanSlider.value} ports / 10s`;
    });

    // Save & Apply Thresholds
    saveSettingsBtn.addEventListener("click", () => {
        socket.emit("update_thresholds", {
            dos_threshold: parseInt(dosSlider.value, 10),
            scan_threshold: parseInt(scanSlider.value, 10),
        });
        modal.classList.remove("open");
    });

    // Clear Data Button
    document.getElementById("clearDataBtn").addEventListener("click", () => {
        if (confirm("Reset dashboard graphs, memory buffers, and counters?")) {
            socket.emit("clear_data");
            modal.classList.remove("open");
        }
    });

    // Alert Search Filter
    const alertSearch = document.getElementById("alertSearchInput");
    if (alertSearch) {
        alertSearch.addEventListener("input", (e) => {
            filterAlerts(e.target.value);
        });
    }
});
