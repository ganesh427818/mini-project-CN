# NetSentry IDS — Real-Time Network Packet Sniffer & Intrusion Detection System

[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![Scapy Powered](https://img.shields.io/badge/Engine-Scapy%202.5-orange.svg)](https://scapy.net/)
[![Flask SocketIO](https://img.shields.io/badge/UI-Flask%20%2B%20SocketIO-cyan.svg)](https://flask-socketio.readthedocs.io/)
[![Status: Production Ready](https://img.shields.io/badge/Status-Operational-brightgreen.svg)]()

> A high-performance, multithreaded **Live Packet Analyzer and Rule-Based Intrusion Detection System (IDS)** built in Python with **Scapy**, **Flask-SocketIO**, and a **Wireshark-grade interactive Terminal CLI**. NetSentry inspects OSI Layers 2–7 in real time, computes rolling sub-second telemetry (PPS, Bandwidth, Heuristic Risk Index), runs a live victim HTTP target server on Port 9999, and executes real socket-level attack simulations.

---

## 📑 Table of Contents
1. [Key Features](#-key-features)
2. [End-to-End System Architecture](#-end-to-end-system-architecture)
3. [Deep-Dive Packet Processing Workflow](#-deep-dive-packet-processing-workflow)
4. [🧠 In-Depth Engineering & Architectural Concepts (The 3 Core Questions Answered)](#-in-depth-engineering--architectural-concepts-the-3-core-questions-answered)
   - [Q1: Why is the Target/Dummy Server (Port 9999) Necessary?](#q1-why-is-the-targetdummy-server-port-9999-necessary)
   - [Q2: Where Do Packets Come From Before Clicking 'Start Capture'?](#q2-where-do-packets-come-from-before-clicking-start-capture)
   - [Q3: How Does the IDS Logically Distinguish an Attack from Normal Traffic?](#q3-how-does-the-ids-logically-distinguish-an-attack-from-normal-traffic)
5. [Heuristic Detection Engines & Threat Rules](#-heuristic-detection-engines--threat-rules)
6. [Project File Structure](#-project-file-structure)
7. [Installation & Setup](#-installation--setup)
8. [Running the Application](#-running-the-application)
   - [Mode A: Interactive Wireshark-Style CLI (`realtime_cli.py`)](#mode-a-interactive-wireshark-style-cli-realtime_clipy)
   - [Mode B: Cyber SOC Web Dashboard (`app.py`)](#mode-b-cyber-soc-web-dashboard-apppy)
9. [Real Attack Vectors & Live Testing](#-real-attack-vectors--live-testing)
10. [Real-World Network Forensics Case Study](#-real-world-network-forensics-case-study)
11. [Algorithm Performance Benchmark](#-algorithm-performance-benchmark)
12. [Troubleshooting & FAQ](#-troubleshooting--faq)

---

## 🌟 Key Features

* **Real-Time Raw Packet Sniffing**: Captures live network traffic from system network adapters (Wi-Fi, Ethernet, Loopback) using Scapy in promiscuous mode.
* **Deep Packet Inspection (OSI Layers 2–7)**: Dissects Ethernet frames, IPv4 headers, TCP/UDP/ICMP transport headers, and decodes application payloads (HTTP, DNS, NTP, QUIC, TLS).
* **Dual Monitoring Interfaces**:
  * **Interactive Terminal CLI (`realtime_cli.py`)**: ANSI color-coded streaming console with live packet stream, instant alert banners, real-time KPI snapshots, and numeric interactive keyboard shortcuts.
  * **Cyber SOC Web Dashboard (`app.py`)**: Glassmorphism UI with fixed-column Wireshark packet grid, live hex/tree inspector, protocol distribution donut chart, rolling 60-second velocity wave graph, and filter bar.
* **Integrated Live Target Server (`target_server.py`)**: Runs an in-process, real HTTP service on port `9999` with `/login`, `/api/data`, and `/status` endpoints that acts as an authentic victim target.
* **Authentic Socket Attack Generator (`real_attack_simulator.py`)**: Dispatches real TCP socket floods, actual multi-port TCP connect scans, and genuine HTTP POST credential leaks across the loopback network.
* **Deduplicated Heuristic Alerts**: Stateful temporal sliding window prevents log flooding by deduplicating repeated alerts for the same source IP within a configurable time window (default: 10s).
* **Rolling Sub-Second Telemetry**: Calculates exact Packets-Per-Second (PPS), Bandwidth (KB/s & Mbps), and a dynamic Heuristic Risk Score (0–100%) updated every second.
* **Memory Guardrails**: Protected with bounded `collections.deque` buffers (`maxlen=100` for packets, `maxlen=50` for alerts) and pruned velocity buckets to ensure zero memory leaks over 24/7 continuous operation.

---

## 🏗 End-to-End System Architecture

```mermaid
flowchart TD
    subgraph NIC_Layer["1. Network Hardware & Capture Layer"]
        NIC["Physical / Virtual NIC\n(Wi-Fi / Ethernet / Loopback)"]
        SCAPY["Scapy Sniffer Thread\n(sniff prn=process_packet)"]
        NIC -->|Raw Ethernet Frames| SCAPY
    end

    subgraph Dissection_Layer["2. OSI Layer Dissection & Telemetry"]
        DISSECTOR["OSI Packet Dissector\n(Ethernet ➔ IPv4 ➔ TCP/UDP/ICMP ➔ Payload)"]
        VELOCITY["1-Second Rolling Buckets\n(PPS, Bandwidth KB/s, Total Volume)"]
        SCAPY --> DISSECTOR
        DISSECTOR --> VELOCITY
    end

    subgraph Heuristic_Engine["3. Multi-Engine Threat Evaluator (10s Sliding Window)"]
        WIN["Sliding Window Validator\n(Window: 10s, Auto-Flushes Stale Trackers)"]
        DOS["Engine 1: Volumetric Flood Tracker\n(Count > 500 pkts / 10s)"]
        SCAN["Engine 2: Reconnaissance Scanner\n(Unique Dst Ports > 15 / 10s)"]
        DPI["Engine 3: Deep Packet Inspector\n(Plaintext Passwords on Ports 21, 23, 80, 9999)"]
        DEDUP{"Deduplication Filter\n(Already alerted in window?)"}
        
        DISSECTOR --> WIN
        WIN --> DOS
        WIN --> SCAN
        WIN --> DPI
        DOS --> DEDUP
        SCAN --> DEDUP
        DPI --> DEDUP
    end

    subgraph Target_System["4. Integrated Testing Target System"]
        TARGET["Target HTTP Server\n(http://127.0.0.1:9999)"]
        ATK["Real Attack Simulator\n(Socket DoS, Port Scan, HTTP POST)"]
        ATK -->|Real Socket Traffic| TARGET
        TARGET -.->|Recorded Packet Feed| DISSECTOR
    end

    subgraph Presentation_Layer["5. Presentation & Monitoring Interfaces"]
        AUDIT["Persistent Audit Log\n(ids_alerts.log)"]
        CLI["Interactive Terminal CLI\n(realtime_cli.py)"]
        WEB["Cyber SOC Web Dashboard\n(Flask + SocketIO + Chart.js)"]
        
        DEDUP -->|Verified Alert| AUDIT
        DEDUP -->|Push Alert| CLI
        DEDUP -->|SocketIO Event| WEB
        DISSECTOR -->|Stream Packet| CLI
        DISSECTOR -->|SocketIO new_packet| WEB
        VELOCITY -->|Metrics 1Hz| CLI
        VELOCITY -->|SocketIO metrics_update| WEB
    end
```

---

## 🔬 Deep-Dive Packet Processing Workflow

```
[ Incoming Network Packet ]
            │
            ▼
1. INGESTION ───► Scapy sniff() captures raw byte buffer from OS socket.
            │
            ▼
2. DECODING  ───► Dissect Layer 2: Extract Source/Dest MAC address.
            ├───► Dissect Layer 3: Extract IPv4 Source IP, Dest IP, Protocol ID.
            ├───► Dissect Layer 4: Extract TCP/UDP Ports, TCP Flags (SYN, ACK, PSH, FIN, RST).
            └───► Dissect Layer 7: Extract Application payload (ASCII/UTF-8 decode).
            │
            ▼
3. METRICS   ───► Increment rolling 1-second packet counter & byte accumulator.
            ├───► Compute instant Packets-Per-Second (PPS) and Bandwidth (KB/s).
            └───► Update Protocol distribution counters (TCP, UDP, ICMP, Other).
            │
            ▼
4. HEURISTICS───► Check Rule 1: Has this Source IP sent > 500 packets in current 10s window?
            │     └─► YES ➔ Trigger [DOS_FLOOD] alert (Severity: CRITICAL).
            ├───► Check Rule 2: Has this Source IP probed > 15 distinct ports in current 10s window?
            │     └─► YES ➔ Trigger [PORT_SCAN] alert (Severity: HIGH).
            └───► Check Rule 3: Is packet on an unencrypted port and does payload contain 'password='?
                  └─► YES ➔ Trigger [CLEARTEXT_CREDENTIAL] alert (Severity: HIGH).
            │
            ▼
5. DEDUP     ───► Has this alert already been triggered in the current 10-second window?
            ├───► YES ➔ Suppress duplicate to prevent log starvation.
            └───► NO  ➔ Register alert, log to ids_alerts.log, and broadcast.
            │
            ▼
6. BROADCAST ───► Emit WebSocket events to Web Dashboard (live packet row, charts, alerts).
            └───► Print ANSI-colored Wireshark row and Alert banner in Terminal CLI.
```

---

## 🧠 In-Depth Engineering & Architectural Concepts (The 3 Core Questions Answered)

### Q1: Why is the Target/Dummy Server (Port 9999) Necessary?

> **The Problem:**  
> Under normal operating conditions, your laptop only communicates with legitimate, highly-secured external web servers (Google, YouTube, WhatsApp, Cloudflare). **None of these legitimate servers will ever attack your machine.** They do not flood your ports, they do not scan your closed ports, and they strictly encrypt all passwords with TLS 1.3 over Port 443.

If an academic evaluator or interviewer asks:  
*"Your sniffer captures normal YouTube and web packets. But how do I know this IDS actually detects an active hacker in real time?"*  
You cannot legally attack Google, and you cannot wait days for an unknown internet adversary to randomly attack your home Wi-Fi.

#### The Solution: In-Process Controlled Target Server (`127.0.0.1:9999`)
* **Role**: It acts as an **in-house vulnerable victim machine** (analogous to a vulnerable corporate web application).
* **Controlled Sandbox**: When you trigger an attack (via CLI option `3`, `4`, `5` or the Web UI buttons), our `real_attack_simulator.py` dispatches **real network socket calls** to Port 9999.
* **Closed-Loop Verification**:
  ```
  [ Attack Simulator ] ──(Real TCP Sockets)──► [ Target Server :9999 ]
                                                      │
                                                      ▼
  [ Verified Alert ] ◄── [ Heuristic Engine ] ◄── [ Scapy Sniffer ]
  ```
* **Result**: Evaluators see **real attacks against a real port** captured live by Scapy, triggering instant alerts with zero external risk.

---

### Q2: Where Do Packets Come From Before Clicking 'Start Capture'?

> **Observation**: When you open the Web Dashboard (`http://127.0.0.1:5000`) before pressing "Start Capture", or when launching `realtime_cli.py`, network packets are already being captured.

#### Why does this happen?
1. **Background Daemon Threading**:  
   When `python app.py` or `python realtime_cli.py` boots, the background telemetry and sniffer daemon threads are initialized immediately. The IDS begins monitoring so that the system never suffers from a "cold-start delay".
2. **Circular Ring-Buffer Hydration**:  
   The `SnifferController` continuously maintains an in-memory bounded ring-buffer (`collections.deque(maxlen=100)`). When a client browser connects to the web dashboard, the server immediately hydrates the UI with the most recent 100 captured packets so the dashboard is instantly active.
3. **Where do these background packets originate?**  
   They originate from your **operating system's live background network stack**:
   * **NTP (Port 123)**: Windows synchronizing its clock with `time.windows.com`.
   * **DNS (Port 53)**: Local router resolving domain names.
   * **mDNS / Bonjour (Port 5353)**: Local device discovery for Chromecast, smart TVs, and network printers.
   * **LLMNR (Port 5355)**: Windows link-local machine name resolution.
   * **IGMP (224.0.0.22)**: Multicast router group membership maintenance.
   * **Telemetry & Sync**: Microsoft Edge, OneDrive, and background applications polling cloud servers.

---

### Q3: How Does the IDS Logically Distinguish an Attack from Normal Traffic?

NetSentry does not guess; it relies on **behavioral contrast models (Human vs. Attacker)** mathematically formalized into three deterministic heuristic algorithms:

```
                          [ Incoming Packet Dissected ]
                                       │
        ┌──────────────────────────────┼──────────────────────────────┐
        ▼                              ▼                              ▼
  [ Rule 1: Volume ]            [ Rule 2: Recon ]               [ Rule 3: DPI ]
"Is Packet Frequency           "Are Multiple Ports            "Are Credentials Exposed
    Abnormal?"                     Being Probed?"                on Unsafe Ports?"
        │                              │                              │
Counter Dictionary:            Set Cardinality:               String Matching:
count[IP] > 500 pkts           len(ports[IP]) > 15            payload.has("password=")
        │                              │                              │
        ▼                              ▼                              ▼
 [ DOS_FLOOD Alert ]            [ PORT_SCAN Alert ]         [ CLEARTEXT Alert ]
```

---

#### 1. Volumetric Flood Detection (`[DOS_FLOOD]`)

* **Human Behavioral Model**: A legitimate user clicking links or streaming video typically generates between **5 and 50 packets per second**.
* **Attacker Model (DoS / SYN Flood)**: An attacker attempting to crash a service or exhaust socket connection pools dispatches a relentless torrent of hundreds or thousands of SYN/ACK packets per second.
* **Mathematical Detection Logic**:
  * The IDS maintains an in-memory dictionary tracking packet frequency per source IP:
    $$\text{packet\_counts}[\text{src\_ip}] = \sum_{t=t_0}^{t_0 + W} 1$$
  * Where $W = 10.0\text{ seconds}$ (the temporal sliding window).
  * **Rule Threshold**:
    $$\text{IF } \text{packet\_counts}[\text{src\_ip}] > 500 \implies \text{TRIGGER } \text{[DOS\_FLOOD]} \text{ (CRITICAL)}$$
  * When our attack generator dispatches `560` TCP socket connections in ~7.9 seconds (rate: ~70 req/s), the 501st packet trips the threshold, instantaneously raising the critical alarm and setting the system Risk Index to 100%.

---

#### 2. Network Reconnaissance Detection (`[PORT_SCAN]`)

* **Human Behavioral Model**: Standard user applications only communicate with specific dedicated services: Port `443` (HTTPS), Port `80` (HTTP), or Port `53` (DNS). A normal machine never touches 20 different ports on the same host within seconds.
* **Attacker Model (Port Scanning / Nmap)**: An adversary performing initial reconnaissance must systematically probe multiple ports (e.g. Ports 1–30, 21, 22, 3306, 8080) to discover open doors and unpatched services.
* **Mathematical Detection Logic**:
  * The IDS maintains a mathematical **Set** of visited destination ports for each unique source IP:
    $$\text{probed\_ports}[\text{src\_ip}] = \text{probed\_ports}[\text{src\_ip}] \cup \{\text{dport}\}$$
  * Set cardinality automatically discards repeated visits to the same port, tracking only distinct endpoints:
    $$\text{Unique Port Count} = \left| \text{probed\_ports}[\text{src\_ip}] \right|$$
  * **Rule Threshold**:
    $$\text{IF } \left| \text{probed\_ports}[\text{src\_ip}] \right| > 15 \implies \text{TRIGGER } \text{[PORT\_SCAN]} \text{ (HIGH)}$$
  * When our scanner probes Ports 1 through 30, the moment the 16th distinct port is touched within the 10-second window, the IDS immediately recognizes the horizontal reconnaissance pattern and fires the alert.

---

#### 3. Deep Packet Inspection for Plaintext Credentials (`[CLEARTEXT_CREDENTIAL]`)

* **Cybersecurity Security Policy**: RFC standards and PCI-DSS mandate that authentication credentials MUST be encrypted using TLS/HTTPS (Port 443). Transmitting passwords over unencrypted HTTP (Port 80/9999), FTP (Port 21), or Telnet (Port 23) exposes them to passive eavesdropping.
* **Detection Logic (DPI Byte Stream Inspection)**:
  * The IDS filters for unencrypted transport ports:
    $$\text{dport} \in \{21, 23, 80, 8000, 8080, 9999\}$$
  * If a packet arrives on an unencrypted port with a payload layer (`Raw`), the IDS extracts and decodes the ASCII byte stream:
    $$\text{payload} = \text{bytes}(\text{pkt}[\text{Raw}].\text{load}).\text{lower}()$$
  * It performs pattern matching against sensitive authentication keywords:
    $$\text{Keywords} = \{\text{"user="}, \, \text{"username="}, \, \text{"login="}, \, \text{"passwd="}, \, \text{"password="}, \, \text{"authorization: basic"}\}$$
  * When a login form is submitted to `http://127.0.0.1:9999/login` with `username=admin&password=SecretPassword123!`, the payload search matches `"password="`.
  * The IDS extracts the offending text snippet, deduplicates the flow key `(src_ip, dst_ip, dport)`, and publishes the incident with full forensic evidence.

---

## 🛡 Heuristic Detection Engines & Threat Rules

| Rule Identifier | Threat Category | Severity | Detection Trigger Condition | Mitigation / Evidence Logged |
| :--- | :--- | :---: | :--- | :--- |
| **`[DOS_FLOOD]`** | Denial-of-Service | `CRITICAL` | Single Source IP transmits **`> 500 packets`** within the active **`10.0-second`** sliding window. | Flags IP in `flagged_dos_ips`. Logs total packet volume, elapsed window time, and PPS velocity. |
| **`[PORT_SCAN]`** | Reconnaissance | `HIGH` | Single Source IP connects to **`> 15 unique destination ports`** within the **`10.0-second`** sliding window. | Flags IP in `flagged_scan_ips`. Logs set of probed ports and target host IP. |
| **`[CLEARTEXT_CREDENTIAL]`** | Data Leakage | `HIGH` | Packet traverses unencrypted ports (`21`, `23`, `80`, `8080`, `9999`) and payload byte stream matches signatures (`user=`, `password=`, `login=`, `passwd=`, `authorization: basic`). | Deduplicates by `(src_ip, dst_ip, port)`. Logs exposed keyword snippet and endpoint URI. |

### Dynamic Heuristic Risk Score Calculation
The overall system risk score ($0\% \text{ to } 100\%$) is evaluated continuously based on:
$$\text{Risk Score} = \min\left(100, \, \left(\text{DoS Alerts} \times 40\%\right) + \left(\text{Scan Alerts} \times 25\%\right) + \left(\text{Cred Alerts} \times 20\%\right) + \left(\frac{\text{Current PPS}}{200} \times 15\%\right)\right)$$

* **`0% - 19%`**: **NORMAL** (Green) — Standard background network operations.
* **`20% - 49%`**: **ELEVATED** (Amber) — Unusual packet frequency or multiple connection attempts.
* **`50% - 79%`**: **HIGH** (Orange) — Active port reconnaissance or credential leak detected.
* **`80% - 100%`**: **CRITICAL** (Red with pulse animation) — Active Denial-of-Service flood in progress.

---

## 📁 Project File Structure

```text
networks_mini_project/
├── app.py                         # Primary Flask + Socket.IO Web Application Server
├── realtime_cli.py                # Standalone Interactive Wireshark-Style Terminal CLI
├── sniffer_thread.py              # Multithreaded Scapy Engine, Sliding Window & Heuristic Core
├── target_server.py               # Real HTTP Victim Service on Port 9999
├── real_attack_simulator.py       # Socket-level Attack Generator (DoS, Port Scan, Creds)
├── compare_algorithms.py          # Micro-benchmark: Sliding vs Tumbling vs EWMA
├── test_app.py                    # Integration test suite for Flask/SocketIO routes
├── test_memory_and_guardrails.py  # Guardrail test suite (bounded deques & memory limits)
├── ids_alerts.log                 # Persistent CSV/plain-text intrusion audit log
├── templates/
│   └── index.html                 # Single-page Cyber SOC Dashboard UI with Wireshark Table
└── static/
    ├── css/                       # Modular CSS stylesheets
    └── js/                        # Client-side JavaScript libraries and Chart.js integrations
```

---

## ⚙️ Installation & Setup

### 1. Requirements
* Python 3.9, 3.10, 3.11, or 3.12
* **Windows Users**: Install **Npcap** from [https://npcap.com/](https://npcap.com/) (select *"Install Npcap in WinPcap API-compatible Mode"* during installation).
* **Linux Users**: Ensure `libpcap-dev` is installed (`sudo apt install libpcap-dev`).

### 2. Install Python Dependencies
Open PowerShell or Terminal in the project root directory:
```powershell
pip install scapy flask flask-socketio
```

---

## 🚀 Running the Application

### Mode A: Interactive Wireshark-Style CLI (`realtime_cli.py`)

Run this mode for a high-speed, terminal-native packet analyzer with live colorized packets and interactive commands:

```powershell
# Open Command Prompt or PowerShell as Administrator:
cd c:\Users\harip\OneDrive\Desktop\networks_mini_project
python realtime_cli.py
```

#### Interactive Terminal Keyboard Commands:
| Key | Action | Description |
| :---: | :--- | :--- |
| **`1`** | **Toggle Sniffer** | Starts or stops live packet capture from the network interface. |
| **`2`** | **Toggle Target Server** | Starts or stops the HTTP target victim server on port `9999`. |
| **`3`** | **Trigger Credential Leak** | Sends real HTTP POST with plaintext credentials to `http://127.0.0.1:9999/login`. |
| **`4`** | **Trigger Port Scan** | Dispatches real TCP connection probes across ports `1` to `30`. |
| **`5`** | **Trigger DoS Flood** | Sends `560` real TCP socket connections to trigger the volumetric heuristic. |
| **`6`** | **Run All Attacks** | Executes all 3 attack vectors sequentially with 1.0s spacing. |
| **`7`** | **Toggle Packet Stream** | Mutes or unmutes the continuous terminal packet scrolling. |
| **`s`** | **Status Snapshot** | Prints a single-line summary of current PPS, Bandwidth, Threats, and Risk Index. |
| **`c`** | **Clear Data** | Resets packet counters, risk scores, and alert logs. |
| **`q`** | **Quit** | Gracefully terminates all threads, servers, and exits. |

---

### Mode B: Cyber SOC Web Dashboard (`app.py`)

Run this mode for a browser-based Security Operations Center dashboard:

```powershell
python app.py
```

1. Open your browser and navigate to:
   ```text
   http://127.0.0.1:5000
   ```
2. Select your network adapter from the **Interface** dropdown (e.g. `Wi-Fi` or `Default Interface`).
3. Click **Start Capture** (the indicator will turn green `● LIVE`).
4. To test attacks, click any of the **Real Attacks** buttons (`🔑 Creds Leak`, `🔍 Port Scan`, `⚡ DoS Flood`, `💥 Run All`) in the Target bar.
5. Watch the Live Packet Table, Risk Index meter, and Alert Cards update with zero latency!

#### Wireshark-Style Filter Bar Syntax:
Type into the filter bar and press **Apply**:
* `port 443` — Displays only secure HTTPS web traffic.
* `port 80` — Displays unencrypted HTTP web traffic.
* `port 9999` — Displays traffic to the Target Server.
* `tcp` / `udp` / `icmp` — Protocol filters.
* `ip == "10.64.123.12"` — Displays packets matching a specific IP address.
* `alerts` — Displays only packets that triggered security alerts.

---

## 🎯 Real Attack Vectors & Live Testing

### 1. Plaintext Credential Exposure (`[CLEARTEXT_CREDENTIAL]`)
* **How it works**: A client submits an unencrypted HTTP POST request containing `username=admin&password=...` to `http://127.0.0.1:9999/login`.
* **IDS Detection**: Deep Packet Inspection scans port 9999 payload, detects the keyword `password=`, extracts the evidence, and generates an alert.

### 2. TCP Port Reconnaissance (`[PORT_SCAN]`)
* **How it works**: An attacker probes ports 1 through 30 in rapid succession using TCP connect sockets to map open services.
* **IDS Detection**: The IDS tracks destination ports per Source IP. Once the unique port count reaches `> 15` in 10 seconds, a `[PORT_SCAN]` alert is flagged.

### 3. Volumetric TCP Denial-of-Service (`[DOS_FLOOD]`)
* **How it works**: An attacker floods the target with `560` rapid TCP socket connections, saturating server resources.
* **IDS Detection**: The packet count for the source IP breaches the `500 packets / 10s` threshold. The Risk Score instantly jumps to **100% [CRITICAL]** and a `[DOS_FLOOD]` incident is dispatched.

---

## 🕵️ Real-World Network Forensics Case Study

During live validation on a host machine, NetSentry captured the following packet stream from Microsoft Edge:

```text
14145  16:41:53.817  10.64.123.12:61368  142.251.126.95:443   TCP   HTTPS [SYN] 61368 → 443
14147  16:41:53.835  142.251.126.95:443   10.64.123.12:61368  TCP   HTTPS [SYN-ACK] 443 → 61368
14152  16:41:53.885  142.251.126.95:443   10.64.123.12:61368  TCP   HTTPS [PSH-ACK] Len=4120
14229  16:42:08.506  10.64.123.12:62768  172.217.24.166:443   UDP   HTTPS Len=1278
14237  16:42:08.734  172.217.24.166:443   10.64.123.12:62768  UDP   HTTPS Len=1226
```

### Forensic Reconstruction:
1. **User Action**: The user opened **YouTube** in Microsoft Edge.
2. **Reverse DNS Evidence**:
   * `142.251.126.95` resolved to `cn-in-f95.1e100.net` (Google web application server).
   * `172.217.24.166` resolved to `kul08s01-in-f6.1e100.net` (Google/YouTube video streaming CDN node).
3. **Protocol Fingerprint**:
   * The connection started with a standard **TCP 3-Way Handshake** (`[SYN]` ➔ `[SYN-ACK]` ➔ `[ACK]`) on Port 443 to load the page layout.
   * At 16:42:08, traffic transitioned to **UDP on Port 443 with packet lengths of 1278 and 1226 bytes**. This is the signature of **Google QUIC (HTTP/3)**, used exclusively for streaming high-definition video chunks without TCP head-of-line blocking.

---

## 📊 Algorithm Performance Benchmark

We evaluated three temporal traffic analysis architectures in [`compare_algorithms.py`](file:///c:/Users/harip/OneDrive/Desktop/networks_mini_project/compare_algorithms.py) using a synthetic load of **50,000 multi-flow packets**:

| Algorithm Architecture | Throughput (Packets/sec) | Processing Latency | Boundary-Blindness Immunity |
| :--- | :---: | :---: | :---: |
| **Stateful Sliding Window (NetSentry Production)** | **564,997 pkts/s** | **1.77 µs / pkt** | **100% (Continuous Tracking)** |
| Fixed Tumbling Window (Epoch Batch) | 674,413 pkts/s | 1.48 µs / pkt | 0% (Blind at epoch borders) |
| EWMA Rate Estimator (Continuous Filter) | 721,600 pkts/s | 1.38 µs / pkt | N/A (Rate only, no port tracking) |

> **Conclusion**: The **Stateful Sliding Window** architecture guarantees sub-2-microsecond latency while eliminating the "split-burst" vulnerability present in simple tumbling windows (where an attacker splits a flood across a window boundary).

---

## ❓ Troubleshooting & FAQ

### 1. `WARNING: No libpcap provider available` on Windows
* **Solution**: Download and install **Npcap** from [npcap.com](https://npcap.com/). During setup, check *"Install Npcap in WinPcap API-compatible Mode"*.

### 2. Sniffer is capturing but no packets appear from my browser
* **Solution**: Ensure your **Interface** dropdown is set to **`Wi-Fi`** (or your active internet card) and NOT `Software Loopback Interface 1`. Loopback only captures local `127.0.0.1` traffic.

### 3. Permission Denied / Scapy cannot open socket
* **Solution**: Right-click your Command Prompt / PowerShell and select **Run as Administrator**. Raw packet sniffing requires administrative privileges.

---

## 📜 Academic Project Notice
This project was developed for the **Computer Networks Laboratory / Mini-Project**. It demonstrates foundational principles of the OSI Reference Model, Promiscuous Mode Sniffing, Transport Layer Handshakes, Deep Packet Inspection (DPI), Network Reconnaissance Detection, and Real-Time Event-Driven Telemetry.
