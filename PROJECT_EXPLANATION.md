# RouteSense AI — Complete Project Explanation & Architecture Guide

**RouteSense AI** is a real-time, Machine Learning–based **Network Intrusion Detection and Automatic Mitigation System** built for **Software-Defined Networking (SDN)**. It continuously monitors live network flows inside an OpenFlow 1.3 network, extracts traffic features, detects attacks and anomalies using a two-stage ML pipeline (Random Forest + Isolation Forest), automatically installs targeted OpenFlow drop rules to block malicious flows, and visualizes everything in a live SOC dashboard.

---

## 1. Problem It Solves

Traditional network security tools (like standalone firewalls or signature-based IDS) suffer from three limitations:
1. **Static signatures** miss zero-day or unfamiliar traffic patterns.
2. **Passive alerting** detects an attack but cannot stop it at the switch level in real time.
3. **Coarse blocking** (such as shutting down an entire host or MAC address) disrupts legitimate traffic from the same device.

RouteSense AI solves this by pairing **SDN centralized visibility** (Ryu + OpenFlow 1.3) with **two-stage Machine Learning** and **flow-level (5-tuple) mitigation**.

---

## 2. System Architecture & End-to-End Data Flow

```mermaid
flowchart LR
    H["Mininet Hosts (h1, h2, ...)"] -->|"Live Packets"| OVS["Open vSwitch (s1, OpenFlow 1.3)"]
    OVS -->|"Packet-In & FlowStatsReply (TCP 6653)"| RYU["Ryu Controller (routesense_controller.py)"]
    RYU -->|"5-Tuple Aggregation"| FC["FlowCollector (flow_collector.py)"]
    FC -->|"6 Features"| FE["FeatureExtractor (feature_extractor.py)"]
    FE -->|"Feature Vector X"| ML["MLDetector (RF + IF)"]
    ML -->|"Verdict + Confidence"| ME["MitigationEngine (mitigation_engine.py)"]
    ME -->|"Dry-Run / Active Block"| OFM["OpenFlowMitigator (openflow_mitigator.py)"]
    OFM -->|"Priority 100 DROP FlowMod"| OVS
    RYU -->|"Events, Topology, Mitigation Logs"| DB[("SQLite (routesense.db)")]
    DB -->|"REST API (Port 8000)"| API["FastAPI Backend (backend/main.py)"]
    API -->|"Live Polling"| UI["React SOC Dashboard (Port 5174)"]
```

### Step-by-Step Lifecycle of Live Traffic
1. **Packet Forwarding (`Packet-In`):** When a host (e.g., `h1` at `10.0.0.1`) sends a packet to `h2` (`10.0.0.2`), Open vSwitch (`s1`) forwards unknown packets to the Ryu controller on TCP port `6653`. Ryu learns host locations (IP, MAC, switch port), handles ARP/L2 traffic (`FLOW_L2_PRIORITY = 1`), and installs a **5-tuple forwarding rule** (`FLOW_FORWARD_PRIORITY = 10`, `FLOW_IDLE_TIMEOUT = 30s`) so subsequent packets stay in the data plane.
2. **Flow Statistics Polling (every `2s`):** Every `FLOW_STATS_INTERVAL = 2` seconds, Ryu sends an OpenFlow `OFPFlowStatsRequest` to each connected switch.
3. **5-Tuple Flow Aggregation (`FlowCollector`):** `FlowCollector` parses each OpenFlow rule's match fields into a 5-tuple `(src_ip, dst_ip, src_port, dst_port, protocol)`, computes **delta packet/byte counters** since the previous poll, and aggregates bidirectional traffic.
4. **Feature Extraction (`FeatureExtractor` + `ml/feature_schema.py`):** Using the exact feature contract shared with model training (`SCHEMA_VERSION = "1.0"`), `compute_features()` calculates the 6 model inputs:
   - `total_packets`
   - `total_bytes`
   - `duration_s` (converted from `duration_us`)
   - `packets_per_sec`
   - `bytes_per_sec`
   - `avg_packet_size`
5. **Two-Stage ML Inference (`MLDetector`):**
   - **Stage 1 — Random Forest (`random_forest_v1.joblib`):** Classifies the flow (`BENIGN` or a specific attack class such as `DoS GoldenEye`, `DDoS`, `PortScan`, etc.) and computes class probability confidence.
   - **Stage 2 — Isolation Forest (`isolation_forest_v1.joblib`):** Computes an anomaly score (`-score_samples(X)[0]`) and compares it against the trained threshold to flag unusual traffic.
   - Final `detect(X)` output returns `ANOMALY`, `ATTACK`, or `BENIGN`.
6. **Mitigation Decision (`MitigationEngine`):**
   - Checks that mitigation is enabled, the Random Forest prediction is not `BENIGN`, and confidence is at least `RF_CONFIDENCE_THRESHOLD` (`0.70`).
   - Tracks **consecutive confirmed attack windows** (`CONSECUTIVE_ATTACK_WINDOWS = 3`) for the same canonical flow so a single noisy observation never triggers a false block.
   - In **DRY-RUN** mode, logs and records a `PROPOSE_BLOCK` decision without installing any OpenFlow drop rule.
   - In **ACTIVE** mode, instructs `OpenFlowMitigator` to install a high-priority OpenFlow `DROP` rule (`MITIGATION_DROP_PRIORITY = 100`, cookie base `0x52530000`) for `BLOCK_DURATION_SECONDS = 60` seconds.
7. **Expiry, Recovery & Dashboard Update:**
   - Every action, detection event, active block, switch, and host is persisted in SQLite (`routesense.db`).
   - After `60s`, expired rules are cleaned up and removed.
   - The FastAPI backend exposes this state over REST endpoints, and the React dashboard updates automatically—showing live packet animations, attack alerts, `FLOW BLOCKED` states, and `VERIFYING RECOVERY` / `CONNECTED` transitions.

---

## 3. Technology Stack

| Layer | Technologies |
|---|---|
| **Network Simulation / Data Plane** | Mininet, Open vSwitch (OVS), OpenFlow 1.3 |
| **SDN Controller / Control Plane** | Python 3.10, Ryu SDN Framework (`ryu-manager`) |
| **Machine Learning** | scikit-learn (`RandomForestClassifier`, `IsolationForest`), joblib, NumPy, pandas |
| **Database** | SQLite (`routesense.db`) |
| **Backend API** | FastAPI, Uvicorn, Pydantic |
| **Frontend Dashboard** | React, TypeScript, Vite, Tailwind CSS, Lucide Icons |

---

## 4. Module-by-Module Deep Dive

### A. Configuration ([ryu_controller/config.py](file:///Users/shashankj/Desktop/gitrep/routesense/ryu_controller/config.py))
Centralizes all runtime constants:
- **Models:** `ml/models/random_forest_v1.joblib` and `ml/models/isolation_forest_v1.joblib`
- **Polling:** `FLOW_STATS_INTERVAL = 2` seconds
- **OpenFlow Priorities:**
  - `FLOW_L2_PRIORITY = 1` (L2 / ARP forwarding)
  - `FLOW_FORWARD_PRIORITY = 10` (5-tuple IPv4 forwarding, `FLOW_IDLE_TIMEOUT = 30s`)
  - `MITIGATION_DROP_PRIORITY = 100` (Mitigation `DROP` rules, `MITIGATION_COOKIE_BASE = 0x52530000`)
- **Mitigation Defaults:**
  - `DEFAULT_MITIGATION_ENABLED = True`
  - `DEFAULT_DRY_RUN_MODE = True` (can be toggled to Active mode via API/dashboard)
  - `RF_CONFIDENCE_THRESHOLD = 0.70`
  - `CONSECUTIVE_ATTACK_WINDOWS = 3`
  - `REQUIRE_ANOMALY_SUPPORT = False` (Isolation Forest provides corroborating anomaly score; if `True`, both RF and IF must agree)
  - `BLOCK_DURATION_SECONDS = 60`

### B. Ryu SDN Controller ([ryu_controller/routesense_controller.py](file:///Users/shashankj/Desktop/gitrep/routesense/ryu_controller/routesense_controller.py))
- Subclasses `ryu.app.simple_switch_13.SimpleSwitch13` to speak OpenFlow 1.3 on port `6653`.
- Discovers connected switches (`topology_switches`) and hosts (`topology_hosts`) from `SwitchEnter` / `Packet-In` events and persists them to SQLite.
- Runs a background monitoring thread/loop every `2s` to request flow stats, run ML detection, update mitigation state, and expire timed-out blocks.

### C. Flow Collector ([ryu_controller/flow_collector.py](file:///Users/shashankj/Desktop/gitrep/routesense/ryu_controller/flow_collector.py))
- Extracts exact 5-tuple keys `(ipv4_src, ipv4_dst, src_port, dst_port, protocol)` for `TCP (6)`, `UDP (17)`, `ICMP (1)`, and other IP protocols.
- Ignores existing mitigation drop rules (`priority >= MITIGATION_DROP_PRIORITY`) so dropped traffic is not double-counted as active forwarding traffic.
- Computes **per-interval delta counters** from OpenFlow's cumulative `packet_count` and `byte_count`, then merges forward and reverse directions into a canonical bidirectional flow record.

### D. Feature Schema & Extractor ([ml/feature_schema.py](file:///Users/shashankj/Desktop/gitrep/routesense/ml/feature_schema.py), [ryu_controller/feature_extractor.py](file:///Users/shashankj/Desktop/gitrep/routesense/ryu_controller/feature_extractor.py))
- Enforces the `SCHEMA_VERSION = "1.0"` contract (`FEATURE_NAMES` order and zero-denominator safety):
  `["total_packets", "total_bytes", "duration_s", "packets_per_sec", "bytes_per_sec", "avg_packet_size"]`
- Guarantees identical preprocessing between offline training (`ml/`) and live Ryu inference (`ryu_controller/`).

### E. Two-Stage ML Detector ([ryu_controller/ml_detector.py](file:///Users/shashankj/Desktop/gitrep/routesense/ryu_controller/ml_detector.py))
- **`predict_random_forest(X)`:** Maps numeric class indices back to `self.rf_classes` labels (e.g., `BENIGN`, `DoS GoldenEye`, `DDoS`, `PortScan`) and extracts `max(predict_proba(X)[0])` as `rf_confidence`.
- **`predict_anomaly(X)`:** Computes `anomaly_score = -self.if_model.score_samples(X)[0]` and compares `anomaly_score >= self.if_threshold`.
- **`detect(X)`:** Combines both outputs into `{rf_prediction, rf_confidence, anomaly_score, is_anomaly, detection}`.

### F. Mitigation Engine & OpenFlow Mitigator ([ryu_controller/mitigation_engine.py](file:///Users/shashankj/Desktop/gitrep/routesense/ryu_controller/mitigation_engine.py), [ryu_controller/openflow_mitigator.py](file:///Users/shashankj/Desktop/gitrep/routesense/ryu_controller/openflow_mitigator.py))
- **`MitigationEngine`:**
  - Evaluates each detection window against `MitigationConfig` (`enabled`, `dry_run`, `rf_confidence_threshold`, `consecutive_windows`, `block_duration_sec`, `require_anomaly_support`).
  - Prevents duplicate blocks on already-blocked flows.
  - Emits structured `MitigationDecision` records (`PROPOSE_BLOCK`, `BLOCK`, `EXPIRE`, `UNBLOCK`, `SKIP`, etc.).
- **`OpenFlowMitigator`:**
  - Translates a 5-tuple flow into an OpenFlow 1.3 `OFPFlowMod` (`OFPFC_ADD`, empty instruction list = `DROP`) at `priority=100` with `hard_timeout=60` and unique cookie.
  - Supports explicit rule deletion (`OFPFC_DELETE`) for manual unblocking and expiry cleanup.

### G. SQLite Database ([ryu_controller/database.py](file:///Users/shashankj/Desktop/gitrep/routesense/ryu_controller/database.py))
Both the Ryu controller and the FastAPI backend read/write to `routesense.db` with 6 core tables:
1. `detection_events` — Every scored flow window (5-tuple, RF label & confidence, IF score, verdict, packet/byte rates, timestamp).
2. `mitigation_config` — Live runtime settings (`mitigation_enabled`, `dry_run`, `rf_confidence_threshold`, `consecutive_windows`, `block_duration_sec`, `require_anomaly_support`).
3. `mitigation_actions` — Audit log of all mitigation proposals, active blocks, manual unblocks, expiries, and errors.
4. `blocked_flows` — Currently active (and historical) blocked 5-tuple flows with expiry timestamps.
5. `topology_switches` — Discovered OpenFlow switches (`dpid`, status, timestamps).
6. `topology_hosts` — Discovered network hosts (`mac`, `ip`, `dpid`, `port`, `last_seen`).

### H. FastAPI Backend ([backend/main.py](file:///Users/shashankj/Desktop/gitrep/routesense/backend/main.py), [backend/mitigation_service.py](file:///Users/shashankj/Desktop/gitrep/routesense/backend/mitigation_service.py))
Exposes the REST API on port `8000`:
- `GET /api/health` — Backend health & model readiness check.
- `POST /api/predict` — On-demand ML prediction endpoint (used for testing and simulation).
- `GET /api/events` & `GET /api/events/simulated` — Live controller detection events vs. simulated events.
- `GET /api/mitigation/config` & `POST /api/mitigation/config` — Read or update mitigation mode (`dry_run`, `mitigation_enabled`, thresholds).
- `GET /api/mitigation/history` — Full mitigation audit log.
- `GET /api/mitigation/blocked` — Active blocked flows.
- `POST /api/mitigation/unblock/{flow_id}` — Manually unblock a specific flow.
- `GET /api/mitigation/stats` — Summary counts (total actions, active blocks, proposals, unblocks).
- `GET /api/topology` — Live switches, hosts, active flow rates, blocked flows, and recent events for the Topology UI.

### I. React Dashboard ([frontend/src/pages/](file:///Users/shashankj/Desktop/gitrep/routesense/frontend/src/pages))
- **Overview (`Overview.tsx`):** High-level KPIs, traffic summary, recent alerts.
- **Live Detection (`LiveDetection.tsx`):** Real-time table of ML-scored flows with RF class, confidence, IF score, and verdict.
- **Traffic Analysis (`TrafficAnalysis.tsx`):** Packet/byte rate trends and protocol breakdowns.
- **Threat Analysis (`ThreatAnalysis.tsx`):** Attack category distribution and severity breakdown.
- **Mitigation (`Mitigation.tsx`):** Controls to toggle **Automatic Mitigation** and **Dry-Run vs. Active Mode** (with safety warning), active blocked flows table with **Manual Unblock** button, and mitigation history log.
- **Network Topology (`NetworkTopology.tsx`):** Real-time animated SDN topology showing Ryu Controller, Open vSwitch (`s1`), and discovered hosts (`h1`..`hN`):
  - **Normal:** Blue/green glowing links with moving packet dots proportional to live `pps` / `B/s`.
  - **Attack Detected:** Orange/red pulsing link + alert banner showing `Src`, `Dst`, `RF` prediction & confidence, and `IF Score`.
  - **Flow Blocked (`FLOW BLOCKED`):** Dashed warning link for the affected host while unaffected hosts remain green (`CONNECTED`).
  - **Expiry & Recovery (`VERIFYING RECOVERY`):** Transitions back to `CONNECTED` only after expiry and traffic verification.
- **System Status (`SystemStatus.tsx`):** Backend, ML model, and database health status.

---

## 5. How to Run the Full System (Quick Summary)

See [COMMANDS.md](file:///Users/shashankj/Desktop/gitrep/routesense/COMMANDS.md) for the complete command reference. In brief, start the components in order inside Ubuntu:

1. **Backend (`port 8000`):**
   ```bash
   cd ~/routesense/backend
   source .venv/bin/activate
   python -m uvicorn main:app --host 0.0.0.0 --port 8000
   ```
2. **Ryu Controller (`port 6653`):**
   ```bash
   cd ~/routesense
   source ~/routesense-env/bin/activate
   ryu-manager --ofp-listen-host 0.0.0.0 --ofp-tcp-listen-port 6653 ryu_controller/routesense_controller.py
   ```
3. **Mininet (`OpenFlow 1.3`):**
   ```bash
   sudo mn --topo single,2 --controller remote,ip=127.0.0.1,port=6653 --switch ovsk,protocols=OpenFlow13
   ```
   Test connectivity inside Mininet with `pingall`.
4. **Frontend (`port 5174`):**
   ```bash
   cd ~/routesense/frontend
   npm run dev -- --host 0.0.0.0 --port 5174
   ```
5. **SSH Tunnels (from Mac to Ubuntu VM):**
   ```bash
   ssh -L 5174:127.0.0.1:5174 shashank@192.168.64.2
   ssh -L 8000:127.0.0.1:8000 shashank@192.168.64.2
   ```
   Then open `http://localhost:5174/` in your browser.

---

## 6. Key Design Decisions (For Viva / Presentation)

- **Why 5-tuple blocking instead of MAC blocking?** Blocking a MAC address isolates an entire machine (killing SSH, DNS, and normal traffic). Blocking a 5-tuple `(src_ip, dst_ip, src_port, dst_port, protocol)` drops only the malicious flow while keeping the host's other traffic alive—which is why the UI distinguishes `FLOW BLOCKED` from `HOST ISOLATED`.
- **Why require 3 consecutive attack windows (`CONSECUTIVE_ATTACK_WINDOWS = 3`)?** A single 2-second window can have transient bursts. Requiring 3 consecutive windows with `RF confidence >= 0.70` prevents false-positive blocking of legitimate traffic.
- **Why default to `DRY-RUN` mode?** In production/testing, `dry_run = True` lets operators verify what the system *would* block (`PROPOSE_BLOCK`) before switching to Active mode (`BLOCK`) to install real OpenFlow `DROP` rules.
- **Why combine Random Forest + Isolation Forest?** Random Forest accurately classifies *known* attack families (from CICIDS2017), while Isolation Forest flags *unknown/unusual* traffic patterns that deviate from normal flow statistics.
