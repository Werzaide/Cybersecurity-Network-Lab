# Cybersecurity Network Lab

A local network security monitoring platform built around a two-VM VirtualBox lab. It combines packet analysis, rule-based intrusion detection, persistent event storage and a Vue dashboard.

[![Tests](https://github.com/Werzaide/Cybersecurity-Network-Lab/actions/workflows/tests.yml/badge.svg)](https://github.com/Werzaide/Cybersecurity-Network-Lab/actions/workflows/tests.yml)

## Dashboard screenshots

Screenshots from the running AEGIS v1.0 lab on 2 December 2026.

### Network overview

![AEGIS dashboard with both sensors active, live traffic and protocol distribution](docs/screenshots/01-overview.png)

### Detection center

![Two Scapy reconnaissance detections and four Snort ICMP test alerts](docs/screenshots/02-alerts.png)

### Capture history

![Live capture windows and Snort alert-only records](docs/screenshots/03-capture-history.png)

### Record details and notification

<p align="center">
  <img src="docs/screenshots/04-capture-details.png" alt="Record details showing ICMP and ARP packet statistics" width="340">
  <img src="docs/screenshots/05-notification.png" alt="Browser toast for a new Scapy port scan detection" width="286">
</p>

The detections shown are from authorized lab exercises, not real compromises.

## Intelligence development (v2.0)

Experimental branch: versioned feature engineering and local labelled data export. See [data collection guide](docs/intelligence.md). No trained ML model is active yet.

## Architecture

```mermaid
flowchart LR
    K["Kali Linux<br/>192.168.77.10"] <-->|Internal network| U["Ubuntu Server<br/>192.168.77.20"]
    K --> L["dumpcap / live sensor"]
    P["PCAP / PCAPNG"] --> A["Scapy analyzer + IDS"]
    L --> A
    K --> N["dumpcap / Snort 3 batches"]
    N --> J["JSON bridge"]
    J --> D
    A --> D[("SQLite / PostgreSQL")]
    D --> F["FastAPI"]
    F --> R["Vue dashboard"]
```

The live sensor monitors the lab interface without transmitting packets. The API serves the dashboard and stored reports on loopback. See [architecture](docs/architecture.md) for data flow and design decisions.

## Features

- Offline PCAP and PCAPNG analysis: ARP, ICMP, TCP, UDP, IP statistics and TCP flags.
- Snort 3 short-capture JSON alert integration and five passive detection heuristics for port diversity, ICMP and SYN rates, ARP changes and traffic volume.
- Near-real-time monitoring in bounded 10-second capture windows, local desktop notifications and a live detection feed.
- Persistent capture summaries and alerts with SQLite or PostgreSQL.
- SHA-256 deduplication for imported capture files.
- Vue and TypeScript dashboard with filters, capture details and automatic refresh.
- Sensor heartbeats, live-window traffic chart, notification review and JSON export.
- Local Swagger documentation and automated backend, database and frontend build checks.

## Quick start

Requirements: Python 3.10+ (CI uses 3.12), Node.js 22 with npm, and dumpcap for live monitoring. Install dependencies while internet access is available.

```bash
git clone https://github.com/Werzaide/Cybersecurity-Network-Lab.git
cd Cybersecurity-Network-Lab
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
npm --prefix frontend install
npm --prefix frontend run build
```

Disconnect the temporary NAT adapter before lab exercises.

Import a completed local capture and start the application:

```bash
python -m monitor.ingest /path/to/capture.pcapng
python -m uvicorn monitor.api:app --host 127.0.0.1 --port 8000
```

Open [the dashboard](http://127.0.0.1:8000/) or [Swagger](http://127.0.0.1:8000/docs). Both work offline after building. SQLite is the default; [PostgreSQL setup](docs/backend.md) is optional.

To evaluate the IDS without transmitting any packets:

```bash
python -m monitor.evaluation
```

For combined monitoring, install Snort 3 and follow the [Snort and notifications guide](docs/snort.md); start the stack with `bash start.sh`. For standalone Scapy monitoring, follow the [sensor setup](docs/live.md). For a separate demonstration database, follow the [evaluation guide](docs/evaluation.md).

## Validation

| Evidence | Result |
|---|---|
| Two real Wireshark captures | 52 packets, 4,519 captured bytes |
| SQLite API summary | 2 captures, 0 alerts |
| Default-rule synthetic evaluation | 11 cases passed; 5 expected alerts |
| Live dashboard snapshot | 36 reports, 352 packets, 27,796 bytes, 6 detections |
| Controlled reconnaissance | 2 medium Scapy matches, 24 distinct ports each |
| Snort ICMP test | 4 low-severity matches in dashboard |
| CI | Frontend build, SQLite/PostgreSQL integration and Python tests passed |

The real-capture results are based on operator terminal/browser evidence. The synthetic evaluation was verified by CI. Operator screenshots confirm live reports, dashboard rendering, both sensor heartbeats, Scapy reconnaissance detections, Snort test-rule ingestion and a browser toast. Network isolation/persistence, practical service-exposure checks, native notification delivery evidence and maintained-rule coverage remain to be documented. See the [validation record](docs/validation.md).

## Documentation

| Guide | Purpose |
|---|---|
| [Lab setup](docs/lab-setup.md) | VirtualBox topology and network verification |
| [Architecture](docs/architecture.md) | Components, data model and design decisions |
| [Baseline traffic](docs/baseline-traffic.md) | Real capture observations |
| [Packet analyzer](docs/analyzer.md) | Offline analysis |
| [Detection rules](docs/detection.md) | Thresholds and known limitations |
| [Backend](docs/backend.md) | Storage and REST endpoints |
| [Dashboard](docs/dashboard.md) | Local frontend |
| [Live sensor](docs/live.md) | Passive capture workflow |
| [Snort and notifications](docs/snort.md) | Signature IDS, launcher and desktop alerts |
| [Evaluation and mitigation](docs/evaluation.md) | Synthetic tests and defensive response |
| [Community rules and lab exercise](docs/lab-exercise.md) | Ruleset validation and controlled reconnaissance |
| [SOC workflow](docs/soc.md) | Heartbeats, traffic and incident review |
| [Validation record](docs/validation.md) | Confirmed results and remaining checks |

## Scope and limitations

Educational lab prototype, not a production IDS or SIEM. Use only owned or explicitly authorized systems and verify isolation before testing. Alerts are heuristic indicators, not proof of attacks. The API is local and unauthenticated; keep it on loopback. No automatic blocking, production-grade retention, or validated real-world detection accuracy. Raw captures, credentials and private databases are not published.
