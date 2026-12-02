# Architecture

## Lab boundary

The intended topology is a VirtualBox Internal Network named cyber-lab, with Kali eth0 at 192.168.77.10/24 and Ubuntu enp0s3 at 192.168.77.20/24. Kali runs the analyzer, sensor, database, API and dashboard. Ubuntu hosts the benign HTTP test service when needed. NAT is temporary for software installation and updates; disconnect it for security exercises. The isolation and persistent-address checks are not yet documented as passed.

## Processing paths

```mermaid
flowchart TD
    P["Completed local capture"] --> I["Ingest / SHA-256"]
    I --> A["PacketAnalyzer"]
    L["dumpcap PCAP stream"] --> W["LiveMonitor / bounded windows"]
    W --> A
    E["Synthetic evaluation"] --> A
    A --> H["Protocol and IP counters"]
    A --> T["Detector / fixed time windows"]
    H --> S["Store"]
    T --> S
    N["Snort 3 / five-second PCAP batches"] --> J["JSON bridge"]
    J --> S
    S --> DB[("SQLite or PostgreSQL")]
    DB --> API["Read-only FastAPI"]
    API --> UI["Vue dashboard"]
```

Offline imports are deduplicated by capture content. Live reports use session/window identifiers instead. The synthetic evaluator writes only to an explicitly requested new SQLite demo database; it never sends packets. The Vue dashboard fetches stored summaries and recent detections roughly every three seconds. Snort alert-only records count as reports but add zero packets and bytes. Snort flow state is reset between batches; private temporary PCAP files are kept in RAM-backed storage during analysis. Both live detection processes can issue throttled local desktop notifications. This is batch-oriented near-real-time monitoring, not per-packet streaming to the browser.

## Data model

```mermaid
erDiagram
    CAPTURES ||--o{ CAPTURE_PROTOCOLS : contains
    CAPTURES ||--o{ CAPTURE_IPS : references
    CAPTURES ||--o{ ALERTS : produces
    CAPTURES {
        text id PK
        text filename
        text imported_at
        bigint packets
        bigint captured_bytes
        bigint alert_count
        text report
    }
    CAPTURE_PROTOCOLS {
        text capture_id PK, FK
        text protocol PK
        bigint count
    }
    CAPTURE_IPS {
        text capture_id PK, FK
        text ip PK
    }
    ALERTS {
        text capture_id PK, FK
        integer ordinal PK
        text rule
        text severity
        text timestamp
        text source
        text destination
        text detail
    }
```

Report and alert detail fields contain JSON text. A capture insert and its related records use one transaction. Raw packets are not stored in the database. SQL queries use bound parameters.

## Design choices

| Choice | Reason / tradeoff |
|---|---|
| Scapy | Shared Python processing for offline and live input |
| Fixed rule windows | Simple and testable; boundary effects and false positives remain |
| dumpcap pipeline | Capture privileges separated from Python and database processes |
| SQLite default | Minimal installation for a single VM |
| PostgreSQL option | Separate database service and integration testing |
| Loopback API and local assets | No external web dependencies after build; no authentication for multi-user deployment |
| Bounded live state | Limits memory use but may discard data under load |

The sensor uses a bounded packet queue and per-window packet cap. Kernel capture drops are not measured by Python. Capture totals are cumulative, so overlapping imports and live reports can count the same traffic more than once. Database retention is manual. No automated incident response or remote ingestion is implemented.
