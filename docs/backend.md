# Storage and REST API

Import completed local PCAP/PCAPNG files with `python -m monitor.ingest /path/to/capture.pcapng`. The analyzer stores summaries, protocol counts, IP addresses and IDS alerts in a transaction. Identical file contents (SHA-256) are imported once. Raw packets are not stored. Rule changes require a fresh database to reprocess identical captures in this version. Counts are cumulative across imported captures; overlapping captures may count the same traffic twice.

## SQLite (default)

```bash
python -m pip install -r requirements.txt
python -m monitor.ingest ~/baseline-traffic.pcapng
python -m monitor.ingest ~/tcp-baseline.pcapng
python -m uvicorn monitor.api:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000/api/summary. Build the [dashboard](dashboard.md) to enable the offline Swagger interface at /docs. Data lives in the ignored data/monitor.db file; DATABASE_PATH overrides it. Use the same environment for import and API.

## PostgreSQL (optional)

On a host with Docker and Docker Compose, set POSTGRES_PASSWORD to a strong local password (reuse it for the same volume):

```bash
read -rs -p "PostgreSQL password: " POSTGRES_PASSWORD; echo
export POSTGRES_PASSWORD
docker compose -f compose.postgres.yaml up -d --wait
export DATABASE_URL="postgresql://monitor:$(python -c 'import os, urllib.parse; print(urllib.parse.quote(os.environ["POSTGRES_PASSWORD"], safe=""))')@127.0.0.1:5434/network_lab"
```

Run the import and server commands above in that environment. DATABASE_URL selects PostgreSQL; connection errors never silently fall back to SQLite. Databases are separate; import the captures again when switching backends. Do not publish passwords, databases or reports. The Docker volume preserves data between restarts.

## Endpoints

| Endpoint | Purpose |
|---|---|
| GET /api/health | Backend status |
| GET /api/summary | Aggregate statistics and counts |
| GET /api/captures | Capture history, optional protocol and IP filters |
| GET /api/captures/{id} | Full capture report |
| GET /api/alerts | Alerts filtered by severity, rule, IP or capture_id |

List endpoints accept limit (1–200) and offset. Protocol filters use exact report labels. Capture IP filters use the recorded IP-layer source/destination fields, not ARP sender fields. The API supports local alert review and has no authentication; bind only to loopback on a trusted machine. Do not expose it on a shared or public network. A separate [live sensor](live.md) writes summaries to the same database. No remote upload or automatic blocking is included.

## Lab validation

The operator confirmed the SQLite API summary after importing both real baseline captures: 2 captures, 52 packets, 4519 captured bytes, and 0 alerts. Protocol totals: ARP 12, ICMP 28, TCP 10, UDP 2. This confirms import and summary behavior for the normal baseline, not threat-detection accuracy.

See [SOC workflow](soc.md) for /api/sensors, /api/traffic, /api/export and the local alert-review PATCH endpoint.
