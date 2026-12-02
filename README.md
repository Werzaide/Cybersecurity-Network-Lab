# Cybersecurity Network Lab

An isolated virtual network for security testing and the development of a custom network monitoring and detection platform.

## Lab

| System | Role | Interface | Lab address |
|---|---|---|---|
| Kali Linux | Test workstation | eth0 | 192.168.77.10/24 |
| Ubuntu Server | Monitored host | enp0s3 | 192.168.77.20/24 |

The lab uses an isolated VirtualBox internal network. Testing is restricted to owned or explicitly authorized systems.

## Roadmap

- [x] Prepare Kali Linux and Ubuntu virtual machines.
- [ ] Configure and verify network isolation.
- [x] Capture and analyze baseline traffic (ARP, ICMP, TCP and HTTP).
- [x] Implement the initial offline packet analyzer.
- [x] Implement passive offline detection rules.
- [x] Validate packet statistics against real lab captures.
- [x] Verify IDS output on the normal baseline capture.
- [x] Implement persistent capture/alert storage and REST API.
- [x] Implement the local React security dashboard.
- [ ] Verify the dashboard with real lab data.
- [x] Implement a live monitoring sensor.
- [ ] Verify live capture and dashboard updates in the lab.
- [x] Implement deterministic offline rule evaluation and response guidance.
- [ ] Verify practical mitigation and document actual results.

## Packet analyzer

Install the Python dependencies in a virtual environment (or use Kali's existing Scapy installation):

```bash
python -m pip install -r requirements.txt
python -m monitor.analyzer /path/to/capture.pcapng
```

The analyzer reads local captures and reports protocol counts, IP addresses, TCP flags and ports. Passive detection rules flag potential scan, high-rate, ARP mapping and traffic-volume anomalies. The optional live sensor uses the same rules; no blocking is implemented.

## Backend

```bash
python -m monitor.ingest /path/to/capture.pcapng
python -m uvicorn monitor.api:app --host 127.0.0.1 --port 8000
```

Build the dashboard with Node.js and npm:

```bash
npm --prefix frontend install
npm --prefix frontend run build
```

Restart the server and open [the dashboard](http://127.0.0.1:8000/) or [API docs](http://127.0.0.1:8000/docs). Both work offline after building. SQLite is the default; PostgreSQL is optional. Only run the read-only, unauthenticated API on loopback.

## Documentation

- [Lab setup](docs/lab-setup.md)
- [Baseline traffic](docs/baseline-traffic.md)
- [Packet analyzer](docs/analyzer.md)
- [Detection rules](docs/detection.md)
- [Backend and storage](docs/backend.md)
- [Dashboard](docs/dashboard.md)
- [Live sensor](docs/live.md)
- [Detection evaluation and mitigation](docs/evaluation.md)

The monitoring platform is under development. Initial ICMP connectivity test reported 0% packet loss. Persistent configuration and network isolation checks are pending.
