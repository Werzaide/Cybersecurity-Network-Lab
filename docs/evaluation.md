# Detection evaluation and mitigation

## Offline evaluation

Run the deterministic evaluation against the default IDS rules:

```bash
python -m monitor.evaluation
```

The eleven synthetic cases cover normal traffic, below-threshold and at-threshold behavior for port diversity, ICMP requests, TCP SYN count and byte volume, plus stable and changed ARP mappings. Expected output is 11 passed cases and five alerts across the positive cases. Packet objects are created and analyzed in memory; no packets are transmitted. This is a functional rule test, not a measurement of real-world precision or recall.

For dashboard testing, create a separate, new SQLite database:

```bash
python -m monitor.evaluation --demo-db data/evaluation.db
env -u DATABASE_URL DATABASE_PATH="$PWD/data/evaluation.db" python -m uvicorn monitor.api:app --host 127.0.0.1 --port 8001
```

Open http://127.0.0.1:8001. Synthetic reports have a synthetic- filename prefix and report.source = synthetic. Their packet timestamps are artificial. The original lab database is not changed. The evaluator refuses to overwrite an existing demo database. Stop the demo server with Ctrl+C; use port 8000 for real lab data.

## Investigation and response

| Alert | Investigate | Candidate mitigation |
|---|---|---|
| Possible port scan | Verify destination ports and authorized discovery | Close unused listeners; restrict service access |
| High ICMP echo rate | Check source, expected diagnostics and traffic volume | Review rate limits while preserving required network diagnostics |
| High TCP SYN rate | Check service health, retransmissions and connection metrics | Review ingress policy and connection rate controls |
| ARP mapping changed | Compare with trusted VM MAC configuration and legitimate changes | Isolate affected VM if unauthorized; verify adapter configuration |
| High traffic volume | Compare against expected workloads and captured-byte counts | Review workload and bandwidth policy |

These alerts indicate possible anomalies, not confirmed attacks. No automatic blocking is performed.

## Practical exposure reduction

Keep the NAT adapter disconnected and verify the lab routes on both VMs. Use the benign Python HTTP test service previously created on Ubuntu, bound only to the internal lab address. Confirm it is listening using `ss -ltn` on Ubuntu and verify a successful request from Kali:

```bash
curl --max-time 3 http://192.168.77.20:8080/
```

Stop the test server using Ctrl+C in its own terminal. Check that the port 8080 listener has disappeared from `ss -ltn`, repeat the same curl request, and verify that normal ping connectivity remains available. A connection failure after stopping the server, together with the absent listener and working ping, demonstrates reduced service exposure; it does not demonstrate that the IDS prevented an attack.

Record actual before/after listener status, curl result, ping result and any sensor alerts in a sanitized report. Do not publish raw captures, MAC addresses, credentials or external network data. Practical results are pending operator confirmation.

## Limitations

Synthetic cases do not establish attack detection accuracy in production. Fixed windows may split events, legitimate activity can trigger alerts, and packet loss can reduce detection coverage. Live sensor and dashboard validation, isolation and persistence verification, and practical mitigation results must be recorded separately.
