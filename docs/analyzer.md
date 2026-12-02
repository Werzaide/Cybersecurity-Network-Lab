# Offline packet analyzer

The first version uses Scapy's streaming PcapReader to read local PCAP and PCAPNG files. It counts packets, captured bytes, protocols, IP addresses, TCP flags and destination ports, ARP operations and ICMP types.

Run on the Kali VM with its Python Scapy package installed, or in a Python virtual environment with requirements.txt installed:

```bash
python3 -m monitor.analyzer ~/baseline-traffic.pcapng
python3 -m monitor.analyzer ~/tcp-baseline.pcapng --output data/tcp-report.json
```

Adjust capture paths to where they were saved. Reading existing captures does not require root or network access. The report contains IP metadata and should remain local. The analyzer does not retain payloads or MAC addresses in reports, capture live traffic or reconstruct TCP connections. A passive [rule-based detector](detection.md) flags potential anomalies. TCP counts include packets Wireshark may label HTTP, since HTTP runs over TCP. Captured bytes are not a measurement of network throughput. ICMPv6 currently falls under Other IP.

Tests use synthetic captures created at runtime, not the operator's private capture files.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```
