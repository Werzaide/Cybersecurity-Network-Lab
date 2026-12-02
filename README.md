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
- [ ] Verify IDS alerts against the lab captures.
- [ ] Store events and expose a REST API.
- [ ] Build a security monitoring dashboard.
- [ ] Validate detection rules and document mitigation results.

## Packet analyzer

Install the Python dependencies in a virtual environment (or use Kali's existing Scapy installation):

```bash
python -m pip install -r requirements.txt
python -m monitor.analyzer /path/to/capture.pcapng
```

The analyzer reads local captures and reports protocol counts, IP addresses, TCP flags and ports. Passive detection rules flag potential scan, high-rate, ARP mapping and traffic-volume anomalies. No live capture or blocking is implemented yet.

## Documentation

- [Lab setup](docs/lab-setup.md)
- [Baseline traffic](docs/baseline-traffic.md)
- [Packet analyzer](docs/analyzer.md)
- [Detection rules](docs/detection.md)

The monitoring platform is under development. Initial ICMP connectivity test reported 0% packet loss. Persistent configuration and network isolation checks are pending.
