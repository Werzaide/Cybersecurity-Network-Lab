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
- [ ] Capture and analyze baseline traffic.
- [ ] Build a Python packet analysis and detection engine.
- [ ] Store events and expose a REST API.
- [ ] Build a security monitoring dashboard.
- [ ] Validate detection rules and document mitigation results.

## Documentation

- [Lab setup](docs/lab-setup.md)
- [Baseline traffic](docs/baseline-traffic.md)

The monitoring platform is under development. Initial ICMP connectivity test reported 0% packet loss. Persistent configuration and network isolation checks are pending.
