# Passive detection

The offline analyzer also runs a rule-based intrusion detection engine. It does not send packets, block traffic, or require elevated privileges.

| Rule | Default condition | Severity |
|---|---|---|
| possible_port_scan | 12 distinct TCP destination ports with initial SYN per source/destination pair | Medium |
| high_icmp_echo_rate | 50 IPv4 echo requests per source/destination pair | Medium |
| high_tcp_syn_rate | 100 initial SYN packets per source/destination pair | Medium |
| arp_mapping_changed | Different sender MAC for an IPv4 address in a later ARP reply | Medium |
| high_traffic_volume | 1,000,000 captured IP frame bytes per source/destination pair | Low |

Rate and volume rules use non-overlapping 10-second capture-time windows, aligned to Unix epoch boundaries. The timestamp denotes the window start, except for ARP changes, which use the packet timestamp. Older-window packets and invalid timestamps are counted as skipped by the detector; packet statistics still include them. Thresholds are development heuristics, not calibrated security baselines. TCP retransmissions contribute to SYN counts; this is not TCP state tracking or proof of a SYN flood. Legitimate discovery, backups or MAC changes may trigger alerts. Distributed or low-rate activity may be missed. IPv6 TCP and traffic volume are supported, but ICMPv6 and IPv6 neighbor discovery rules are not implemented. ARP MAC state remains in memory for the capture only and is not included in reports.

Run:

```bash
python3 -m monitor.analyzer ~/baseline-traffic.pcapng
python3 -m monitor.analyzer ~/tcp-baseline.pcapng --output data/tcp-ids.json
```

JSON reports include alerts, alert_count and detection_skipped_timestamps. Keep reports containing private IP information local. Tests use synthetic in-memory packets and temporary captures; no live attacks are generated.

```bash
python -m pytest -q
```

The current implementation is intended for small lab captures. The [live sensor](live.md) processes bounded windows with the same rules and persists alerts. Rate calibration and alert deduplication across windows remain future work.
