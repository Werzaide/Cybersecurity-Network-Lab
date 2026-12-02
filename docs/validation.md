# Validation record

## Confirmed

| Check | Evidence | Result |
|---|---|---|
| VM communication | Operator ping report | 0% packet loss in initial test |
| ARP and ICMP capture | Wireshark and analyzer screenshots | 38 packets, 3346 bytes |
| TCP and HTTP capture | Wireshark and analyzer screenshots | 14 packets, 1173 bytes |
| Normal baseline IDS | Operator confirmation | Expected zero-alert output |
| SQLite import and API | Browser summary screenshot | 2 captures, 52 packets, 4519 bytes, 0 alerts |
| Frontend build and local static assets | GitHub Actions | Passed |
| SQLite and PostgreSQL integration | GitHub Actions | Passed |
| Live window processing | Automated synthetic tests | Passed |
| Default rule evaluation | Automated evaluation test | 11 cases passed, 5 expected alerts |

The [verified evaluation workflow](https://github.com/Werzaide/Cybersecurity-Network-Lab/actions/runs/46874574641) tested commit `24b92e10cd819127f8f4888303d473e0e36fdadd`. A successful workflow does not establish real-world detection accuracy or live packet capture on the operator's VM.

## Snort compatibility investigation

The operator confirmed 14 test-rule matches on the saved baseline, JSON output during offline analysis, packet capture on eth0, and successful Snort alerts on a newly recorded short PCAP. Direct Snort live capture did not emit alerts; the local CLI also rejected the stdin PCAP filename. The operator subsequently reported that the replacement batch pipeline worked. Detailed notification and rule coverage evidence is still pending.

The SOC workflow tests passed in [GitHub Actions](https://github.com/Werzaide/Cybersecurity-Network-Lab/actions/runs/46885137219).

## AEGIS v1.0 dashboard evidence — 2026-12-02

Operator-provided screenshots show the running Vue dashboard with both Scapy and Snort heartbeats active, SQLite connected, and the following cumulative totals:

| Metric | Observed |
|---|---:|
| Stored reports | 36 |
| Analyzed packets | 352 |
| Captured bytes | 27,796 |
| Detections | 6 |
| ICMP / TCP / ARP / UDP packets | 152 / 120 / 76 / 4 |
| Recorded live windows | 30 |
| Maximum recorded average rate | 5.0 packets/s |

The alert history shows two medium-severity Scapy `possible_port_scan` matches, each observing 24 distinct destination ports from 192.168.77.10 to 192.168.77.20. Four low-severity Snort alerts match the explicitly labelled ICMP test rule (1:1000001:1). A separate screenshot shows the dashboard's new-detection toast for a Scapy port scan. A capture detail shows 10 packets: 8 ICMP and 2 ARP, with no alerts.

These were controlled lab exercises, not evidence of an actual compromise. The screenshots verify the browser notification, not native desktop notification delivery or review-state persistence. They do not independently establish the number of loaded community signatures.

## Remaining lab checks

- [x] Record controlled reconnaissance exercise: two observed 24-port matches.
- [ ] Record local Snort 3 community ruleset version and loaded-rule count.

- [x] Verify SOC heartbeat display and recorded-window chart on Kali.
- [ ] Verify review persistence and JSON export on Kali.

- [ ] Validate Snort 3 configuration, loaded detection rules, JSON bridge and desktop notification delivery on Kali.

- [ ] Verify VirtualBox adapter isolation and absence of external default routes on both VMs.
- [ ] Confirm intended addresses persist after reboot.
- [x] Open the built dashboard and verify the actual capture list and totals.
- [x] Observe new live reports and normal ping traffic in the dashboard.
- [ ] Independently document NAT isolation during live monitoring.
- [ ] View synthetic alerts using the separate evaluation database.
- [ ] Verify the HTTP service before and after stopping it, and confirm ping remains functional.

## Evidence to collect

| Item | Expected observation |
|---|---|
| Overview screenshot | Real imported totals, or updated totals if live reports are present |
| Capture detail screenshot | Protocol counts, IP addresses and TCP flags |
| Synthetic alerts screenshot | Five labeled synthetic detections, four medium and one low |
| Live sensor terminal and dashboard | New live windows and increasing packet totals |
| Service exposure check | Listener and successful HTTP request before stopping; absent listener and failed request after; ping still works |

Keep original evidence locally. Publish only screenshots reviewed for credentials, hardware addresses, personal information and non-lab IP addresses. Never present synthetic alerts as real attacks.

## Interpretation

The baseline confirms packet processing and persistence on normal traffic. Synthetic evaluation verifies the rule conditions at known boundaries. Neither constitutes a production precision/recall benchmark. Remaining checks should be documented with observed results rather than assumed outcomes.
