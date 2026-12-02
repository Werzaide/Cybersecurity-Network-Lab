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

## Remaining lab checks

- [ ] Validate the local Snort 3 community ruleset and record the controlled reconnaissance exercise.

- [ ] Verify SOC heartbeat display, recorded-window chart, review persistence and export on Kali.

- [ ] Validate Snort 3 configuration, loaded detection rules, JSON bridge and desktop notification delivery on Kali.

- [ ] Verify VirtualBox adapter isolation and absence of external default routes on both VMs.
- [ ] Confirm intended addresses persist after reboot.
- [ ] Open the built dashboard and verify the actual capture list and totals.
- [ ] Start the live sensor with NAT disconnected, generate normal ping traffic and observe new live reports.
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
