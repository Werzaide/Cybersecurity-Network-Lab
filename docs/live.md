# Live sensor

The sensor reads a classic PCAP stream from dumpcap, the capture utility installed with Wireshark. Capture privileges are confined to dumpcap; the Python process and database remain under the normal user. It never writes raw packet files or sends network traffic.

Verify that only the internal lab adapter is connected, both VMs have their expected addresses, and neither has an external default route. Confirm the capture interface with ip -br addr. On Kali, with the virtual environment active and from the repository root:

```bash
sudo -v
sudo dumpcap -i eth0 -p -P -w - | python -m monitor.live --stdin
```

If dumpcap is already allowed for the normal user, omit sudo. The -p option disables promiscuous mode. Do not capture the NAT adapter. Do not run the Python sensor or API with sudo. Stop with Ctrl+C. The sensor is intended for the operator's own isolated lab, not a network-wide tap.

With the API running on loopback, the dashboard refreshes roughly every five seconds when enabled and no capture detail is open. Reports are committed in nonempty 10-second capture-time windows; idle windows close after a one-second grace period, and shutdown flushes a partial window. Live reports have names beginning with live- and report.source set to live. They use the same history and alerts endpoints as imported files. No schema migration is required. Test with normal pings between the lab VMs.

The sensor keeps at most 256 queued packet objects, processes at most 20,000 packets per window, and bounds its ARP mapping table to 4096 addresses. Cap drops and late/invalid timestamps are reported separately from analyzed packet counts. The queue applies backpressure; kernel or capture-tool drops are not measured by the Python sensor, and traffic can be missed. Windows may be delayed during load. No idle reports are written; auto-refresh is not a sensor heartbeat. This is near-real-time batch monitoring, not a production IDS. Totals include imported files and live windows; importing overlapping traffic can double count. Database retention is manual. Use one sensor for the lab interface. The tests use synthetic local records and do not require capture privileges.
