# Snort 3 and notifications

Install Snort 3 and a desktop notification utility on Kali while NAT is temporarily connected:

```bash
sudo apt update
sudo apt install snort libnotify-bin
snort -V
dpkg -L snort snort-common | grep '/snort.lua$'
```

Confirm Snort 3, not Snort 2. Use the actual installed Lua configuration via SNORT_CONFIG if it differs from /etc/snort/snort.lua. Review HOME_NET, enabled inspectors and installed rule sets before monitoring. Configure maintained Snort 3 rules from the official [Snort downloads](https://www.snort.org/downloads) or a trusted distribution package; no ruleset is downloaded automatically. The configuration must load a real detection ruleset for signature coverage. The launcher selects data/snort/community.rules when installed; SNORT_RULES overrides this with a compatible additional rule file; do not combine duplicate rule IDs. The included test.rules is solely a harmless notification test, not a threat ruleset.

Disconnect NAT and verify the lab topology and routes. Start the entire stack from the normal Kali desktop session:

```bash
bash start.sh
```

The launcher validates the Snort configuration, checks the lab address and default routes, starts the API, Scapy sensor and Snort batch sensor. The latter reads a continuous classic PCAP stream from a second dumpcap process and analyzes private five-second captures. It stops the stack if a component exits. It does not configure adapters or prove isolation; check VirtualBox as well. Only capture on the authorized lab interface. The API remains on loopback. Do not run the script as root. Only dumpcap uses elevated capture privileges. Snort analyzes files as the normal user; its configuration and rules must be readable by that user. The launcher checks configuration before starting.

To test notifications without hostile traffic, use:

```bash
SNORT_RULES="$PWD/snort/test.rules" bash start.sh
```

Then run a normal ping to 192.168.77.20 from another Kali terminal. The test rule is clearly marked as a test and low severity. Review alert history and the desktop notification. Stop the stack with Ctrl+C. For normal monitoring restart without the test rule and with the configured detection ruleset.

Snort outputs selected JSON metadata only; the bridge validates addresses and IDs, maps priority to severity, and stores an alert-only record with zero packets/bytes to avoid double counting Scapy's traffic. Exact duplicate alert records are skipped. The new detection feed excludes imported and synthetic records. The Vue UI polls approximately every three seconds, avoids notifying about events present on the initial load and displays new-event toasts. Desktop notifications use notify-send independently of the browser, best effort and throttled to one per 15 seconds per sensor process. All stored detections remain available even if a notification is suppressed. A desktop session is required for notify-send. Set MONITOR_DESKTOP_NOTIFY=0 to disable it.

## Capture compatibility

The operator confirmed 14 test-rule matches on the original baseline and successful matches on a new short dumpcap capture. Direct Snort interface capture did not emit alerts on this Kali installation, and its CLI rejected stdin as a PCAP filename. The batch adapter therefore preserves classic PCAP record bytes and writes private temporary files under /dev/shm. Each batch is limited to five seconds, 8 MiB or 10,000 packets, whichever comes first. The reader queue is bounded. Snort runs once per nonempty batch; if still busy when the next batch closes, the sensor reports skipped packets instead of growing an unbounded queue. Temporary files are removed after processing during normal operation; an abrupt termination may leave files until cleanup or reboot. Notifications are delayed by batch completion and analysis. Snort flow state resets between batches, reducing coverage of cross-window signatures. This is a compatibility workaround, not a production continuous-state IDS. Confirm the new pipeline and notification delivery locally.

The recent feed is limited to 100 records; bursts may be summarized or missed by the toast UI. This prototype does not guarantee delivery, detect every attack, block traffic, or monitor traffic not visible on eth0. The installed Snort version, active rule count, live bridge and desktop delivery must be validated on Kali; automated tests cover JSON ingestion, not the Snort binary.

Reference: [Snort 3 alert logging](https://docs.snort.org/start/alert_logging).

See [community rules and lab exercise](lab-exercise.md) for installation, validation and a controlled detection exercise.
