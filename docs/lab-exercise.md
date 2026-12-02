# Community rules and controlled reconnaissance exercise

## Install the community rules

On the Kali VM, with the application stopped and NAT temporarily connected, download the Snort 3 Community Rules archive from the [official downloads page](https://www.snort.org/downloads). Keep the downloaded archive, license and rules local under the ignored data directory.

```bash
mkdir -p data/snort
curl -fL https://www.snort.org/downloads/community/snort3-community-rules.tar.gz -o data/snort/community.tar.gz
tar -xzf data/snort/community.tar.gz -C data/snort
find data/snort -name snort3-community.rules
```

Copy the located rules file to data/snort/community.rules. The launcher automatically selects that file if it is nonempty; an explicit SNORT_RULES value overrides it. No installed system configuration is modified. Review the license, rule count, HOME_NET and EXTERNAL_NET values and ensure the Lua configuration does not already load the same rules.

```bash
snort -T -c /etc/snort/snort.lua -R data/snort/community.rules
```

If validation fails, do not start monitoring with these rules. Resolve version compatibility, permissions or duplicate rule IDs first. The community rules are not a guarantee of threat detection.

## Practical exercise

Disconnect NAT, verify both VM adapters and routes, and use only the two owned lab VMs. Start AEGIS with `bash start.sh`. Confirm that both sensor heartbeats are active. Perform a bounded TCP service discovery check of the Ubuntu lab host from Kali, restricted to 24 specified ports, with no service exploitation, credentials, scripts or denial-of-service traffic:

```bash
nmap -sT -n -Pn -p 8000-8023 --max-retries 0 --host-timeout 8s 192.168.77.20
```

The Scapy rule expects at least 12 distinct TCP destination ports with initial SYN packets from one source to one destination inside a fixed 10-second capture window. A medium-severity possible_port_scan alert is expected if the full threshold is observed. Window boundaries, packet loss and firewall behavior can affect the outcome. Snort may or may not report a match; the custom Scapy alert is independent of the installed signatures. Do not infer compromise or successful exploitation from the alert.

Inspect Alerts, note the engine, observed count, source, destination and timestamp, mark the detection investigating, then resolved after confirming the authorized test. Check the Kali desktop notification. A notification can be throttled; stored alert history remains available.

For deterministic offline testing of the other detection heuristics, use `python -m monitor.evaluation` (no network transmission). Follow the separate demo-database instructions in evaluation.md if a synthetic dashboard is needed. No synthetic events should be presented as real attacks.

Record the actual outcomes and any missed detections. No lab test outcome is assumed in this document.
