# SOC workflow

The dashboard displays processing-loop heartbeats, recorded Scapy live-window rates, a recent notification feed and persistent alert review states. Heartbeats update about every three seconds; a heartbeat older than 15 seconds is stale. Active means the sensor loop recently reported, not proof of traffic visibility or correct signature coverage. A forced shutdown may leave a stale rather than stopped state.

The traffic chart shows up to 60 recorded nonempty windows, in capture-time order, with rate calculated as packet count / 10 seconds. Gaps are omitted; the chart is not a continuous wall-clock time series. Offline imports and Snort alert-only records are excluded.

Review states: new, investigating, resolved, false positive. Changing a state does not delete or alter the original detection. The unread count is the number of new events in the recent (up to 100) live/Snort feed, not the global total. No incident correlation or operator audit log is implemented. Export downloads JSON containing global summary and up to 200 latest alerts; review states are included. Keep exports local.

The additive database schema is created automatically. Existing captures are retained. The API now accepts a local review mutation guarded by a custom header and origin check; it remains unauthenticated and must stay bound to loopback on a trusted machine. Do not expose it remotely.

For broader signature coverage, install the official Snort 3 community rules from the trusted distribution or https://www.snort.org/downloads, review configuration and HOME_NET, and validate the rules using the installed Snort version before enabling them. No automatic download is made. See [community rules and lab exercise](lab-exercise.md) for local installation and validation.
