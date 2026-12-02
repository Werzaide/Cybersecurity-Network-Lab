# Baseline traffic

The lab operator captured traffic on Kali's eth0 interface with Wireshark. The ICMP and ARP screenshots show successful local communication between the two lab VMs.

| Protocol | Observed evidence |
|---|---|
| ICMP | Echo requests from 192.168.77.10 to 192.168.77.20 and corresponding echo replies; displayed frames are 98 bytes. |
| ARP | Requests and replies resolving both lab IPv4 addresses to virtual Ethernet MAC addresses; a broadcast request is visible. |

Initial ping testing reported 0% packet loss. The screenshots establish local connectivity, but do not independently establish network isolation or persistent addressing.

## Reproduce

On the isolated lab network, start Wireshark on Kali's eth0 and use the display filters `icmp` and `arp`. Generate ordinary traffic using:

```bash
ping -c 10 192.168.77.20
sudo ip neigh flush dev eth0
ping -c 4 192.168.77.20
```

Save the capture locally as `baseline-traffic.pcapng`. Raw captures and MAC addresses are not published.

## Next baseline: TCP

On Ubuntu, serve a harmless local test page on TCP port 8080 using Python's HTTP server bound to the lab address. From Kali, request the page with curl while capturing on eth0. Inspect the TCP handshake and HTTP exchange. Stop the test server after capture. TCP results have not yet been collected.
