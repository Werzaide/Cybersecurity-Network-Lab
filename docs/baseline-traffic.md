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

## TCP and HTTP baseline

On Ubuntu, serve a harmless local test page on TCP port 8080 using Python's HTTP server bound to the lab address. From Kali, request the page with curl while capturing on eth0. Inspect the TCP handshake and HTTP exchange. Stop the test server after capture. The operator's Wireshark screenshot shows SYN, SYN-ACK and ACK in frames 1–3, followed by HTTP GET / (HTTP/1.1) in frame 4 and HTTP/1.0 200 OK in frame 8. The client uses ephemeral port 52850 and the server listens on 8080. A FIN-ACK and its acknowledgment appear at the end of the displayed capture. These are observations from the screenshot, not a reconstruction from the raw PCAPNG file. Save the original capture locally as tcp-baseline.pcapng.

## Packet analyzer validation

The operator ran the original Python analyzer against both saved captures. Terminal screenshots show:

| Metric | Baseline | TCP baseline |
|---|---:|---:|
| Total packets | 38 | 14 |
| Captured bytes | 3346 | 1173 |
| ARP | 8 | 4 |
| ICMP | 28 | 0 |
| UDP | 2 | 0 |
| TCP | 0 | 10 |

The first report contains 14 ICMP echo requests and 14 replies, and four ARP requests and four replies. The TCP report contains five TCP packets destined for port 8080 and five for the client port 52850. These counts agree with the visible Wireshark evidence. The initial screenshots did not include IDS output. After updating the repository, the operator confirmed the expected zero-alert output for the normal baseline capture. This does not establish detection accuracy for abnormal traffic. Private addresses beyond the lab IPv4 plan, raw captures and MAC addresses are omitted.
