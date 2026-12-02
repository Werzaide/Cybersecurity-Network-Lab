# Lab setup

## Scope

Use only the two owned lab VMs. Do not bridge vulnerable services to a household or public network. Keep other adapters disabled during exercises. Use NAT temporarily for updates, then disconnect it before testing.

## VirtualBox

Power off both VMs and attach adapter 1 to an Internal Network named `cyber-lab`. Enable Cable Connected; leave promiscuous mode at Deny initially.

| VM | Interface | IPv4 address | Prefix |
|---|---|---|---|
| Kali Linux | eth0 | 192.168.77.10 | /24 |
| Ubuntu Server | enp0s3 | 192.168.77.20 | /24 |

No default gateway or DNS is needed for this isolated segment. The initial temporary address configuration has been tested.

## Verification

Run the following on each VM to identify the interface and routes:

```bash
ip -br addr
ip route
ip -6 route
```

Assign the planned static addresses to the lab interfaces only. Use NetworkManager on Kali and Netplan on Ubuntu Server, adapting the configuration to the actual interface names. Test from Kali with `ping -c 4 192.168.77.20` and from Ubuntu with `ping -c 4 192.168.77.10`. Check that neither VM has an external default route and that all other virtual adapters are disabled.

Initial ICMP connectivity test: 0% packet loss (reported by the lab operator). Interface names are recorded above. Persistent addressing, route checks and virtual adapter isolation remain to be verified.

## Evidence handling

Keep raw packet captures, VM images, credentials, private network data and unsanitized logs outside Git. Only publish sanitized lab evidence and synthetic fixtures.

References: [VirtualBox networking](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/networkingdetails.html), [Ubuntu network configuration](https://ubuntu.com/server/docs/configuring-networks/).
