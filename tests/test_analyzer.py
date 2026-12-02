import pytest
from scapy.all import ARP, Ether, ICMP, IP, TCP, UDP, PcapNgWriter, wrpcap

from monitor.analyzer import analyze_capture


@pytest.fixture
def packets():
    client, server = "192.168.77.10", "192.168.77.20"
    return [
        Ether() / ARP(op=1, psrc=client, pdst=server),
        Ether() / ARP(op=2, psrc=server, pdst=client),
        Ether() / IP(src=client, dst=server) / ICMP(type=8),
        Ether() / IP(src=server, dst=client) / ICMP(type=0),
        Ether() / IP(src=client, dst=server) / TCP(sport=52850, dport=8080, flags="S"),
        Ether() / IP(src=server, dst=client) / TCP(sport=8080, dport=52850, flags="SA"),
        Ether() / IP(src=client, dst=server) / TCP(sport=52850, dport=8080, flags="A"),
        Ether() / IP(src=client, dst=server) / UDP(sport=53000, dport=53),
    ]


@pytest.mark.parametrize("extension", ["pcap", "pcapng"])
def test_baseline(tmp_path, packets, extension):
    path = tmp_path / f"synthetic.{extension}"
    if extension == "pcap":
        wrpcap(str(path), packets)
    else:
        with PcapNgWriter(str(path)) as writer:
            for packet in packets:
                writer.write(packet)
    report = analyze_capture(path)
    assert report["packets"] == 8
    assert report["captured_bytes"] == sum(map(len, packets))
    assert report["protocols"] == {"ARP": 2, "ICMP": 2, "TCP": 3, "UDP": 1}
    assert report["arp_operations"] == {"request": 1, "reply": 1}
    assert report["icmp_types"] == {"echo_request": 1, "echo_reply": 1}
    assert report["tcp_flags"] == {"S": 1, "SA": 1, "A": 1}
    assert report["tcp_destination_ports"] == {"8080": 2, "52850": 1}
    assert report["source_ips"] == {"192.168.77.10": 4, "192.168.77.20": 2}
    assert report["destination_ips"] == {"192.168.77.20": 4, "192.168.77.10": 2}


def test_missing_capture(tmp_path):
    with pytest.raises(OSError):
        analyze_capture(tmp_path / "missing.pcap")
