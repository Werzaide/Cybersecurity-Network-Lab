from scapy.all import ARP, Ether, ICMP, IP, TCP, wrpcap

from monitor.analyzer import analyze_capture
from monitor.detection import Detector, Rules


def packet(layer, timestamp=100):
    p = Ether() / layer
    p.time = timestamp
    return p


def test_normal_handshake_and_ping():
    detector = Detector()
    for flags in ("S", "SA", "A", "FA"):
        detector.observe(packet(IP(src="192.168.77.10", dst="192.168.77.20") / TCP(flags=flags)))
    for kind in (8, 0):
        detector.observe(packet(IP(src="192.168.77.10", dst="192.168.77.20") / ICMP(type=kind)))
    assert detector.finish() == []


def test_aggregate_thresholds_and_distinct_ports():
    detector = Detector(Rules(distinct_ports=2, echo_requests=2, syn_requests=3, traffic_bytes=1))
    base = IP(src="192.168.77.10", dst="192.168.77.20")
    for port in (80, 80, 443):
        detector.observe(packet(base / TCP(dport=port, flags="S")))
    for kind in (8, 8, 0):
        detector.observe(packet(base / ICMP(type=kind)))
    alerts = {a["rule"]: a for a in detector.finish()}
    assert alerts["possible_port_scan"]["observed"] == 2
    assert alerts["high_tcp_syn_rate"]["observed"] == 3
    assert alerts["high_icmp_echo_rate"]["observed"] == 2
    assert alerts["high_traffic_volume"]["observed"] > 0
    assert all(a["source"] == "192.168.77.10" for a in alerts.values())


def test_windows_are_separate_and_old_packets_skipped():
    detector = Detector(Rules(echo_requests=2))
    base = IP(src="192.168.77.10", dst="192.168.77.20") / ICMP(type=8)
    for timestamp in (109, 110, 108):
        detector.observe(packet(base, timestamp))
    assert detector.finish() == []
    assert detector.skipped_timestamps == 1


def test_arp_change_and_no_mac_in_alert():
    detector = Detector()
    for mac in ("02:00:00:00:00:01", "02:00:00:00:00:01", "02:00:00:00:00:02"):
        detector.observe(packet(ARP(op=2, psrc="192.168.77.20", hwsrc=mac)))
    alerts = detector.finish()
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "arp_mapping_changed"
    assert alerts[0]["source"] == "192.168.77.20"
    assert "02:00:00" not in str(alerts)


def test_analyzer_integration(tmp_path):
    path = tmp_path / "synthetic.pcap"
    packets = [packet(IP(src="192.168.77.10", dst="192.168.77.20") / ICMP(type=8)) for _ in range(2)]
    wrpcap(str(path), packets)
    report = analyze_capture(path, rules=Rules(echo_requests=2))
    assert report["packets"] == 2
    assert report["alert_count"] == 1
    assert report["alerts"][0]["rule"] == "high_icmp_echo_rate"
