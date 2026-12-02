from scapy.all import ARP, Ether, ICMP, IP, wrpcap
from queue import Queue

from monitor.live import EOF, LiveMonitor, read_stream
from monitor.store import Store


def packet(layer, timestamp):
    p = Ether() / layer
    p.time = timestamp
    return p


def test_live_windows_and_idle_flush(tmp_path):
    store = Store(path=tmp_path / "live.db")
    store.initialize()
    published = []
    sensor = LiveMonitor(store, publish=published.append)
    echo = IP(src="192.168.77.10", dst="192.168.77.20") / ICMP(type=8)
    for _ in range(50):
        sensor.observe(packet(echo, 100))
    sensor.tick(111)
    assert store.summary()["packets"] == 50
    assert store.summary()["alerts"] == 1
    sensor.observe(packet(echo, 105))
    sensor.observe(packet(echo, 112))
    sensor.flush()
    assert store.summary()["packets"] == 51
    assert store.summary()["captures"] == 2
    assert published[1]["late"] == 1
    assert store.capture(store.captures()[0]["id"])["report"]["source"] == "live"


def test_arp_cross_window_and_packet_cap(tmp_path):
    store = Store(path=tmp_path / "live.db")
    store.initialize()
    sensor = LiveMonitor(store, max_packets=2)
    first = ARP(op=2, psrc="192.168.77.20", hwsrc="02:00:00:00:00:01")
    second = ARP(op=2, psrc="192.168.77.20", hwsrc="02:00:00:00:00:02")
    for _ in range(3):
        sensor.observe(packet(first, 100))
    sensor.observe(packet(second, 110))
    sensor.flush()
    assert store.summary()["packets"] == 3
    assert store.alerts()[0]["rule"] == "arp_mapping_changed"
    reports = [store.capture(c["id"])["report"] for c in store.captures()]
    assert sum(r["sensor_dropped_packets"] for r in reports) == 1


def test_pcap_stream_reader(tmp_path):
    path = tmp_path / "stream.pcap"
    wrpcap(str(path), [packet(IP()/ICMP(), 100)])
    output = Queue()
    with path.open("rb") as stream:
        read_stream(stream, output)
    assert ICMP in output.get_nowait()
    assert output.get_nowait() is EOF
