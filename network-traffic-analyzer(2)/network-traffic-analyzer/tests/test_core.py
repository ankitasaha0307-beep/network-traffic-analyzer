import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nta.capture import RingBuffer
from nta.detection import DetectionConfig, DetectionEngine
from nta.dissect import dissect
from nta.engine import Engine
from nta.flows import FlowTable, RateMeter, top_k
from nta.simulate import ACK, SYN, SYNACK, arp_reply, build_demo_packets, icmp, tcp, udp
from nta.storage import AlertStore
from nta.trie import CidrTrie


def kinds(alerts):
    return {a.kind for a in alerts}


def test_dissect_layers():
    t = dissect(tcp(1.0, "10.0.0.1", "10.0.0.2", 1234, 80, SYN))
    assert (t.proto, t.src_port, t.dst_port, t.is_syn) == ("TCP", 1234, 80, True)
    assert dissect(udp(1.0, "10.0.0.1", "8.8.8.8", 5000, 53)).proto == "UDP"
    assert dissect(icmp(1.0, "10.0.0.1", "1.1.1.1")).proto == "ICMP"
    a = dissect(arp_reply(1.0, "10.0.0.1", "00:11:22:33:44:55"))
    assert a.proto == "ARP" and a.arp_psrc == "10.0.0.1"


def test_flow_is_bidirectional():
    ft = FlowTable()
    f1, new1 = ft.update(dissect(tcp(1, "10.0.0.1", "10.0.0.2", 1234, 80, SYN)))
    f2, new2 = ft.update(dissect(tcp(2, "10.0.0.2", "10.0.0.1", 80, 1234, SYNACK)))
    assert new1 and not new2 and f1 is f2 and len(ft) == 1
    assert (f1.fwd_packets, f1.rev_packets) == (1, 1) and f1.state == "ESTABLISHED"


def test_flow_expiry():
    ft = FlowTable(timeout=10)
    ft.update(dissect(tcp(1, "10.0.0.1", "10.0.0.2", 1, 2)))
    assert ft.expire(5) == [] and len(ft.expire(100)) == 1 and len(ft) == 0


def test_top_k_and_rate_meter():
    assert top_k({"a": 5, "b": 9, "c": 1, "d": 7}.items(), 2) == [("b", 9), ("d", 7)]
    m = RateMeter(window=5)
    for i in range(10):
        m.add(float(i), 100)
    pps, bps = m.rates(9.0)
    assert pps > 0 and bps > 0


def test_trie_longest_prefix():
    t = CidrTrie.default()
    t.insert("10.1.0.0/16", "Lab")
    assert t.classify("10.1.2.3") == "Lab"
    assert t.classify("10.2.2.3") == "Private 10/8"
    assert t.classify("8.8.8.8") == "Public"
    assert t.classify("fe80::1") == "Link-local"


def test_vertical_and_horizontal_scan():
    det = DetectionEngine(DetectionConfig())
    got = []
    for i, port in enumerate(range(1, 31)):
        got += det.observe(dissect(tcp(i * 0.1, "10.0.0.66", "10.0.0.5", 4000, port, SYN)))
    assert "PORT_SCAN_VERTICAL" in kinds(got)
    det = DetectionEngine(DetectionConfig())
    got = []
    for i in range(1, 25):
        got += det.observe(dissect(tcp(i * 0.1, "10.0.0.77", f"10.0.0.{i}", 4000, 445, SYN)))
    assert "PORT_SCAN_HORIZONTAL" in kinds(got)


def test_scan_window_slides():
    det = DetectionEngine(DetectionConfig(scan_window=10))
    got = []
    for i, port in enumerate(range(1, 31)):  # 30 ports but spread 30 s apart -> never 15 in 10 s
        got += det.observe(dissect(tcp(i * 30.0, "10.0.0.66", "10.0.0.5", 4000, port, SYN)))
    assert not got


def test_syn_flood_vs_busy_server():
    det = DetectionEngine(DetectionConfig())
    got = []
    for i in range(150):
        got += det.observe(dissect(tcp(i * 0.01, f"1.2.{i // 250}.{i % 250 + 1}", "10.0.0.10", 5000 + i, 80, SYN)))
    assert "SYN_FLOOD" in kinds(got)
    det = DetectionEngine(DetectionConfig())  # legitimate: every SYN completes the handshake
    got = []
    for i in range(150):
        t = i * 0.01
        got += det.observe(dissect(tcp(t, "10.0.0.20", "10.0.0.10", 5000 + i, 80, SYN)))
        got += det.observe(dissect(tcp(t + 0.001, "10.0.0.20", "10.0.0.10", 5000 + i, 80, ACK)))
    assert "SYN_FLOOD" not in kinds(got)


def test_arp_spoofing():
    det = DetectionEngine()
    assert det.observe(dissect(arp_reply(1, "10.0.0.1", "00:11:22:33:44:55"))) == []
    assert det.observe(dissect(arp_reply(2, "10.0.0.1", "00:11:22:33:44:55"))) == []
    got = det.observe(dissect(arp_reply(3, "10.0.0.1", "aa:bb:cc:dd:ee:66")))
    assert "ARP_SPOOFING" in kinds(got)
    got = det.observe(dissect(arp_reply(100, "10.0.0.9", "aa:bb:cc:dd:ee:09", eth_src="de:ad:be:ef:00:01")))
    assert "ARP_HEADER_MISMATCH" in kinds(got)


def test_ring_buffer_overwrites_oldest():
    r = RingBuffer(3)
    for i in range(5):
        r.push(i)
    assert r.dropped == 2 and [r.pop(), r.pop(), r.pop(), r.pop()] == [2, 3, 4, None]


def test_sqlite_store(tmp_path):
    store = AlertStore(str(tmp_path / "t.db"))
    e = Engine(store=store)
    for p in build_demo_packets():
        e.process(p)
    e.finalize()
    assert store.alert_count() >= 4 and store.flow_count() > 0
    assert store.recent_alerts(1)[0][1] in {"PORT_SCAN_VERTICAL", "PORT_SCAN_HORIZONTAL", "SYN_FLOOD",
                                           "ARP_SPOOFING", "ARP_HEADER_MISMATCH"}
    store.close()


def test_full_demo_detects_everything():
    e = Engine()
    for p in build_demo_packets():
        e.process(p)
    s = e.snapshot()
    for k in ("PORT_SCAN_VERTICAL", "PORT_SCAN_HORIZONTAL", "SYN_FLOOD", "ARP_SPOOFING"):
        assert s["alert_counts"].get(k, 0) >= 1, k
    # normal hosts must not be flagged
    assert all(a.src not in ("10.0.0.20", "10.0.0.21", "10.0.0.22") for a in s["alerts"])
    assert s["packets"] > 300 and s["talkers"] and s["flows"]
