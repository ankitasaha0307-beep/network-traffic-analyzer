"""Synthetic traffic builders - used by tests, the demo PCAP generator and the lab attack tool."""
from __future__ import annotations

import random

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

SYN, ACK, SYNACK, FIN, RST = 0x02, 0x10, 0x12, 0x01, 0x04
GW_IP, GW_MAC = "10.0.0.1", "00:11:22:33:44:55"


def tcp(ts, src, dst, sport, dport, flags=ACK, payload=b"", smac="02:00:00:00:00:01", dmac="02:00:00:00:00:02"):
    p = Ether(src=smac, dst=dmac) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags) / payload
    p.time = ts
    return p


def udp(ts, src, dst, sport, dport, payload=b"x" * 40):
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / payload
    p.time = ts
    return p


def icmp(ts, src, dst):
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / ICMP()
    p.time = ts
    return p


def arp_reply(ts, ip, mac, target_ip="10.0.0.20", eth_src=None):
    p = Ether(src=eth_src or mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=ip, hwsrc=mac, pdst=target_ip, hwdst="ff:ff:ff:ff:ff:ff")
    p.time = ts
    return p


def handshake(ts, client, server, sport, dport, data=300):
    return [tcp(ts, client, server, sport, dport, SYN), tcp(ts + 0.01, server, client, dport, sport, SYNACK),
            tcp(ts + 0.02, client, server, sport, dport, ACK),
            tcp(ts + 0.03, client, server, sport, dport, 0x18, b"d" * data),
            tcp(ts + 0.05, server, client, dport, sport, ACK, b"r" * (data * 3)),
            tcp(ts + 0.2, client, server, sport, dport, FIN | ACK)]


def build_demo_packets(t0: float = 1_700_000_000.0, seed: int = 7) -> list:
    """~10 s of normal traffic plus a vertical scan, horizontal scan, SYN flood and ARP spoof."""
    rnd = random.Random(seed)
    pk = [arp_reply(t0, GW_IP, GW_MAC)]
    for i in range(40):  # normal behaviour
        t = t0 + i * 0.25
        pk += handshake(t, f"10.0.0.{20 + i % 5}", "10.0.0.5", 40000 + i, 443)
        pk.append(udp(t + 0.1, "10.0.0.21", "8.8.8.8", 50000 + i, 53))
        if i % 4 == 0:
            pk.append(icmp(t + 0.12, "10.0.0.22", "1.1.1.1"))
    for i, port in enumerate(range(1, 61)):  # vertical scan
        pk.append(tcp(t0 + 2 + i * 0.05, "10.0.0.66", "10.0.0.5", 54321, port, SYN))
    for i in range(1, 31):  # horizontal scan (SMB sweep)
        pk.append(tcp(t0 + 4 + i * 0.05, "10.0.0.77", f"10.0.0.{i}", 55555, 445, SYN))
    for i in range(400):  # SYN flood from spoofed sources
        src = f"203.0.113.{rnd.randint(1, 254)}"
        pk.append(tcp(t0 + 6 + i * 0.005, src, "10.0.0.10", rnd.randint(1024, 65535), 80, SYN))
    pk.append(arp_reply(t0 + 8, GW_IP, "aa:bb:cc:dd:ee:66"))  # ARP spoofing
    pk.sort(key=lambda p: float(p.time))
    return pk
