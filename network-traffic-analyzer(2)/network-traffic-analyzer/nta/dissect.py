"""Stage 2 - Dissection: decode L2 (Ethernet/ARP), L3 (IPv4/IPv6) and L4 (TCP/UDP/ICMP).

Every Scapy packet is reduced to a small, slotted ``PacketInfo`` record so that the
rest of the pipeline never touches Scapy objects. Decoding is O(1) per frame because
all headers sit at fixed offsets.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

try:  # ICMPv6 base class (name differs slightly between Scapy versions)
    from scapy.layers.inet6 import _ICMPv6 as ICMPv6Base
except Exception:  # pragma: no cover
    ICMPv6Base = None

# TCP flag bits
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


@dataclass(slots=True)
class PacketInfo:
    ts: float
    length: int
    eth_src: Optional[str] = None
    eth_dst: Optional[str] = None
    proto: str = "OTHER"  # TCP | UDP | ICMP | ARP | OTHER
    ip_version: int = 0
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: int = 0
    dst_port: int = 0
    tcp_flags: int = 0
    arp_op: int = 0
    arp_psrc: Optional[str] = None
    arp_hwsrc: Optional[str] = None
    arp_pdst: Optional[str] = None

    @property
    def is_syn(self) -> bool:
        """Connection attempt: SYN set, ACK clear."""
        return self.proto == "TCP" and bool(self.tcp_flags & SYN) and not self.tcp_flags & ACK

    @property
    def is_pure_ack(self) -> bool:
        """Proxy for the 3rd packet of a handshake (ACK only)."""
        return self.proto == "TCP" and bool(self.tcp_flags & ACK) and not self.tcp_flags & (SYN | FIN | RST)

    @property
    def is_scan_probe(self) -> bool:
        """SYN scan, or NULL / FIN / Xmas stealth probes."""
        if self.proto != "TCP":
            return False
        f = self.tcp_flags
        return self.is_syn or f == 0 or f == FIN or f == (FIN | PSH | URG)


def dissect(pkt) -> Optional[PacketInfo]:
    """Decode a Scapy packet. Returns ``None`` if the frame is malformed."""
    try:
        return _dissect(pkt)
    except Exception:
        return None


def _dissect(pkt) -> PacketInfo:
    info = PacketInfo(ts=float(pkt.time), length=len(pkt))

    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        info.eth_src, info.eth_dst = eth.src, eth.dst

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        info.proto = "ARP"
        info.arp_op = int(arp.op)
        info.arp_psrc, info.arp_hwsrc, info.arp_pdst = arp.psrc, arp.hwsrc, arp.pdst
        return info

    if pkt.haslayer(IP):
        ip = pkt[IP]
        info.ip_version, info.src_ip, info.dst_ip = 4, ip.src, ip.dst
        is_v4 = True
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        info.ip_version, info.src_ip, info.dst_ip = 6, ip6.src, ip6.dst
        is_v4 = False
    else:
        return info

    # ICMP first: ICMP error payloads embed a copy of the offending L3/L4 headers.
    if (is_v4 and pkt.haslayer(ICMP)) or (not is_v4 and ICMPv6Base is not None and pkt.haslayer(ICMPv6Base)):
        info.proto = "ICMP"
    elif pkt.haslayer(TCP):
        tcp = pkt[TCP]
        info.proto, info.src_port, info.dst_port = "TCP", int(tcp.sport), int(tcp.dport)
        info.tcp_flags = int(tcp.flags)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        info.proto, info.src_port, info.dst_port = "UDP", int(udp.sport), int(udp.dport)
    return info
