"""Stage 4 - Anomaly detection: port scans, SYN floods and ARP spoofing.

All detectors use the *packet timestamp* as their clock, so live capture and offline
PCAP analysis behave identically. Sliding windows are deques; per-window distinct counts
are maintained incrementally so every packet costs O(1) amortized.
"""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Optional

from .dissect import PacketInfo


@dataclass(slots=True)
class Alert:
    ts: float
    kind: str
    severity: str  # LOW | MEDIUM | HIGH | CRITICAL
    src: str
    dst: str
    detail: str


@dataclass
class DetectionConfig:
    scan_window: float = 10.0          # seconds
    vertical_ports: int = 15           # distinct ports on one host within the window
    horizontal_hosts: int = 10         # distinct hosts on one port within the window
    syn_window: float = 5.0            # seconds
    syn_threshold: int = 100           # SYNs to one target within the window
    syn_completion_ratio: float = 0.3  # alert only if handshake completion is below this
    cooldown: float = 30.0             # seconds between identical alerts


class _Cooldown:
    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self._last: dict[tuple, float] = {}

    def ready(self, key: tuple, ts: float) -> bool:
        last = self._last.get(key)
        if last is not None and ts - last < self.seconds:
            return False
        self._last[key] = ts
        if len(self._last) > 50_000:  # bound memory
            cutoff = ts - self.seconds
            self._last = {k: v for k, v in self._last.items() if v >= cutoff}
        return True


class _ScanState:
    __slots__ = ("events", "pairs", "ports_per_dst", "dsts_per_port")

    def __init__(self) -> None:
        self.events: deque = deque()   # (ts, dst, port)
        self.pairs: dict = {}          # (dst, port) -> refcount
        self.ports_per_dst: dict = {}  # dst -> distinct ports
        self.dsts_per_port: dict = {}  # port -> distinct dsts


class PortScanDetector:
    """Vertical (many ports, one host) and horizontal (one port, many hosts) scans."""

    def __init__(self, cfg: DetectionConfig) -> None:
        self.cfg = cfg
        self._state: dict[str, _ScanState] = {}
        self._cool = _Cooldown(cfg.cooldown)
        self._n = 0

    def observe(self, p: PacketInfo) -> list[Alert]:
        if not p.is_scan_probe:
            return []
        st = self._state.get(p.src_ip)
        if st is None:
            st = self._state[p.src_ip] = _ScanState()
        self._evict(st, p.ts)

        pair = (p.dst_ip, p.dst_port)
        st.events.append((p.ts, p.dst_ip, p.dst_port))
        c = st.pairs.get(pair, 0)
        st.pairs[pair] = c + 1
        if c == 0:
            st.ports_per_dst[p.dst_ip] = st.ports_per_dst.get(p.dst_ip, 0) + 1
            st.dsts_per_port[p.dst_port] = st.dsts_per_port.get(p.dst_port, 0) + 1

        self._n += 1
        if self._n % 2000 == 0:
            self._prune(p.ts)

        alerts: list[Alert] = []
        n_ports = st.ports_per_dst.get(p.dst_ip, 0)
        if n_ports >= self.cfg.vertical_ports and self._cool.ready(("v", p.src_ip, p.dst_ip), p.ts):
            alerts.append(Alert(p.ts, "PORT_SCAN_VERTICAL", "HIGH", p.src_ip, p.dst_ip,
                                f"{n_ports} distinct ports probed within {self.cfg.scan_window:.0f}s"))
        n_hosts = st.dsts_per_port.get(p.dst_port, 0)
        if n_hosts >= self.cfg.horizontal_hosts and self._cool.ready(("h", p.src_ip, p.dst_port), p.ts):
            alerts.append(Alert(p.ts, "PORT_SCAN_HORIZONTAL", "HIGH", p.src_ip, "multiple hosts",
                                f"port {p.dst_port} probed on {n_hosts} hosts within {self.cfg.scan_window:.0f}s"))
        return alerts

    def _evict(self, st: _ScanState, now: float) -> None:
        cutoff = now - self.cfg.scan_window
        ev = st.events
        while ev and ev[0][0] < cutoff:
            _, dst, port = ev.popleft()
            pair = (dst, port)
            c = st.pairs[pair] - 1
            if c:
                st.pairs[pair] = c
                continue
            del st.pairs[pair]
            n = st.ports_per_dst[dst] - 1
            if n:
                st.ports_per_dst[dst] = n
            else:
                del st.ports_per_dst[dst]
            m = st.dsts_per_port[port] - 1
            if m:
                st.dsts_per_port[port] = m
            else:
                del st.dsts_per_port[port]

    def _prune(self, now: float) -> None:
        cutoff = now - self.cfg.scan_window
        for ip in [ip for ip, st in self._state.items() if not st.events or st.events[-1][0] < cutoff]:
            del self._state[ip]


class _SynState:
    __slots__ = ("syns", "acks", "sources")

    def __init__(self) -> None:
        self.syns: deque = deque()  # (ts, src)
        self.acks: deque = deque()  # ts
        self.sources: Counter = Counter()


class SynFloodDetector:
    """Many SYNs to one target with a low handshake completion rate."""

    def __init__(self, cfg: DetectionConfig) -> None:
        self.cfg = cfg
        self._state: dict[tuple, _SynState] = {}
        self._cool = _Cooldown(cfg.cooldown)
        self._n = 0

    def observe(self, p: PacketInfo) -> list[Alert]:
        if p.proto != "TCP":
            return []
        is_syn, is_ack = p.is_syn, p.is_pure_ack
        if not (is_syn or is_ack):
            return []
        key = (p.dst_ip, p.dst_port)
        st = self._state.get(key)
        if st is None:
            if not is_syn:
                return []
            st = self._state[key] = _SynState()
        self._evict(st, p.ts)
        if is_ack:
            st.acks.append(p.ts)
            return []

        st.syns.append((p.ts, p.src_ip))
        st.sources[p.src_ip] += 1
        self._n += 1
        if self._n % 2000 == 0:
            self._prune(p.ts)

        n_syn = len(st.syns)
        if n_syn < self.cfg.syn_threshold:
            return []
        completion = len(st.acks) / n_syn
        if completion >= self.cfg.syn_completion_ratio:
            return []
        if not self._cool.ready(("syn", p.dst_ip, p.dst_port), p.ts):
            return []
        return [Alert(p.ts, "SYN_FLOOD", "CRITICAL", f"{len(st.sources)} source(s)", f"{p.dst_ip}:{p.dst_port}",
                      f"{n_syn} SYNs in {self.cfg.syn_window:.0f}s, handshake completion {completion:.0%}")]

    def _evict(self, st: _SynState, now: float) -> None:
        cutoff = now - self.cfg.syn_window
        while st.syns and st.syns[0][0] < cutoff:
            _, src = st.syns.popleft()
            st.sources[src] -= 1
            if st.sources[src] <= 0:
                del st.sources[src]
        while st.acks and st.acks[0] < cutoff:
            st.acks.popleft()

    def _prune(self, now: float) -> None:
        cutoff = now - self.cfg.syn_window
        for k in [k for k, st in self._state.items() if not st.syns or st.syns[-1][0] < cutoff]:
            del self._state[k]


class ArpSpoofDetector:
    """IP-MAC binding consistency (hash map) + Ethernet/ARP sender-MAC mismatch."""

    def __init__(self, cfg: DetectionConfig) -> None:
        self.cfg = cfg
        self.bindings: dict[str, str] = {}
        self._cool = _Cooldown(cfg.cooldown)

    def observe(self, p: PacketInfo) -> list[Alert]:
        if p.proto != "ARP" or not p.arp_psrc or p.arp_psrc == "0.0.0.0":  # skip ARP probes
            return []
        ip, mac = p.arp_psrc, (p.arp_hwsrc or "").lower()
        alerts: list[Alert] = []

        if p.eth_src and mac and p.eth_src.lower() != mac and self._cool.ready(("mm", ip, mac), p.ts):
            alerts.append(Alert(p.ts, "ARP_HEADER_MISMATCH", "MEDIUM", ip, p.arp_pdst or "",
                                f"Ethernet source {p.eth_src.lower()} != ARP sender MAC {mac}"))

        known = self.bindings.get(ip)
        if known is None:
            self.bindings[ip] = mac
        elif known != mac and self._cool.ready(("chg", ip, mac), p.ts):
            alerts.append(Alert(p.ts, "ARP_SPOOFING", "CRITICAL", mac, ip,
                                f"{ip} was bound to {known}, now claimed by {mac}"))
        return alerts


class DetectionEngine:
    def __init__(self, cfg: Optional[DetectionConfig] = None) -> None:
        self.cfg = cfg or DetectionConfig()
        self.detectors = [PortScanDetector(self.cfg), SynFloodDetector(self.cfg), ArpSpoofDetector(self.cfg)]

    def observe(self, p: PacketInfo) -> list[Alert]:
        out: list[Alert] = []
        for d in self.detectors:
            out.extend(d.observe(p))
        return out
