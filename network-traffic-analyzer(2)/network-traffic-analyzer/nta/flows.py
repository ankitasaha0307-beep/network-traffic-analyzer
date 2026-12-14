"""Stage 3 - Flow aggregation: 5-tuple hash map, sliding-window rate meter, Top-K min-heap."""
from __future__ import annotations

import heapq
from collections import deque
from dataclasses import dataclass
from typing import Iterable, Optional

from .dissect import ACK, FIN, RST, SYN, PacketInfo


def top_k(items: Iterable[tuple], k: int) -> list[tuple]:
    """Top-K (key, value) pairs by value using a size-K min-heap: O(n log K)."""
    heap: list[tuple] = []
    for key, val in items:
        if len(heap) < k:
            heapq.heappush(heap, (val, key))
        elif val > heap[0][0]:
            heapq.heapreplace(heap, (val, key))
    return [(key, val) for val, key in sorted(heap, reverse=True)]


@dataclass(slots=True)
class Flow:
    key: tuple
    proto: str
    src_ip: str  # initiator
    src_port: int
    dst_ip: str  # responder
    dst_port: int
    first_seen: float
    last_seen: float
    fwd_packets: int = 0
    rev_packets: int = 0
    fwd_bytes: int = 0
    rev_bytes: int = 0
    tcp_flags: int = 0

    @property
    def packets(self) -> int:
        return self.fwd_packets + self.rev_packets

    @property
    def bytes(self) -> int:
        return self.fwd_bytes + self.rev_bytes

    @property
    def duration(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    @property
    def state(self) -> str:
        if self.proto != "TCP":
            return "-"
        f = self.tcp_flags
        if f & RST:
            return "RESET"
        if f & FIN:
            return "CLOSED"
        if f & SYN and f & ACK:
            return "ESTABLISHED"
        if f & SYN:
            return "SYN_SENT"
        return "ACTIVE"

    def to_row(self) -> tuple:
        return (self.proto, self.src_ip, self.src_port, self.dst_ip, self.dst_port,
                self.packets, self.bytes, self.fwd_packets, self.rev_packets,
                self.first_seen, self.last_seen, self.state)


def make_key(info: PacketInfo) -> tuple:
    """Direction-independent 5-tuple so both halves of a conversation hash to one flow."""
    a, b = (info.src_ip, info.src_port), (info.dst_ip, info.dst_port)
    return (a, b, info.proto) if a <= b else (b, a, info.proto)


class FlowTable:
    """Hash map of active flows. Lookup/insert O(1) average, O(N) worst case."""

    def __init__(self, timeout: float = 120.0, max_flows: int = 200_000) -> None:
        self.timeout, self.max_flows = timeout, max_flows
        self._flows: dict[tuple, Flow] = {}
        self.evicted: list[Flow] = []

    def __len__(self) -> int:
        return len(self._flows)

    def update(self, info: PacketInfo) -> tuple[Flow, bool]:
        key = make_key(info)
        flow = self._flows.get(key)
        is_new = flow is None
        if is_new:
            if len(self._flows) >= self.max_flows:  # dict keeps insertion order -> oldest first, O(1)
                oldest = next(iter(self._flows))
                self.evicted.append(self._flows.pop(oldest))
            flow = Flow(key, info.proto, info.src_ip, info.src_port, info.dst_ip, info.dst_port,
                        info.ts, info.ts)
            self._flows[key] = flow
        if info.src_ip == flow.src_ip and info.src_port == flow.src_port:
            flow.fwd_packets += 1
            flow.fwd_bytes += info.length
        else:
            flow.rev_packets += 1
            flow.rev_bytes += info.length
        flow.last_seen = max(flow.last_seen, info.ts)
        flow.tcp_flags |= info.tcp_flags
        return flow, is_new

    def expire(self, now: float) -> list[Flow]:
        cutoff = now - self.timeout
        dead = [k for k, f in self._flows.items() if f.last_seen < cutoff]
        return [self._flows.pop(k) for k in dead]

    def recent(self, n: int) -> list[Flow]:
        return heapq.nlargest(n, self._flows.values(), key=lambda f: f.last_seen)

    def all(self) -> list[Flow]:
        return list(self._flows.values())


class RateMeter:
    """Sliding-window throughput using a deque (O(1) amortized push/pop)."""

    def __init__(self, window: float = 5.0) -> None:
        self.window = window
        self._q: deque[tuple[float, int]] = deque()
        self._bytes = 0

    def add(self, ts: float, nbytes: int) -> None:
        self._q.append((ts, nbytes))
        self._bytes += nbytes
        self._evict(ts)

    def _evict(self, now: float) -> None:
        cutoff = now - self.window
        while self._q and self._q[0][0] < cutoff:
            self._bytes -= self._q.popleft()[1]

    def rates(self, now: float) -> tuple[float, float]:
        """(packets/s, bits/s) over the window ending at ``now``."""
        self._evict(now)
        if not self._q:
            return 0.0, 0.0
        span = max(1.0, min(self.window, now - self._q[0][0]))
        return len(self._q) / span, self._bytes * 8 / span
