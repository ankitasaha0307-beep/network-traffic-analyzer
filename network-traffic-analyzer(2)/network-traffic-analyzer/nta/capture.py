"""Stage 1 - Ingestion: live capture (Scapy + Npcap/BPF), PCAP reader, and the ring buffer
that decouples capture from analysis."""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Optional


class CaptureError(RuntimeError):
    pass


class RingBuffer:
    """Bounded FIFO. When full, the *oldest* packet is overwritten and counted as dropped
    (live mode); offline readers use ``block=True`` for lossless back-pressure.
    deque.append / popleft are atomic in CPython, so no lock is needed on the hot path."""

    def __init__(self, capacity: int = 65_536) -> None:
        self.capacity = capacity
        self._q: deque = deque()
        self.pushed = 0
        self.dropped = 0
        self._closed = threading.Event()

    def push(self, item, block: bool = False) -> bool:
        if len(self._q) >= self.capacity:
            if block:
                while len(self._q) >= self.capacity and not self._closed.is_set():
                    time.sleep(0.001)
            else:
                self._q.popleft()
                self.dropped += 1
        self._q.append(item)
        self.pushed += 1
        return True

    def pop(self):
        try:
            return self._q.popleft()
        except IndexError:
            return None

    def close(self) -> None:
        self._closed.set()

    def __len__(self) -> int:
        return len(self._q)

    @property
    def drop_rate(self) -> float:
        return self.dropped / self.pushed if self.pushed else 0.0


def list_interfaces() -> list[tuple[int, str, str, str]]:
    """[(index, name, description, ip)] of working interfaces."""
    from scapy.interfaces import get_working_ifaces

    out = []
    for i, iface in enumerate(get_working_ifaces()):
        out.append((i, str(iface.name), str(getattr(iface, "description", "") or ""),
                    str(getattr(iface, "ip", "") or "")))
    return out


def resolve_iface(spec: Optional[str]):
    """Accept an index from --list-ifaces, a name, or None (Scapy default)."""
    if spec is None:
        return None
    if str(spec).isdigit():
        from scapy.interfaces import get_working_ifaces

        ifaces = get_working_ifaces()
        idx = int(spec)
        if idx >= len(ifaces):
            raise CaptureError(f"Interface index {idx} out of range (use --list-ifaces).")
        return ifaces[idx]
    return spec


class LiveCapture:
    """Sniffs a NIC with Scapy's AsyncSniffer; BPF filtering is done by Npcap in the kernel."""

    done = False

    def __init__(self, ring: RingBuffer, iface=None, bpf: Optional[str] = None) -> None:
        self.ring, self.iface, self.bpf = ring, iface, bpf
        self._sniffer = None

    def _on_packet(self, pkt) -> None:
        self.ring.push((time.perf_counter(), pkt))

    def start(self) -> None:
        from scapy.sendrecv import AsyncSniffer

        self._sniffer = AsyncSniffer(iface=self.iface, filter=self.bpf, prn=self._on_packet, store=False)
        self._sniffer.start()
        time.sleep(0.6)
        exc = getattr(self._sniffer, "exception", None)
        if exc is not None or not getattr(self._sniffer, "running", True):
            raise CaptureError(
                f"Could not start capture ({exc or 'sniffer not running'}). "
                "On Windows install Npcap (WinPcap API-compatible mode) and run as Administrator.")

    def stop(self) -> None:
        if self._sniffer is not None and getattr(self._sniffer, "running", False):
            try:
                self._sniffer.stop()
            except Exception:
                pass


class PcapSource:
    """Reads a .pcap / .pcapng file in a background thread. ``replay=True`` honours the
    original inter-packet gaps (scaled by ``speed``) so the live dashboard can be demoed."""

    def __init__(self, ring: RingBuffer, path: str, replay: bool = False, speed: float = 1.0) -> None:
        self.ring, self.path, self.replay, self.speed = ring, path, replay, max(speed, 0.01)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._done = threading.Event()
        self.error: Optional[Exception] = None

    @property
    def done(self) -> bool:
        return self._done.is_set()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="pcap-reader", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            from scapy.utils import PcapReader

            prev = None
            with PcapReader(self.path) as reader:
                for pkt in reader:
                    if self._stop.is_set():
                        break
                    if self.replay:
                        t = float(pkt.time)
                        if prev is not None and t > prev:
                            time.sleep(min((t - prev) / self.speed, 1.0))
                        prev = t
                    self.ring.push((time.perf_counter(), pkt), block=True)
        except Exception as exc:  # noqa: BLE001
            self.error = exc
        finally:
            self._done.set()

    def stop(self) -> None:
        self._stop.set()
        self.ring.close()
