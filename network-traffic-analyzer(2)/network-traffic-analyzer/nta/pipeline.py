"""Wires Source -> RingBuffer -> Engine on a dedicated analysis thread."""
from __future__ import annotations

import threading
import time
from typing import Optional

from .capture import RingBuffer
from .engine import Engine

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None


class Pipeline:
    def __init__(self, engine: Engine, ring: RingBuffer, source) -> None:
        self.engine, self.ring, self.source = engine, ring, source
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._proc = psutil.Process() if psutil else None
        if self._proc:
            self._proc.cpu_percent(None)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="analysis", daemon=True)
        self._thread.start()
        self.source.start()

    def _loop(self) -> None:
        while True:
            item = self.ring.pop()
            if item is None:
                if self._stop.is_set() or (self.source.done and len(self.ring) == 0):
                    break
                time.sleep(0.002)
                continue
            ingress, pkt = item
            self.engine.process(pkt, ingress)

    @property
    def finished(self) -> bool:
        return bool(self.source.done) and len(self.ring) == 0 and (self._thread is None or not self._thread.is_alive())

    def stop(self) -> None:
        self.source.stop()
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        self.engine.finalize()

    def snapshot(self, **kw) -> dict:
        s = self.engine.snapshot(**kw)
        s["buffer"] = {"size": len(self.ring), "capacity": self.ring.capacity, "dropped": self.ring.dropped,
                       "pushed": self.ring.pushed, "drop_rate": self.ring.drop_rate}
        s["proc"] = {"cpu": self._proc.cpu_percent(None) if self._proc else None,
                     "rss_mb": self._proc.memory_info().rss / 1e6 if self._proc else None}
        s["finished"] = self.finished
        return s
