"""Analysis engine: dissect -> flow table -> detectors -> SQLite, plus statistics for the UI."""
from __future__ import annotations

import threading
import time
from collections import Counter, deque
from typing import Optional

from .detection import Alert, DetectionConfig, DetectionEngine
from .dissect import dissect
from .flows import FlowTable, RateMeter, top_k
from .storage import AlertStore
from .trie import CidrTrie


class Engine:
    def __init__(self, store: Optional[AlertStore] = None, cfg: Optional[DetectionConfig] = None,
                 live: bool = False, flow_timeout: float = 120.0) -> None:
        self.store = store
        self.live = live
        self.detect = DetectionEngine(cfg)
        self.flows = FlowTable(timeout=flow_timeout)
        self.trie = CidrTrie.default()
        self.meter = RateMeter(window=5.0)
        self._lock = threading.RLock()

        self.started = time.time()
        self.last_ts = 0.0
        self.packets_total = 0
        self.decode_errors = 0
        self.bytes_total = 0
        self.total_flows = 0
        self.proto_packets: Counter = Counter()
        self.proto_bytes: Counter = Counter()
        self.ip_bytes: Counter = Counter()
        self.subnet_bytes: Counter = Counter()
        self.port_flows: Counter = Counter()
        self.alert_counts: Counter = Counter()
        self.recent_alerts: deque[Alert] = deque(maxlen=200)
        self.lat_sum = self.lat_max = 0.0
        self.lat_n = 0

    # ------------------------------------------------------------------ ingest
    def process(self, pkt, ingress: Optional[float] = None) -> list[Alert]:
        t0 = ingress if ingress is not None else time.perf_counter()
        info = dissect(pkt)
        with self._lock:
            self.packets_total += 1
            if info is None:
                self.decode_errors += 1
                return []
            self.bytes_total += info.length
            self.last_ts = max(self.last_ts, info.ts)
            self.proto_packets[info.proto] += 1
            self.proto_bytes[info.proto] += info.length
            self.meter.add(info.ts, info.length)

            if info.src_ip:
                for ip in (info.src_ip, info.dst_ip):
                    self.ip_bytes[ip] += info.length
                    self.subnet_bytes[self.trie.classify(ip)] += info.length
                if len(self.ip_bytes) > 200_000:  # bound memory under spoofed-source floods
                    self.ip_bytes = Counter(dict(top_k(self.ip_bytes.items(), 50_000)))
                flow, is_new = self.flows.update(info)
                if is_new:
                    self.total_flows += 1
                    if info.proto in ("TCP", "UDP"):
                        self.port_flows[flow.dst_port] += 1

            alerts = self.detect.observe(info)
            if alerts:
                lat = (time.perf_counter() - t0) * 1000.0
                for a in alerts:
                    self.alert_counts[a.kind] += 1
                    self.recent_alerts.append(a)
                    self.lat_sum += lat
                    self.lat_n += 1
                    self.lat_max = max(self.lat_max, lat)
                    if self.store:
                        self.store.add_alert(a)

            if self.packets_total % 500 == 0:
                self._housekeeping()
            return alerts

    def _housekeeping(self) -> None:
        expired = self.flows.expire(self.last_ts)
        expired.extend(self.flows.evicted)
        self.flows.evicted.clear()
        if self.store and expired:
            self.store.save_flows(f.to_row() for f in expired)

    def finalize(self) -> None:
        """Persist every remaining flow (call once at shutdown)."""
        with self._lock:
            if self.store:
                self.store.save_flows(f.to_row() for f in self.flows.all())

    # ---------------------------------------------------------------- snapshot
    def snapshot(self, k: int = 8, nflows: int = 10, nalerts: int = 12) -> dict:
        with self._lock:
            now = time.time() if self.live else self.last_ts
            pps, bps = self.meter.rates(now)
            return {
                "live": self.live,
                "elapsed": time.time() - self.started,
                "packets": self.packets_total,
                "bytes": self.bytes_total,
                "decode_errors": self.decode_errors,
                "pps": pps, "bps": bps,
                "active_flows": len(self.flows),
                "total_flows": self.total_flows,
                "proto": [(p, self.proto_packets[p], self.proto_bytes[p]) for p, _ in self.proto_packets.most_common()],
                "talkers": [(ip, b, self.trie.classify(ip)) for ip, b in top_k(self.ip_bytes.items(), k)],
                "ports": top_k(self.port_flows.items(), k),
                "subnets": top_k(self.subnet_bytes.items(), k),
                "flows": [f.to_row() for f in self.flows.recent(nflows)],
                "alerts": list(self.recent_alerts)[-nalerts:][::-1],
                "alert_counts": dict(self.alert_counts),
                "alert_total": sum(self.alert_counts.values()),
                "latency": {"avg": self.lat_sum / self.lat_n if self.lat_n else 0.0, "max": self.lat_max, "n": self.lat_n},
            }
