"""Create samples/demo.pcap containing normal traffic + scans + SYN flood + ARP spoofing."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scapy.utils import wrpcap  # noqa: E402

from nta.simulate import build_demo_packets  # noqa: E402

out = sys.argv[1] if len(sys.argv) > 1 else os.path.join("samples", "demo.pcap")
os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
pkts = build_demo_packets()
wrpcap(out, pkts)
print(f"Wrote {len(pkts)} packets to {out}")
