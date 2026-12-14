"""Lab traffic generator for testing the analyzer (Scapy). Run as Administrator, ONLY on a
network/host you own or have permission to test.

  python tools/attack_sim.py syn   --target 192.168.1.50 --port 80 --count 300
  python tools/attack_sim.py scan  --target 192.168.1.50 --ports 1-100
  python tools/attack_sim.py arp   --ip 192.168.1.250      # conflicting bindings for an UNUSED IP
"""
import argparse
import random

from scapy.all import ARP, IP, TCP, Ether, send, sendp


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["syn", "scan", "arp"])
    ap.add_argument("--target", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--ports", default="1-100")
    ap.add_argument("--count", type=int, default=300)
    ap.add_argument("--ip", default="192.168.1.250", help="unused IP for the ARP test")
    ap.add_argument("--iface", default=None)
    a = ap.parse_args()

    if a.mode == "syn":
        send([IP(dst=a.target) / TCP(sport=random.randint(1024, 65535), dport=a.port, flags="S")
              for _ in range(a.count)], verbose=False, iface=a.iface)
    elif a.mode == "scan":
        lo, hi = (int(x) for x in a.ports.split("-"))
        send([IP(dst=a.target) / TCP(sport=40000, dport=p, flags="S") for p in range(lo, hi + 1)],
             verbose=False, iface=a.iface)
    else:
        for mac in ("02:aa:aa:aa:aa:01", "02:bb:bb:bb:bb:02"):
            sendp(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=a.ip, hwsrc=mac, pdst=a.ip),
                  verbose=False, iface=a.iface)
    print("done")


if __name__ == "__main__":
    main()
