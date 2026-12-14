#!/usr/bin/env python3
"""Network Traffic Analyzing Tool - real-time flow analysis & anomaly detection.

  python main.py --list-ifaces
  python main.py -i 3                       # live capture (Administrator + Npcap on Windows)
  python main.py -i 3 --bpf "tcp or arp"    # kernel-level Berkeley Packet Filter
  python main.py -r samples/demo.pcap       # offline analysis, prints a report
  python main.py -r samples/demo.pcap --replay --speed 2   # animated dashboard from a PCAP
"""
from __future__ import annotations

import argparse
import ctypes
import os
import sys
import time

from rich.console import Console
from rich.live import Live

from nta import __version__
from nta.capture import CaptureError, LiveCapture, PcapSource, RingBuffer, list_interfaces, resolve_iface
from nta.detection import DetectionConfig
from nta.engine import Engine
from nta.pipeline import Pipeline
from nta.storage import AlertStore
from nta.ui import build_dashboard, build_report

try:  # colorama makes ANSI colours work on legacy Windows consoles
    import colorama

    colorama.just_fix_windows_console()
except Exception:  # pragma: no cover
    pass


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except AttributeError:
        return hasattr(os, "geteuid") and os.geteuid() == 0


def parse_args(argv=None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="nta", description="Network Traffic Analyzing Tool",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--version", action="version", version=f"nta {__version__}")
    ap.add_argument("--list-ifaces", action="store_true", help="list capture interfaces and exit")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("-i", "--iface", help="interface index (from --list-ifaces) or name for live capture")
    src.add_argument("-r", "--read", metavar="PCAP", help="analyze a .pcap/.pcapng file")
    ap.add_argument("-f", "--bpf", help="BPF capture filter, e.g. 'tcp port 80'")
    ap.add_argument("--db", default="nta_alerts.db", help="SQLite database path (default: nta_alerts.db)")
    ap.add_argument("--no-db", action="store_true", help="do not write to SQLite")
    ap.add_argument("--no-ui", action="store_true", help="no live dashboard; print the final report only")
    ap.add_argument("--duration", type=float, help="stop live capture after N seconds")
    ap.add_argument("--replay", action="store_true", help="PCAP: replay with original timing")
    ap.add_argument("--speed", type=float, default=1.0, help="PCAP replay speed multiplier")
    ap.add_argument("--buffer", type=int, default=65536, help="ring buffer capacity (packets)")
    g = ap.add_argument_group("detection thresholds")
    d = DetectionConfig()
    g.add_argument("--scan-window", type=float, default=d.scan_window)
    g.add_argument("--vertical-ports", type=int, default=d.vertical_ports)
    g.add_argument("--horizontal-hosts", type=int, default=d.horizontal_hosts)
    g.add_argument("--syn-window", type=float, default=d.syn_window)
    g.add_argument("--syn-threshold", type=int, default=d.syn_threshold)
    g.add_argument("--cooldown", type=float, default=d.cooldown)
    return ap.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    console = Console()

    if args.list_ifaces:
        try:
            rows = list_interfaces()
        except Exception as exc:  # noqa: BLE001
            console.print(f"[red]Could not enumerate interfaces: {exc}[/]")
            return 1
        console.print("[bold]Idx  Name / Description  (IP)[/]")
        for i, name, desc, ip in rows:
            console.print(f"{i:>3}  {name}  {('- ' + desc) if desc and desc != name else ''}  ({ip or 'no ip'})")
        return 0

    live = args.read is None
    if not live and not os.path.isfile(args.read):
        console.print(f"[red]File not found: {args.read}[/]")
        return 2
    if live and not is_admin():
        console.print("[yellow]Warning: not running as Administrator/root - raw capture will probably fail.[/]")

    cfg = DetectionConfig(scan_window=args.scan_window, vertical_ports=args.vertical_ports,
                          horizontal_hosts=args.horizontal_hosts, syn_window=args.syn_window,
                          syn_threshold=args.syn_threshold, cooldown=args.cooldown)
    store = None if args.no_db else AlertStore(args.db)
    engine = Engine(store=store, cfg=cfg, live=live)
    ring = RingBuffer(args.buffer)
    try:
        source = (LiveCapture(ring, resolve_iface(args.iface), args.bpf) if live
                  else PcapSource(ring, args.read, replay=args.replay, speed=args.speed))
    except CaptureError as exc:
        console.print(f"[red]{exc}[/]")
        return 1
    pipe = Pipeline(engine, ring, source)

    try:
        pipe.start()
    except CaptureError as exc:
        console.print(f"[red]{exc}[/]")
        pipe.stop()
        return 1

    deadline = time.time() + args.duration if args.duration else None
    animated = (live or args.replay) and not args.no_ui
    try:
        if animated:
            with Live(build_dashboard(pipe.snapshot()), console=console, screen=True, refresh_per_second=4) as lv:
                while not pipe.finished and not (deadline and time.time() > deadline):
                    lv.update(build_dashboard(pipe.snapshot()))
                    time.sleep(0.25)
        else:
            with console.status("Analyzing packets... (Ctrl+C to stop)"):
                while not pipe.finished and not (deadline and time.time() > deadline):
                    time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        pipe.stop()

    if not live and getattr(source, "error", None):
        console.print(f"[red]Failed to read PCAP: {source.error}[/]")
    console.print(build_report(pipe.snapshot()))
    if store:
        console.print(f"[dim]Saved {store.alert_count()} alert(s) and {store.flow_count()} flow(s) to {store.path}[/]")
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
