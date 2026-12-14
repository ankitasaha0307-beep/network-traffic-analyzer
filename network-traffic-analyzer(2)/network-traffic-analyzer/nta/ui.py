"""Stage 5a - Rich terminal dashboard (works in Windows Terminal, PowerShell and CMD)."""
from __future__ import annotations

import time
from datetime import datetime

from rich.console import Group
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

SEV_STYLE = {"LOW": "yellow", "MEDIUM": "dark_orange", "HIGH": "red", "CRITICAL": "bold white on red"}


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def human_rate(bps: float) -> str:
    for unit in ("bps", "Kbps", "Mbps", "Gbps"):
        if bps < 1000 or unit == "Gbps":
            return f"{bps:.1f} {unit}"
        bps /= 1000
    return f"{bps:.1f} Gbps"


def _header(s: dict) -> Panel:
    mins, secs = divmod(int(s["elapsed"]), 60)
    t = Text()
    t.append("NETWORK TRAFFIC ANALYZING TOOL", style="bold cyan")
    t.append("   mode: ")
    t.append("LIVE" if s["live"] else "PCAP", style="bold green" if s["live"] else "bold yellow")
    t.append(f"   uptime {mins:02d}:{secs:02d}\n")
    t.append(f"Packets {s['packets']:,}   Data {human_bytes(s['bytes'])}   "
             f"{s['pps']:,.0f} pkt/s   {human_rate(s['bps'])}   "
             f"Flows {s['active_flows']:,} active / {s['total_flows']:,} total\n")
    buf, proc = s.get("buffer"), s.get("proc")
    if buf:
        t.append(f"Buffer {buf['size']}/{buf['capacity']}   Drops {buf['dropped']:,} ({buf['drop_rate']:.2%})   ")
    t.append(f"Decode errors {s['decode_errors']}")
    if proc and proc["cpu"] is not None:
        t.append(f"   CPU {proc['cpu']:.0f}%   RAM {proc['rss_mb']:.0f} MB")
    lat = s["latency"]
    if lat["n"]:
        t.append(f"   Detect latency avg {lat['avg']:.2f} ms / max {lat['max']:.2f} ms")
    recent = s["alerts"][0] if s["alerts"] else None
    fresh = recent is not None and (not s["live"] or abs(time.time() - recent.ts) < 15)
    if s["alert_total"]:
        t.append("\n")
        t.append(f" ALERTS: {s['alert_total']} ", style="bold white on red" if fresh else "bold red")
        t.append("  " + ", ".join(f"{k}={v}" for k, v in s["alert_counts"].items()))
    return Panel(t, border_style="red" if (s["alert_total"] and fresh) else "cyan")


def _proto_panel(s: dict) -> Panel:
    tbl = Table(expand=True, box=None, pad_edge=False)
    for c in ("Protocol", "Packets", "Bytes", "Share"):
        tbl.add_column(c, justify="left" if c in ("Protocol", "Share") else "right")
    total = max(1, sum(b for _, _, b in s["proto"]))
    for name, pk, by in s["proto"]:
        share = by / total
        tbl.add_row(name, f"{pk:,}", human_bytes(by), f"{'#' * int(share * 20):<20} {share:.0%}")
    return Panel(tbl, title="Protocol distribution", border_style="blue")


def _talkers_panel(s: dict) -> Panel:
    tbl = Table(expand=True, box=None, pad_edge=False)
    tbl.add_column("Top talkers (Min-Heap Top-K)")
    tbl.add_column("Class", style="dim")
    tbl.add_column("Bytes", justify="right")
    for ip, b, label in s["talkers"]:
        tbl.add_row(ip, label, human_bytes(b))
    return Panel(tbl, title="Top talkers", border_style="blue")


def _ports_panel(s: dict) -> Panel:
    tbl = Table(expand=True, box=None, pad_edge=False)
    tbl.add_column("Target port")
    tbl.add_column("New flows", justify="right")
    for port, n in s["ports"]:
        tbl.add_row(str(port), f"{n:,}")
    sub = Table(expand=True, box=None, pad_edge=False)
    sub.add_column("Subnet class (CIDR Trie)")
    sub.add_column("Bytes", justify="right")
    for label, b in s["subnets"][:5]:
        sub.add_row(label, human_bytes(b))
    return Panel(Group(tbl, sub), title="Target ports / subnets", border_style="blue")


def _flows_panel(s: dict) -> Panel:
    tbl = Table(expand=True, box=None, pad_edge=False)
    for c, j in (("Proto", "left"), ("Source", "left"), ("Destination", "left"),
                 ("Pkts", "right"), ("Bytes", "right"), ("State", "left")):
        tbl.add_column(c, justify=j, no_wrap=True, overflow="ellipsis")
    for proto, sip, sp, dip, dp, pk, by, *_rest, state in s["flows"]:
        tbl.add_row(proto, f"{sip}:{sp}" if sp else sip, f"{dip}:{dp}" if dp else dip,
                    f"{pk:,}", human_bytes(by), state)
    return Panel(tbl, title="Recent flows (5-tuple)", border_style="blue")


def _alerts_panel(s: dict, limit: int = 8) -> Panel:
    tbl = Table(expand=True, box=None, pad_edge=False)
    tbl.add_column("Time", no_wrap=True)
    tbl.add_column("Severity", no_wrap=True)
    tbl.add_column("Type", no_wrap=True)
    tbl.add_column("Source")
    tbl.add_column("Target")
    tbl.add_column("Detail", overflow="fold")
    for a in s["alerts"][:limit]:
        tbl.add_row(datetime.fromtimestamp(a.ts).strftime("%H:%M:%S"),
                    Text(a.severity, style=SEV_STYLE.get(a.severity, "")), a.kind, a.src, a.dst, a.detail)
    if not s["alerts"]:
        tbl.add_row("-", "-", "no alerts - network looks quiet", "", "", "")
    return Panel(tbl, title="Security alerts", border_style="red" if s["alerts"] else "green")


def build_dashboard(s: dict) -> Layout:
    root = Layout()
    root.split_column(Layout(_header(s), size=6 if s["alert_total"] else 5, name="head"),
                      Layout(name="body", ratio=1),
                      Layout(_alerts_panel(s), size=13, name="alerts"))
    root["body"].split_row(Layout(name="left", ratio=1), Layout(name="right", ratio=1))
    root["left"].split_column(Layout(_proto_panel(s)), Layout(_talkers_panel(s)))
    root["right"].split_column(Layout(_flows_panel(s), ratio=3), Layout(_ports_panel(s), ratio=2))
    return root


def build_report(s: dict) -> Group:
    """Static (non-fullscreen) report, used after PCAP analysis."""
    return Group(_header(s), _proto_panel(s), _talkers_panel(s), _ports_panel(s), _flows_panel(s),
                 _alerts_panel(s, limit=25))
