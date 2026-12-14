#!/usr/bin/env python3
"""Network Traffic Analyzing Tool - desktop GUI (Tkinter + CustomTkinter).

    python gui.py

Live capture on Windows needs Administrator rights + Npcap. PCAP mode works without them.
"""
from __future__ import annotations

import csv
import ctypes
import os
import time
import tkinter as tk
from collections import deque
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

import customtkinter as ctk

from nta import __version__
from nta.capture import CaptureError, LiveCapture, PcapSource, RingBuffer, list_interfaces, resolve_iface
from nta.detection import DetectionConfig
from nta.engine import Engine
from nta.pipeline import Pipeline
from nta.storage import AlertStore
from nta.ui import human_bytes, human_rate

# ------------------------------------------------------------------ palette
BG, PANEL, PANEL2 = "#0b1220", "#131c2e", "#1b2740"
TEXT, MUTED = "#e2e8f0", "#8b9bb4"
ACCENT, GREEN, RED, ORANGE, PURPLE, YELLOW = "#38bdf8", "#22c55e", "#ef4444", "#f59e0b", "#a78bfa", "#facc15"
SEV_COLOR = {"LOW": YELLOW, "MEDIUM": ORANGE, "HIGH": "#fb7185", "CRITICAL": RED}
PROTO_COLOR = {"TCP": ACCENT, "UDP": GREEN, "ICMP": ORANGE, "ARP": PURPLE, "OTHER": MUTED}
FONT = "Segoe UI"


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except AttributeError:
        return hasattr(os, "geteuid") and os.geteuid() == 0


def human_count(n: float) -> str:
    return f"{n:,.0f}"


# ------------------------------------------------------------------ widgets
class StatCard(ctk.CTkFrame):
    def __init__(self, master, title: str, accent: str = ACCENT):
        super().__init__(master, fg_color=PANEL, corner_radius=12, height=78)
        self.accent = accent
        self.pack_propagate(False)
        ctk.CTkFrame(self, width=4, height=40, fg_color=accent, corner_radius=2).pack(side="left", fill="y", padx=(8, 0), pady=10)
        box = ctk.CTkFrame(self, fg_color="transparent")
        box.pack(side="left", fill="both", expand=True, padx=10, pady=8)
        ctk.CTkLabel(box, text=title.upper(), font=(FONT, 10, "bold"), text_color=MUTED, anchor="w").pack(fill="x")
        self.value = ctk.CTkLabel(box, text="0", font=(FONT, 22, "bold"), text_color=TEXT, anchor="w")
        self.value.pack(fill="x")

    def set(self, text: str, color: str | None = None) -> None:
        self.value.configure(text=text, text_color=color or TEXT)


class LineChart(tk.Canvas):
    def __init__(self, master, title: str, fmt, color: str):
        super().__init__(master, bg=PANEL, highlightthickness=0, height=170)
        self.title, self.fmt, self.color, self.values = title, fmt, color, []
        self.bind("<Configure>", lambda _e: self.redraw())

    def set_values(self, values) -> None:
        self.values = list(values)
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if w < 80 or h < 80:
            return
        pl, pr, pt, pb = 14, 14, 44, 14
        self.create_text(pl, 18, text=self.title, anchor="w", fill=MUTED, font=(FONT, 10, "bold"))
        cur = self.values[-1] if self.values else 0
        self.create_text(pl, 36, text=self.fmt(cur), anchor="w", fill=TEXT, font=(FONT, 15, "bold"))
        vmax = (max(self.values) if self.values else 0) or 1
        self.create_text(w - pr, 18, text=f"peak {self.fmt(vmax)}", anchor="e", fill=MUTED, font=(FONT, 9))
        top = vmax * 1.15
        gh = h - pt - pb
        for i in range(4):
            y = pt + gh * i / 3
            self.create_line(pl, y, w - pr, y, fill="#1f2d47", dash=(2, 4))
        if len(self.values) < 2:
            return
        step = (w - pl - pr) / (len(self.values) - 1)
        pts = [(pl + i * step, pt + gh - (v / top) * gh) for i, v in enumerate(self.values)]
        poly = [pl, pt + gh] + [c for p in pts for c in p] + [pts[-1][0], pt + gh]
        self.create_polygon(poly, fill=self.color, stipple="gray25", outline="")
        self.create_line([c for p in pts for c in p], fill=self.color, width=2, smooth=True)
        x, y = pts[-1]
        self.create_oval(x - 4, y - 4, x + 4, y + 4, fill=self.color, outline=BG, width=2)


class BarChart(tk.Canvas):
    def __init__(self, master, title: str):
        super().__init__(master, bg=PANEL, highlightthickness=0, height=170)
        self.title, self.items = title, []
        self.bind("<Configure>", lambda _e: self.redraw())

    def set_items(self, items) -> None:
        self.items = list(items)
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if w < 80:
            return
        self.create_text(14, 18, text=self.title, anchor="w", fill=MUTED, font=(FONT, 10, "bold"))
        total = sum(v for _, v in self.items) or 1
        rows = self.items[:5]
        row_h = min(26, (h - 40) / max(len(rows), 1))
        for i, (name, val) in enumerate(rows):
            y = 40 + i * row_h
            self.create_text(14, y + row_h / 2 - 2, text=name, anchor="w", fill=TEXT, font=(FONT, 10, "bold"))
            x0, x1 = 70, w - 90
            self.create_rectangle(x0, y + 4, x1, y + row_h - 8, fill=PANEL2, outline="")
            frac = val / total
            self.create_rectangle(x0, y + 4, x0 + max(2, (x1 - x0) * frac), y + row_h - 8,
                                  fill=PROTO_COLOR.get(name, ACCENT), outline="")
            self.create_text(w - 14, y + row_h / 2 - 2, text=f"{frac:.0%}  {human_bytes(val)}", anchor="e",
                             fill=MUTED, font=(FONT, 9))


class DataTable(tk.Frame):
    def __init__(self, master, columns: list[tuple[str, int, str]]):
        super().__init__(master, bg=PANEL)
        ids = [c[0] for c in columns]
        self.tree = ttk.Treeview(self, columns=ids, show="headings", selectmode="browse")
        self.tree.configure(takefocus=False)
        for name, width, anchor in columns:
            self.tree.heading(name, text=name)
            self.tree.column(name, width=width, anchor=anchor, stretch=True)
        sb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        for sev, col in SEV_COLOR.items():
            self.tree.tag_configure(sev, foreground=col)
        self.tree.tag_configure("odd", background="#162238")
        self.tree.tag_configure("even", background=PANEL)

    def set_rows(self, rows: list[tuple], tags: list[str] | None = None) -> None:
        yview = self.tree.yview()
        self.tree.delete(*self.tree.get_children())
        for i, r in enumerate(rows):
            tag = (tags[i],) if tags else ("odd" if i % 2 else "even",)
            self.tree.insert("", "end", values=r, tags=tag)
        self.tree.yview_moveto(yview[0])


# ------------------------------------------------------------------ app
class App(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        self.title(f"Network Traffic Analyzing Tool  v{__version__}")
        self.geometry("1440x880")
        self.minsize(1180, 720)
        self.configure(fg_color=BG)

        self.pipe: Pipeline | None = None
        self.store: AlertStore | None = None
        self.live_mode = True
        self.pcap_path = ""
        self.bps_hist: deque = deque(maxlen=120)
        self.pps_hist: deque = deque(maxlen=120)
        self.last_snap: dict | None = None
        self.seen_alerts = 0
        self.last_alert_time = 0.0

        self._style_tables()
        self._build_sidebar()
        self._build_main()
        self._load_interfaces()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(500, self._tick)

    # ---------------------------------------------------------------- layout
    def _style_tables(self) -> None:
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT, rowheight=26,
                     borderwidth=0, font=(FONT, 10), bordercolor=PANEL, lightcolor=PANEL, darkcolor=PANEL)
        st.configure("Treeview.Heading", background=PANEL2, foreground=MUTED, relief="flat", font=(FONT, 10, "bold"),
                     padding=(6, 6))
        st.map("Treeview", background=[("selected", "#0ea5e9")], foreground=[("selected", "white")])
        st.map("Treeview.Heading", background=[("active", "#243454")])
        st.configure("Vertical.TScrollbar", background=PANEL2, troughcolor=PANEL, bordercolor=PANEL, arrowcolor=MUTED)

    def _build_sidebar(self) -> None:
        sb = ctk.CTkFrame(self, width=290, fg_color=PANEL, corner_radius=0)
        sb.pack(side="left", fill="y")
        sb.pack_propagate(False)

        ctk.CTkLabel(sb, text="NTA", font=(FONT, 34, "bold"), text_color=ACCENT).pack(anchor="w", padx=22, pady=(22, 0))
        ctk.CTkLabel(sb, text="Network Traffic Analyzing Tool\nReal-time flow analysis & anomaly detection",
                     font=(FONT, 11), text_color=MUTED, justify="left").pack(anchor="w", padx=22, pady=(0, 14))

        self.mode_btn = ctk.CTkSegmentedButton(sb, values=["Live capture", "PCAP file"], command=self._on_mode,
                                               selected_color="#0284c7", selected_hover_color="#0369a1",
                                               unselected_color=PANEL2, unselected_hover_color="#243454",
                                               text_color="white")
        self.mode_btn.set("Live capture")
        self.mode_btn.pack(fill="x", padx=18, pady=(0, 10))

        self.live_frame = ctk.CTkFrame(sb, fg_color="transparent")
        ctk.CTkLabel(self.live_frame, text="Network interface", font=(FONT, 11), text_color=MUTED).pack(anchor="w")
        self.iface_box = ctk.CTkComboBox(self.live_frame, values=["(default)"], state="readonly", fg_color=PANEL2,
                                         border_width=0, button_color="#243454")
        self.iface_box.pack(fill="x", pady=(2, 8))
        ctk.CTkLabel(self.live_frame, text="BPF filter (optional)", font=(FONT, 11), text_color=MUTED).pack(anchor="w")
        self.bpf_entry = ctk.CTkEntry(self.live_frame, placeholder_text="e.g. tcp or arp", fg_color=PANEL2, border_width=0)
        self.bpf_entry.pack(fill="x", pady=(2, 0))
        self.live_frame.pack(fill="x", padx=18)

        self.pcap_frame = ctk.CTkFrame(sb, fg_color="transparent")
        ctk.CTkButton(self.pcap_frame, text="Browse .pcap / .pcapng", command=self._browse, fg_color=PANEL2,
                      hover_color="#243454").pack(fill="x")
        self.pcap_label = ctk.CTkLabel(self.pcap_frame, text="No file selected", font=(FONT, 10), text_color=MUTED,
                                       wraplength=240, justify="left")
        self.pcap_label.pack(anchor="w", pady=(4, 6))
        row = ctk.CTkFrame(self.pcap_frame, fg_color="transparent")
        row.pack(fill="x")
        self.replay_var = ctk.BooleanVar(value=True)
        ctk.CTkSwitch(row, text="Replay", variable=self.replay_var, progress_color=ACCENT).pack(side="left")
        self.speed_box = ctk.CTkOptionMenu(row, values=["1x", "2x", "5x", "10x"], width=70, fg_color=PANEL2,
                                           button_color="#243454")
        self.speed_box.set("2x")
        self.speed_box.pack(side="right")

        ctk.CTkLabel(sb, text="DETECTION THRESHOLDS", font=(FONT, 10, "bold"), text_color=MUTED).pack(
            anchor="w", padx=22, pady=(18, 4))
        d = DetectionConfig()
        self.th = {}
        for key, label, val in (("vertical", "Ports on one host (vertical scan)", d.vertical_ports),
                                ("horizontal", "Hosts on one port (horizontal)", d.horizontal_hosts),
                                ("syn", "SYNs per 5 s (flood)", d.syn_threshold)):
            r = ctk.CTkFrame(sb, fg_color="transparent")
            r.pack(fill="x", padx=18, pady=2)
            ctk.CTkLabel(r, text=label, font=(FONT, 10), text_color=TEXT).pack(side="left")
            e = ctk.CTkEntry(r, width=56, justify="center", fg_color=PANEL2, border_width=0)
            e.insert(0, str(val))
            e.pack(side="right")
            self.th[key] = e

        self.start_btn = ctk.CTkButton(sb, text="START", height=42, font=(FONT, 14, "bold"), fg_color=GREEN,
                                       hover_color="#16a34a", text_color="#04170a", command=self._start)
        self.start_btn.pack(fill="x", padx=18, pady=(22, 8))
        self.stop_btn = ctk.CTkButton(sb, text="STOP", height=42, font=(FONT, 14, "bold"), fg_color=RED,
                                      hover_color="#dc2626", state="disabled", command=lambda: self._stop(False))
        self.stop_btn.pack(fill="x", padx=18)
        ctk.CTkButton(sb, text="Export alerts to CSV", fg_color=PANEL2, hover_color="#243454",
                      command=self._export).pack(fill="x", padx=18, pady=(12, 0))

        self.status = ctk.CTkLabel(sb, text="Idle", font=(FONT, 11), text_color=MUTED, wraplength=250, justify="left")
        self.status.pack(side="bottom", anchor="w", padx=22, pady=16)

    def _build_main(self) -> None:
        main = ctk.CTkFrame(self, fg_color="transparent")
        main.pack(side="left", fill="both", expand=True, padx=16, pady=14)

        self.banner = ctk.CTkLabel(main, text="  Ready - choose a source and press START", height=40, anchor="w",
                                   font=(FONT, 13, "bold"), fg_color=PANEL, text_color=MUTED, corner_radius=10)
        self.banner.pack(fill="x")

        cards = ctk.CTkFrame(main, fg_color="transparent")
        cards.pack(fill="x", pady=10)
        specs = [("packets", "Packets", ACCENT), ("data", "Data", ACCENT), ("pps", "Packets / s", GREEN),
                 ("bps", "Bandwidth", GREEN), ("flows", "Active flows", PURPLE), ("drops", "Dropped", ORANGE),
                 ("alerts", "Alerts", RED)]
        self.cards: dict[str, StatCard] = {}
        for i, (k, title, col) in enumerate(specs):
            c = StatCard(cards, title, col)
            c.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 6, 0))
            cards.grid_columnconfigure(i, weight=1, uniform="c")
            self.cards[k] = c

        charts = ctk.CTkFrame(main, fg_color="transparent")
        charts.pack(fill="x")
        self.bw_chart = LineChart(charts, "BANDWIDTH", human_rate, ACCENT)
        self.pps_chart = LineChart(charts, "PACKETS PER SECOND", lambda v: f"{v:,.0f} pkt/s", GREEN)
        self.proto_chart = BarChart(charts, "PROTOCOL DISTRIBUTION (BY BYTES)")
        for i, w in enumerate((self.bw_chart, self.pps_chart, self.proto_chart)):
            w.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 8, 0))
            charts.grid_columnconfigure(i, weight=1, uniform="ch")

        self.tabs = ctk.CTkTabview(main, fg_color=PANEL, segmented_button_selected_color="#0284c7",
                                   segmented_button_unselected_color=PANEL2, segmented_button_selected_hover_color="#0369a1",
                                   segmented_button_unselected_hover_color="#243454", text_color="white", corner_radius=12)
        self.tabs.pack(fill="both", expand=True, pady=(10, 0))
        for name in ("Security alerts", "Flows", "Top talkers", "Ports & subnets"):
            self.tabs.add(name)
        self.alert_tbl = DataTable(self.tabs.tab("Security alerts"),
                                   [("Time", 90, "w"), ("Severity", 90, "w"), ("Type", 190, "w"),
                                    ("Source", 170, "w"), ("Target", 150, "w"), ("Detail", 420, "w")])
        self.flow_tbl = DataTable(self.tabs.tab("Flows"),
                                  [("Proto", 70, "w"), ("Source", 210, "w"), ("Destination", 210, "w"),
                                   ("Packets", 90, "e"), ("Bytes", 100, "e"), ("Fwd/Rev pkts", 110, "e"),
                                   ("Duration", 90, "e"), ("State", 120, "w")])
        self.talk_tbl = DataTable(self.tabs.tab("Top talkers"),
                                  [("#", 50, "w"), ("IP address", 260, "w"), ("Network class", 220, "w"),
                                   ("Traffic", 140, "e")])
        pn = self.tabs.tab("Ports & subnets")
        self.port_tbl = DataTable(pn, [("Target port", 140, "w"), ("Service", 160, "w"), ("New flows", 120, "e")])
        self.sub_tbl = DataTable(pn, [("Subnet class (CIDR trie)", 260, "w"), ("Traffic", 140, "e")])
        self.port_tbl.pack(side="left", fill="both", expand=True, padx=(0, 6))
        self.sub_tbl.pack(side="left", fill="both", expand=True)
        for t in (self.alert_tbl, self.flow_tbl, self.talk_tbl):
            t.pack(fill="both", expand=True)

    # ---------------------------------------------------------------- controls
    def _load_interfaces(self) -> None:
        self.iface_map = {"(default)": None}
        try:
            for i, name, desc, ip in list_interfaces():
                label = f"{i} - {desc or name}" + (f" ({ip})" if ip else "")
                self.iface_map[label] = str(i)
        except Exception:
            pass
        self.iface_box.configure(values=list(self.iface_map))
        self.iface_box.set(next(iter(self.iface_map)))

    def _on_mode(self, value: str) -> None:
        self.live_mode = value == "Live capture"
        if self.live_mode:
            self.pcap_frame.pack_forget()
            self.live_frame.pack(fill="x", padx=18, after=self.mode_btn)
        else:
            self.live_frame.pack_forget()
            self.pcap_frame.pack(fill="x", padx=18, after=self.mode_btn)

    def _browse(self) -> None:
        path = filedialog.askopenfilename(title="Open capture", filetypes=[("Capture files", "*.pcap *.pcapng *.cap"),
                                                                           ("All files", "*.*")])
        if path:
            self.pcap_path = path
            self.pcap_label.configure(text=os.path.basename(path), text_color=TEXT)

    def _int(self, key: str, default: int) -> int:
        try:
            return max(1, int(self.th[key].get()))
        except ValueError:
            return default

    def _start(self) -> None:
        if self.pipe:
            return
        if not self.live_mode and not os.path.isfile(self.pcap_path):
            messagebox.showwarning("No file", "Choose a .pcap / .pcapng file first.")
            return
        d = DetectionConfig()
        cfg = DetectionConfig(vertical_ports=self._int("vertical", d.vertical_ports),
                              horizontal_hosts=self._int("horizontal", d.horizontal_hosts),
                              syn_threshold=self._int("syn", d.syn_threshold))
        self.store = AlertStore("nta_alerts.db")
        engine = Engine(store=self.store, cfg=cfg, live=self.live_mode)
        ring = RingBuffer(65536)
        try:
            if self.live_mode:
                spec = self.iface_map.get(self.iface_box.get())
                source = LiveCapture(ring, resolve_iface(spec), self.bpf_entry.get().strip() or None)
            else:
                speed = float(self.speed_box.get().rstrip("x"))
                source = PcapSource(ring, self.pcap_path, replay=self.replay_var.get(), speed=speed)
            pipe = Pipeline(engine, ring, source)
            pipe.start()
        except CaptureError as exc:
            self.store.close()
            self.store = None
            messagebox.showerror("Capture failed", str(exc))
            return
        self.pipe = pipe
        self.bps_hist.clear()
        self.pps_hist.clear()
        self.seen_alerts = 0
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.mode_btn.configure(state="disabled")
        self.status.configure(text="Capturing live traffic..." if self.live_mode else "Analyzing capture...",
                              text_color=GREEN)
        self._set_banner("  Monitoring - no alerts yet", PANEL, GREEN)

    def _stop(self, auto: bool) -> None:
        if not self.pipe:
            return
        pipe, self.pipe = self.pipe, None
        pipe.stop()
        self.last_snap = pipe.snapshot(k=10, nflows=60, nalerts=200)
        self._render(self.last_snap)
        if self.store:
            self.status.configure(text=f"{'Finished' if auto else 'Stopped'} - {self.store.alert_count()} alert(s), "
                                       f"{self.store.flow_count()} flow(s) saved to nta_alerts.db", text_color=MUTED)
            self.store.close()
            self.store = None
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.mode_btn.configure(state="normal")

    def _export(self) -> None:
        alerts = (self.last_snap or {}).get("alerts") or []
        if not alerts:
            messagebox.showinfo("Nothing to export", "No alerts have been raised yet.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="nta_alerts.csv",
                                            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["time", "severity", "type", "source", "target", "detail"])
            for a in alerts:
                w.writerow([datetime.fromtimestamp(a.ts).isoformat(timespec="seconds"), a.severity, a.kind,
                            a.src, a.dst, a.detail])
        self.status.configure(text=f"Exported {len(alerts)} alerts to {os.path.basename(path)}", text_color=MUTED)

    def _on_close(self) -> None:
        if self.pipe:
            self._stop(False)
        self.destroy()

    # ---------------------------------------------------------------- refresh
    def _set_banner(self, text: str, bg: str, fg: str) -> None:
        self.banner.configure(text=text, fg_color=bg, text_color=fg)

    def _tick(self) -> None:
        try:
            if self.pipe:
                snap = self.pipe.snapshot(k=10, nflows=60, nalerts=200)
                self.last_snap = snap
                self.bps_hist.append(snap["bps"])
                self.pps_hist.append(snap["pps"])
                self._render(snap)
                if snap["finished"] and not self.live_mode:
                    self._stop(True)
            elif self.last_snap and self.last_alert_time and time.time() - self.last_alert_time > 20:
                self._set_banner("  Session ended", PANEL, MUTED)
                self.last_alert_time = 0
        finally:
            self.after(500, self._tick)

    def _render(self, s: dict) -> None:
        c = self.cards
        c["packets"].set(human_count(s["packets"]))
        c["data"].set(human_bytes(s["bytes"]))
        c["pps"].set(human_count(s["pps"]))
        c["bps"].set(human_rate(s["bps"]))
        c["flows"].set(f"{s['active_flows']:,}")
        buf = s.get("buffer") or {}
        drops = buf.get("dropped", 0)
        c["drops"].set(human_count(drops), ORANGE if drops else None)
        c["alerts"].set(human_count(s["alert_total"]), RED if s["alert_total"] else None)

        self.bw_chart.set_values(self.bps_hist)
        self.pps_chart.set_values(self.pps_hist)
        self.proto_chart.set_items([(p, b) for p, _pk, b in s["proto"]])

        if s["alert_total"] > self.seen_alerts and s["alerts"]:
            a = s["alerts"][0]
            self.last_alert_time = time.time()
            self._set_banner(f"  ALERT  {a.severity}  |  {a.kind}  |  {a.src} -> {a.dst}  |  {a.detail}",
                             RED if a.severity in ("CRITICAL", "HIGH") else ORANGE, "white")
        self.seen_alerts = s["alert_total"]

        self.alert_tbl.set_rows(
            [(datetime.fromtimestamp(a.ts).strftime("%H:%M:%S"), a.severity, a.kind, a.src, a.dst, a.detail)
             for a in s["alerts"]], [a.severity for a in s["alerts"]])
        self.flow_tbl.set_rows([
            (proto, f"{sip}:{sp}" if sp else sip, f"{dip}:{dp}" if dp else dip, f"{pk:,}", human_bytes(by),
             f"{fp}/{rp}", f"{last - first:.1f}s", state)
            for proto, sip, sp, dip, dp, pk, by, fp, rp, first, last, state in s["flows"]])
        self.talk_tbl.set_rows([(i + 1, ip, label, human_bytes(b)) for i, (ip, b, label) in enumerate(s["talkers"])])
        self.port_tbl.set_rows([(port, SERVICES.get(port, "-"), f"{n:,}") for port, n in s["ports"]])
        self.sub_tbl.set_rows([(label, human_bytes(b)) for label, b in s["subnets"]])


SERVICES = {20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 80: "HTTP",
            110: "POP3", 123: "NTP", 135: "RPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
            993: "IMAPS", 1433: "MS SQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-alt"}


def main() -> None:
    App().mainloop()


if __name__ == "__main__":
    main()
