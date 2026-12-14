# Network Traffic Analyzing Tool (NTA)

**Real-Time Flow Analysis & Anomaly Detection System** - a lightweight, Windows-friendly packet analyzer written in Python.
It captures live traffic (Scapy + Npcap) or reads `.pcap` files, reconstructs bidirectional 5-tuple flows, computes
traffic metrics and flags early-stage attacks - **port scans, SYN floods and ARP spoofing** - in a Rich terminal dashboard,
persisting alerts to SQLite.

> Authors: Soumyajit Dey, Ankita Saha - Group project (DSA-focused design).

## Features
- Live capture on Windows NICs (Npcap) with kernel-level **BPF** filters, or offline PCAP/PCAPNG analysis
- L2-L4 dissection: Ethernet, ARP, IPv4/IPv6, TCP/UDP/ICMP
- Bidirectional flow tracking, bandwidth (pkt/s, bit/s), protocol distribution, top talkers, top target ports
- Detection: vertical & horizontal port scans (SYN/NULL/FIN/Xmas), SYN flood (volume + handshake completion rate), ARP spoofing (IP-MAC binding change + Ethernet/ARP MAC mismatch)
- **Desktop GUI (Tkinter + CustomTkinter)**: stat cards, live bandwidth / packet-rate charts, protocol bars, colour-coded alert table, flows, top talkers, ports & subnets, CSV export
- Rich terminal (TUI) dashboard for headless use + persistent SQLite alert/flow log
- Performance metrics: drop rate, detection latency, CPU/RAM
- Unit tests, synthetic PCAP generator, lab attack simulator

## Architecture (5-stage decoupled pipeline)
```
 NIC / PCAP --> [1 Ingestion] --> RingBuffer --> [2 Dissection] --> [3 Flow aggregation] --> [4 Anomaly detection] --> [5 Reporting]
   Scapy+Npcap     capture.py      (deque)         dissect.py          flows.py                detection.py            ui.py + storage.py
```
Capture runs in its own thread; analysis runs in another, so a slow analyzer drops the oldest packets (counted) instead of stalling capture.

| Module | Purpose |
|---|---|
| `nta/capture.py` | LiveCapture (AsyncSniffer + BPF), PcapSource, RingBuffer |
| `nta/dissect.py` | L2-L4 header decoding into `PacketInfo` |
| `nta/flows.py` | 5-tuple flow table, sliding-window rate meter, Top-K min-heap |
| `nta/trie.py` | CIDR trie (longest-prefix subnet classification) |
| `nta/detection.py` | Port scan / SYN flood / ARP spoof detectors |
| `nta/engine.py`, `nta/pipeline.py` | Analysis engine and thread wiring |
| `nta/storage.py` | SQLite (`alerts`, `flows` tables) |
| `nta/ui.py` | Rich terminal dashboard |
| `gui.py` | Tkinter / CustomTkinter desktop GUI |
| `main.py` | Command-line interface |
| `nta/simulate.py`, `tools/` | Synthetic traffic, demo PCAP, lab attack generator |

## DSA concepts used
| Concept | Where | Cost |
|---|---|---|
| Hash map | active 5-tuple flows, IP-MAC bindings, per-source scan state | O(1) average lookup, O(N) worst case |
| Deque (sliding window) | scan / SYN-flood windows, rate meter | O(1) amortized push/pop |
| Ring buffer | capture -> analysis hand-off | O(1) |
| Min-heap | Top-K talkers / ports | O(n log K) to rebuild, O(log K) per update |
| Trie | CIDR subnet classification | O(prefix length) |

## Setup (Windows 11)
1. Install **Python 3.11+** and **[Npcap](https://npcap.com/#download)** (tick *"Install Npcap in WinPcap API-compatible Mode"*).
2. Install the Python packages - either double-click `setup_windows.bat`, or open **PowerShell as Administrator** (needed for raw capture) in the project folder:
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
Packages: `scapy` (packet engine), `rich` + `colorama` (terminal UI), `psutil` (CPU/RAM metrics), `customtkinter` (modern Tkinter GUI). Tkinter itself ships with the python.org Windows installer (on Linux: `sudo apt install python3-tk`).
(Linux/macOS also work: `sudo python main.py ...`.)

## Run
```powershell
# GUI (recommended)
python gui.py                                 # Live capture needs Administrator + Npcap; PCAP mode does not

# Command-line / terminal dashboard
# 1. Try it without admin rights using the bundled demo capture
python tools/generate_test_pcap.py            # (re)creates samples/demo.pcap
python main.py -r samples/demo.pcap           # report
python main.py -r samples/demo.pcap --replay --speed 2   # animated dashboard

# 2. Live capture
python main.py --list-ifaces                  # find your interface index
python main.py -i 3                           # live dashboard (Ctrl+C to quit)
python main.py -i 3 --bpf "tcp or arp" --duration 120
python main.py -i 3 --vertical-ports 10 --syn-threshold 50   # tune thresholds
```
Alerts are stored in `nta_alerts.db`; inspect them with:
```powershell
python -c "import sqlite3;[print(r) for r in sqlite3.connect('nta_alerts.db').execute('select iso_time,kind,severity,src,dst,detail from alerts')]"
```

## Testing the detectors live
Use a lab network/VM you own. With Nmap: `nmap -sS -p 1-200 <target-ip>` (vertical scan), `nmap -sS -p 445 192.168.1.0/24` (horizontal).
With the bundled Scapy tool (Administrator):
```powershell
python tools/attack_sim.py syn  --target <ip> --port 80 --count 300
python tools/attack_sim.py scan --target <ip> --ports 1-100
python tools/attack_sim.py arp  --ip <unused-ip-on-your-lan>   # conflicting bindings for an unused IP
```
Automated tests: `pip install -r requirements-dev.txt` then `python -m pytest -q`.

## Default detection thresholds
| Detector | Rule |
|---|---|
| Vertical scan | >= 15 distinct ports on one host from one source within 10 s |
| Horizontal scan | >= 10 distinct hosts on one port from one source within 10 s |
| SYN flood | >= 100 SYNs to one host:port within 5 s **and** handshake completion < 30 % |
| ARP spoofing | an IP's MAC changes from the first learned binding, or Ethernet source != ARP sender MAC |

## Limitations
- Raw capture needs Administrator rights and Npcap on Windows.
- TLS 1.3/HTTPS payloads are opaque - analysis uses headers and flow metrics only.
- Python's GIL limits throughput on saturated Gigabit links (drops are measured and shown).
- Ultra-slow scans that stay below the sliding-window thresholds can evade detection.
- ARP detection keeps the first-seen binding; legitimate NIC/DHCP changes can raise a false positive.

## References
Stevens et al. (2004) *UNIX Network Programming*; Kurose & Ross (2021) *Computer Networking*; Npcap and Scapy documentation;
Lyon (2009) *Nmap Network Scanning*; RFC 793 (TCP); RFC 826 (ARP).

## License
MIT - see [LICENSE](LICENSE). Use only on networks you own or are authorized to monitor.
