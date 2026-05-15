#!/usr/bin/env python3
"""
NetWatch - Real-Time Network Traffic Monitor & Anomaly Detector
Author: Jeffery Ayando
GitHub: github.com/JefferyCyber
"""

import sys
import os
import json
import time
import signal
import argparse
from datetime import datetime
from collections import defaultdict, deque
from threading import Thread, Lock

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR, ARP, Raw
    from scapy.layers.http import HTTPRequest, HTTPResponse
except ImportError:
    print("[-] Scapy not installed. Run: pip install scapy")
    sys.exit(1)

# ── Colours ───────────────────────────────────────────────────────────────────
class C:
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    MAGENTA= "\033[95m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

def banner():
    print(f"""{C.CYAN}{C.BOLD}
 ███╗   ██╗███████╗████████╗██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗
 ████╗  ██║██╔════╝╚══██╔══╝██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║
 ██╔██╗ ██║█████╗     ██║   ██║ █╗ ██║███████║   ██║   ██║     ███████║
 ██║╚██╗██║██╔══╝     ██║   ██║███╗██║██╔══██║   ██║   ██║     ██╔══██║
 ██║ ╚████║███████╗   ██║   ╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║
 ╚═╝  ╚═══╝╚══════╝   ╚═╝    ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝
{C.RESET}
{C.YELLOW}        Real-Time Network Traffic Monitor | By Jeffery Ayando{C.RESET}
{C.DIM}        Detects port scans, SYN floods, DNS tunnelling & more{C.RESET}
    """)

# ── Thresholds for anomaly detection ─────────────────────────────────────────
THRESHOLDS = {
    "port_scan":       15,   # unique ports from one IP in time window
    "syn_flood":       50,   # SYN packets from one IP in time window
    "icmp_flood":      20,   # ICMP packets from one IP in time window
    "dns_flood":       30,   # DNS queries from one IP in time window
    "large_packet":  1400,   # bytes — suspiciously large packet
    "time_window":     10,   # seconds for rate-based detection
}

# ── Known suspicious ports ────────────────────────────────────────────────────
SUSPICIOUS_PORTS = {
    4444:  "Metasploit default listener",
    1337:  "Common backdoor port",
    31337: "Elite/backdoor port",
    6667:  "IRC — potential C2 channel",
    6666:  "IRC — potential C2 channel",
    9001:  "Tor relay port",
    9050:  "Tor SOCKS proxy",
    1080:  "SOCKS proxy",
    8888:  "Common malware port",
}

# ── Global state ──────────────────────────────────────────────────────────────
class Monitor:
    def __init__(self):
        self.lock          = Lock()
        self.start_time    = datetime.now()
        self.packet_count  = 0
        self.alert_count   = 0

        # Traffic stats
        self.protocol_counts = defaultdict(int)
        self.ip_packet_count = defaultdict(int)
        self.ip_byte_count   = defaultdict(int)
        self.port_stats      = defaultdict(int)
        self.dns_queries     = []
        self.http_requests   = []
        self.alerts          = []

        # Anomaly tracking (sliding window)
        self.syn_tracker     = defaultdict(list)   # ip -> [timestamps]
        self.icmp_tracker    = defaultdict(list)
        self.dns_tracker     = defaultdict(list)
        self.port_tracker    = defaultdict(set)    # ip -> {ports seen}
        self.port_time       = defaultdict(float)  # ip -> window start

monitor = Monitor()

# ── Alert system ──────────────────────────────────────────────────────────────
def alert(severity, category, src_ip, message):
    with monitor.lock:
        monitor.alert_count += 1
        timestamp = datetime.now().strftime("%H:%M:%S")

        colour = {
            "CRITICAL": C.RED,
            "HIGH":     C.YELLOW,
            "MEDIUM":   C.MAGENTA,
            "INFO":     C.CYAN
        }.get(severity, C.RESET)

        print(f"\n{colour}{C.BOLD}[{severity}] [{timestamp}] {category}{C.RESET}")
        print(f"  {C.BOLD}Source IP :{C.RESET} {src_ip}")
        print(f"  {C.BOLD}Details   :{C.RESET} {message}")

        monitor.alerts.append({
            "timestamp": datetime.now().isoformat(),
            "severity":  severity,
            "category":  category,
            "src_ip":    src_ip,
            "message":   message
        })

# ── Anomaly detection helpers ─────────────────────────────────────────────────
def prune_window(timestamps):
    """Remove timestamps outside the sliding window."""
    now = time.time()
    return [t for t in timestamps if now - t < THRESHOLDS["time_window"]]

def check_syn_flood(src_ip):
    with monitor.lock:
        monitor.syn_tracker[src_ip].append(time.time())
        monitor.syn_tracker[src_ip] = prune_window(monitor.syn_tracker[src_ip])
        count = len(monitor.syn_tracker[src_ip])
    if count >= THRESHOLDS["syn_flood"]:
        alert("CRITICAL", "SYN FLOOD DETECTED", src_ip,
              f"{count} SYN packets in {THRESHOLDS['time_window']}s — possible DoS attack")

def check_icmp_flood(src_ip):
    with monitor.lock:
        monitor.icmp_tracker[src_ip].append(time.time())
        monitor.icmp_tracker[src_ip] = prune_window(monitor.icmp_tracker[src_ip])
        count = len(monitor.icmp_tracker[src_ip])
    if count >= THRESHOLDS["icmp_flood"]:
        alert("HIGH", "ICMP FLOOD DETECTED", src_ip,
              f"{count} ICMP packets in {THRESHOLDS['time_window']}s — possible ping flood")

def check_port_scan(src_ip, dst_port):
    now = time.time()
    with monitor.lock:
        # Reset window if expired
        if now - monitor.port_time.get(src_ip, 0) > THRESHOLDS["time_window"]:
            monitor.port_tracker[src_ip] = set()
            monitor.port_time[src_ip] = now
        monitor.port_tracker[src_ip].add(dst_port)
        count = len(monitor.port_tracker[src_ip])
    if count >= THRESHOLDS["port_scan"]:
        alert("HIGH", "PORT SCAN DETECTED", src_ip,
              f"Probed {count} unique ports in {THRESHOLDS['time_window']}s")

def check_dns_flood(src_ip):
    with monitor.lock:
        monitor.dns_tracker[src_ip].append(time.time())
        monitor.dns_tracker[src_ip] = prune_window(monitor.dns_tracker[src_ip])
        count = len(monitor.dns_tracker[src_ip])
    if count >= THRESHOLDS["dns_flood"]:
        alert("MEDIUM", "DNS FLOOD / TUNNELLING", src_ip,
              f"{count} DNS queries in {THRESHOLDS['time_window']}s — possible DNS tunnelling")

# ── Packet processor ──────────────────────────────────────────────────────────
def process_packet(pkt):
    with monitor.lock:
        monitor.packet_count += 1

    if not pkt.haslayer(IP):
        # ARP
        if pkt.haslayer(ARP):
            with monitor.lock:
                monitor.protocol_counts["ARP"] += 1
        return

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    pkt_len = len(pkt)

    with monitor.lock:
        monitor.ip_packet_count[src_ip] += 1
        monitor.ip_byte_count[src_ip]   += pkt_len

    # ── TCP ──
    if pkt.haslayer(TCP):
        with monitor.lock:
            monitor.protocol_counts["TCP"] += 1
        flags    = pkt[TCP].flags
        dst_port = pkt[TCP].dport
        src_port = pkt[TCP].sport

        with monitor.lock:
            monitor.port_stats[dst_port] += 1

        # SYN flood detection
        if flags == 0x02:  # SYN only
            check_syn_flood(src_ip)

        # Port scan detection
        check_port_scan(src_ip, dst_port)

        # Suspicious port alert
        if dst_port in SUSPICIOUS_PORTS:
            alert("HIGH", "SUSPICIOUS PORT TRAFFIC", src_ip,
                  f"Traffic to port {dst_port} — {SUSPICIOUS_PORTS[dst_port]}")

        # Large packet
        if pkt_len > THRESHOLDS["large_packet"]:
            with monitor.lock:
                monitor.protocol_counts["LARGE_PKT"] += 1

        # HTTP request detection
        if pkt.haslayer(HTTPRequest):
            try:
                method = pkt[HTTPRequest].Method.decode()
                host   = pkt[HTTPRequest].Host.decode()
                path   = pkt[HTTPRequest].Path.decode()
                with monitor.lock:
                    monitor.protocol_counts["HTTP"] += 1
                    monitor.http_requests.append({
                        "time": datetime.now().isoformat(),
                        "src":  src_ip, "dst": dst_ip,
                        "method": method, "host": host, "path": path
                    })
                print(f"{C.DIM}[HTTP] {src_ip} → {host}{path} [{method}]{C.RESET}")
            except:
                pass

    # ── UDP ──
    elif pkt.haslayer(UDP):
        with monitor.lock:
            monitor.protocol_counts["UDP"] += 1

        # DNS
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            try:
                query = pkt[DNSQR].qname.decode().rstrip(".")
                with monitor.lock:
                    monitor.protocol_counts["DNS"] += 1
                    monitor.dns_queries.append({
                        "time": datetime.now().isoformat(),
                        "src": src_ip, "query": query
                    })
                print(f"{C.DIM}[DNS]  {src_ip} → {query}{C.RESET}")
                check_dns_flood(src_ip)

                # Long DNS name — possible tunnelling
                if len(query) > 50:
                    alert("MEDIUM", "SUSPICIOUS DNS QUERY", src_ip,
                          f"Unusually long DNS name: {query[:60]}... (possible tunnelling)")
            except:
                pass

    # ── ICMP ──
    elif pkt.haslayer(ICMP):
        with monitor.lock:
            monitor.protocol_counts["ICMP"] += 1
        check_icmp_flood(src_ip)

# ── Live stats display (runs in background thread) ────────────────────────────
def display_stats():
    while True:
        time.sleep(15)
        with monitor.lock:
            elapsed = (datetime.now() - monitor.start_time).seconds or 1
            pps     = monitor.packet_count / elapsed
            protos  = dict(monitor.protocol_counts)
            alerts  = monitor.alert_count
            total   = monitor.packet_count
            top_ips = sorted(monitor.ip_packet_count.items(),
                             key=lambda x: x[1], reverse=True)[:5]

        print(f"\n{C.BLUE}{C.BOLD}{'─'*55}")
        print(f"  LIVE STATS  |  {datetime.now().strftime('%H:%M:%S')}")
        print(f"{'─'*55}{C.RESET}")
        print(f"  Packets captured : {C.GREEN}{total}{C.RESET}  ({pps:.1f}/s)")
        print(f"  Alerts raised    : {C.RED}{alerts}{C.RESET}")
        print(f"  Protocols        : {protos}")
        if top_ips:
            print(f"  Top talkers:")
            for ip, count in top_ips:
                print(f"    {ip:20s}  {count} packets")
        print(f"{C.BLUE}{'─'*55}{C.RESET}\n")

# ── Report generation ─────────────────────────────────────────────────────────
def save_report():
    os.makedirs("reports", exist_ok=True)
    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = f"reports/netwatch_{ts}"

    with monitor.lock:
        data = {
            "session": {
                "start":         monitor.start_time.isoformat(),
                "end":           datetime.now().isoformat(),
                "total_packets": monitor.packet_count,
                "total_alerts":  monitor.alert_count,
            },
            "protocol_breakdown": dict(monitor.protocol_counts),
            "top_talkers": sorted(
                [{"ip": k, "packets": v, "bytes": monitor.ip_byte_count[k]}
                 for k, v in monitor.ip_packet_count.items()],
                key=lambda x: x["packets"], reverse=True
            )[:20],
            "alerts":       monitor.alerts,
            "dns_queries":  monitor.dns_queries[-100:],
            "http_requests":monitor.http_requests[-100:],
        }

    # JSON
    with open(path + ".json", "w") as f:
        json.dump(data, f, indent=2)

    # Text summary
    lines = [
        "=" * 55,
        "         NETWATCH REPORT",
        "=" * 55,
        f"Session Start  : {data['session']['start']}",
        f"Session End    : {data['session']['end']}",
        f"Total Packets  : {data['session']['total_packets']}",
        f"Total Alerts   : {data['session']['total_alerts']}",
        "",
        "PROTOCOL BREAKDOWN",
        "-" * 40,
    ]
    for proto, count in data["protocol_breakdown"].items():
        lines.append(f"  {proto:12s}: {count}")

    if data["alerts"]:
        lines += ["", "ALERTS", "-" * 40]
        for a in data["alerts"]:
            lines.append(f"  [{a['severity']}] {a['category']} — {a['src_ip']}")
            lines.append(f"  {a['message']}")
            lines.append("")

    lines += ["=" * 55, "End of report"]

    with open(path + ".txt", "w") as f:
        f.write("\n".join(lines))

    print(f"\n{C.GREEN}[+] JSON report : {path}.json{C.RESET}")
    print(f"{C.GREEN}[+] Text report : {path}.txt{C.RESET}")

# ── Signal handler (Ctrl+C) ───────────────────────────────────────────────────
def handle_exit(sig, frame):
    print(f"\n\n{C.YELLOW}[*] Stopping capture...{C.RESET}")
    save_report()
    print(f"{C.GREEN}[+] Done. Goodbye.{C.RESET}")
    sys.exit(0)

# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    banner()

    parser = argparse.ArgumentParser(description="NetWatch — Network Traffic Monitor")
    parser.add_argument("-i", "--interface", default=None,
                        help="Network interface (e.g. eth0, Wi-Fi)")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="Packet count limit (0 = unlimited)")
    parser.add_argument("-f", "--filter", default=None,
                        help="BPF filter (e.g. 'tcp port 80')")
    parser.add_argument("--no-stats", action="store_true",
                        help="Disable periodic stats display")
    args = parser.parse_args()

    signal.signal(signal.SIGINT, handle_exit)

    print(f"{C.BOLD}[*] Interface : {args.interface or 'auto-detect'}{C.RESET}")
    print(f"{C.BOLD}[*] Filter    : {args.filter or 'all traffic'}{C.RESET}")
    print(f"{C.BOLD}[*] Count     : {args.count or 'unlimited'}{C.RESET}")
    print(f"{C.RED}[*] Press Ctrl+C to stop and save report{C.RESET}\n")

    # Start background stats thread
    if not args.no_stats:
        stats_thread = Thread(target=display_stats, daemon=True)
        stats_thread.start()

    print(f"{C.GREEN}[+] Capture started...{C.RESET}\n")

    try:
        sniff(
            iface=args.interface,
            filter=args.filter,
            prn=process_packet,
            count=args.count,
            store=False
        )
    except PermissionError:
        print(f"{C.RED}[-] Permission denied — run as administrator/root{C.RESET}")
        print(f"    Windows : Run Git Bash as Administrator")
        print(f"    Linux   : sudo python3 src/monitor.py")
        sys.exit(1)
    except Exception as e:
        print(f"{C.RED}[-] Error: {e}{C.RESET}")
        sys.exit(1)

    save_report()

if __name__ == "__main__":
    main()
