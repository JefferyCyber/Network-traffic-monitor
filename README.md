# 🛡️ NetWatch — Real-Time Network Traffic Monitor

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)

A real-time network traffic monitor and anomaly detector built with Python and Scapy. Captures live packets, analyses protocols, and automatically raises alerts for suspicious activity including port scans, SYN floods, DNS tunnelling, and connections to known malicious ports.

> ⚠️ **For use on networks you own or have explicit permission to monitor.**

---

## 🚀 Features

- **Live Packet Capture** — sniffs all traffic on a chosen interface using Scapy
- **Protocol Analysis** — breaks down TCP, UDP, ICMP, DNS, HTTP, ARP traffic
- **Anomaly Detection** — sliding-window detection for:
  - Port scans (15+ unique ports in 10s)
  - SYN flood attacks (50+ SYN packets in 10s)
  - ICMP ping floods (20+ packets in 10s)
  - DNS tunnelling (long queries + high query rate)
  - Suspicious port traffic (Metasploit, Tor, C2 ports)
- **HTTP Inspection** — logs HTTP methods, hosts, and paths
- **DNS Logging** — captures all DNS queries in session
- **Live Stats Dashboard** — prints top talkers and protocol breakdown every 15s
- **Dual Report Output** — saves `.txt` summary and `.json` report on exit

---

## 📋 Requirements

- Python 3.8+
- Scapy
- **Windows:** [Npcap](https://npcap.com/#download) must be installed for packet capture
- **Linux/macOS:** run with `sudo`

---

## ⚙️ Installation

```bash
# Clone the repository
git clone https://github.com/JefferyCyber/network-traffic-monitor.git
cd network-traffic-monitor

# Install dependencies
pip install -r requirements.txt

# Windows — also install Npcap
# https://npcap.com/#download
```

---

## 🖥️ Usage

```bash
# Linux/macOS — requires root
sudo python3 src/monitor.py

# Windows — run terminal as Administrator
python src/monitor.py

# Specify a network interface
python src/monitor.py -i eth0
python src/monitor.py -i "Wi-Fi"

# Apply a BPF filter (only capture TCP port 80)
python src/monitor.py -f "tcp port 80"

# Capture exactly 500 packets then stop
python src/monitor.py -c 500

# Disable periodic stats
python src/monitor.py --no-stats
```

Press **Ctrl+C** at any time to stop the capture and save the report.

---

## 📊 Example Output

```
[+] Capture started...

[DNS]  192.168.1.5 → google.com
[DNS]  192.168.1.5 → api.github.com
[HTTP] 192.168.1.10 → example.com/index.html [GET]

───────────────────────────────────────────────────
  LIVE STATS  |  14:32:10
───────────────────────────────────────────────────
  Packets captured : 1,204  (80.3/s)
  Alerts raised    : 2
  Protocols        : {'TCP': 890, 'UDP': 210, 'DNS': 85, 'ICMP': 19}
  Top talkers:
    192.168.1.5          432 packets
    192.168.1.10         198 packets

[HIGH] [14:32:18] PORT SCAN DETECTED
  Source IP : 192.168.56.101
  Details   : Probed 17 unique ports in 10s

[+] JSON report : reports/netwatch_20260514_143210.json
[+] Text report : reports/netwatch_20260514_143210.txt
```

---

## 📁 Project Structure

```
network-traffic-monitor/
├── src/
│   └── monitor.py          # Main monitor
├── reports/                # Auto-generated session reports
├── screenshots/            # Demo screenshots
├── requirements.txt
├── LICENSE
└── README.md
```

---

## 🔍 Anomaly Detection Rules

| Threat | Trigger | Severity |
|---|---|---|
| Port Scan | 15+ unique ports from one IP in 10s | HIGH |
| SYN Flood | 50+ SYN packets from one IP in 10s | CRITICAL |
| ICMP Flood | 20+ ICMP packets from one IP in 10s | HIGH |
| DNS Tunnelling | 30+ DNS queries in 10s or query >50 chars | MEDIUM |
| Suspicious Port | Traffic to ports 4444, 1337, 6667, 9050 etc | HIGH |

---

## 🗺️ Roadmap

- [ ] GUI dashboard (Tkinter or web-based)
- [ ] GeoIP lookup for source IPs
- [ ] Email/Slack alerting integration
- [ ] PCAP file analysis mode
- [ ] Whitelist/blacklist IP management
- [ ] Integration with threat intelligence feeds

---

## 👤 Author

**Jeffery Ayando**
- GitHub: [@JefferyCyber](https://github.com/JefferyCyber)
- LinkedIn: [jeffery-ayando](https://linkedin.com/in/jeffery-ayando-00a662265)

---

## ⚖️ Legal Disclaimer

This tool is intended for **authorised network monitoring and educational purposes only**.
Monitoring networks without permission is illegal.
The author accepts no liability for misuse.

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
