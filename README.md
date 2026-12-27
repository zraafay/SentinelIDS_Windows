# Sentinel: Windows Intrusion Detection System

A network packet analyzer and intrusion detection system for Windows, built in Python with Scapy, Npcap and PyQt5.

## Features

- Live passive packet capture on Windows interfaces (via Npcap)
- Dark-themed PyQt5 dashboard with a live traffic table, packet detail inspector and alerts tab
- Detects Xmas and NULL scans, SYN floods and port scans
- Detects ARP spoofing and blacklisted source IPs
- Flags large DNS payloads (possible tunneling)
- Inspects payloads for FTP/Telnet and HTTP Basic credentials, and basic SQLi/XSS patterns
- Manual filtering (e.g. `protocol==TCP`) and auto-filter for suspicious alerts
- Packet inspection with metadata, threat reasons, hex dump and ASCII payload

An intrusion prevention engine (`core/ips_engine.py`, using WinDivert through `pydivert`) is included but **not yet connected to the dashboard**. The app currently detects and alerts; it does not block traffic.

## Project structure

- `main.py`: PyQt5 interface (requires Administrator privileges)
- `core/analyzer.py`: detection rules
- `core/sniffer.py`: packet capture and PCAP handling
- `core/ips_engine.py`: WinDivert-based blocking engine (not yet connected)
- `config/`: `blacklist.txt` and `whitelist.txt`
- `install_npcap.txt`: Npcap and Administrator setup notes
- `test_backend.py` / `test_gui.py`: environment sanity checks

## Run

1. Install [Npcap](https://npcap.com/#download), checking "Install Npcap in WinPcap API-compatible Mode" (see `install_npcap.txt`).
2. Open an Administrator Command Prompt (or run your IDE as Administrator).
3. Install dependencies and launch from the repository folder so `config/` is found:

```bat
pip install -r requirements.txt
python main.py
```

For the Linux version, see [SentinelIDS_Kali](https://github.com/zraafay/SentinelIDS_Kali).
