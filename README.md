# Sentinel - Windows Intrusion Detection System

Sentinel is a localized Network Packet Analyzer and Intrusion Detection System (IDS) built in Python, specifically designed for Windows environments. It provides real-time traffic monitoring, deep packet inspection, and active threat alerting to secure your local network interfaces.

## Features

* **Live Packet Sniffing:** Captures network traffic in real-time on Windows interfaces using Scapy and Npcap.
* **Threat Detection:** Analyzes incoming and outgoing packets for suspicious patterns and potential network intrusions.
* **IP Filtering:** Compares network traffic against customizable blacklist and whitelist configurations to flag malicious sources.
* **Testing Suite:** Includes built-in scripts to verify backend analysis and graphical interface functionality before full deployment.

## Project Structure

The repository contains the following architecture:

* `main.py`: The central entry point for launching the Windows IDS application.
* `core/`: Contains the primary detection engine and network modules.
  * `analyzer.py`: Handles deep packet inspection and threat analysis logic[cite: 2].
  * `ips_engine.py`: Manages the alerting and threat logging mechanics[cite: 2].
  * `sniffer.py`: Handles live network packet capturing via Npcap[cite: 2].
* `config/`: Stores rule-based configuration text files[cite: 2].
  * `blacklist.txt`: A list of malicious or suspicious IP addresses[cite: 2].
  * `whitelist.txt`: A list of trusted or explicitly allowed IP addresses[cite: 2].
* `install_npcap.txt`: Documentation and instructions for installing the required Windows packet capture driver[cite: 2].
* `test_backend.py`: A utility script for testing the backend analysis and sniffing modules[cite: 2].
* `test_gui.py`: A utility script for testing the graphical user interface components[cite: 2].
* `requirements.txt`: Lists all external Python dependencies required to run the application[cite: 2].

## Prerequisites

* **Operating System:** Windows 10/11
* **Packet Capture Driver:** Windows requires a dedicated driver for raw packet capture. You must install **Npcap** to allow Python to monitor network interfaces. Refer to the `install_npcap.txt` file for detailed instructions[cite: 2]. Ensure you install it with "WinPcap API-compatible mode" enabled.

## Installation

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/yourusername/Sentinel-Windows.git](https://github.com/yourusername/Sentinel-Windows.git)
   cd Sentinel-Windows
