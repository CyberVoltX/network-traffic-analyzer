# Python Network Traffic Analyzer

A Python CLI packet inspection and anomaly detection tool powered by **Scapy** and **Rich**. Supports both offline `.pcap` analysis and live interface sniffing to identify port scans, SYN floods, cleartext HTTP credential leaks, and suspicious DNS tunneling queries.

## Features
- **Offline `.pcap` & Live Capture (`-p` / `-l`):** Inspect Wireshark `.pcap` files or capture live network traffic directly from your interface.
- **Traffic & Protocol Summary:** Breaks down TCP/UDP/ICMP counts, top talker source IPs, and top targeted destination ports.
- **Automated Anomaly Detection:**
  - **Port Scan Detection:** Flags source IPs probing high numbers of distinct destination ports.
  - **SYN Flood Detection:** Identifies abnormal spikes in half-open TCP `SYN` packets.
  - **Cleartext Credential Alerts:** Scans unencrypted HTTP payloads for exposed passwords, tokens, and Basic Auth headers.
  - **DNS Tunneling Risk:** Flags abnormally long DNS queries indicative of data exfiltration.
- **JSON Report Export (`--json`):** Exports structured summaries and security alerts for SIEM or pipeline ingestion.

## Installation
    git clone https://github.com/CyberVoltX/network-traffic-analyzer.git
    cd network-traffic-analyzer
    python -m venv .venv
    # Windows: .venv\Scripts\activate | Linux/Mac: source .venv/bin/activate
    pip install -r requirements.txt

## Quick Start & Demo
Generate a synthetic `.pcap` file containing normal traffic plus a simulated port scan, HTTP password leak, and DNS tunnel query, then analyze it:
    python samples/generate_sample.py
    python traffic_analyzer.py -p samples/sample_traffic.pcap --json report.json
