from collections import defaultdict
from scapy.all import IP, TCP

def detect_anomalies(packets, summary: dict) -> list[dict]:
    alerts = []
    ports_by_src = defaultdict(set)
    syn_count = defaultdict(int)
    syn_ack_count = defaultdict(int)

    for pkt in packets:
        if IP in pkt and TCP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst
            flags = pkt[TCP].flags
            ports_by_src[src].add(pkt[TCP].dport)
            if flags == "S":
                syn_count[src] += 1
            elif flags == "SA":
                syn_ack_count[dst] += 1

    for src, ports in ports_by_src.items():
        if len(ports) >= 10:
            alerts.append({
                "severity": "HIGH",
                "type": "Port Scan Detected",
                "source": src,
                "detail": f"Probed {len(ports)} distinct destination ports (sample: {sorted(list(ports))[:5]})."
            })

    for src, syns in syn_count.items():
        if syns >= 25 and syn_ack_count[src] < (syns * 0.2):
            alerts.append({
                "severity": "CRITICAL",
                "type": "Potential SYN Flood",
                "source": src,
                "detail": f"Sent {syns} SYN packets with only {syn_ack_count[src]} SYN-ACK responses."
            })

    for item in summary.get("http_payloads", []):
        raw_lower = item["raw"].lower()
        if any(k in raw_lower for k in ("password=", "passwd=", "authorization: basic", "token=", "api_key=")):
            alerts.append({
                "severity": "CRITICAL",
                "type": "Cleartext Credentials Exposed",
                "source": item["src"],
                "detail": f"Sensitive credential sent unencrypted to {item['dst']}:{item['dport']} ({item['snippet']})."
            })
        else:
            alerts.append({
                "severity": "MEDIUM",
                "type": "Unencrypted HTTP Traffic",
                "source": item["src"],
                "detail": f"Cleartext HTTP request to {item['dst']}:{item['dport']} ({item['snippet']})."
            })

    seen_domains = set()
    for dns in summary.get("dns_queries", []):
        domain = dns["query"]
        if len(domain) > 45 and domain not in seen_domains:
            seen_domains.add(domain)
            alerts.append({
                "severity": "HIGH",
                "type": "Suspicious DNS Query (Tunneling Risk)",
                "source": dns["src"],
                "detail": f"Unusually long DNS lookup ({len(domain)} chars): {domain[:60]}..."
            })

    return alerts
