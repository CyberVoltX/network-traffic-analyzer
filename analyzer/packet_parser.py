from collections import Counter
from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, Raw

def summarize_packets(packets) -> dict:
    protocols = Counter()
    src_ips = Counter()
    dst_ports = Counter()
    dns_queries = []
    http_payloads = []

    for pkt in packets:
        if IP not in pkt:
            continue
        src_ips[pkt[IP].src] += 1
        if TCP in pkt:
            protocols["TCP"] += 1
            dst_ports[pkt[TCP].dport] += 1
            if Raw in pkt:
                payload = pkt[Raw].load.decode("utf-8", errors="ignore")
                if any(m in payload for m in ("GET ", "POST ", "HTTP/1.", "Authorization:")):
                    http_payloads.append({
                        "src": pkt[IP].src,
                        "dst": pkt[IP].dst,
                        "dport": pkt[TCP].dport,
                        "snippet": payload.splitlines()[0][:100],
                        "raw": payload
                    })
        elif UDP in pkt:
            protocols["UDP"] += 1
            dst_ports[pkt[UDP].dport] += 1
            if DNS in pkt and pkt.haslayer(DNSQR):
                qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                dns_queries.append({"src": pkt[IP].src, "query": qname})
        elif ICMP in pkt:
            protocols["ICMP"] += 1
        else:
            protocols["OTHER"] += 1

    return {
        "total_ip_packets": sum(protocols.values()),
        "protocols": dict(protocols),
        "top_talkers": src_ips.most_common(5),
        "top_ports": dst_ports.most_common(5),
        "dns_queries": dns_queries,
        "http_payloads": http_payloads
    }
