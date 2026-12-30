from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap

def create_sample_pcap(output_path: str = "samples/sample_traffic.pcap"):
    packets = []
    for port in (443, 443, 53):
        packets.append(Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / TCP(sport=51200, dport=port, flags="PA"))
    for dport in range(20, 36):
        packets.append(Ether() / IP(src="10.0.0.55", dst="192.168.1.20") / TCP(sport=44444, dport=dport, flags="S"))
    http_payload = (
        "POST /login HTTP/1.1\r\n"
        "Host: intranet.local\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
        "username=admin&password=SuperSecretPassword123"
    )
    packets.append(
        Ether() / IP(src="192.168.1.15", dst="192.168.1.50") / TCP(sport=52311, dport=80, flags="PA") / Raw(load=http_payload)
    )
    tunnel_domain = "4d5a90000300000004000000ffff0000b8000000.exfil.attacker-domain.example"
    packets.append(
        Ether() / IP(src="192.168.1.18", dst="8.8.8.8") / UDP(sport=55123, dport=53) / DNS(rd=1, qd=DNSQR(qname=tunnel_domain))
    )
    wrpcap(output_path, packets)
    print(f"Generated sample capture at {output_path} ({len(packets)} packets)")

if __name__ == "__main__":
    create_sample_pcap()
