import argparse
import json
from rich.console import Console
from rich.table import Table
from scapy.all import rdpcap, sniff
from analyzer.packet_parser import summarize_packets
from analyzer.anomaly_detector import detect_anomalies

console = Console()

def display_summary(summary: dict):
    table = Table(title="Traffic Summary & Top Talkers", show_lines=True)
    table.add_column("Metric", style="bold cyan")
    table.add_column("Breakdown")
    proto_str = ", ".join(f"{k}: {v}" for k, v in summary["protocols"].items()) or "None"
    talkers_str = ", ".join(f"{ip} ({cnt} pkts)" for ip, cnt in summary["top_talkers"]) or "None"
    ports_str = ", ".join(f"Port {p} ({cnt})" for p, cnt in summary["top_ports"]) or "None"
    table.add_row("Total IP Packets", str(summary["total_ip_packets"]))
    table.add_row("Protocols", proto_str)
    table.add_row("Top Source IPs", talkers_str)
    table.add_row("Top Destination Ports", ports_str)
    console.print(table)

def display_alerts(alerts: list[dict]):
    if not alerts:
        console.print("[bold green]No suspicious network anomalies detected.[/bold green]\n")
        return
    table = Table(title="Security Alerts & Anomaly Detection", show_lines=True)
    table.add_column("Severity", style="bold")
    table.add_column("Alert Type")
    table.add_column("Source IP")
    table.add_column("Details")
    colors = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "blue"}
    for alert in alerts:
        sev = alert["severity"]
        table.add_row(f"[{colors.get(sev, 'white')}]{sev}[/]", alert["type"], alert["source"], alert["detail"])
    console.print(table)

def main():
    parser = argparse.ArgumentParser(description="Python Network Traffic Analyzer & Anomaly Detector")
    parser.add_argument("-p", "--pcap", help="Path to a .pcap file to analyze")
    parser.add_argument("-l", "--live", action="store_true", help="Capture live packets from default network interface")
    parser.add_argument("-c", "--count", type=int, default=50, help="Number of packets to capture in live mode")
    parser.add_argument("--json", help="Export full analysis report to a JSON file")
    args = parser.parse_args()

    if not args.pcap and not args.live:
        parser.error("Specify either --pcap <file.pcap> or --live to capture traffic.")

    if args.pcap:
        console.print(f"[cyan]Reading packets from {args.pcap}...[/cyan]")
        packets = rdpcap(args.pcap)
    else:
        console.print(f"[cyan]Sniffing {args.count} live packets...[/cyan]")
        packets = sniff(count=args.count)

    summary = summarize_packets(packets)
    alerts = detect_anomalies(packets, summary)
    display_summary(summary)
    display_alerts(alerts)

    if args.json:
        report = {"summary": {k: v for k, v in summary.items() if k != "http_payloads"}, "alerts": alerts}
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        console.print(f"[bold green]Report saved to {args.json}[/bold green]")

if __name__ == "__main__":
    main()
