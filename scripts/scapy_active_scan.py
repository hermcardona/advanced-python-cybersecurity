import argparse
from rich.console import Console
from rich.table import Table
from scapy.all import IP, TCP, sr1


def scan_port(ip: str, port: int) -> str:
    packet = IP(dst=ip) / TCP(dport=port, flags="S")
    response = sr1(packet, timeout=1, verbose=False)
    if response is None:
        return "Closed"
    elif response.haslayer(TCP) and response.getlayer(TCP).flags == 0x12:
        return "Open"
    return "Closed"


def main() -> int:
    p = argparse.ArgumentParser(description="Lab 02 - Active scanning with Scapy")
    p.add_argument("--ip", required=True, help="Target IP address")
    p.add_argument("-p", "--ports", required=True, help="Comma-separated ports (e.g. 80,443,8080)")
    args = p.parse_args()

    ports = [int(p) for p in args.ports.split(",")]

    console = Console()
    table = Table(title=f"Scapy Active Scan Results for {args.ip}")
    table.add_column("Port", style="bold")
    table.add_column("Status")

    for port in ports:
        status = scan_port(args.ip, port)
        table.add_row(str(port), status)

    console.print(table)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
