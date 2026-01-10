import argparse
from rich.console import Console
from rich.table import Table

from apcs.scanning.nmap_scan import NmapScanner


def main() -> int:
    p = argparse.ArgumentParser(description="Lab 02 - Active scanning with Nmap")
    p.add_argument("--ip", required=True, help="Target IP address")
    p.add_argument(
        "-p",
        "--ports",
        required=True,
        help="Comma-separated ports (e.g. 80,443,8080)",
    )
    args = p.parse_args()

    ports = [int(p) for p in args.ports.split(",")]

    scanner = NmapScanner()
    results = scanner.scan(args.ip, ports)

    console = Console()
    table = Table(title=f"Nmap Results for {args.ip}")
    table.add_column("Port")
    table.add_column("Proto")
    table.add_column("Service")
    table.add_column("Product")
    table.add_column("Version")

    for r in results:
        table.add_row(
            str(r.port),
            r.protocol,
            r.service or "-",
            r.product or "-",
            r.version or "-",
        )

    console.print(table)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
