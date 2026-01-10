import argparse
from rich.console import Console
from rich.table import Table
from apcs.recon.shodan_recon import ShodanRecon

def main() -> int:
    p = argparse.ArgumentParser(description="Lab 01 - Passive recon using Shodan")
    p.add_argument("-q", "--query", required=True, help='Shodan query (e.g. org:"Acme")')
    p.add_argument("-l", "--limit", type=int, default=25)
    args = p.parse_args()

    console = Console()
    records = ShodanRecon().search(args.query, limit=args.limit)

    table = Table(title=f"Shodan Results - {len(records)} services")
    table.add_column("IP", style="bold")
    table.add_column("Port")
    table.add_column("Product")
    table.add_column("Version")

    for r in records:
        table.add_row(r.ip, str(r.port), r.product or "-", r.version or "-")

    console.print(table)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
