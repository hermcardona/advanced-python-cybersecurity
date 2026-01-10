import argparse
from rich.console import Console
from rich.table import Table

from apcs.vuln.cve_lookup import NvdCveLookup


def main() -> int:
    p = argparse.ArgumentParser(description="Lab 03 - CVE lookup from product/version")
    p.add_argument("--product", required=True, help='Product name (e.g. "Apache httpd")')
    p.add_argument("--version", required=True, help='Version string (e.g. "2.4.48")')
    p.add_argument("-l", "--limit", type=int, default=10, help="Max CVEs to display")
    args = p.parse_args()

    keyword = f"{args.product} {args.version.split('.')[0]}.x"
    lookup = NvdCveLookup()

    console = Console()
    console.print(f"[bold cyan]NVD keyword search:[/] {keyword}")

    items = lookup.search(keyword, limit=args.limit)

    table = Table(title=f"CVE Results - {args.product} {args.version}")
    table.add_column("CVE", style="bold")
    table.add_column("CVSS")
    table.add_column("Severity")
    table.add_column("Published")
    table.add_column("Description")

    for c in items:
        table.add_row(
            c.cve_id,
            f"{c.cvss:.1f}" if c.cvss is not None else "-",
            c.severity or "-",
            (c.published or "-")[:10],
            (c.description or "-")[:90] + ("…" if c.description and len(c.description) > 90 else ""),
        )

    console.print(table)

    # Simple "attack vector" framing
    console.print("\n[bold]Attack-vector framing[/bold]")
    console.print(
        f"- Confirmed service: {args.product} {args.version}\n"
        f"- Next: pick top CVEs by CVSS, verify applicability (module/version/build flags),\n"
        f"  then validate exposure (auth required? config dependent? remote?) before any PoC."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
