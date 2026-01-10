#!/usr/bin/env python3
"""herm-auto-recon.py

Combine passive recon (Shodan), DNS recon, active port scanning (Scapy SYN), and
vulnerability intel (NVD CVE lookup + Exploit-DB/searchsploit) into a single
workflow that produces an attack-surface + candidate attack-vectors report.

Ethical use only: run this only on targets you own or explicitly have
permission to assess.

Notes
- Scapy SYN scan requires root/cap_net_raw.
- Exploit-DB lookup uses `searchsploit` (preferred on Kali). If not found, the
  script will skip exploit lookup gracefully.
- Shodan requires SHODAN_API_KEY env var or whatever your ShodanRecon wrapper
  expects.

Examples
  # 1) Passive-first: find services for an org, then scan a selected IP
  python3 herm-auto-recon.py shodan --query 'org:"Acme"' --limit 50 --out out

  # 2) Target recon: DNS + SYN scan + CVE + ExploitDB
  sudo python3 herm-auto-recon.py target --target example.com --ports top100 \
      --cve-limit 8 --out out

  # 3) Target recon with Nmap enrichment (if apcs.scanning.nmap_scan is present)
  sudo python3 herm-auto-recon.py target --target 203.0.113.10 --ports 22,80,443 \
      --use-nmap --out out

Output
- <out>/<slug>_summary.json
- <out>/<slug>_report.md
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

# Optional imports from your course repo (graceful fallback)
try:
    from apcs.recon.shodan_recon import ShodanRecon  # type: ignore
except Exception:
    ShodanRecon = None  # type: ignore

try:
    from apcs.vuln.cve_lookup import NvdCveLookup  # type: ignore
except Exception:
    NvdCveLookup = None  # type: ignore

try:
    from apcs.scanning.nmap_scan import NmapScanner  # type: ignore
except Exception:
    NmapScanner = None  # type: ignore

# Scapy is required for active scan; imported lazily because it’s heavy.


# --------------------------- data models ---------------------------

@dataclasses.dataclass
class ServiceRecord:
    ip: str
    port: int
    proto: str = "tcp"
    status: str = "unknown"  # open/closed/filtered/unknown
    service: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    source: str = "scapy"  # scapy/nmap/shodan


@dataclasses.dataclass
class CveItem:
    cve_id: str
    cvss: Optional[float] = None
    severity: Optional[str] = None
    published: Optional[str] = None
    description: Optional[str] = None


@dataclasses.dataclass
class ExploitItem:
    title: str
    edb_id: Optional[str] = None
    path: Optional[str] = None
    type: Optional[str] = None
    platform: Optional[str] = None


# --------------------------- helpers ---------------------------

COMMON_PORT_HINTS: Dict[int, List[str]] = {
    21: ["FTP: anonymous login, weak creds, bounce", "Check for FTP banner + known vulns"],
    22: ["SSH: password spray, weak keys, old OpenSSH CVEs", "Brute-force should be controlled"],
    23: ["Telnet: cleartext auth; default creds"],
    25: ["SMTP: open relay, user enum (VRFY/EXPN), STARTTLS misconfig"],
    53: ["DNS: zone transfer (AXFR), recursion, cache poisoning surface"],
    80: ["HTTP: directories, auth, injection, SSRF, deserialization"],
    110: ["POP3: weak creds; STARTTLS"],
    111: ["rpcbind: NFS/RPC enum; known exposures"],
    135: ["MS RPC: DCOM/NTLM relays, lateral movement pivot"],
    139: ["SMB (NetBIOS): null sessions, share enum"],
    143: ["IMAP: weak creds; STARTTLS"],
    389: ["LDAP: anonymous bind, LDAP signing, AD info leak"],
    443: ["HTTPS: TLS config, web vulns, auth/session issues"],
    445: ["SMB: signing, share enum, relay, RCE (MS17-010 etc)"],
    3389: ["RDP: NLA, cred hygiene, BlueKeep-era exposures"],
    5985: ["WinRM: auth; lateral movement"],
    5986: ["WinRM over TLS: cert issues; auth"],
    8080: ["Alt HTTP: admin consoles; default creds"],
    8443: ["Alt HTTPS: admin consoles"],
}

TOP100_TCP_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465,
    587, 593, 636, 993, 995, 1025, 1433, 1521, 1723, 2049, 2375, 3306, 3389,
    3690, 4000, 4369, 5000, 5060, 5432, 5672, 5900, 5985, 5986, 6379, 6667,
    7001, 7070, 8000, 8008, 8080, 8081, 8088, 8090, 8181, 8443, 8888, 9200,
    9300, 11211, 15672, 27017,
]


def slugify(s: str) -> str:
    s = s.strip().lower()
    s = re.sub(r"[^a-z0-9._-]+", "-", s)
    s = re.sub(r"-+", "-", s).strip("-")
    return s or "target"


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ensure_outdir(path: str) -> str:
    os.makedirs(path, exist_ok=True)
    return path


def parse_ports(spec: str) -> List[int]:
    spec = spec.strip().lower()
    if spec in {"top100", "top", "common"}:
        return TOP100_TCP_PORTS
    # comma list or ranges like 80,443,8000-8100
    ports: List[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.extend(list(range(int(a), int(b) + 1)))
        else:
            ports.append(int(part))
    # de-dup, keep stable order
    seen = set()
    out = []
    for p in ports:
        if p not in seen:
            out.append(p)
            seen.add(p)
    return out


def resolve_target(target: str) -> Tuple[str, List[str]]:
    """Return (primary_ip, all_ips)."""
    # if target already IP
    try:
        socket.inet_aton(target)
        return target, [target]
    except OSError:
        pass

    infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise RuntimeError(f"Could not resolve target: {target}")
    return ips[0], ips


def reverse_dns(ip: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def dns_basic(target: str) -> Dict[str, Any]:
    """DNS recon via dnspython if present; else minimal socket-based."""
    out: Dict[str, Any] = {
        "target": target,
        "a": [],
        "aaaa": [],
        "cname": [],
        "mx": [],
        "ns": [],
        "txt": [],
    }

    # If it's an IP, just do PTR
    try:
        socket.inet_aton(target)
        out["ptr"] = reverse_dns(target)
        return out
    except OSError:
        pass

    try:
        import dns.resolver  # type: ignore

        r = dns.resolver.Resolver()
        for rr, key in [("A", "a"), ("AAAA", "aaaa"), ("CNAME", "cname"), ("MX", "mx"), ("NS", "ns"), ("TXT", "txt")]:
            try:
                ans = r.resolve(target, rr)
                out[key] = [str(x).strip('"') for x in ans]
            except Exception:
                out[key] = []
    except Exception:
        # fallback
        try:
            _, ips = resolve_target(target)
            out["a"] = ips
        except Exception:
            pass

    return out


# --------------------------- Shodan ---------------------------

def shodan_search(query: str, limit: int = 50):
    import os
    import shodan

    api_key = os.getenv("SHODAN_API_KEY")
    if not api_key:
        raise RuntimeError("SHODAN_API_KEY is not set (export it before running).")

    api = shodan.Shodan(api_key)

    results = []
    page = 1
    while len(results) < limit:
        resp = api.search(query, page=page)
        matches = resp.get("matches", [])
        if not matches:
            break
        results.extend(matches)
        page += 1

    return results[:limit]



# --------------------------- Scapy SYN scan ---------------------------

def scapy_syn_scan(ip: str, ports: Sequence[int], timeout: float = 1.0, rate_limit_ms: int = 0) -> List[ServiceRecord]:
    try:
        from scapy.all import IP, TCP, sr1  # type: ignore
    except Exception as e:
        raise RuntimeError(f"Scapy import failed: {e}")

    results: List[ServiceRecord] = []
    for port in ports:
        pkt = IP(dst=ip) / TCP(dport=int(port), flags="S")
        resp = sr1(pkt, timeout=timeout, verbose=False)
        status = "closed"
        if resp is None:
            status = "filtered"
        else:
            if resp.haslayer(TCP):
                flags = int(resp.getlayer(TCP).flags)
                if flags == 0x12:  # SYN/ACK
                    status = "open"
                elif flags == 0x14:  # RST/ACK
                    status = "closed"
                else:
                    status = "unknown"
        results.append(ServiceRecord(ip=ip, port=int(port), proto="tcp", status=status, source="scapy"))
        if rate_limit_ms > 0:
            time.sleep(rate_limit_ms / 1000.0)
    return results


# --------------------------- Nmap enrichment (optional) ---------------------------

def nmap_enrich(ip: str, ports: Sequence[int]) -> List[ServiceRecord]:
    if NmapScanner is None:
        raise RuntimeError("NmapScanner wrapper not available (apcs.scanning.nmap_scan).")

    scanner = NmapScanner()
    res = scanner.scan(ip, list(ports))
    out: List[ServiceRecord] = []
    for r in res:
        out.append(
            ServiceRecord(
                ip=ip,
                port=int(r.port),
                proto=getattr(r, "protocol", "tcp"),
                status="open",
                service=getattr(r, "service", None),
                product=getattr(r, "product", None),
                version=getattr(r, "version", None),
                source="nmap",
            )
        )
    return out


# --------------------------- CVE + ExploitDB ---------------------------

def nvd_cve_lookup(product: str, version: str, limit: int) -> List[CveItem]:
    if NvdCveLookup is None:
        raise RuntimeError("NvdCveLookup not available. Ensure apcs package is installed/importable.")

    keyword = f"{product} {version.split('.')[0]}.x"
    items = NvdCveLookup().search(keyword, limit=limit)
    out: List[CveItem] = []
    for c in items:
        out.append(
            CveItem(
                cve_id=getattr(c, "cve_id", ""),
                cvss=getattr(c, "cvss", None),
                severity=getattr(c, "severity", None),
                published=getattr(c, "published", None),
                description=getattr(c, "description", None),
            )
        )
    return out


def searchsploit_lookup(product: str, version: Optional[str] = None, limit: int = 10) -> List[ExploitItem]:
    """Exploit-DB lookup using searchsploit JSON output."""
    if shutil.which("searchsploit") is None:
        return []

    q = product if version is None else f"{product} {version}"
    # -j = JSON, -w = URLs, --colour off for clean JSON
    cmd = ["searchsploit", "-j", "-w", q]
    try:
        p = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if p.returncode not in (0, 1):
            return []
        data = json.loads(p.stdout or "{}")
        rows = data.get("RESULTS_EXPLOIT", []) or []
        out: List[ExploitItem] = []
        for row in rows[:limit]:
            out.append(
                ExploitItem(
                    title=row.get("Title") or row.get("title") or "",
                    edb_id=str(row.get("EDB-ID") or row.get("EDBID") or row.get("id") or "") or None,
                    path=row.get("Path") or row.get("path"),
                    type=row.get("Type") or row.get("type"),
                    platform=row.get("Platform") or row.get("platform"),
                )
            )
        return out
    except Exception:
        return []


# --------------------------- Analysis / reporting ---------------------------

def merge_services(*service_lists: Sequence[ServiceRecord]) -> List[ServiceRecord]:
    """Merge by (ip,port,proto), preferring nmap->shodan->scapy for enrichment."""
    merged: Dict[Tuple[str, int, str], ServiceRecord] = {}
    preference = {"nmap": 3, "shodan": 2, "scapy": 1}

    for lst in service_lists:
        for s in lst:
            k = (s.ip, int(s.port), s.proto)
            if k not in merged:
                merged[k] = dataclasses.replace(s)
                continue
            cur = merged[k]
            # keep 'open' if any source says open
            if cur.status != "open" and s.status == "open":
                cur.status = "open"
            # prefer enrichment fields from higher-preference sources
            if preference.get(s.source, 0) >= preference.get(cur.source, 0):
                cur.source = s.source
            for field in ("service", "product", "version"):
                if getattr(cur, field) in (None, "-") and getattr(s, field) not in (None, "-"):
                    setattr(cur, field, getattr(s, field))
    return sorted(merged.values(), key=lambda x: (x.ip, x.port, x.proto))


def candidate_vectors(services: Sequence[ServiceRecord], cves_by_port: Dict[int, List[CveItem]]) -> List[Dict[str, Any]]:
    vectors: List[Dict[str, Any]] = []
    for s in services:
        if s.status != "open":
            continue
        hints = COMMON_PORT_HINTS.get(s.port, [])
        # prioritize: CVEs with high CVSS
        cves = cves_by_port.get(s.port, [])
        top_cves = sorted(
            cves,
            key=lambda c: (c.cvss is not None, c.cvss or 0.0),
            reverse=True,
        )[:5]
        vectors.append(
            {
                "ip": s.ip,
                "port": s.port,
                "service": s.service,
                "product": s.product,
                "version": s.version,
                "hints": hints,
                "top_cves": [dataclasses.asdict(c) for c in top_cves],
            }
        )
    return vectors


def md_escape(s: str) -> str:
    return s.replace("|", "\\|")


def render_report_md(
    *,
    target: str,
    resolved: Dict[str, Any],
    services: Sequence[ServiceRecord],
    cves_by_port: Dict[int, List[CveItem]],
    exploits_by_port: Dict[int, List[ExploitItem]],
) -> str:
    lines: List[str] = []
    lines.append(f"# Attack Surface Report — {target}")
    lines.append("")
    lines.append(f"Generated: **{now_utc_iso()}**")
    lines.append("")

    # DNS
    lines.append("## DNS & Identity")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps(resolved, indent=2, sort_keys=True))
    lines.append("```")
    lines.append("")

    # services table
    lines.append("## Exposed Services")
    lines.append("")
    lines.append("| IP | Port | Proto | Status | Service | Product | Version | Source |")
    lines.append("|---|---:|---|---|---|---|---|---|")
    for s in services:
        lines.append(
            "| "
            + " | ".join(
                [
                    md_escape(s.ip),
                    str(s.port),
                    md_escape(s.proto),
                    md_escape(s.status),
                    md_escape(s.service or "-"),
                    md_escape(s.product or "-"),
                    md_escape(s.version or "-"),
                    md_escape(s.source),
                ]
            )
            + " |"
        )
    lines.append("")

    # Vectors
    lines.append("## Candidate Attack Vectors")
    lines.append("")
    for s in services:
        if s.status != "open":
            continue
        lines.append(f"### {s.ip}:{s.port}/{s.proto}")
        banner = " ".join([x for x in [s.service, s.product, s.version] if x])
        if banner:
            lines.append(f"**Identified:** {banner}")
        hints = COMMON_PORT_HINTS.get(s.port, [])
        if hints:
            lines.append("**TTP ideas:**")
            for h in hints:
                lines.append(f"- {h}")

        cves = cves_by_port.get(s.port, [])
        if cves:
            lines.append("**Likely relevant CVEs (keyword-based):**")
            # show top 5
            top = sorted(cves, key=lambda c: (c.cvss is not None, c.cvss or 0.0), reverse=True)[:5]
            for c in top:
                cvss = f"{c.cvss:.1f}" if c.cvss is not None else "-"
                sev = c.severity or "-"
                pub = (c.published or "-")[:10]
                lines.append(f"- {c.cve_id} — CVSS {cvss} ({sev}), {pub}")
        exps = exploits_by_port.get(s.port, [])
        if exps:
            lines.append("**Exploit-DB hits (searchsploit):**")
            for e in exps[:5]:
                eid = f"EDB-ID {e.edb_id}" if e.edb_id else "EDB"
                lines.append(f"- {e.title} ({eid})")

        lines.append("")

    lines.append("## Notes & Caveats")
    lines.append("- Scapy SYN scan indicates *reachability* and port state; it does not prove application-level exposure.")
    lines.append("- CVEs are *keyword-derived* from product/version strings; always validate applicability (exact build, modules, config, auth, exposure).")
    lines.append("- Use PoCs only after confirming scope/authorization and impact." )

    return "\n".join(lines)


# --------------------------- CLI commands ---------------------------

def cmd_shodan(args: argparse.Namespace) -> int:
    console = Console()
    services = shodan_search(args.query, args.limit)

    table = Table(title=f"Shodan Results — {len(services)} services")
    table.add_column("IP", style="bold")
    table.add_column("Port")
    table.add_column("Product")
    table.add_column("Version")

    for s in services:
        ip = s.get("ip_str") or s.get("ip") or "-"
        port = s.get("port") or "-"
        product = s.get("product") or "-"
        version = s.get("version") or "-"

        table.add_row(str(ip), str(port), str(product), str(version))

    console.print(table)

    if args.out:
        outdir = ensure_outdir(args.out)
        slug = slugify(args.query)[:60]
        summary_path = os.path.join(outdir, f"{slug}_shodan.json")
        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump(
                [
                    dataclasses.asdict(s) if dataclasses.is_dataclass(s) else s
                    for s in services
                ],
                f,
                indent=2,
            )
        console.print(Panel.fit(f"Saved: {summary_path}", title="Output"))
    return 0


def cmd_target(args: argparse.Namespace) -> int:
    console = Console()

    primary_ip, all_ips = resolve_target(args.target)
    dns_info = dns_basic(args.target)
    dns_info["resolved_ips"] = all_ips
    dns_info["primary_ip"] = primary_ip
    dns_info["reverse"] = reverse_dns(primary_ip)

    ports = parse_ports(args.ports)

    console.print(Panel.fit(
        f"Target: [bold]{args.target}[/bold]\n"
        f"Primary IP: [bold]{primary_ip}[/bold]\n"
        f"Ports: {len(ports)}",
        title="Recon Plan"
    ))

    # Active scan (Scapy)
    if os.geteuid() != 0:
        console.print("[yellow]Warning:[/] Scapy SYN scan typically needs root. Consider: sudo ...")

    console.print("[cyan]Running Scapy SYN scan...[/cyan]")
    scapy_results = scapy_syn_scan(primary_ip, ports, timeout=args.timeout, rate_limit_ms=args.rate_limit_ms)
    open_ports = [s.port for s in scapy_results if s.status == "open"]

    table = Table(title=f"Scapy SYN Results for {primary_ip}")
    table.add_column("Port", style="bold")
    table.add_column("Status")
    for s in scapy_results:
        if args.show_all_ports or s.status == "open":
            table.add_row(str(s.port), s.status)
    console.print(table)

    # Optional enrichment
    nmap_results: List[ServiceRecord] = []
    if args.use_nmap:
        try:
            console.print("[cyan]Enriching with Nmap wrapper...[/cyan]")
            nmap_results = nmap_enrich(primary_ip, open_ports)
        except Exception as e:
            console.print(f"[yellow]Nmap enrichment skipped:[/] {e}")

    # Optional: Shodan enrichment by querying host (if user provided)
    shodan_results: List[ServiceRecord] = []
    if args.shodan_host:
        if ShodanRecon is None:
            console.print("[yellow]ShodanRecon not available; skipping shodan host enrichment.[/yellow]")
        else:
            # naive host query: ip:1.2.3.4
            try:
                shodan_results = shodan_search(f"ip:{primary_ip}", limit=200)
            except Exception as e:
                console.print(f"[yellow]Shodan host enrichment skipped:[/] {e}")

    services = merge_services(scapy_results, shodan_results, nmap_results)

    # CVE + exploit lookup
    cves_by_port: Dict[int, List[CveItem]] = {}
    exploits_by_port: Dict[int, List[ExploitItem]] = {}

    def best_banner_for_port(port: int) -> Tuple[Optional[str], Optional[str]]:
        # choose product/version from enriched record if any
        for s in services:
            if s.port == port and s.status == "open":
                if s.product and s.version:
                    return s.product, s.version
        return None, None

    console.print("[cyan]Building attack surface intel (CVE + ExploitDB)...[/cyan]")
    for port in sorted(set(open_ports)):
        product, version = best_banner_for_port(port)
        # Heuristic: if we don't have product/version, skip CVE lookup.
        if product and version and args.cve:
            try:
                cves_by_port[port] = nvd_cve_lookup(product, version, limit=args.cve_limit)
            except Exception as e:
                console.print(f"[yellow]CVE lookup skipped for {product} {version}:[/] {e}")

        if product and args.exploitdb:
            exploits_by_port[port] = searchsploit_lookup(product, version if args.use_version_in_exploitdb else None, limit=args.exploitdb_limit)

    # Console summary table (open services)
    open_table = Table(title=f"Attack Surface — Open Ports ({primary_ip})")
    open_table.add_column("Port", style="bold")
    open_table.add_column("Service")
    open_table.add_column("Product")
    open_table.add_column("Version")
    open_table.add_column("Vectors")

    for s in services:
        if s.status != "open":
            continue
        hints = ", ".join(COMMON_PORT_HINTS.get(s.port, [])[:1]) or "-"
        open_table.add_row(
            str(s.port),
            s.service or "-",
            s.product or "-",
            s.version or "-",
            hints,
        )
    console.print(open_table)

    # Write outputs
    outdir = ensure_outdir(args.out)
    slug = slugify(args.target)
    summary = {
        "generated": now_utc_iso(),
        "target": args.target,
        "primary_ip": primary_ip,
        "dns": dns_info,
        "services": [dataclasses.asdict(s) for s in services],
        "cves_by_port": {str(k): [dataclasses.asdict(x) for x in v] for k, v in cves_by_port.items()},
        "exploits_by_port": {str(k): [dataclasses.asdict(x) for x in v] for k, v in exploits_by_port.items()},
        "candidate_vectors": candidate_vectors(services, cves_by_port),
    }

    summary_path = os.path.join(outdir, f"{slug}_summary.json")
    report_path = os.path.join(outdir, f"{slug}_report.md")

    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    report_md = render_report_md(
        target=args.target,
        resolved=dns_info,
        services=services,
        cves_by_port=cves_by_port,
        exploits_by_port=exploits_by_port,
    )
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report_md)

    console.print(Panel.fit(f"Saved:\n- {summary_path}\n- {report_path}", title="Output"))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Herm Auto Recon — Shodan + DNS + Scapy scan + CVE/ExploitDB report",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    sub = p.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("shodan", help="Run a Shodan query and print results")
    ps.add_argument("--query", required=True, help='Shodan query (e.g. org:"Acme")')
    ps.add_argument("--limit", type=int, default=25)
    ps.add_argument("--out", default=None, help="Optional output directory to write JSON")
    ps.set_defaults(func=cmd_shodan)

    pt = sub.add_parser("target", help="Recon a target (DNS + SYN scan + vuln intel + report)")
    pt.add_argument("--target", required=True, help="Hostname or IP")
    pt.add_argument("--ports", default="top100", help="Comma list/ranges, or 'top100'")
    pt.add_argument("--timeout", type=float, default=1.0, help="Scapy per-port timeout (seconds)")
    pt.add_argument("--rate-limit-ms", type=int, default=0, help="Sleep between probes to be gentle")
    pt.add_argument("--show-all-ports", action="store_true", help="Show closed/filtered ports in console")

    pt.add_argument("--use-nmap", action="store_true", help="Enrich open ports with Nmap wrapper (if available)")
    pt.add_argument("--shodan-host", action="store_true", help="Also query Shodan for ip:<target_ip> (if available)")

    pt.add_argument("--cve", action="store_true", help="Run NVD CVE lookup when product+version is known")
    pt.add_argument("--cve-limit", type=int, default=10)

    pt.add_argument("--exploitdb", action="store_true", help="Run Exploit-DB lookup via searchsploit")
    pt.add_argument("--exploitdb-limit", type=int, default=10)
    pt.add_argument("--use-version-in-exploitdb", action="store_true", help="Include version string in searchsploit query")

    pt.add_argument("--out", default="out", help="Output directory")

    pt.set_defaults(func=cmd_target)

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    parser = build_parser()
    args = parser.parse_args(list(argv))

    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
