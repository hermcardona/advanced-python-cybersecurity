# Attack Surface Report — example.com

Generated: **2026-01-10T21:41:38+00:00**

## DNS & Identity

```json
{
  "a": [
    "104.18.26.120",
    "104.18.27.120"
  ],
  "aaaa": [
    "2606:4700::6812:1b78",
    "2606:4700::6812:1a78"
  ],
  "cname": [],
  "mx": [
    "0 ."
  ],
  "ns": [
    "hera.ns.cloudflare.com.",
    "elliott.ns.cloudflare.com."
  ],
  "primary_ip": "104.18.26.120",
  "resolved_ips": [
    "104.18.26.120",
    "104.18.27.120",
    "2606:4700::6812:1a78",
    "2606:4700::6812:1b78"
  ],
  "reverse": null,
  "target": "example.com",
  "txt": [
    "v=spf1 -all",
    "_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9"
  ]
}
```

## Exposed Services

| IP | Port | Proto | Status | Service | Product | Version | Source |
|---|---:|---|---|---|---|---|---|
| 104.18.26.120 | 21 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 22 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 23 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 25 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 53 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 80 | tcp | open | - | - | - | scapy |
| 104.18.26.120 | 81 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 88 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 110 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 111 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 135 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 139 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 143 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 389 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 443 | tcp | open | - | - | - | scapy |
| 104.18.26.120 | 445 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 465 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 587 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 593 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 636 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 993 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 995 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 1025 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 1433 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 1521 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 1723 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 2049 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 2375 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 3306 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 3389 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 3690 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 4000 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 4369 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 5000 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 5060 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 5432 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 5672 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 5900 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 5985 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 5986 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 6379 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 6667 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 7001 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 7070 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 8000 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 8008 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 8080 | tcp | open | - | - | - | scapy |
| 104.18.26.120 | 8081 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 8088 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 8090 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 8181 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 8443 | tcp | open | - | - | - | scapy |
| 104.18.26.120 | 8888 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 9200 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 9300 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 11211 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 15672 | tcp | filtered | - | - | - | scapy |
| 104.18.26.120 | 27017 | tcp | filtered | - | - | - | scapy |

## Candidate Attack Vectors

### 104.18.26.120:80/tcp
**TTP ideas:**
- HTTP: directories, auth, injection, SSRF, deserialization

### 104.18.26.120:443/tcp
**TTP ideas:**
- HTTPS: TLS config, web vulns, auth/session issues

### 104.18.26.120:8080/tcp
**TTP ideas:**
- Alt HTTP: admin consoles; default creds

### 104.18.26.120:8443/tcp
**TTP ideas:**
- Alt HTTPS: admin consoles

## Notes & Caveats
- Scapy SYN scan indicates *reachability* and port state; it does not prove application-level exposure.
- CVEs are *keyword-derived* from product/version strings; always validate applicability (exact build, modules, config, auth, exposure).
- Use PoCs only after confirming scope/authorization and impact.