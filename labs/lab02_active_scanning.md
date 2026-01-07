# Lab 02 — Active Scanning (Nmap)

## Goal
Actively verify and enrich passive reconnaissance results using Nmap.

This lab corresponds to the **Active Scanning** block in the course architecture.

## Input
- IP addresses and ports discovered in Lab 01 (Shodan)

## Actions
- Run Nmap with service/version detection
- Parse XML output programmatically
- Normalize results into Python objects

## Example
```bash
python scripts/active_scan.py --ip 3.208.134.164 --ports 443


Verify it exists:

```bash
ls labs

