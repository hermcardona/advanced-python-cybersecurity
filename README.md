# Advanced Python Scripting for Cybersecurity

Coursework and automation scripts developed while completing the
Coursera course **Advanced Python Scripting for Cybersecurity**.

## Focus Areas
- OSINT automation
- Reconnaissance tooling
- API-driven data collection
- Python scripting for security workflows
- Ethical, authorized testing only

## Environment
- OS: Kali Linux
- Python 3.x
- VS Code

## Disclaimer
All scripts are for **educational and authorized security testing only**.

## Setup

git clone https://github.com/hermcardona/advanced-python-cybersecurity.git

cd advanced-python-cybersecurity
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt


## Passive Recon

python3 herm-auto-recon.py shodan \
  --query 'org:"Example Corp"' \
  --limit 50 \
--out out

## Full Target Recon (DNS + Active Scan)

sudo python3 herm-auto-recon.py target \
  --target example.com \
  --ports top100 \
--out out

## Specify Ports Explicitly

sudo python3 herm-auto-recon.py target \
  --target 203.0.113.10 \
  --ports 22,80,443,445,3389 \
--out out

## Enable CVE Lookup

sudo python3 herm-auto-recon.py target \
  --target example.com \
  --ports top100 \
  --cve \
  --cve-limit 8 \
--out out

## Enable ExploitDB Correlation

sudo python3 herm-auto-recon.py target \
  --target example.com \
  --ports 80,443 \
  --exploitdb \
  --exploitdb-limit 10 \
--out out

## Best Results: Nmap + CVE + ExploitDB

sudo python3 herm-auto-recon.py target \
  --target example.com \
  --ports top100 \
  --use-nmap \
  --cve \
  --exploitdb \
  --out out
