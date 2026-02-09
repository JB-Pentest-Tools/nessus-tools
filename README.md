# Nessus Tools

**Utilities for parsing and processing Nessus scan output**

## Tools Included

### 1. `nessus_parser.py`
Parse Nessus XML (.nessus) files and extract vulnerability data.

**Features:**
- Extract vulnerabilities by severity (Critical, High, Medium, Low, Info)
- Filter by CVSS score
- Output to CSV, JSON, or formatted text
- Group vulnerabilities by host or by plugin
- Generate executive summary statistics

### 2. `nessus_outdated.py`
Extract outdated software findings from Nessus scans.

**Features:**
- Parse plugin 66334 (Outdated Software)
- Generate software inventory
- Output remediation recommendations

### 3. `nessus_ssl.py`
SSL/TLS vulnerability analysis from Nessus data.

**Features:**
- Extract SSL-related findings
- Identify weak ciphers, expired certs, protocol issues
- Generate SSL remediation report

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Parse Nessus file and output critical/high vulns to CSV
python nessus_parser.py scan.nessus --severity critical,high --format csv -o vulns.csv

# Extract outdated software
python nessus_outdated.py scan.nessus -o outdated.csv

# SSL analysis
python nessus_ssl.py scan.nessus -o ssl_report.txt
```

## Requirements

- Python 3.8+
- See `requirements.txt`

## License

MIT License

---

*Part of JB-Pentest-Tools*
