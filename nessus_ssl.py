#!/usr/bin/env python3
"""
Nessus SSL/TLS Analyzer

Extract and analyze SSL/TLS related vulnerabilities from Nessus scans.

Usage:
    python nessus_ssl.py scan.nessus -o ssl_report.csv
    python nessus_ssl.py scan.nessus --summary
"""

import argparse
import csv
import json
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Dict


# SSL/TLS related plugin IDs and categories
SSL_PLUGINS = {
    # Certificate issues
    '15901': 'SSL Certificate Chain',
    '51192': 'SSL Certificate Cannot Be Trusted',
    '57582': 'SSL Self-Signed Certificate',
    '45411': 'SSL Certificate with Wrong Hostname',
    '42981': 'SSL Certificate Expiry',
    '35291': 'SSL Certificate Signed Using Weak Hashing Algorithm',
    '60108': 'SSL Certificate Common Name Mismatch',
    
    # Protocol issues
    '20007': 'SSL Version 2 and 3 Protocol Detection',
    '104743': 'TLS Version 1.0 Protocol Detection',
    '157288': 'TLS Version 1.1 Protocol Deprecated',
    '78479': 'SSLv3 Padding Oracle Attack (POODLE)',
    
    # Cipher issues
    '26928': 'SSL Weak Cipher Suites Supported',
    '42873': 'SSL Medium Strength Cipher Suites Supported',
    '65821': 'SSL RC4 Cipher Suites Supported',
    '89058': 'SSL EXPORT Cipher Suites Supported',
    '31705': 'SSL Anonymous Cipher Suites Supported',
    
    # Specific vulnerabilities
    '73412': 'Heartbleed',
    '77200': 'CRIME',
    '78479': 'POODLE',
    '81606': 'FREAK',
    '83738': 'Logjam',
    '83875': 'DROWN',
    '97861': 'ROBOT',
    '124411': 'Zombie POODLE / GOLDENDOODLE',
    
    # General SSL
    '10863': 'SSL Certificate Information',
    '21643': 'SSL Cipher Suites Supported',
    '56984': 'SSL/TLS Versions Supported',
}

SSL_CATEGORIES = {
    'certificate': ['15901', '51192', '57582', '45411', '42981', '35291', '60108'],
    'protocol': ['20007', '104743', '157288', '78479'],
    'cipher': ['26928', '42873', '65821', '89058', '31705'],
    'vulnerability': ['73412', '77200', '78479', '81606', '83738', '83875', '97861', '124411'],
}


@dataclass
class SSLFinding:
    """Represents an SSL/TLS finding"""
    host: str
    ip: str
    port: str
    category: str
    plugin_id: str
    plugin_name: str
    severity: str
    severity_num: int
    description: str
    solution: str
    cve: str
    details: str


def categorize_plugin(plugin_id: str, plugin_name: str) -> str:
    """Categorize an SSL finding"""
    
    for category, plugins in SSL_CATEGORIES.items():
        if plugin_id in plugins:
            return category
    
    # Check by name
    name_lower = plugin_name.lower()
    if 'certificate' in name_lower or 'cert' in name_lower:
        return 'certificate'
    elif 'protocol' in name_lower or 'ssl' in name_lower or 'tls' in name_lower:
        return 'protocol'
    elif 'cipher' in name_lower:
        return 'cipher'
    
    return 'other'


def parse_ssl_findings(filepath: str) -> List[SSLFinding]:
    """Parse Nessus file and extract SSL/TLS findings"""
    
    findings = []
    severity_map = {0: 'Info', 1: 'Low', 2: 'Medium', 3: 'High', 4: 'Critical'}
    
    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
    except ET.ParseError as e:
        print(f"Error parsing XML: {e}", file=sys.stderr)
        sys.exit(1)
    
    for report_host in root.findall('.//ReportHost'):
        host_name = report_host.get('name', 'Unknown')
        
        host_ip = host_name
        for tag in report_host.findall('.//HostProperties/tag'):
            if tag.get('name') == 'host-ip':
                host_ip = tag.text or host_name
                break
        
        for item in report_host.findall('ReportItem'):
            plugin_id = item.get('pluginID', '')
            plugin_name = item.get('pluginName', '')
            port = item.get('port', '0')
            severity_num = int(item.get('severity', 0))
            
            # Check if SSL related
            is_ssl = (
                plugin_id in SSL_PLUGINS or
                'ssl' in plugin_name.lower() or
                'tls' in plugin_name.lower() or
                'certificate' in plugin_name.lower() or
                'cipher' in plugin_name.lower() or
                'https' in plugin_name.lower()
            )
            
            if not is_ssl:
                continue
            
            # Skip if port 0 (general findings)
            if port == '0':
                continue
            
            # Get CVEs
            cves = [cve.text for cve in item.findall('cve') if cve.text]
            cve_str = ', '.join(cves) if cves else ''
            
            # Get details
            description = ''
            desc_elem = item.find('description')
            if desc_elem is not None and desc_elem.text:
                description = desc_elem.text.strip()[:500]
            
            solution = ''
            sol_elem = item.find('solution')
            if sol_elem is not None and sol_elem.text:
                solution = sol_elem.text.strip()[:300]
            
            plugin_output = ''
            output_elem = item.find('plugin_output')
            if output_elem is not None and output_elem.text:
                plugin_output = output_elem.text.strip()[:500]
            
            findings.append(SSLFinding(
                host=host_name,
                ip=host_ip,
                port=port,
                category=categorize_plugin(plugin_id, plugin_name),
                plugin_id=plugin_id,
                plugin_name=plugin_name,
                severity=severity_map.get(severity_num, 'Unknown'),
                severity_num=severity_num,
                description=description,
                solution=solution,
                cve=cve_str,
                details=plugin_output
            ))
    
    return findings


def output_csv(findings: List[SSLFinding], filepath: str):
    """Output findings to CSV"""
    
    fieldnames = [
        'host', 'ip', 'port', 'category', 'severity',
        'plugin_id', 'plugin_name', 'cve', 'solution'
    ]
    
    with open(filepath, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
        writer.writeheader()
        for finding in findings:
            writer.writerow(asdict(finding))
    
    print(f"Written {len(findings)} findings to {filepath}")


def output_json(findings: List[SSLFinding], filepath: str):
    """Output findings to JSON"""
    
    data = [asdict(f) for f in findings]
    
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)
    
    print(f"Written {len(findings)} findings to {filepath}")


def print_summary(findings: List[SSLFinding]):
    """Print SSL summary"""
    
    by_category = defaultdict(list)
    by_severity = defaultdict(list)
    by_host = defaultdict(list)
    affected_ports = set()
    
    for f in findings:
        by_category[f.category].append(f)
        by_severity[f.severity].append(f)
        by_host[f.host].append(f)
        affected_ports.add((f.host, f.port))
    
    print("\n" + "="*50)
    print("SSL/TLS SECURITY SUMMARY")
    print("="*50)
    print(f"\nTotal SSL Findings: {len(findings)}")
    print(f"Affected Hosts: {len(by_host)}")
    print(f"Affected Endpoints: {len(affected_ports)}")
    
    print("\nBy Severity:")
    for sev in ['Critical', 'High', 'Medium', 'Low', 'Info']:
        count = len(by_severity.get(sev, []))
        if count > 0:
            bar = '█' * min(count, 40)
            print(f"  {sev:10} {count:4}  {bar}")
    
    print("\nBy Category:")
    for cat in ['vulnerability', 'cipher', 'protocol', 'certificate', 'other']:
        items = by_category.get(cat, [])
        if items:
            critical_high = sum(1 for i in items if i.severity_num >= 3)
            print(f"  {cat.title():15} {len(items):4} findings ({critical_high} Critical/High)")
    
    # Show critical findings
    critical_high = [f for f in findings if f.severity_num >= 3]
    if critical_high:
        print("\n⚠️  Critical/High Findings:")
        seen = set()
        for f in sorted(critical_high, key=lambda x: x.severity_num, reverse=True)[:15]:
            key = (f.plugin_name, f.port)
            if key not in seen:
                seen.add(key)
                hosts = sum(1 for x in critical_high if x.plugin_name == f.plugin_name)
                print(f"  [{f.severity}] {f.plugin_name[:45]} (port {f.port}, {hosts} hosts)")
    
    print("\nRemediation Priority:")
    print("  1. Critical vulnerabilities (Heartbleed, DROWN, etc.)")
    print("  2. Weak/deprecated protocols (SSLv3, TLS 1.0/1.1)")
    print("  3. Weak cipher suites")
    print("  4. Certificate issues")


def main():
    parser = argparse.ArgumentParser(
        description='Extract SSL/TLS findings from Nessus scans'
    )
    
    parser.add_argument('nessus_file', help='Path to .nessus file')
    parser.add_argument('-o', '--output', help='Output file path')
    parser.add_argument('-f', '--format', choices=['csv', 'json'], 
                       default='csv', help='Output format')
    parser.add_argument('--summary', action='store_true',
                       help='Print summary only')
    parser.add_argument('--exclude-info', action='store_true',
                       help='Exclude informational findings')
    
    args = parser.parse_args()
    
    if not Path(args.nessus_file).exists():
        print(f"Error: File not found: {args.nessus_file}", file=sys.stderr)
        sys.exit(1)
    
    print(f"Parsing {args.nessus_file}...", file=sys.stderr)
    findings = parse_ssl_findings(args.nessus_file)
    
    if args.exclude_info:
        findings = [f for f in findings if f.severity_num > 0]
    
    print(f"Found {len(findings)} SSL/TLS findings", file=sys.stderr)
    
    if args.summary or not args.output:
        print_summary(findings)
    
    if args.output:
        if args.format == 'csv':
            output_csv(findings, args.output)
        else:
            output_json(findings, args.output)


if __name__ == '__main__':
    main()
