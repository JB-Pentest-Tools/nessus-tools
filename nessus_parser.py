#!/usr/bin/env python3
"""
Nessus Parser - Parse .nessus XML files and extract vulnerability data

Usage:
    python nessus_parser.py scan.nessus --severity critical,high --format csv -o output.csv
    python nessus_parser.py scan.nessus --min-cvss 7.0 --format json -o output.json
    python nessus_parser.py scan.nessus --summary
"""

import argparse
import csv
import json
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Optional, Dict, Any


@dataclass
class Vulnerability:
    """Represents a single vulnerability finding"""
    host: str
    ip: str
    port: str
    protocol: str
    service: str
    plugin_id: str
    plugin_name: str
    severity: str
    severity_num: int
    cvss_score: float
    cvss3_score: float
    description: str
    solution: str
    synopsis: str
    plugin_output: str
    cve: str
    see_also: str
    exploit_available: bool
    exploited_by_malware: bool


SEVERITY_MAP = {
    0: 'Info',
    1: 'Low', 
    2: 'Medium',
    3: 'High',
    4: 'Critical'
}

SEVERITY_REVERSE = {v.lower(): k for k, v in SEVERITY_MAP.items()}


def parse_nessus_file(filepath: str) -> List[Vulnerability]:
    """Parse a .nessus XML file and extract vulnerabilities"""
    vulnerabilities = []
    
    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
    except ET.ParseError as e:
        print(f"Error parsing XML: {e}", file=sys.stderr)
        sys.exit(1)
    
    # Find all ReportHost elements
    for report_host in root.findall('.//ReportHost'):
        host_name = report_host.get('name', 'Unknown')
        
        # Get host IP from properties
        host_ip = host_name
        for tag in report_host.findall('.//HostProperties/tag'):
            if tag.get('name') == 'host-ip':
                host_ip = tag.text or host_name
                break
        
        # Process each ReportItem (vulnerability)
        for item in report_host.findall('ReportItem'):
            severity_num = int(item.get('severity', 0))
            
            # Extract CVE list
            cves = [cve.text for cve in item.findall('cve') if cve.text]
            cve_str = ', '.join(cves) if cves else ''
            
            # Extract see_also links
            see_also = [ref.text for ref in item.findall('see_also') if ref.text]
            see_also_str = '\n'.join(see_also) if see_also else ''
            
            # Get CVSS scores
            cvss_score = 0.0
            cvss3_score = 0.0
            
            cvss_elem = item.find('cvss_base_score')
            if cvss_elem is not None and cvss_elem.text:
                try:
                    cvss_score = float(cvss_elem.text)
                except ValueError:
                    pass
            
            cvss3_elem = item.find('cvss3_base_score')
            if cvss3_elem is not None and cvss3_elem.text:
                try:
                    cvss3_score = float(cvss3_elem.text)
                except ValueError:
                    pass
            
            # Check exploit availability
            exploit_available = False
            exploit_elem = item.find('exploit_available')
            if exploit_elem is not None and exploit_elem.text:
                exploit_available = exploit_elem.text.lower() == 'true'
            
            exploited_by_malware = False
            malware_elem = item.find('exploited_by_malware')
            if malware_elem is not None and malware_elem.text:
                exploited_by_malware = malware_elem.text.lower() == 'true'
            
            vuln = Vulnerability(
                host=host_name,
                ip=host_ip,
                port=item.get('port', '0'),
                protocol=item.get('protocol', ''),
                service=item.get('svc_name', ''),
                plugin_id=item.get('pluginID', ''),
                plugin_name=item.get('pluginName', ''),
                severity=SEVERITY_MAP.get(severity_num, 'Unknown'),
                severity_num=severity_num,
                cvss_score=cvss_score,
                cvss3_score=cvss3_score,
                description=_get_text(item, 'description'),
                solution=_get_text(item, 'solution'),
                synopsis=_get_text(item, 'synopsis'),
                plugin_output=_get_text(item, 'plugin_output'),
                cve=cve_str,
                see_also=see_also_str,
                exploit_available=exploit_available,
                exploited_by_malware=exploited_by_malware
            )
            vulnerabilities.append(vuln)
    
    return vulnerabilities


def _get_text(element: ET.Element, tag: str) -> str:
    """Safely get text from an XML element"""
    child = element.find(tag)
    return child.text.strip() if child is not None and child.text else ''


def filter_vulnerabilities(
    vulns: List[Vulnerability],
    severities: Optional[List[str]] = None,
    min_cvss: Optional[float] = None,
    exclude_info: bool = False,
    exploitable_only: bool = False
) -> List[Vulnerability]:
    """Filter vulnerabilities based on criteria"""
    
    filtered = vulns
    
    if severities:
        severity_nums = [SEVERITY_REVERSE.get(s.lower()) for s in severities]
        severity_nums = [s for s in severity_nums if s is not None]
        filtered = [v for v in filtered if v.severity_num in severity_nums]
    
    if min_cvss is not None:
        filtered = [v for v in filtered if v.cvss_score >= min_cvss or v.cvss3_score >= min_cvss]
    
    if exclude_info:
        filtered = [v for v in filtered if v.severity_num > 0]
    
    if exploitable_only:
        filtered = [v for v in filtered if v.exploit_available]
    
    return filtered


def generate_summary(vulns: List[Vulnerability]) -> Dict[str, Any]:
    """Generate summary statistics"""
    
    severity_counts = defaultdict(int)
    host_counts = defaultdict(lambda: defaultdict(int))
    exploitable_count = 0
    unique_hosts = set()
    unique_plugins = set()
    
    for v in vulns:
        severity_counts[v.severity] += 1
        host_counts[v.host][v.severity] += 1
        unique_hosts.add(v.host)
        unique_plugins.add(v.plugin_id)
        if v.exploit_available:
            exploitable_count += 1
    
    return {
        'total_findings': len(vulns),
        'unique_hosts': len(unique_hosts),
        'unique_plugins': len(unique_plugins),
        'exploitable_findings': exploitable_count,
        'by_severity': dict(severity_counts),
        'hosts_summary': {
            host: dict(counts) 
            for host, counts in sorted(host_counts.items())
        }
    }


def output_csv(vulns: List[Vulnerability], filepath: str):
    """Output vulnerabilities to CSV"""
    
    if not vulns:
        print("No vulnerabilities to output", file=sys.stderr)
        return
    
    fieldnames = [
        'host', 'ip', 'port', 'protocol', 'service',
        'plugin_id', 'plugin_name', 'severity', 'cvss_score', 'cvss3_score',
        'synopsis', 'cve', 'exploit_available', 'solution'
    ]
    
    with open(filepath, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
        writer.writeheader()
        for v in vulns:
            writer.writerow(asdict(v))
    
    print(f"Written {len(vulns)} findings to {filepath}")


def output_json(vulns: List[Vulnerability], filepath: str):
    """Output vulnerabilities to JSON"""
    
    data = [asdict(v) for v in vulns]
    
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)
    
    print(f"Written {len(vulns)} findings to {filepath}")


def output_text(vulns: List[Vulnerability], filepath: Optional[str] = None):
    """Output vulnerabilities as formatted text"""
    
    output = []
    
    # Group by host
    by_host = defaultdict(list)
    for v in vulns:
        by_host[v.host].append(v)
    
    for host, host_vulns in sorted(by_host.items()):
        output.append(f"\n{'='*60}")
        output.append(f"HOST: {host}")
        output.append('='*60)
        
        # Sort by severity (highest first)
        host_vulns.sort(key=lambda x: x.severity_num, reverse=True)
        
        for v in host_vulns:
            output.append(f"\n  [{v.severity}] {v.plugin_name}")
            output.append(f"  Port: {v.port}/{v.protocol} ({v.service})")
            output.append(f"  Plugin ID: {v.plugin_id}")
            if v.cvss_score > 0:
                output.append(f"  CVSS: {v.cvss_score}")
            if v.cvss3_score > 0:
                output.append(f"  CVSS3: {v.cvss3_score}")
            if v.cve:
                output.append(f"  CVE: {v.cve}")
            if v.exploit_available:
                output.append("  ⚠️  EXPLOIT AVAILABLE")
            output.append(f"  Synopsis: {v.synopsis[:200]}...")
    
    text = '\n'.join(output)
    
    if filepath:
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(text)
        print(f"Written report to {filepath}")
    else:
        print(text)


def print_summary(summary: Dict[str, Any]):
    """Print summary to console"""
    
    print("\n" + "="*50)
    print("NESSUS SCAN SUMMARY")
    print("="*50)
    print(f"\nTotal Findings: {summary['total_findings']}")
    print(f"Unique Hosts: {summary['unique_hosts']}")
    print(f"Unique Plugins: {summary['unique_plugins']}")
    print(f"Exploitable: {summary['exploitable_findings']}")
    
    print("\nBy Severity:")
    for sev in ['Critical', 'High', 'Medium', 'Low', 'Info']:
        count = summary['by_severity'].get(sev, 0)
        if count > 0:
            bar = '█' * min(count, 50)
            print(f"  {sev:10} {count:5}  {bar}")
    
    print("\nTop Hosts by Critical/High:")
    host_scores = []
    for host, counts in summary['hosts_summary'].items():
        score = counts.get('Critical', 0) * 10 + counts.get('High', 0) * 5
        if score > 0:
            host_scores.append((host, counts.get('Critical', 0), counts.get('High', 0), score))
    
    host_scores.sort(key=lambda x: x[3], reverse=True)
    for host, crit, high, _ in host_scores[:10]:
        print(f"  {host:30} Critical: {crit}, High: {high}")


def main():
    parser = argparse.ArgumentParser(
        description='Parse Nessus scan files and extract vulnerability data',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s scan.nessus --summary
  %(prog)s scan.nessus --severity critical,high -o vulns.csv
  %(prog)s scan.nessus --min-cvss 7.0 --format json -o high_cvss.json
  %(prog)s scan.nessus --exploitable -o exploitable.csv
        """
    )
    
    parser.add_argument('nessus_file', help='Path to .nessus file')
    parser.add_argument('-o', '--output', help='Output file path')
    parser.add_argument('-f', '--format', choices=['csv', 'json', 'text'], 
                       default='csv', help='Output format (default: csv)')
    parser.add_argument('-s', '--severity', 
                       help='Filter by severity (comma-separated: critical,high,medium,low,info)')
    parser.add_argument('--min-cvss', type=float, 
                       help='Minimum CVSS score to include')
    parser.add_argument('--exclude-info', action='store_true',
                       help='Exclude informational findings')
    parser.add_argument('--exploitable', action='store_true',
                       help='Only show findings with known exploits')
    parser.add_argument('--summary', action='store_true',
                       help='Print summary statistics')
    
    args = parser.parse_args()
    
    # Validate input file
    if not Path(args.nessus_file).exists():
        print(f"Error: File not found: {args.nessus_file}", file=sys.stderr)
        sys.exit(1)
    
    # Parse the file
    print(f"Parsing {args.nessus_file}...", file=sys.stderr)
    vulns = parse_nessus_file(args.nessus_file)
    print(f"Found {len(vulns)} total findings", file=sys.stderr)
    
    # Apply filters
    severities = args.severity.split(',') if args.severity else None
    vulns = filter_vulnerabilities(
        vulns,
        severities=severities,
        min_cvss=args.min_cvss,
        exclude_info=args.exclude_info,
        exploitable_only=args.exploitable
    )
    print(f"After filtering: {len(vulns)} findings", file=sys.stderr)
    
    # Generate summary if requested
    if args.summary:
        summary = generate_summary(vulns)
        print_summary(summary)
    
    # Output results
    if args.output:
        if args.format == 'csv':
            output_csv(vulns, args.output)
        elif args.format == 'json':
            output_json(vulns, args.output)
        elif args.format == 'text':
            output_text(vulns, args.output)
    elif not args.summary:
        # Default: print text to stdout
        output_text(vulns)


if __name__ == '__main__':
    main()
