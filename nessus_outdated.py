#!/usr/bin/env python3
"""
Nessus Outdated Software Extractor

Extracts outdated software findings from Nessus scans, particularly plugin 66334
and other outdated software detection plugins.

Usage:
    python nessus_outdated.py scan.nessus -o outdated.csv
"""

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Optional, Dict


# Plugin IDs related to outdated software
OUTDATED_PLUGINS = {
    '66334': 'Patch Report',
    '20811': 'Microsoft Windows Installed Software Enumeration',
    '22869': 'Software Enumeration (SSH)',
    '83991': 'Outdated Third-Party Software',
    '93364': 'Unsupported Windows OS',
    '33850': 'Unix Operating System Unsupported',
    '58987': 'PHP Unsupported Version Detection',
    '58966': 'Apache HTTP Server Unsupported Version Detection',
    '55786': 'OpenSSL Unsupported',
    '56210': 'MySQL Unsupported Version Detection',
}


@dataclass
class OutdatedSoftware:
    """Represents an outdated software finding"""
    host: str
    ip: str
    software_name: str
    installed_version: str
    recommended_version: str
    plugin_id: str
    plugin_name: str
    severity: str
    port: str
    raw_output: str


def parse_outdated_software(filepath: str) -> List[OutdatedSoftware]:
    """Parse Nessus file and extract outdated software findings"""
    
    findings = []
    
    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
    except ET.ParseError as e:
        print(f"Error parsing XML: {e}", file=sys.stderr)
        sys.exit(1)
    
    severity_map = {0: 'Info', 1: 'Low', 2: 'Medium', 3: 'High', 4: 'Critical'}
    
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
            severity_num = int(item.get('severity', 0))
            port = item.get('port', '0')
            
            # Check if it's an outdated software plugin
            is_outdated = (
                plugin_id in OUTDATED_PLUGINS or
                'unsupported' in plugin_name.lower() or
                'outdated' in plugin_name.lower() or
                'obsolete' in plugin_name.lower() or
                'end of life' in plugin_name.lower() or
                'eol' in plugin_name.lower()
            )
            
            if not is_outdated:
                continue
            
            plugin_output = ''
            output_elem = item.find('plugin_output')
            if output_elem is not None and output_elem.text:
                plugin_output = output_elem.text.strip()
            
            # Try to extract software name and version from output
            software_entries = extract_software_details(plugin_output, plugin_name)
            
            if software_entries:
                for sw_name, installed_ver, recommended_ver in software_entries:
                    findings.append(OutdatedSoftware(
                        host=host_name,
                        ip=host_ip,
                        software_name=sw_name,
                        installed_version=installed_ver,
                        recommended_version=recommended_ver,
                        plugin_id=plugin_id,
                        plugin_name=plugin_name,
                        severity=severity_map.get(severity_num, 'Unknown'),
                        port=port,
                        raw_output=plugin_output[:500]
                    ))
            else:
                # Generic entry if we can't parse specifics
                findings.append(OutdatedSoftware(
                    host=host_name,
                    ip=host_ip,
                    software_name=plugin_name,
                    installed_version='See output',
                    recommended_version='Update required',
                    plugin_id=plugin_id,
                    plugin_name=plugin_name,
                    severity=severity_map.get(severity_num, 'Unknown'),
                    port=port,
                    raw_output=plugin_output[:500]
                ))
    
    return findings


def extract_software_details(output: str, plugin_name: str) -> List[tuple]:
    """Extract software name, installed version, and recommended version from plugin output"""
    
    entries = []
    
    # Pattern for "Software : Version" style
    version_pattern = r'(?:Installed|Current|Detected)\s+(?:version|release)?\s*:?\s*([^\n]+)'
    
    # Pattern for patch report style
    patch_pattern = r'([^:]+?):\s*\n?\s*(?:Installed|Current)\s+version\s*:?\s*([^\n]+)'
    
    # Try patch report pattern
    patch_matches = re.findall(patch_pattern, output, re.IGNORECASE | re.MULTILINE)
    for match in patch_matches:
        sw_name = match[0].strip()
        installed = match[1].strip()
        entries.append((sw_name, installed, 'Update to latest'))
    
    # If no matches, try simpler pattern
    if not entries:
        version_matches = re.findall(version_pattern, output, re.IGNORECASE)
        for match in version_matches:
            installed = match.strip()
            # Use plugin name as software name
            sw_name = re.sub(r'\s*(Unsupported|Outdated|Detection|Version).*', '', plugin_name, flags=re.IGNORECASE)
            entries.append((sw_name, installed, 'Update to latest'))
    
    return entries


def output_csv(findings: List[OutdatedSoftware], filepath: str):
    """Output findings to CSV"""
    
    fieldnames = [
        'host', 'ip', 'software_name', 'installed_version', 
        'recommended_version', 'severity', 'plugin_id', 'port'
    ]
    
    with open(filepath, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
        writer.writeheader()
        for finding in findings:
            writer.writerow(asdict(finding))
    
    print(f"Written {len(findings)} findings to {filepath}")


def output_json(findings: List[OutdatedSoftware], filepath: str):
    """Output findings to JSON"""
    
    data = [asdict(f) for f in findings]
    
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)
    
    print(f"Written {len(findings)} findings to {filepath}")


def print_summary(findings: List[OutdatedSoftware]):
    """Print summary of outdated software"""
    
    by_software = defaultdict(list)
    by_host = defaultdict(list)
    
    for f in findings:
        by_software[f.software_name].append(f)
        by_host[f.host].append(f)
    
    print("\n" + "="*50)
    print("OUTDATED SOFTWARE SUMMARY")
    print("="*50)
    print(f"\nTotal Findings: {len(findings)}")
    print(f"Unique Software: {len(by_software)}")
    print(f"Affected Hosts: {len(by_host)}")
    
    print("\nTop Outdated Software:")
    sorted_sw = sorted(by_software.items(), key=lambda x: len(x[1]), reverse=True)
    for sw_name, sw_findings in sorted_sw[:15]:
        hosts = len(set(f.host for f in sw_findings))
        print(f"  {sw_name[:40]:40} - {hosts} hosts")
    
    print("\nMost Affected Hosts:")
    sorted_hosts = sorted(by_host.items(), key=lambda x: len(x[1]), reverse=True)
    for host, host_findings in sorted_hosts[:10]:
        print(f"  {host:30} - {len(host_findings)} outdated items")


def main():
    parser = argparse.ArgumentParser(
        description='Extract outdated software findings from Nessus scans'
    )
    
    parser.add_argument('nessus_file', help='Path to .nessus file')
    parser.add_argument('-o', '--output', help='Output file path')
    parser.add_argument('-f', '--format', choices=['csv', 'json'], 
                       default='csv', help='Output format (default: csv)')
    parser.add_argument('--summary', action='store_true',
                       help='Print summary only')
    
    args = parser.parse_args()
    
    if not Path(args.nessus_file).exists():
        print(f"Error: File not found: {args.nessus_file}", file=sys.stderr)
        sys.exit(1)
    
    print(f"Parsing {args.nessus_file}...", file=sys.stderr)
    findings = parse_outdated_software(args.nessus_file)
    print(f"Found {len(findings)} outdated software findings", file=sys.stderr)
    
    if args.summary or not args.output:
        print_summary(findings)
    
    if args.output:
        if args.format == 'csv':
            output_csv(findings, args.output)
        else:
            output_json(findings, args.output)


if __name__ == '__main__':
    main()
