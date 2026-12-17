"""
Team 4 Starter Script: network_ip_filter.py
Purpose: Validate IP addresses, filter out private RFC 1918 traffic, and output external threats.
"""

import ipaddress
import sys

def filter_external_ips(input_file: str, output_file: str):
    external_ips = set()
    internal_count = 0
    invalid_count = 0
    # Determines the IP ranges that belong to DMZ or Management Network
    dmz_network = ipaddress.ip_network("198.51.100.0/24")
    management_network = ipaddress.ip_network("10.50.0.0/16")

    try:
        with open(input_file, "r", encoding="utf-8", errors="replace") as fin:
            print(f"\nAnalyzing IP addresses from: {input_file}...")

           # Parses the lines cleanily. If raw_token is empty, skips the entire for cycle and jumps to the next line after it. 
            for line in fin:
                raw_token = line.strip()
                if not raw_token:
                    continue
                
                try:
                    # 1- Parse and validate using Python ipaddress module
                    ip_obj = ipaddress.ip_address(raw_token)
                    
                    # 2- Check if IP is private (RFC 1918), loopback or belongs to either dmz network or management network
                    if (ip_obj.is_private or ip_obj.is_multicast or ip_obj.is_loopback or ip_obj in dmz_network or ip_obj in management_network):
                        internal_count += 1
                    else:
                        # Retain only external public internet IPs
                        external_ips.add(str(ip_obj))
                        
                except ValueError:
                    invalid_count += 1
                    print(f"  ❌ Skipped invalid token: {raw_token}")

        # 3- Creates external_threats.txt and writes external threat IPs to output file
        with open(output_file, "w", encoding="utf-8") as fout:
            for ext_ip in sorted(external_ips):
                fout.write(ext_ip + "\n")

        print("\n================ Analysis Complete: ================")
        print(f"  ✅ Filtered out {internal_count} internal/private IPs")
        print(f"  ✅ Found {len(external_ips)} external internet threats")
        print(f"  ✅ Threat list saved to: {output_file}\n")

    # If input_file "sample_input.log" isn't found
    except FileNotFoundError:
        print(f"\n❌ Error: Could not find '{input_file}'. Ensure the file exists.\n")
        sys.exit(1)

if __name__ == "__main__":
    filter_external_ips("sample_input.log", "external_threats.txt")