#!/usr/bin/env python3
"""
Netrinix Reconnaissance & Enumeration Suite (NRES)
Advanced security assessment tool for professional red team operations
Copyright (c) 2023 Netrinix Security Team. All rights reserved.
"""

import argparse
import socket
import subprocess
import sys
import os
import json
import requests
import ipaddress
import threading
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

class NetrinixSecurityTool:
    def __init__(self):
        self.banner = """
        \033[94m
        ╔══════════════════════════════════════════════════════════════╗
        ║                  NETRINIX SECURITY TEAM                      ║
        ║         RECONNAISSANCE & ENUMERATION SUITE (NRES)            ║
        ║                 Advanced Red Teaming Tool                    ║
        ║      For authorized security testing purposes only           ║
        ╚══════════════════════════════════════════════════════════════╝
        \033[0m
        """
        self.results = {}
        
    def print_banner(self):
        print(self.banner)
        print(f"[*] Initialized at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("[*] Legal Disclaimer: This tool is to be used only on systems you have explicit permission to test\n")
        
    def validate_ip(self, ip):
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
            
    def validate_domain(self, domain):
        try:
            socket.gethostbyname(domain)
            return True
        except socket.error:
            return False
            
    def host_discovery(self, target, method='ping'):
        """Perform host discovery using various methods"""
        print(f"[*] Performing host discovery on {target}")
        
        alive_hosts = []
        
        if method == 'ping':
            try:
                if os.name == 'nt':  # Windows
                    command = ['ping', '-n', '1', '-w', '1000', target]
                else:  # Unix/Linux
                    command = ['ping', '-c', '1', '-W', '1', target]
                    
                result = subprocess.run(command, capture_output=True, text=True)
                if result.returncode == 0:
                    alive_hosts.append(target)
            except Exception as e:
                print(f"[-] Error during ping: {e}")
                
        self.results['host_discovery'] = alive_hosts
        return alive_hosts
        
    def port_scan(self, target, ports='1-1024', threads=100):
        """Perform TCP port scanning"""
        print(f"[*] Scanning ports {ports} on {target}")
        
        open_ports = []
        
        # Parse port range
        if '-' in ports:
            start_port, end_port = map(int, ports.split('-'))
            port_list = range(start_port, end_port + 1)
        else:
            port_list = [int(p) for p in ports.split(',')]
            
        def scan_port(port):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(1)
                    result = s.connect_ex((target, port))
                    if result == 0:
                        print(f"[+] Port {port} is open")
                        open_ports.append(port)
            except Exception:
                pass
                
        with ThreadPoolExecutor(max_workers=threads) as executor:
            executor.map(scan_port, port_list)
            
        self.results['port_scan'] = open_ports
        return open_ports
        
    def service_detection(self, target, ports):
        """Attempt to identify services on open ports"""
        print(f"[*] Performing service detection on {target}")
        
        services = {}
        
        for port in ports:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(2)
                    s.connect((target, port))
                    
                    # Try to receive banner
                    try:
                        banner = s.recv(1024).decode().strip()
                        if banner:
                            services[port] = banner
                            print(f"[+] Port {port}: {banner}")
                    except:
                        # If we can't get a banner, try to guess based on port number
                        common_ports = {
                            21: 'FTP',
                            22: 'SSH',
                            23: 'Telnet',
                            25: 'SMTP',
                            53: 'DNS',
                            80: 'HTTP',
                            110: 'POP3',
                            143: 'IMAP',
                            443: 'HTTPS',
                            445: 'SMB',
                            3389: 'RDP'
                        }
                        if port in common_ports:
                            services[port] = common_ports[port]
                            print(f"[+] Port {port}: {common_ports[port]}")
            except:
                continue
                
        self.results['service_detection'] = services
        return services
        
    def directory_enumeration(self, target, wordlist=None):
        """Perform basic directory enumeration if target is a web server"""
        print(f"[*] Performing directory enumeration on {target}")
        
        found_directories = []
        
        # Default wordlist if none provided
        if not wordlist:
            directories = [
                'admin', 'login', 'wp-admin', 'administrator', 
                'test', 'backup', 'uploads', 'images'
            ]
        else:
            try:
                with open(wordlist, 'r') as f:
                    directories = [line.strip() for line in f]
            except:
                print("[-] Could not read wordlist file")
                return found_directories
                
        # Check if target is a web server
        try:
            response = requests.get(f"http://{target}", timeout=5)
            if response.status_code not in [200, 301, 302, 403]:
                print("[-] Target doesn't appear to be a web server")
                return found_directories
        except:
            print("[-] Target doesn't appear to be a web server")
            return found_directories
            
        def check_directory(directory):
            try:
                url = f"http://{target}/{directory}"
                response = requests.get(url, timeout=3)
                if response.status_code in [200, 301, 302, 403]:
                    print(f"[+] Found directory: /{directory} ({response.status_code})")
                    found_directories.append((directory, response.status_code))
            except:
                pass
                
        with ThreadPoolExecutor(max_workers=20) as executor:
            executor.map(check_directory, directories)
            
        self.results['directory_enumeration'] = found_directories
        return found_directories
        
    def save_results(self, filename=None):
        """Save results to a JSON file"""
        if not filename:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'nres_scan_{timestamp}.json'
            
        with open(filename, 'w') as f:
            json.dump(self.results, f, indent=4)
            
        print(f"[+] Results saved to {filename}")
        return filename

def main():
    tool = NetrinixSecurityTool()
    tool.print_banner()
    
    parser = argparse.ArgumentParser(description='Netrinix Reconnaissance & Enumeration Suite')
    parser.add_argument('target', help='Target IP address or domain')
    parser.add_argument('-p', '--ports', default='1-1024', help='Ports to scan (e.g., 1-1000 or 22,80,443)')
    parser.add_argument('-t', '--threads', type=int, default=100, help='Number of threads for scanning')
    parser.add_argument('-A', '--all', action='store_true', help='Perform all scans')
    parser.add_argument('-H', '--host-discovery', action='store_true', help='Perform host discovery')
    parser.add_argument('-P', '--port-scan', action='store_true', help='Perform port scanning')
    parser.add_argument('-S', '--service-detection', action='store_true', help='Perform service detection')
    parser.add_argument('-D', '--directory-enum', action='store_true', help='Perform directory enumeration')
    parser.add_argument('-o', '--output', help='Output file name')
    
    args = parser.parse_args()
    
    # Validate target
    if not tool.validate_ip(args.target) and not tool.validate_domain(args.target):
        print("[-] Invalid target IP or domain")
        sys.exit(1)
        
    # Determine which scans to run
    if args.all:
        args.host_discovery = True
        args.port_scan = True
        args.service_detection = True
        args.directory_enum = True
        
    # Perform selected scans
    if args.host_discovery:
        alive_hosts = tool.host_discovery(args.target)
        if not alive_hosts:
            print("[-] Target appears to be down")
            sys.exit(1)
            
    if args.port_scan:
        open_ports = tool.port_scan(args.target, args.ports, args.threads)
        if not open_ports:
            print("[-] No open ports found")
            
    if args.service_detection and 'port_scan' in tool.results:
        if tool.results['port_scan']:
            tool.service_detection(args.target, tool.results['port_scan'])
            
    if args.directory_enum:
        tool.directory_enumeration(args.target)
        
    # Save results
    if tool.results:
        output_file = tool.save_results(args.output)
        print(f"\n[+] Scan completed. Results saved to {output_file}")
    else:
        print("[-] No scans were performed")
        
    print("\n[+] Netrinix Security Team - Advanced Threat Assessment")
    print("[+] www.netrinix.com")

if __name__ == '__main__':
    main()
