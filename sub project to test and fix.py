import socket  # https://docs.python.org/3/library/socket.html
import sys
from datetime import datetime
import threading  # https://docs.python.org/3/library/threading.html
from queue import Queue  # https://docs.python.org/3/library/queue.html

# Port information database
# Reference: https://www.iana.org/assignments/service-names-port-numbers
# Security guidelines: https://owasp.org/
PORT_INFO = {
    21: {"service": "FTP", "risk": "HIGH", "tip": "FTP transmits credentials in plaintext. Use SFTP or FTPS instead."},
    # https://datatracker.ietf.org/doc/html/rfc959
    22: {"service": "SSH", "risk": "MEDIUM", "tip": "Ensure strong passwords, disable root login, and use key-based authentication."},
    # https://datatracker.ietf.org/doc/html/rfc4253
    23: {"service": "Telnet", "risk": "CRITICAL", "tip": "Telnet is unencrypted! Replace with SSH immediately."},
    # https://datatracker.ietf.org/doc/html/rfc854
    25: {"service": "SMTP", "risk": "MEDIUM", "tip": "Ensure proper authentication and use TLS/SSL encryption."},
    # https://datatracker.ietf.org/doc/html/rfc5321
    53: {"service": "DNS", "risk": "LOW", "tip": "Ensure DNS server is properly configured to prevent DNS amplification attacks."},
    # https://datatracker.ietf.org/doc/html/rfc1035
    80: {"service": "HTTP", "risk": "MEDIUM", "tip": "HTTP is unencrypted. Use HTTPS (port 443) for sensitive data."},
    # https://datatracker.ietf.org/doc/html/rfc2616
    110: {"service": "POP3", "risk": "MEDIUM", "tip": "POP3 can transmit passwords in plaintext. Use POP3S (995) instead."},
    # https://datatracker.ietf.org/doc/html/rfc1939
    143: {"service": "IMAP", "risk": "MEDIUM", "tip": "Use IMAPS (993) for encrypted email access."},
    # https://datatracker.ietf.org/doc/html/rfc3501
    443: {"service": "HTTPS", "risk": "LOW", "tip": "Ensure valid SSL/TLS certificates and disable weak cipher suites."},
    # https://datatracker.ietf.org/doc/html/rfc2818
    # https://ssl-config.mozilla.org/
    445: {"service": "SMB", "risk": "HIGH", "tip": "SMB has known vulnerabilities. Keep patched and restrict access."},
    # https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2017-0144
    3306: {"service": "MySQL", "risk": "HIGH", "tip": "Never expose database to internet. Use firewall rules and strong passwords."},
    # https://dev.mysql.com/doc/refman/8.0/en/security-guidelines.html
    3389: {"service": "RDP", "risk": "HIGH", "tip": "RDP is frequently targeted. Use VPN, strong passwords, and enable NLA."},
    # https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2019-0708
    5432: {"service": "PostgreSQL", "risk": "HIGH", "tip": "Database should not be internet-facing. Use authentication and SSL."},
    # https://www.postgresql.org/docs/current/security.html
    5900: {"service": "VNC", "risk": "HIGH", "tip": "VNC can be insecure. Use strong passwords and SSH tunneling."},
    6379: {"service": "Redis", "risk": "HIGH", "tip": "Redis has no default authentication. Configure requirepass and bind to localhost."},
    # https://redis.io/docs/management/security/
    8080: {"service": "HTTP-Proxy", "risk": "MEDIUM", "tip": "Alternative HTTP port. Ensure proper authentication if public-facing."},
    27017: {"service": "MongoDB", "risk": "HIGH", "tip": "Enable authentication and don't expose to internet without proper security."}
    # https://www.mongodb.com/docs/manual/security/
}

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]

class PortScanner:
    # Threading pattern: https://realpython.com/intro-to-python-threading/
    # Producer-Consumer pattern: https://en.wikipedia.org/wiki/Producer%E2%80%93consumer_problem
    
    def __init__(self, target, ports=None, timeout=1, threads=50):
        self.target = target
        self.ports = ports if ports else COMMON_PORTS
        self.timeout = timeout
        self.threads = threads
        self.open_ports = []
        self.queue = Queue()
        self.lock = threading.Lock()  # https://docs.python.org/3/library/threading.html#lock-objects
        
    def resolve_target(self):
        # DNS resolution: https://datatracker.ietf.org/doc/html/rfc1035
        try:
            return socket.gethostbyname(self.target)
        except socket.gaierror:
            print(f"[!] Error: Unable to resolve hostname '{self.target}'")
            sys.exit(1)
    
    def scan_port(self, port):
        # TCP handshake: https://datatracker.ietf.org/doc/html/rfc793
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.target_ip, port))
            
            if result == 0:
                with self.lock:
                    self.open_ports.append(port)
                    service_name = self.get_service_name(port)
                    print(f"[+] Port {port} is OPEN - {service_name}")
            
            sock.close()
        except socket.error:
            pass
        except KeyboardInterrupt:
            sys.exit(0)
    
    def get_service_name(self, port):
        if port in PORT_INFO:
            return PORT_INFO[port]["service"]
        try:
            return socket.getservbyport(port)
        except:
            return "Unknown"
    
    def worker(self):
        # Thread pool pattern: https://en.wikipedia.org/wiki/Thread_pool
        while True:
            port = self.queue.get()
            if port is None:
                break
            self.scan_port(port)
            self.queue.task_done()
    
    def scan(self):
        print("\n" + "="*60)
        print(f"Port Scanner - Target: {self.target}")
        print("="*60)
        
        self.target_ip = self.resolve_target()
        print(f"[*] Resolved to IP: {self.target_ip}")
        print(f"[*] Scanning {len(self.ports)} ports...")
        print(f"[*] Scan started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("-"*60 + "\n")
        
        threads = []
        for _ in range(self.threads):
            t = threading.Thread(target=self.worker)
            t.start()
            threads.append(t)
        
        for port in self.ports:
            self.queue.put(port)
        
        self.queue.join()
        
        for _ in range(self.threads):
            self.queue.put(None)
        for t in threads:
            t.join()
        
        print("\n" + "-"*60)
        print(f"[*] Scan completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"[*] Found {len(self.open_ports)} open ports")
        
        return self.open_ports
    
    def vulnerability_check(self):
        # CVSS scoring: https://www.first.org/cvss/
        # OWASP risk rating: https://owasp.org/www-community/OWASP_Risk_Rating_Methodology
        
        if not self.open_ports:
            print("\n[*] No open ports found. System appears well-protected!")
            return
        
        print("\n" + "="*60)
        print("VULNERABILITY ASSESSMENT")
        print("="*60 + "\n")
        
        critical = []
        high = []
        medium = []
        low = []
        
        for port in sorted(self.open_ports):
            if port in PORT_INFO:
                info = PORT_INFO[port]
                risk = info["risk"]
                
                if risk == "CRITICAL":
                    critical.append(port)
                elif risk == "HIGH":
                    high.append(port)
                elif risk == "MEDIUM":
                    medium.append(port)
                else:
                    low.append(port)
                
                print(f"Port {port} - {info['service']} [{risk} RISK]")
                print(f"  → {info['tip']}\n")
        
        print("="*60)
        print("RISK SUMMARY")
        print("="*60)
        if critical:
            print(f"[!] CRITICAL: {len(critical)} port(s) - {critical}")
        if high:
            print(f"[!] HIGH:     {len(high)} port(s) - {high}")
        if medium:
            print(f"[!] MEDIUM:   {len(medium)} port(s) - {medium}")
        if low:
            print(f"[*] LOW:      {len(low)} port(s) - {low}")
        
        # Security best practices: https://www.cisecurity.org/controls
        print("\n" + "="*60)
        print("RECOMMENDATIONS")
        print("="*60)
        print("1. Close unnecessary ports using firewall rules")
        print("2. Update all services to latest secure versions")
        print("3. Use strong authentication mechanisms")
        print("4. Enable encryption where possible (TLS/SSL)")
        print("5. Implement intrusion detection systems (IDS)")
        print("6. Regular security audits and penetration testing")
        print("="*60)


def main():
    # Legal reference: https://www.law.cornell.edu/uscode/text/18/1030 (CFAA - US)
    # Ethical hacking: https://www.eccouncil.org/ethical-hacking/
    
    print("""
    ╔═══════════════════════════════════════════════════════╗
    ║     PORT SCANNER & VULNERABILITY CHECKER v1.0         ║
    ║              For Educational Purposes Only            ║
    ╚═══════════════════════════════════════════════════════╝
    """)
    
    target = input("Enter target IP or domain (e.g., 192.168.1.1 or example.com): ").strip()
    
    if not target:
        print("[!] Error: No target specified!")
        sys.exit(1)
    
    print("\nScan Options:")
    print("1. Quick Scan (Common ports)")
    print("2. Custom Port Range")
    
    choice = input("\nSelect option (1 or 2): ").strip()
    
    ports = COMMON_PORTS
    if choice == "2":
        try:
            start = int(input("Enter start port: "))
            end = int(input("Enter end port: "))
            ports = range(start, end + 1)
        except ValueError:
            print("[!] Invalid input. Using common ports.")
    
    print("\n" + "!"*60)
    print("WARNING: Only scan systems you own or have permission to test!")
    print("Unauthorized port scanning may be illegal in your jurisdiction.")
    print("!"*60)
    
    confirm = input("\nDo you have authorization to scan this target? (yes/no): ").strip().lower()
    if confirm != "yes":
        print("\n[!] Scan cancelled. Always obtain proper authorization!")
        sys.exit(0)
    
    try:
        scanner = PortScanner(target, ports=ports)
        scanner.scan()
        scanner.vulnerability_check()
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user!")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()

# Additional resources:
# NMAP reference: https://nmap.org/book/man.html
# Python security: https://realpython.com/python-sockets/
# Network programming: https://beej.us/guide/bgnet/
# OWASP testing guide: https://owasp.org/www-project-web-security-testing-guide/