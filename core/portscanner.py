"""
Port Scanner Module
Fast multi-threaded TCP port scanner with service detection.
"""
import socket
from typing import Dict, List, Any
from .scanner import BaseScanner


class PortScanner(BaseScanner):
    """TCP Port Scanner with service detection."""
    
    # Common ports and their typical services
    COMMON_PORTS = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
        143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
        1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
        5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Proxy",
        8443: "HTTPS-Alt", 27017: "MongoDB", 9200: "Elasticsearch",
        11211: "Memcached", 6443: "Kubernetes", 2379: "etcd"
    }
    
    TOP_PORTS = [
        20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
        993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 6379, 8000,
        8080, 8443, 8888, 9000, 9090, 9200, 9300, 27017, 11211, 6443
    ]
    
    @property
    def name(self) -> str:
        return "Port Scanner"
    
    def __init__(self, target: str, ports: List[int] = None, 
                 threads: int = 100, timeout: int = 1, scan_all: bool = False):
        super().__init__(target, threads, timeout)
        if scan_all:
            self.ports = list(range(1, 65536))
        elif ports:
            self.ports = ports
        else:
            self.ports = self.TOP_PORTS
        self.target = self._resolve_target(target)
    
    def _resolve_target(self, target: str) -> str:
        """Resolve hostname to IP if needed."""
        target = target.lower().strip()
        if target.startswith("http://"):
            target = target[7:]
        elif target.startswith("https://"):
            target = target[8:]
        target = target.split("/")[0].split(":")[0]
        
        try:
            return socket.gethostbyname(target)
        except:
            return target
    
    def scan(self) -> List[Dict[str, Any]]:
        """Perform port scan."""
        self.update_progress(f"Scanning {len(self.ports)} ports...")
        return self.run_threaded(self.ports, self._scan_port)
    
    def _scan_port(self, port: int) -> Dict[str, Any]:
        """Scan a single port."""
        if self.should_stop():
            return None
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.target, port))
            
            if result == 0:
                service = self.COMMON_PORTS.get(port, "Unknown")
                banner = self._grab_banner(sock, port)
                sock.close()
                
                return {
                    "port": port,
                    "state": "open",
                    "service": service,
                    "banner": banner,
                    "ip": self.target
                }
            sock.close()
        except socket.timeout:
            pass
        except Exception:
            pass
        return None
    
    def _grab_banner(self, sock: socket.socket, port: int) -> str:
        """Attempt to grab service banner."""
        try:
            # HTTP-like ports
            if port in [80, 8080, 8000, 8888, 443, 8443]:
                sock.send(b"HEAD / HTTP/1.1\r\nHost: target\r\n\r\n")
            else:
                sock.send(b"\r\n")
            
            sock.settimeout(2)
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            # Get first line only
            return banner.split("\n")[0][:100] if banner else ""
        except:
            return ""
    
    def scan_range(self, start: int, end: int) -> List[Dict[str, Any]]:
        """Scan a range of ports."""
        self.ports = list(range(start, end + 1))
        return self.scan()
