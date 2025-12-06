"""
DNS Reconnaissance Module
Perform comprehensive DNS enumeration.
"""
import socket
from typing import Dict, List, Any
from .scanner import BaseScanner

try:
    import dns.resolver
    import dns.reversename
    import dns.zone
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False


class DNSRecon(BaseScanner):
    """DNS Reconnaissance scanner."""
    
    RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR", "SRV"]
    
    @property
    def name(self) -> str:
        return "DNS Recon"
    
    def __init__(self, target: str, threads: int = 10, timeout: int = 5):
        super().__init__(target, threads, timeout)
        self.target = self._clean_domain(target)
        if DNS_AVAILABLE:
            self.resolver = dns.resolver.Resolver()
            self.resolver.timeout = timeout
            self.resolver.lifetime = timeout
    
    def _clean_domain(self, domain: str) -> str:
        """Clean domain name."""
        domain = domain.lower().strip()
        if domain.startswith("http://"):
            domain = domain[7:]
        elif domain.startswith("https://"):
            domain = domain[8:]
        return domain.split("/")[0]
    
    def scan(self) -> List[Dict[str, Any]]:
        """Perform DNS reconnaissance."""
        results = []
        
        if not DNS_AVAILABLE:
            # Fallback to socket-based resolution
            return self._basic_dns_lookup()
        
        self.total_tasks = len(self.RECORD_TYPES) + 2  # +2 for zone transfer and reverse
        
        # Query each record type
        for rtype in self.RECORD_TYPES:
            if self.should_stop():
                break
            result = self._query_record(rtype)
            if result:
                results.append(result)
                self.add_result(result)
            self.update_progress(f"Querying {rtype} records...")
        
        # Try zone transfer
        zone_result = self._try_zone_transfer()
        if zone_result:
            results.append(zone_result)
        self.update_progress("Attempting zone transfer...")
        
        # Reverse DNS lookup
        reverse_result = self._reverse_lookup()
        if reverse_result:
            results.append(reverse_result)
        self.update_progress("Reverse DNS lookup...")
        
        return results
    
    def _query_record(self, record_type: str) -> Dict[str, Any]:
        """Query a specific DNS record type."""
        try:
            answers = self.resolver.resolve(self.target, record_type)
            records = []
            for rdata in answers:
                records.append(str(rdata))
            
            if records:
                return {
                    "record_type": record_type,
                    "domain": self.target,
                    "records": records,
                    "ttl": answers.rrset.ttl if answers.rrset else None
                }
        except dns.resolver.NoAnswer:
            pass
        except dns.resolver.NXDOMAIN:
            pass
        except dns.resolver.NoNameservers:
            pass
        except Exception:
            pass
        return None
    
    def _try_zone_transfer(self) -> Dict[str, Any]:
        """Attempt zone transfer (AXFR)."""
        try:
            ns_records = self.resolver.resolve(self.target, "NS")
            for ns in ns_records:
                ns_str = str(ns).rstrip(".")
                try:
                    zone = dns.zone.from_xfr(dns.query.xfr(ns_str, self.target, timeout=5))
                    records = []
                    for name, node in zone.nodes.items():
                        records.append(str(name))
                    
                    if records:
                        return {
                            "record_type": "AXFR",
                            "domain": self.target,
                            "nameserver": ns_str,
                            "records": records[:50],  # Limit records
                            "vulnerable": True
                        }
                except:
                    continue
        except:
            pass
        return None
    
    def _reverse_lookup(self) -> Dict[str, Any]:
        """Perform reverse DNS lookup."""
        try:
            # First get the IP
            ip = socket.gethostbyname(self.target)
            addr = dns.reversename.from_address(ip)
            answers = self.resolver.resolve(addr, "PTR")
            
            hostnames = [str(rdata).rstrip(".") for rdata in answers]
            if hostnames:
                return {
                    "record_type": "PTR",
                    "ip": ip,
                    "hostnames": hostnames
                }
        except:
            pass
        return None
    
    def _basic_dns_lookup(self) -> List[Dict[str, Any]]:
        """Fallback basic DNS lookup using socket."""
        results = []
        try:
            ip = socket.gethostbyname(self.target)
            results.append({
                "record_type": "A",
                "domain": self.target,
                "records": [ip]
            })
            
            # Try to get all IPs
            _, _, ips = socket.gethostbyname_ex(self.target)
            if len(ips) > 1:
                results[0]["records"] = ips
        except:
            pass
        return results
