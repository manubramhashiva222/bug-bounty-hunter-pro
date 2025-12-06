"""
Subdomain Enumeration Scanner
Discovers subdomains using DNS brute-forcing and certificate transparency.
"""
import socket
import ssl
import json
import requests
from typing import Dict, List, Any
from .scanner import BaseScanner


class SubdomainScanner(BaseScanner):
    """Subdomain enumeration scanner."""
    
    COMMON_SUBDOMAINS = [
        "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
        "dns", "dns1", "dns2", "mx", "mx1", "mx2", "api", "dev", "staging", "test",
        "admin", "portal", "blog", "shop", "store", "app", "mobile", "m", "cdn",
        "static", "assets", "img", "images", "css", "js", "media", "video", "vpn",
        "remote", "gateway", "proxy", "mail2", "email", "cloud", "backup", "db",
        "database", "mysql", "sql", "mongo", "redis", "elastic", "search", "log",
        "logs", "monitor", "status", "health", "metrics", "grafana", "kibana",
        "jenkins", "ci", "cd", "git", "gitlab", "github", "bitbucket", "svn",
        "repo", "registry", "docker", "k8s", "kubernetes", "aws", "azure", "gcp",
        "s3", "storage", "files", "upload", "download", "docs", "wiki", "help",
        "support", "ticket", "crm", "erp", "hr", "finance", "billing", "pay",
        "payment", "checkout", "cart", "order", "orders", "inventory", "product",
        "products", "catalog", "category", "auth", "login", "sso", "oauth", "ldap",
        "ad", "directory", "user", "users", "account", "accounts", "profile",
        "member", "members", "customer", "customers", "client", "partner", "vendor",
        "demo", "sandbox", "uat", "qa", "production", "prod", "live", "beta",
        "alpha", "internal", "intranet", "extranet", "secure", "ssl", "https",
        "old", "new", "v1", "v2", "api-v1", "api-v2", "rest", "graphql", "ws",
        "websocket", "socket", "chat", "forum", "community", "social", "feed",
        "news", "press", "events", "calendar", "booking", "reservation", "hotel"
    ]
    
    @property
    def name(self) -> str:
        return "Subdomain Scanner"
    
    def __init__(self, target: str, threads: int = 20, timeout: int = 3, 
                 wordlist: List[str] = None, use_crt: bool = True):
        super().__init__(target, threads, timeout)
        self.wordlist = wordlist or self.COMMON_SUBDOMAINS
        self.use_crt = use_crt
        self.target = self._clean_domain(target)
    
    def _clean_domain(self, domain: str) -> str:
        """Clean and extract base domain."""
        domain = domain.lower().strip()
        if domain.startswith("http://"):
            domain = domain[7:]
        elif domain.startswith("https://"):
            domain = domain[8:]
        domain = domain.split("/")[0]
        if domain.startswith("www."):
            domain = domain[4:]
        return domain
    
    def scan(self) -> List[Dict[str, Any]]:
        """Perform subdomain enumeration."""
        results = []
        
        # First try certificate transparency
        if self.use_crt:
            self.update_progress("Checking certificate transparency...")
            crt_results = self._check_crt_sh()
            results.extend(crt_results)
        
        # Then DNS brute force
        self.update_progress("Starting DNS brute force...")
        subdomains_to_check = [f"{sub}.{self.target}" for sub in self.wordlist]
        brute_results = self.run_threaded(subdomains_to_check, self._check_subdomain)
        
        # Combine and deduplicate
        seen = set()
        unique_results = []
        for r in results + brute_results:
            if r and r.get("subdomain") not in seen:
                seen.add(r["subdomain"])
                unique_results.append(r)
        
        return unique_results
    
    def _check_subdomain(self, subdomain: str) -> Dict[str, Any]:
        """Check if subdomain resolves."""
        if self.should_stop():
            return None
        try:
            ip = socket.gethostbyname(subdomain)
            return {
                "subdomain": subdomain,
                "ip": ip,
                "source": "dns_bruteforce",
                "status": "active"
            }
        except socket.gaierror:
            return None
        except Exception:
            return None
    
    def _check_crt_sh(self) -> List[Dict[str, Any]]:
        """Check certificate transparency logs via crt.sh."""
        results = []
        try:
            url = f"https://crt.sh/?q=%.{self.target}&output=json"
            response = requests.get(url, timeout=15)
            if response.status_code == 200:
                data = response.json()
                seen = set()
                for entry in data:
                    name = entry.get("name_value", "")
                    for sub in name.split("\n"):
                        sub = sub.strip().lower()
                        if sub and sub.endswith(self.target) and sub not in seen:
                            seen.add(sub)
                            # Verify it resolves
                            try:
                                ip = socket.gethostbyname(sub)
                                results.append({
                                    "subdomain": sub,
                                    "ip": ip,
                                    "source": "crt.sh",
                                    "status": "active"
                                })
                            except:
                                pass
        except Exception as e:
            if self.on_error:
                self.on_error(f"CRT.sh error: {str(e)}")
        return results
