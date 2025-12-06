"""
Vulnerability Scanner Module
Check for common web vulnerabilities.
"""
import re
import requests
from urllib.parse import urljoin, urlparse
from typing import Dict, List, Any
from .scanner import BaseScanner


class VulnScanner(BaseScanner):
    """Basic vulnerability scanner."""
    
    @property
    def name(self) -> str:
        return "Vulnerability Scanner"
    
    def __init__(self, target: str, threads: int = 5, timeout: int = 10):
        super().__init__(target, threads, timeout)
        self.target = self._normalize_url(target)
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        })
    
    def _normalize_url(self, url: str) -> str:
        """Normalize URL."""
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        return url
    
    def scan(self) -> List[Dict[str, Any]]:
        """Run vulnerability checks."""
        results = []
        
        checks = [
            ("CORS Misconfiguration", self._check_cors),
            ("Sensitive Files", self._check_sensitive_files),
            ("Information Disclosure", self._check_info_disclosure),
            ("Clickjacking", self._check_clickjacking),
            ("HTTP Methods", self._check_http_methods),
            ("Directory Listing", self._check_directory_listing),
            ("Server Banners", self._check_server_banners),
            ("Cookie Security", self._check_cookies),
        ]
        
        self.total_tasks = len(checks)
        
        for name, check_func in checks:
            if self.should_stop():
                break
            
            self.update_progress(f"Checking {name}...")
            
            try:
                check_results = check_func()
                for result in check_results:
                    results.append(result)
                    if result.get("severity") in ["high", "medium"]:
                        self.add_result(result)
            except Exception as e:
                pass
        
        return results
    
    def _check_cors(self) -> List[Dict[str, Any]]:
        """Check for CORS misconfigurations."""
        results = []
        
        try:
            # Test with arbitrary origin
            headers = {"Origin": "https://evil-attacker.com"}
            response = self.session.get(self.target, headers=headers, 
                                        timeout=self.timeout, verify=False)
            
            acao = response.headers.get("Access-Control-Allow-Origin", "")
            acac = response.headers.get("Access-Control-Allow-Credentials", "").lower()
            
            if acao == "https://evil-attacker.com":
                severity = "high" if acac == "true" else "medium"
                results.append({
                    "vulnerability": "CORS Misconfiguration",
                    "description": "Server reflects arbitrary Origin header",
                    "severity": severity,
                    "evidence": f"Origin reflected: {acao}, Credentials: {acac}",
                    "recommendation": "Implement strict origin validation"
                })
            elif acao == "*":
                results.append({
                    "vulnerability": "CORS Wildcard",
                    "description": "Server allows any origin",
                    "severity": "medium" if acac != "true" else "high",
                    "evidence": f"ACAO: *, Credentials: {acac}",
                    "recommendation": "Restrict allowed origins"
                })
            
            # Test null origin
            headers = {"Origin": "null"}
            response = self.session.get(self.target, headers=headers,
                                        timeout=self.timeout, verify=False)
            acao = response.headers.get("Access-Control-Allow-Origin", "")
            
            if acao == "null":
                results.append({
                    "vulnerability": "CORS Null Origin",
                    "description": "Server allows null origin",
                    "severity": "medium",
                    "evidence": "null origin is accepted",
                    "recommendation": "Block null origin requests"
                })
                
        except Exception:
            pass
        
        return results
    
    def _check_sensitive_files(self) -> List[Dict[str, Any]]:
        """Check for sensitive files and directories."""
        results = []
        
        sensitive_paths = [
            (".git/config", "Git config exposed"),
            (".git/HEAD", "Git HEAD exposed"),
            (".svn/entries", "SVN exposed"),
            (".env", "Environment file exposed"),
            (".htaccess", "HTAccess file exposed"),
            ("web.config", "Web.config exposed"),
            ("wp-config.php.bak", "WordPress config backup"),
            ("config.php.bak", "Config backup exposed"),
            (".DS_Store", "MacOS DS_Store file"),
            ("phpinfo.php", "PHP info page"),
            ("info.php", "PHP info page"),
            ("test.php", "Test file exposed"),
            ("debug.php", "Debug file exposed"),
            (".htpasswd", "Password file exposed"),
            ("backup.sql", "SQL backup exposed"),
            ("database.sql", "Database dump exposed"),
            ("dump.sql", "SQL dump exposed"),
            (".bash_history", "Bash history exposed"),
            ("id_rsa", "SSH private key exposed"),
            ("id_rsa.pub", "SSH public key exposed"),
        ]
        
        for path, description in sensitive_paths:
            try:
                url = urljoin(self.target, path)
                response = self.session.get(url, timeout=5, verify=False,
                                           allow_redirects=False)
                
                if response.status_code == 200:
                    # Verify it's not a generic error page
                    content = response.text.lower()
                    if "not found" not in content and "404" not in content:
                        results.append({
                            "vulnerability": "Sensitive File Exposure",
                            "description": description,
                            "severity": "high",
                            "evidence": f"Found: {url} (Status: {response.status_code})",
                            "recommendation": f"Remove or protect {path}"
                        })
            except:
                pass
        
        return results
    
    def _check_info_disclosure(self) -> List[Dict[str, Any]]:
        """Check for information disclosure."""
        results = []
        
        try:
            response = self.session.get(self.target, timeout=self.timeout, verify=False)
            content = response.text
            
            # Check for common info disclosure patterns
            patterns = [
                (r'(?i)(?:mysql|sql|database)\s+error', "SQL Error Disclosure"),
                (r'(?i)fatal\s+error.*?on\s+line\s+\d+', "PHP Error Disclosure"),
                (r'(?i)stack\s*trace|traceback', "Stack Trace Disclosure"),
                (r'(?i)exception\s+in\s+thread', "Java Exception Disclosure"),
                (r'/var/www/|/home/\w+/|C:\\\\inetpub\\\\|C:\\\\xampp\\\\', "Path Disclosure"),
                (r'(?i)<!--.*?(password|secret|key|token|api).*?-->', "Sensitive Comment"),
            ]
            
            for pattern, description in patterns:
                match = re.search(pattern, content)
                if match:
                    snippet = content[max(0, match.start()-20):match.end()+20]
                    results.append({
                        "vulnerability": "Information Disclosure",
                        "description": description,
                        "severity": "medium",
                        "evidence": snippet[:100],
                        "recommendation": "Disable verbose error messages in production"
                    })
                    
        except Exception:
            pass
        
        return results
    
    def _check_clickjacking(self) -> List[Dict[str, Any]]:
        """Check for clickjacking vulnerability."""
        results = []
        
        try:
            response = self.session.get(self.target, timeout=self.timeout, verify=False)
            headers = {k.lower(): v for k, v in response.headers.items()}
            
            has_xfo = "x-frame-options" in headers
            has_csp_fa = False
            
            csp = headers.get("content-security-policy", "")
            if "frame-ancestors" in csp.lower():
                has_csp_fa = True
            
            if not has_xfo and not has_csp_fa:
                results.append({
                    "vulnerability": "Clickjacking",
                    "description": "No X-Frame-Options or CSP frame-ancestors",
                    "severity": "medium",
                    "evidence": "Page can be embedded in iframes",
                    "recommendation": "Add X-Frame-Options: DENY or CSP frame-ancestors"
                })
                
        except Exception:
            pass
        
        return results
    
    def _check_http_methods(self) -> List[Dict[str, Any]]:
        """Check for dangerous HTTP methods."""
        results = []
        
        try:
            response = self.session.options(self.target, timeout=self.timeout, verify=False)
            allow = response.headers.get("Allow", "")
            
            dangerous = ["PUT", "DELETE", "TRACE", "CONNECT"]
            found_dangerous = [m for m in dangerous if m in allow.upper()]
            
            if found_dangerous:
                results.append({
                    "vulnerability": "Dangerous HTTP Methods",
                    "description": f"Dangerous methods enabled: {', '.join(found_dangerous)}",
                    "severity": "medium",
                    "evidence": f"Allow header: {allow}",
                    "recommendation": "Disable unnecessary HTTP methods"
                })
            
            # Test TRACE
            try:
                response = self.session.request("TRACE", self.target, 
                                                timeout=5, verify=False)
                if response.status_code == 200:
                    results.append({
                        "vulnerability": "TRACE Method Enabled",
                        "description": "HTTP TRACE method is enabled",
                        "severity": "low",
                        "evidence": "TRACE request returned 200",
                        "recommendation": "Disable TRACE method"
                    })
            except:
                pass
                
        except Exception:
            pass
        
        return results
    
    def _check_directory_listing(self) -> List[Dict[str, Any]]:
        """Check for directory listing."""
        results = []
        
        test_dirs = ["/", "/images/", "/assets/", "/uploads/", "/files/", 
                     "/css/", "/js/", "/static/", "/media/"]
        
        for path in test_dirs:
            try:
                url = urljoin(self.target, path)
                response = self.session.get(url, timeout=5, verify=False)
                
                if response.status_code == 200:
                    content = response.text.lower()
                    indicators = ["index of", "directory listing", "parent directory",
                                 "[dir]", "to parent directory"]
                    
                    if any(ind in content for ind in indicators):
                        results.append({
                            "vulnerability": "Directory Listing",
                            "description": f"Directory listing enabled at {path}",
                            "severity": "low",
                            "evidence": f"Found at: {url}",
                            "recommendation": "Disable directory listing"
                        })
                        break  # One is enough
                        
            except:
                pass
        
        return results
    
    def _check_server_banners(self) -> List[Dict[str, Any]]:
        """Check for verbose server banners."""
        results = []
        
        try:
            response = self.session.get(self.target, timeout=self.timeout, verify=False)
            
            server = response.headers.get("Server", "")
            powered_by = response.headers.get("X-Powered-By", "")
            
            # Check for version numbers
            version_pattern = r'\d+\.\d+(?:\.\d+)?'
            
            if server and re.search(version_pattern, server):
                results.append({
                    "vulnerability": "Server Version Disclosure",
                    "description": f"Server header reveals version",
                    "severity": "info",
                    "evidence": f"Server: {server}",
                    "recommendation": "Remove version from Server header"
                })
            
            if powered_by:
                results.append({
                    "vulnerability": "Technology Disclosure",
                    "description": "X-Powered-By header present",
                    "severity": "info",
                    "evidence": f"X-Powered-By: {powered_by}",
                    "recommendation": "Remove X-Powered-By header"
                })
                
        except Exception:
            pass
        
        return results
    
    def _check_cookies(self) -> List[Dict[str, Any]]:
        """Check cookie security."""
        results = []
        
        try:
            response = self.session.get(self.target, timeout=self.timeout, verify=False)
            
            for cookie in response.cookies:
                issues = []
                
                if not cookie.secure and self.target.startswith("https"):
                    issues.append("Missing Secure flag")
                
                if not cookie.has_nonstandard_attr("httponly"):
                    # Check raw header
                    set_cookie = response.headers.get("Set-Cookie", "").lower()
                    if "httponly" not in set_cookie:
                        issues.append("Missing HttpOnly flag")
                
                if issues:
                    results.append({
                        "vulnerability": "Insecure Cookie",
                        "description": f"Cookie '{cookie.name}' has security issues",
                        "severity": "low",
                        "evidence": ", ".join(issues),
                        "recommendation": "Add Secure and HttpOnly flags"
                    })
                    
        except Exception:
            pass
        
        return results


import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
