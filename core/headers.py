"""
Security Headers Analysis Module
Check for security-related HTTP headers.
"""
import requests
from typing import Dict, List, Any
from .scanner import BaseScanner


class HeaderAnalyzer(BaseScanner):
    """Security headers analyzer."""
    
    # Security headers to check
    SECURITY_HEADERS = {
        "Strict-Transport-Security": {
            "description": "HSTS - Enforces HTTPS connections",
            "severity": "high",
            "recommendation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'"
        },
        "X-Content-Type-Options": {
            "description": "Prevents MIME type sniffing",
            "severity": "medium",
            "recommendation": "Add 'X-Content-Type-Options: nosniff'"
        },
        "X-Frame-Options": {
            "description": "Clickjacking protection",
            "severity": "medium",
            "recommendation": "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN'"
        },
        "X-XSS-Protection": {
            "description": "XSS filter (legacy browsers)",
            "severity": "low",
            "recommendation": "Add 'X-XSS-Protection: 1; mode=block'"
        },
        "Content-Security-Policy": {
            "description": "Controls allowed content sources",
            "severity": "high",
            "recommendation": "Implement a restrictive Content-Security-Policy"
        },
        "Referrer-Policy": {
            "description": "Controls referrer information",
            "severity": "low",
            "recommendation": "Add 'Referrer-Policy: strict-origin-when-cross-origin'"
        },
        "Permissions-Policy": {
            "description": "Controls browser feature access",
            "severity": "medium",
            "recommendation": "Implement Permissions-Policy to restrict features"
        },
        "X-Permitted-Cross-Domain-Policies": {
            "description": "Controls Flash/PDF cross-domain access",
            "severity": "low",
            "recommendation": "Add 'X-Permitted-Cross-Domain-Policies: none'"
        },
        "Cross-Origin-Embedder-Policy": {
            "description": "Controls cross-origin embedding",
            "severity": "medium",
            "recommendation": "Add 'Cross-Origin-Embedder-Policy: require-corp'"
        },
        "Cross-Origin-Opener-Policy": {
            "description": "Isolates browsing context",
            "severity": "medium",
            "recommendation": "Add 'Cross-Origin-Opener-Policy: same-origin'"
        },
        "Cross-Origin-Resource-Policy": {
            "description": "Controls cross-origin resource loading",
            "severity": "medium",
            "recommendation": "Add 'Cross-Origin-Resource-Policy: same-origin'"
        }
    }
    
    # Headers that should NOT be present (information disclosure)
    INFO_DISCLOSURE_HEADERS = [
        "Server",
        "X-Powered-By",
        "X-AspNet-Version",
        "X-AspNetMvc-Version",
        "X-Runtime",
        "X-Version",
        "X-Generator"
    ]
    
    @property
    def name(self) -> str:
        return "Header Analyzer"
    
    def __init__(self, target: str, threads: int = 1, timeout: int = 10):
        super().__init__(target, threads, timeout)
        self.target = self._normalize_url(target)
    
    def _normalize_url(self, url: str) -> str:
        """Normalize URL."""
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        return url
    
    def scan(self) -> List[Dict[str, Any]]:
        """Analyze security headers."""
        results = []
        
        try:
            self.update_progress("Fetching headers...")
            response = requests.get(
                self.target,
                timeout=self.timeout,
                verify=False,
                allow_redirects=True
            )
            
            headers = {k.lower(): v for k, v in response.headers.items()}
            
            # Check for missing security headers
            self.total_tasks = len(self.SECURITY_HEADERS) + len(self.INFO_DISCLOSURE_HEADERS)
            
            for header, info in self.SECURITY_HEADERS.items():
                if self.should_stop():
                    break
                    
                header_lower = header.lower()
                present = header_lower in headers
                
                result = {
                    "header": header,
                    "present": present,
                    "value": headers.get(header_lower, ""),
                    "description": info["description"],
                    "severity": info["severity"],
                    "recommendation": info["recommendation"] if not present else "",
                    "status": "pass" if present else "fail"
                }
                results.append(result)
                self.add_result(result)
                self.update_progress(f"Checking {header}...")
            
            # Check for information disclosure
            for header in self.INFO_DISCLOSURE_HEADERS:
                if self.should_stop():
                    break
                    
                header_lower = header.lower()
                if header_lower in headers:
                    result = {
                        "header": header,
                        "present": True,
                        "value": headers[header_lower],
                        "description": "Information disclosure - reveals server/technology info",
                        "severity": "info",
                        "recommendation": f"Remove or mask the '{header}' header",
                        "status": "warning"
                    }
                    results.append(result)
                    self.add_result(result)
                self.update_progress(f"Checking {header}...")
            
            # Check CORS
            cors_result = self._check_cors(headers)
            if cors_result:
                results.append(cors_result)
            
            # Add summary
            missing = sum(1 for r in results if r.get("status") == "fail")
            warnings = sum(1 for r in results if r.get("status") == "warning")
            
            summary = {
                "header": "Summary",
                "present": True,
                "value": f"Missing: {missing}, Warnings: {warnings}",
                "description": "Overall security header assessment",
                "severity": "high" if missing > 3 else "medium" if missing > 1 else "low",
                "recommendation": "",
                "status": "summary",
                "score": max(0, 100 - (missing * 10) - (warnings * 5))
            }
            results.insert(0, summary)
            
        except Exception as e:
            if self.on_error:
                self.on_error(str(e))
        
        return results
    
    def _check_cors(self, headers: Dict) -> Dict[str, Any]:
        """Check CORS configuration."""
        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "").lower()
        
        if acao == "*" and acac == "true":
            return {
                "header": "CORS",
                "present": True,
                "value": f"Origin: {acao}, Credentials: {acac}",
                "description": "CORS misconfiguration - allows any origin with credentials",
                "severity": "high",
                "recommendation": "Do not use wildcard origin with credentials",
                "status": "fail"
            }
        elif acao == "*":
            return {
                "header": "CORS",
                "present": True,
                "value": f"Origin: {acao}",
                "description": "CORS allows any origin",
                "severity": "medium",
                "recommendation": "Consider restricting allowed origins",
                "status": "warning"
            }
        elif acao:
            return {
                "header": "CORS",
                "present": True,
                "value": f"Origin: {acao}",
                "description": "CORS is configured",
                "severity": "info",
                "recommendation": "",
                "status": "pass"
            }
        return None


import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
