"""
SSL/TLS Analysis Module
Analyze SSL/TLS configuration, certificates, and vulnerabilities.
"""
import ssl
import socket
from datetime import datetime
from typing import Dict, List, Any
from .scanner import BaseScanner


class SSLAnalyzer(BaseScanner):
    """SSL/TLS Certificate and Configuration Analyzer."""
    
    @property
    def name(self) -> str:
        return "SSL Analyzer"
    
    def __init__(self, target: str, port: int = 443, threads: int = 1, timeout: int = 10):
        super().__init__(target, threads, timeout)
        self.port = port
        self.target = self._clean_domain(target)
    
    def _clean_domain(self, domain: str) -> str:
        """Clean domain name."""
        domain = domain.lower().strip()
        if domain.startswith("http://"):
            domain = domain[7:]
        elif domain.startswith("https://"):
            domain = domain[8:]
        return domain.split("/")[0].split(":")[0]
    
    def scan(self) -> List[Dict[str, Any]]:
        """Perform SSL/TLS analysis."""
        results = []
        
        self.total_tasks = 4
        
        # Get certificate info
        self.update_progress("Fetching certificate...")
        cert_info = self._get_certificate_info()
        if cert_info:
            results.append(cert_info)
            self.add_result(cert_info)
        
        # Check supported protocols
        self.update_progress("Checking protocols...")
        protocol_results = self._check_protocols()
        results.extend(protocol_results)
        
        # Check for common vulnerabilities
        self.update_progress("Checking vulnerabilities...")
        vuln_results = self._check_vulnerabilities()
        results.extend(vuln_results)
        
        # Get cipher suites
        self.update_progress("Analyzing ciphers...")
        cipher_info = self._get_cipher_info()
        if cipher_info:
            results.append(cipher_info)
        
        return results
    
    def _get_certificate_info(self) -> Dict[str, Any]:
        """Get SSL certificate information."""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cert = ssock.getpeercert(binary_form=False)
                    cert_bin = ssock.getpeercert(binary_form=True)
                    
                    if not cert:
                        # Parse binary cert
                        import ssl
                        cert = ssl.DER_cert_to_PEM_cert(cert_bin)
                        return {
                            "type": "certificate",
                            "raw": cert[:500] + "..."
                        }
                    
                    # Parse dates
                    not_before = datetime.strptime(cert.get("notBefore", ""), "%b %d %H:%M:%S %Y %Z")
                    not_after = datetime.strptime(cert.get("notAfter", ""), "%b %d %H:%M:%S %Y %Z")
                    days_until_expiry = (not_after - datetime.now()).days
                    
                    # Get subject and issuer
                    subject = dict(x[0] for x in cert.get("subject", []))
                    issuer = dict(x[0] for x in cert.get("issuer", []))
                    
                    # Get SANs
                    sans = []
                    for type_val in cert.get("subjectAltName", []):
                        if type_val[0] == "DNS":
                            sans.append(type_val[1])
                    
                    expired = days_until_expiry < 0
                    expiring_soon = 0 <= days_until_expiry <= 30
                    
                    return {
                        "type": "certificate",
                        "common_name": subject.get("commonName", ""),
                        "organization": subject.get("organizationName", ""),
                        "issuer": issuer.get("organizationName", issuer.get("commonName", "")),
                        "valid_from": not_before.strftime("%Y-%m-%d"),
                        "valid_until": not_after.strftime("%Y-%m-%d"),
                        "days_until_expiry": days_until_expiry,
                        "san_domains": sans[:10],  # Limit
                        "status": "expired" if expired else "expiring_soon" if expiring_soon else "valid",
                        "severity": "high" if expired else "medium" if expiring_soon else "info"
                    }
                    
        except ssl.SSLError as e:
            return {
                "type": "certificate",
                "error": str(e),
                "status": "error",
                "severity": "high"
            }
        except Exception as e:
            return {
                "type": "certificate",
                "error": str(e),
                "status": "error"
            }
    
    def _check_protocols(self) -> List[Dict[str, Any]]:
        """Check supported SSL/TLS protocols."""
        results = []
        
        protocols = [
            ("SSLv2", ssl.PROTOCOL_SSLv23, "high"),
            ("SSLv3", ssl.PROTOCOL_SSLv23, "high"),
            ("TLSv1.0", ssl.PROTOCOL_TLSv1 if hasattr(ssl, "PROTOCOL_TLSv1") else None, "medium"),
            ("TLSv1.1", ssl.PROTOCOL_TLSv1_1 if hasattr(ssl, "PROTOCOL_TLSv1_1") else None, "medium"),
            ("TLSv1.2", ssl.PROTOCOL_TLSv1_2 if hasattr(ssl, "PROTOCOL_TLSv1_2") else None, "info"),
        ]
        
        for name, protocol, severity in protocols:
            if protocol is None:
                continue
                
            try:
                context = ssl.SSLContext(protocol)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                # Disable specific versions for testing
                if name == "SSLv2":
                    context.options |= ssl.OP_NO_SSLv3 | ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1 | ssl.OP_NO_TLSv1_2
                elif name == "SSLv3":
                    context.options |= ssl.OP_NO_SSLv2 | ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1 | ssl.OP_NO_TLSv1_2
                
                with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                    with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                        results.append({
                            "type": "protocol",
                            "name": name,
                            "supported": True,
                            "severity": severity,
                            "recommendation": f"Disable {name}" if severity in ["high", "medium"] else ""
                        })
            except ssl.SSLError:
                pass
            except Exception:
                pass
        
        # Check TLS 1.3
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            
            with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    results.append({
                        "type": "protocol",
                        "name": "TLSv1.3",
                        "supported": True,
                        "severity": "info",
                        "recommendation": ""
                    })
        except:
            pass
        
        return results
    
    def _check_vulnerabilities(self) -> List[Dict[str, Any]]:
        """Check for known SSL vulnerabilities."""
        results = []
        
        # Check for weak ciphers (simplified check)
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cipher = ssock.cipher()
                    if cipher:
                        cipher_name, protocol, bits = cipher
                        
                        weak = bits < 128
                        results.append({
                            "type": "cipher_strength",
                            "cipher": cipher_name,
                            "bits": bits,
                            "protocol": protocol,
                            "weak": weak,
                            "severity": "high" if weak else "info",
                            "recommendation": "Use stronger cipher" if weak else ""
                        })
        except:
            pass
        
        return results
    
    def _get_cipher_info(self) -> Dict[str, Any]:
        """Get information about supported ciphers."""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cipher = ssock.cipher()
                    shared_ciphers = ssock.shared_ciphers() or []
                    
                    return {
                        "type": "ciphers",
                        "negotiated": cipher[0] if cipher else "",
                        "bits": cipher[2] if cipher else 0,
                        "available_count": len(shared_ciphers),
                        "severity": "info"
                    }
        except:
            return None
