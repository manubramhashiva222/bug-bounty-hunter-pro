"""
Input validation utilities.
"""
import re
import socket
from urllib.parse import urlparse


class Validators:
    """Input validation utilities."""
    
    @staticmethod
    def is_valid_domain(domain: str) -> bool:
        """Check if string is a valid domain."""
        if not domain:
            return False
        
        # Clean up
        domain = domain.lower().strip()
        if domain.startswith(("http://", "https://")):
            domain = urlparse(domain).netloc or domain.split("//")[1]
        domain = domain.split("/")[0].split(":")[0]
        
        # Domain regex
        pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
        return bool(re.match(pattern, domain))
    
    @staticmethod
    def is_valid_ip(ip: str) -> bool:
        """Check if string is a valid IP address."""
        try:
            socket.inet_aton(ip)
            return True
        except socket.error:
            pass
        
        # IPv6
        try:
            socket.inet_pton(socket.AF_INET6, ip)
            return True
        except socket.error:
            return False
    
    @staticmethod
    def is_valid_url(url: str) -> bool:
        """Check if string is a valid URL."""
        try:
            result = urlparse(url)
            return all([result.scheme, result.netloc])
        except:
            return False
    
    @staticmethod
    def is_valid_port(port: int) -> bool:
        """Check if port number is valid."""
        return isinstance(port, int) and 1 <= port <= 65535
    
    @staticmethod
    def normalize_target(target: str) -> str:
        """Normalize target input."""
        target = target.strip()
        if not target:
            return ""
        
        # Add scheme if missing
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        
        return target
    
    @staticmethod
    def extract_domain(url: str) -> str:
        """Extract domain from URL."""
        url = url.lower().strip()
        if url.startswith(("http://", "https://")):
            url = urlparse(url).netloc
        url = url.split("/")[0].split(":")[0]
        if url.startswith("www."):
            url = url[4:]
        return url
