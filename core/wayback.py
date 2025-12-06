"""
Wayback Machine URL Extractor
Extract historical URLs from the Wayback Machine.
"""
import requests
from urllib.parse import urlparse, parse_qs
from typing import Dict, List, Any
from .scanner import BaseScanner


class WaybackExtractor(BaseScanner):
    """Wayback Machine URL extractor."""
    
    @property
    def name(self) -> str:
        return "Wayback Extractor"
    
    def __init__(self, target: str, threads: int = 5, timeout: int = 30,
                 limit: int = 1000, filter_extensions: List[str] = None):
        super().__init__(target, threads, timeout)
        self.target = self._clean_domain(target)
        self.limit = limit
        self.filter_extensions = filter_extensions or [
            ".js", ".php", ".asp", ".aspx", ".jsp", ".json", ".xml",
            ".txt", ".html", ".htm", ".cgi", ".do", ".action"
        ]
    
    def _clean_domain(self, domain: str) -> str:
        """Clean domain name."""
        domain = domain.lower().strip()
        if domain.startswith("http://"):
            domain = domain[7:]
        elif domain.startswith("https://"):
            domain = domain[8:]
        return domain.split("/")[0]
    
    def scan(self) -> List[Dict[str, Any]]:
        """Extract URLs from Wayback Machine."""
        results = []
        
        self.update_progress("Querying Wayback Machine CDX API...")
        
        try:
            # Use CDX API
            cdx_url = f"http://web.archive.org/cdx/search/cdx"
            params = {
                "url": f"*.{self.target}/*",
                "output": "json",
                "fl": "original,timestamp,statuscode,mimetype",
                "collapse": "urlkey",
                "limit": self.limit
            }
            
            response = requests.get(cdx_url, params=params, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                
                # Skip header row
                if data and len(data) > 1:
                    self.total_tasks = len(data) - 1
                    
                    seen_urls = set()
                    for row in data[1:]:
                        if self.should_stop():
                            break
                        
                        if len(row) >= 4:
                            url = row[0]
                            timestamp = row[1]
                            status = row[2]
                            mimetype = row[3]
                            
                            if url not in seen_urls:
                                seen_urls.add(url)
                                
                                # Parse URL for interesting info
                                parsed = urlparse(url)
                                params_found = list(parse_qs(parsed.query).keys())
                                extension = self._get_extension(parsed.path)
                                
                                result = {
                                    "url": url,
                                    "timestamp": self._format_timestamp(timestamp),
                                    "status_code": status,
                                    "mimetype": mimetype,
                                    "path": parsed.path,
                                    "parameters": params_found,
                                    "extension": extension,
                                    "interesting": self._is_interesting(url, extension, params_found)
                                }
                                results.append(result)
                                
                                if result["interesting"]:
                                    self.add_result(result)
                        
                        self.update_progress()
            
        except Exception as e:
            if self.on_error:
                self.on_error(f"Wayback error: {str(e)}")
        
        # Sort by interesting first
        results.sort(key=lambda x: (not x.get("interesting", False), x.get("url", "")))
        
        return results
    
    def _get_extension(self, path: str) -> str:
        """Get file extension from path."""
        if "." in path:
            ext = "." + path.rsplit(".", 1)[-1].lower()
            if len(ext) <= 10:  # Reasonable extension length
                return ext
        return ""
    
    def _format_timestamp(self, ts: str) -> str:
        """Format Wayback timestamp."""
        if len(ts) >= 8:
            return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"
        return ts
    
    def _is_interesting(self, url: str, extension: str, params: List[str]) -> bool:
        """Check if URL is interesting for bug bounty."""
        interesting_patterns = [
            "admin", "login", "auth", "api", "config", "backup",
            "test", "debug", "dev", "staging", "internal", "private",
            "upload", "download", "file", "export", "import", "data",
            "password", "secret", "token", "key", "credential"
        ]
        
        interesting_params = [
            "id", "user", "uid", "username", "email", "file", "path",
            "url", "redirect", "return", "next", "callback", "data",
            "query", "search", "q", "debug", "test", "action", "cmd",
            "exec", "command", "page", "dir", "load", "read", "fetch"
        ]
        
        url_lower = url.lower()
        
        # Check URL patterns
        for pattern in interesting_patterns:
            if pattern in url_lower:
                return True
        
        # Check extensions
        if extension in self.filter_extensions:
            return True
        
        # Check parameters
        for param in params:
            if param.lower() in interesting_params:
                return True
        
        return False
    
    def get_unique_paths(self) -> List[str]:
        """Get unique paths from results."""
        paths = set()
        for result in self.results:
            paths.add(result.get("path", ""))
        return sorted(paths)
    
    def get_parameters(self) -> List[str]:
        """Get all unique parameters found."""
        params = set()
        for result in self.results:
            params.update(result.get("parameters", []))
        return sorted(params)
