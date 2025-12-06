"""
Directory Fuzzer Module
Find hidden directories and files using wordlist-based fuzzing.
"""
import requests
from urllib.parse import urljoin
from typing import Dict, List, Any
from .scanner import BaseScanner


class DirectoryFuzzer(BaseScanner):
    """Directory and file fuzzing scanner."""
    
    COMMON_DIRS = [
        "admin", "administrator", "login", "dashboard", "panel", "wp-admin",
        "wp-login.php", "wp-content", "wp-includes", "phpmyadmin", "cpanel",
        "webmail", "mail", "api", "v1", "v2", "rest", "graphql", "swagger",
        "docs", "documentation", "readme", "changelog", "license", "robots.txt",
        "sitemap.xml", ".htaccess", ".git", ".svn", ".env", "config", "conf",
        "settings", "setup", "install", "backup", "backups", "bak", "old",
        "temp", "tmp", "test", "testing", "dev", "development", "staging",
        "demo", "beta", "alpha", "new", "old", "archive", "archives", "log",
        "logs", "error", "errors", "debug", "trace", "dump", "sql", "db",
        "database", "mysql", "data", "files", "uploads", "upload", "download",
        "downloads", "media", "images", "img", "assets", "static", "css", "js",
        "javascript", "scripts", "fonts", "includes", "inc", "lib", "libs",
        "library", "vendor", "vendors", "node_modules", "bower_components",
        "packages", "plugins", "modules", "themes", "templates", "views",
        "src", "source", "build", "dist", "public", "private", "secret",
        "hidden", "portal", "members", "member", "user", "users", "account",
        "accounts", "profile", "profiles", "my", "me", "home", "index",
        "default", "main", "app", "application", "applications", "system",
        "cgi-bin", "cgi", "bin", "exec", "server-status", "server-info",
        ".well-known", "security.txt", "humans.txt", "crossdomain.xml",
        "clientaccesspolicy.xml", "favicon.ico", "apple-touch-icon.png"
    ]
    
    EXTENSIONS = ["", ".php", ".html", ".htm", ".asp", ".aspx", ".jsp", 
                  ".txt", ".xml", ".json", ".bak", ".old", ".zip", ".tar.gz"]
    
    @property
    def name(self) -> str:
        return "Directory Fuzzer"
    
    def __init__(self, target: str, wordlist: List[str] = None,
                 extensions: List[str] = None, threads: int = 20, 
                 timeout: int = 5, follow_redirects: bool = False):
        super().__init__(target, threads, timeout)
        self.wordlist = wordlist or self.COMMON_DIRS
        self.extensions = extensions or [""]
        self.follow_redirects = follow_redirects
        self.target = self._normalize_url(target)
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        })
    
    def _normalize_url(self, url: str) -> str:
        """Normalize target URL."""
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        if not url.endswith("/"):
            url += "/"
        return url
    
    def scan(self) -> List[Dict[str, Any]]:
        """Perform directory fuzzing."""
        # Generate all paths to check
        paths = []
        for word in self.wordlist:
            for ext in self.extensions:
                paths.append(word + ext)
        
        self.update_progress(f"Fuzzing {len(paths)} paths...")
        return self.run_threaded(paths, self._check_path)
    
    def _check_path(self, path: str) -> Dict[str, Any]:
        """Check if a path exists."""
        if self.should_stop():
            return None
        
        url = urljoin(self.target, path)
        
        try:
            response = self.session.get(
                url, 
                timeout=self.timeout,
                allow_redirects=self.follow_redirects,
                verify=False
            )
            
            # Consider these status codes as "found"
            if response.status_code in [200, 201, 204, 301, 302, 307, 308, 401, 403]:
                return {
                    "path": path,
                    "url": url,
                    "status_code": response.status_code,
                    "content_length": len(response.content),
                    "content_type": response.headers.get("Content-Type", ""),
                    "redirect": response.headers.get("Location", "") if response.status_code in [301, 302, 307, 308] else ""
                }
        except requests.exceptions.RequestException:
            pass
        except Exception:
            pass
        
        return None


# Suppress SSL warnings
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
