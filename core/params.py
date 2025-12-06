"""
Parameter Discovery Module
Find URL parameters and potential injection points.
"""
import re
import requests
from urllib.parse import urlparse, parse_qs, urljoin
from bs4 import BeautifulSoup
from typing import Dict, List, Any, Set
from .scanner import BaseScanner


class ParamDiscovery(BaseScanner):
    """URL Parameter Discovery scanner."""
    
    COMMON_PARAMS = [
        "id", "page", "search", "q", "query", "s", "keyword", "keywords",
        "user", "username", "uid", "name", "email", "password", "pass",
        "file", "filename", "path", "dir", "folder", "document", "doc",
        "url", "link", "src", "source", "dest", "destination", "redirect",
        "return", "returnUrl", "next", "goto", "target", "rurl", "callback",
        "action", "type", "category", "cat", "sort", "order", "filter",
        "limit", "offset", "start", "end", "from", "to", "date", "year",
        "month", "day", "lang", "language", "locale", "country", "region",
        "format", "output", "mode", "view", "display", "show", "hide",
        "debug", "test", "dev", "admin", "token", "key", "api_key", "apikey",
        "auth", "session", "sid", "cookie", "csrf", "nonce", "hash",
        "data", "json", "xml", "content", "text", "body", "message", "msg",
        "cmd", "command", "exec", "run", "process", "load", "include",
        "template", "tpl", "theme", "style", "css", "js", "script",
        "image", "img", "photo", "pic", "video", "media", "attachment"
    ]
    
    @property
    def name(self) -> str:
        return "Parameter Discovery"
    
    def __init__(self, target: str, threads: int = 10, timeout: int = 10,
                 crawl_depth: int = 2):
        super().__init__(target, threads, timeout)
        self.target = self._normalize_url(target)
        self.crawl_depth = crawl_depth
        self.visited: Set[str] = set()
        self.found_params: Dict[str, List[str]] = {}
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
        """Discover parameters."""
        results = []
        
        # Crawl and extract parameters
        self.update_progress("Crawling for parameters...")
        self._crawl(self.target, depth=0)
        
        # Test common parameters
        self.update_progress("Testing common parameters...")
        common_results = self._test_common_params()
        results.extend(common_results)
        
        # Compile found parameters
        self.update_progress("Compiling results...")
        for param, locations in self.found_params.items():
            classification = self._classify_param(param)
            result = {
                "parameter": param,
                "found_in": list(set(locations))[:5],
                "occurrences": len(locations),
                "classification": classification["type"],
                "risk": classification["risk"],
                "test_suggestions": classification["tests"]
            }
            results.append(result)
            self.add_result(result)
        
        # Sort by risk
        risk_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        results.sort(key=lambda x: risk_order.get(x.get("risk", "info"), 3))
        
        return results
    
    def _crawl(self, url: str, depth: int) -> None:
        """Crawl URL and extract parameters."""
        if depth > self.crawl_depth or url in self.visited or self.should_stop():
            return
        
        self.visited.add(url)
        
        try:
            response = self.session.get(url, timeout=self.timeout, verify=False)
            
            # Extract params from current URL
            self._extract_params_from_url(url)
            
            # Parse HTML
            soup = BeautifulSoup(response.text, "html.parser")
            
            # Extract from forms
            for form in soup.find_all("form"):
                self._extract_params_from_form(form, url)
            
            # Extract from links
            for link in soup.find_all("a", href=True):
                href = link["href"]
                full_url = urljoin(url, href)
                
                # Only follow same-domain links
                if urlparse(full_url).netloc == urlparse(self.target).netloc:
                    self._extract_params_from_url(full_url)
                    
                    if depth < self.crawl_depth:
                        self._crawl(full_url, depth + 1)
            
            # Extract from JavaScript
            self._extract_params_from_js(response.text, url)
            
        except Exception:
            pass
    
    def _extract_params_from_url(self, url: str) -> None:
        """Extract parameters from URL query string."""
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        for param in params.keys():
            if param not in self.found_params:
                self.found_params[param] = []
            self.found_params[param].append(url)
    
    def _extract_params_from_form(self, form, base_url: str) -> None:
        """Extract parameters from HTML form."""
        for inp in form.find_all(["input", "select", "textarea"]):
            name = inp.get("name")
            if name:
                if name not in self.found_params:
                    self.found_params[name] = []
                self.found_params[name].append(f"Form: {base_url}")
    
    def _extract_params_from_js(self, content: str, url: str) -> None:
        """Extract parameters from JavaScript code."""
        # Match common parameter patterns in JS
        patterns = [
            r'[?&]([a-zA-Z_][a-zA-Z0-9_]*)=',  # URL params
            r'"([a-zA-Z_][a-zA-Z0-9_]*)"\s*:',  # JSON keys
            r"'([a-zA-Z_][a-zA-Z0-9_]*)'\s*:",  # JSON keys single quote
            r'\.param\(["\']([a-zA-Z_][a-zA-Z0-9_]*)["\']',  # jQuery param
            r'name=["\']([a-zA-Z_][a-zA-Z0-9_]*)["\']',  # Form names
        ]
        
        for pattern in patterns:
            matches = re.findall(pattern, content)
            for match in matches:
                if len(match) > 1 and len(match) < 30:  # Reasonable param name
                    if match not in self.found_params:
                        self.found_params[match] = []
                    self.found_params[match].append(f"JS: {url}")
    
    def _test_common_params(self) -> List[Dict[str, Any]]:
        """Test for common hidden parameters."""
        results = []
        base_url = self.target
        
        self.total_tasks = len(self.COMMON_PARAMS)
        
        for param in self.COMMON_PARAMS:
            if self.should_stop():
                break
            
            if param not in self.found_params:
                # Test if param is reflected
                test_url = f"{base_url}?{param}=test123"
                try:
                    response = self.session.get(test_url, timeout=5, verify=False)
                    if "test123" in response.text or response.status_code != 404:
                        self.found_params[param] = ["Tested (reflected)"]
                except:
                    pass
            
            self.update_progress()
        
        return results
    
    def _classify_param(self, param: str) -> Dict[str, Any]:
        """Classify parameter by potential vulnerability."""
        param_lower = param.lower()
        
        # SQL Injection candidates
        sql_params = ["id", "uid", "user_id", "userid", "category", "cat", 
                      "item", "product", "order", "sort", "page", "limit"]
        if param_lower in sql_params or "id" in param_lower:
            return {
                "type": "SQL Injection candidate",
                "risk": "high",
                "tests": ["SQLi payloads", "Error-based SQLi", "Boolean-based SQLi"]
            }
        
        # XSS candidates
        xss_params = ["search", "q", "query", "keyword", "name", "message",
                      "text", "content", "comment", "title", "value", "input"]
        if param_lower in xss_params:
            return {
                "type": "XSS candidate",
                "risk": "high",
                "tests": ["Reflected XSS", "DOM XSS", "Stored XSS"]
            }
        
        # SSRF/LFI candidates
        file_params = ["url", "link", "src", "path", "file", "document",
                       "redirect", "return", "next", "goto", "dest", "load"]
        if param_lower in file_params:
            return {
                "type": "SSRF/LFI candidate",
                "risk": "high",
                "tests": ["SSRF payloads", "LFI payloads", "Open redirect"]
            }
        
        # Auth parameters
        auth_params = ["token", "key", "api_key", "apikey", "auth", "session",
                       "password", "pass", "secret", "csrf", "nonce"]
        if param_lower in auth_params:
            return {
                "type": "Authentication parameter",
                "risk": "medium",
                "tests": ["Token bypass", "Session manipulation", "CSRF"]
            }
        
        # Command injection
        cmd_params = ["cmd", "command", "exec", "run", "process", "shell"]
        if param_lower in cmd_params:
            return {
                "type": "Command Injection candidate",
                "risk": "high",
                "tests": ["OS command injection", "Code injection"]
            }
        
        return {
            "type": "General parameter",
            "risk": "low",
            "tests": ["Fuzzing", "Logic testing"]
        }


import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
