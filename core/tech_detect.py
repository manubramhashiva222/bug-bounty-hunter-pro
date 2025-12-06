"""
Technology Detection Module
Identify web technologies, frameworks, and CMS.
"""
import re
import requests
from typing import Dict, List, Any
from .scanner import BaseScanner


class TechDetector(BaseScanner):
    """Technology fingerprinting scanner."""
    
    # Technology signatures
    SIGNATURES = {
        # CMS
        "WordPress": {
            "headers": ["x-powered-by:.*WordPress"],
            "body": ["wp-content", "wp-includes", "/wp-json/", "WordPress"],
            "meta": ["generator.*WordPress"]
        },
        "Drupal": {
            "headers": ["x-drupal-cache", "x-generator:.*Drupal"],
            "body": ["drupal.js", "/sites/default/", "Drupal.settings"]
        },
        "Joomla": {
            "headers": [],
            "body": ["/media/jui/", "/components/com_", "Joomla!"],
            "meta": ["generator.*Joomla"]
        },
        "Shopify": {
            "headers": ["x-shopid", "x-shopify-stage"],
            "body": ["cdn.shopify.com", "Shopify.theme"]
        },
        "Magento": {
            "headers": [],
            "body": ["/static/frontend/", "mage/cookies", "Magento_"]
        },
        
        # Frameworks
        "React": {
            "body": ["react.development.js", "react.production.min.js", "__REACT_DEVTOOLS_GLOBAL_HOOK__", "data-reactroot"]
        },
        "Angular": {
            "body": ["ng-app", "ng-controller", "angular.js", "angular.min.js", "ng-version"]
        },
        "Vue.js": {
            "body": ["vue.js", "vue.min.js", "Vue.component", "v-cloak", "__vue__"]
        },
        "jQuery": {
            "body": ["jquery.min.js", "jquery.js", "jQuery("]
        },
        "Bootstrap": {
            "body": ["bootstrap.min.css", "bootstrap.min.js", "class=\"container"]
        },
        "Tailwind CSS": {
            "body": ["tailwind", "class=\"flex", "class=\"grid"]
        },
        
        # Servers
        "nginx": {
            "headers": ["server:.*nginx"]
        },
        "Apache": {
            "headers": ["server:.*Apache"]
        },
        "IIS": {
            "headers": ["server:.*IIS", "x-powered-by:.*ASP.NET"]
        },
        "Cloudflare": {
            "headers": ["cf-ray", "server:.*cloudflare"]
        },
        "Amazon CloudFront": {
            "headers": ["x-amz-cf-id", "via:.*CloudFront"]
        },
        
        # Languages
        "PHP": {
            "headers": ["x-powered-by:.*PHP"],
            "body": [".php"]
        },
        "ASP.NET": {
            "headers": ["x-aspnet-version", "x-powered-by:.*ASP.NET"],
            "body": [".aspx", "__VIEWSTATE"]
        },
        "Python/Django": {
            "headers": ["x-frame-options:.*Django"],
            "body": ["csrfmiddlewaretoken", "django"]
        },
        "Python/Flask": {
            "headers": ["server:.*Werkzeug"]
        },
        "Ruby on Rails": {
            "headers": ["x-powered-by:.*Phusion Passenger"],
            "body": ["csrf-token", "data-turbolinks"]
        },
        "Node.js/Express": {
            "headers": ["x-powered-by:.*Express"]
        },
        
        # Analytics & Marketing
        "Google Analytics": {
            "body": ["google-analytics.com/analytics.js", "gtag(", "ga(", "GoogleAnalyticsObject"]
        },
        "Google Tag Manager": {
            "body": ["googletagmanager.com", "GTM-"]
        },
        "Facebook Pixel": {
            "body": ["connect.facebook.net", "fbq("]
        },
        
        # Security
        "reCAPTCHA": {
            "body": ["google.com/recaptcha", "g-recaptcha"]
        },
        "Cloudflare Bot Protection": {
            "body": ["cf-browser-verification", "__cf_bm"]
        }
    }
    
    @property
    def name(self) -> str:
        return "Technology Detector"
    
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
        """Detect technologies."""
        results = []
        
        try:
            self.update_progress("Fetching target...")
            response = self.session.get(
                self.target, 
                timeout=self.timeout,
                verify=False,
                allow_redirects=True
            )
            
            headers = {k.lower(): v.lower() for k, v in response.headers.items()}
            body = response.text.lower()
            
            self.total_tasks = len(self.SIGNATURES)
            
            for tech, patterns in self.SIGNATURES.items():
                if self.should_stop():
                    break
                    
                detected = False
                evidence = []
                
                # Check headers
                for pattern in patterns.get("headers", []):
                    for header, value in headers.items():
                        full_header = f"{header}:{value}"
                        if re.search(pattern.lower(), full_header):
                            detected = True
                            evidence.append(f"Header: {header}")
                
                # Check body
                for pattern in patterns.get("body", []):
                    if pattern.lower() in body:
                        detected = True
                        evidence.append(f"Body pattern: {pattern}")
                
                # Check meta tags
                for pattern in patterns.get("meta", []):
                    if re.search(pattern.lower(), body):
                        detected = True
                        evidence.append(f"Meta tag match")
                
                if detected:
                    result = {
                        "technology": tech,
                        "category": self._get_category(tech),
                        "evidence": evidence[:3],  # Limit evidence
                        "confidence": "high" if len(evidence) > 1 else "medium"
                    }
                    results.append(result)
                    self.add_result(result)
                
                self.update_progress(f"Checking {tech}...")
            
            # Add server info
            if "server" in headers:
                result = {
                    "technology": "Server",
                    "category": "Server",
                    "value": headers["server"],
                    "confidence": "high"
                }
                results.append(result)
            
        except Exception as e:
            if self.on_error:
                self.on_error(str(e))
        
        return results
    
    def _get_category(self, tech: str) -> str:
        """Get technology category."""
        categories = {
            "CMS": ["WordPress", "Drupal", "Joomla", "Shopify", "Magento"],
            "Framework": ["React", "Angular", "Vue.js", "jQuery", "Bootstrap", "Tailwind CSS"],
            "Server": ["nginx", "Apache", "IIS", "Cloudflare", "Amazon CloudFront"],
            "Language": ["PHP", "ASP.NET", "Python/Django", "Python/Flask", "Ruby on Rails", "Node.js/Express"],
            "Analytics": ["Google Analytics", "Google Tag Manager", "Facebook Pixel"],
            "Security": ["reCAPTCHA", "Cloudflare Bot Protection"]
        }
        
        for category, techs in categories.items():
            if tech in techs:
                return category
        return "Other"


import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
