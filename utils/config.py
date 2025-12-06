"""
Utility functions and configuration.
"""


class Config:
    """Application configuration."""
    
    APP_NAME = "Bug Bounty Hunter Pro"
    VERSION = "1.0.0"
    
    # Default settings
    DEFAULT_THREADS = 10
    DEFAULT_TIMEOUT = 10
    
    # Colors
    COLORS = {
        "bg_dark": "#0d1117",
        "bg_secondary": "#161b22",
        "bg_tertiary": "#21262d",
        "accent": "#58a6ff",
        "accent_hover": "#79b8ff",
        "success": "#3fb950",
        "warning": "#d29922",
        "error": "#f85149",
        "text": "#c9d1d9",
        "text_secondary": "#8b949e",
        "border": "#30363d"
    }
