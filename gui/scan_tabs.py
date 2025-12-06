"""
Scan tabs component with module controls.
"""
import customtkinter as ctk
from typing import Callable, Optional
from .themes import DarkTheme


class ScanTabs(ctk.CTkFrame):
    """Tab interface for scanner modules."""
    
    def __init__(self, parent, on_scan_callback: Callable, **kwargs):
        super().__init__(parent, fg_color="transparent", **kwargs)
        
        self.on_scan = on_scan_callback
        self.current_tab = None
        self.tab_buttons = {}
        self.tab_frames = {}
        
        self._create_ui()
    
    def _create_ui(self):
        """Create the tabbed interface."""
        # Tab buttons container
        self.tabs_bar = ctk.CTkFrame(self, fg_color=DarkTheme.BG_SECONDARY,
                                      corner_radius=DarkTheme.RADIUS, height=50)
        self.tabs_bar.pack(fill="x", pady=(0, 8))
        self.tabs_bar.pack_propagate(False)
        
        # Define tabs
        tabs = [
            ("🔍 Subdomains", "subdomain"),
            ("🔌 Ports", "ports"),
            ("📁 Directories", "directories"),
            ("🌐 DNS", "dns"),
            ("🔧 Technology", "tech"),
            ("🔒 Headers", "headers"),
            ("🔐 SSL", "ssl"),
            ("⏪ Wayback", "wayback"),
            ("📋 Params", "params"),
            ("⚠️ Vulns", "vulns"),
        ]
        
        # Create tab buttons
        for label, tab_id in tabs:
            btn = ctk.CTkButton(
                self.tabs_bar,
                text=label,
                width=100,
                height=36,
                fg_color="transparent",
                hover_color=DarkTheme.BG_TERTIARY,
                text_color=DarkTheme.TEXT_SECONDARY,
                font=(DarkTheme.FONT_FAMILY, 10),
                corner_radius=6,
                command=lambda t=tab_id: self._switch_tab(t)
            )
            btn.pack(side="left", padx=2, pady=6)
            self.tab_buttons[tab_id] = btn
        
        # Content area
        self.content = ctk.CTkFrame(self, fg_color=DarkTheme.BG_SECONDARY,
                                    corner_radius=DarkTheme.RADIUS)
        self.content.pack(fill="both", expand=True)
        
        # Create tab content frames
        self._create_subdomain_tab()
        self._create_ports_tab()
        self._create_directories_tab()
        self._create_dns_tab()
        self._create_tech_tab()
        self._create_headers_tab()
        self._create_ssl_tab()
        self._create_wayback_tab()
        self._create_params_tab()
        self._create_vulns_tab()
        
        # Show first tab
        self._switch_tab("subdomain")
    
    def _switch_tab(self, tab_id: str):
        """Switch to a different tab."""
        # Update button styles
        for tid, btn in self.tab_buttons.items():
            if tid == tab_id:
                btn.configure(fg_color=DarkTheme.ACCENT, text_color="#ffffff")
            else:
                btn.configure(fg_color="transparent", text_color=DarkTheme.TEXT_SECONDARY)
        
        # Hide all frames, show selected
        for tid, frame in self.tab_frames.items():
            if tid == tab_id:
                frame.pack(fill="both", expand=True, padx=16, pady=16)
            else:
                frame.pack_forget()
        
        self.current_tab = tab_id
    
    def _create_scan_frame(self, tab_id: str, title: str, description: str, 
                           extra_options: Optional[list] = None) -> ctk.CTkFrame:
        """Create a standard scan configuration frame."""
        frame = ctk.CTkFrame(self.content, fg_color="transparent")
        self.tab_frames[tab_id] = frame
        
        # Title
        ctk.CTkLabel(
            frame,
            text=title,
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE_HEADER, "bold"),
            text_color=DarkTheme.TEXT
        ).pack(anchor="w", pady=(0, 4))
        
        # Description
        ctk.CTkLabel(
            frame,
            text=description,
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE_SMALL),
            text_color=DarkTheme.TEXT_SECONDARY
        ).pack(anchor="w", pady=(0, 16))
        
        # Options container
        options_frame = ctk.CTkFrame(frame, fg_color=DarkTheme.BG_TERTIARY,
                                     corner_radius=DarkTheme.RADIUS)
        options_frame.pack(fill="x", pady=(0, 16))
        
        # Common options
        opts_inner = ctk.CTkFrame(options_frame, fg_color="transparent")
        opts_inner.pack(fill="x", padx=16, pady=16)
        
        # Threads
        threads_frame = ctk.CTkFrame(opts_inner, fg_color="transparent")
        threads_frame.pack(fill="x", pady=4)
        
        ctk.CTkLabel(
            threads_frame,
            text="Threads:",
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE),
            text_color=DarkTheme.TEXT
        ).pack(side="left")
        
        threads_var = ctk.StringVar(value="10")
        threads_entry = ctk.CTkEntry(
            threads_frame,
            textvariable=threads_var,
            width=80,
            **DarkTheme.get_entry_style()
        )
        threads_entry.pack(side="left", padx=(8, 16))
        
        # Timeout
        ctk.CTkLabel(
            threads_frame,
            text="Timeout (s):",
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE),
            text_color=DarkTheme.TEXT
        ).pack(side="left")
        
        timeout_var = ctk.StringVar(value="5")
        timeout_entry = ctk.CTkEntry(
            threads_frame,
            textvariable=timeout_var,
            width=80,
            **DarkTheme.get_entry_style()
        )
        timeout_entry.pack(side="left", padx=8)
        
        # Store options
        frame.options = {
            "threads": threads_var,
            "timeout": timeout_var
        }
        
        # Extra options
        if extra_options:
            for opt_name, opt_label, opt_default in extra_options:
                opt_var = ctk.StringVar(value=opt_default)
                
                opt_frame = ctk.CTkFrame(opts_inner, fg_color="transparent")
                opt_frame.pack(fill="x", pady=4)
                
                ctk.CTkLabel(
                    opt_frame,
                    text=opt_label + ":",
                    font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE),
                    text_color=DarkTheme.TEXT
                ).pack(side="left")
                
                opt_entry = ctk.CTkEntry(
                    opt_frame,
                    textvariable=opt_var,
                    width=200,
                    **DarkTheme.get_entry_style()
                )
                opt_entry.pack(side="left", padx=8)
                
                frame.options[opt_name] = opt_var
        
        # Scan button
        scan_btn = ctk.CTkButton(
            frame,
            text="▶️ Start Scan",
            height=44,
            **DarkTheme.get_button_style(),
            command=lambda: self.on_scan(tab_id, frame.options)
        )
        scan_btn.pack(fill="x")
        frame.scan_button = scan_btn
        
        return frame
    
    def _create_subdomain_tab(self):
        self._create_scan_frame(
            "subdomain",
            "🔍 Subdomain Enumeration",
            "Discover subdomains using DNS brute-forcing and certificate transparency logs.",
            [("use_crt", "Use crt.sh", "1")]
        )
    
    def _create_ports_tab(self):
        self._create_scan_frame(
            "ports",
            "🔌 Port Scanning",
            "Fast multi-threaded TCP port scanner with service detection.",
            [("port_range", "Port Range", "1-1000")]
        )
    
    def _create_directories_tab(self):
        self._create_scan_frame(
            "directories",
            "📁 Directory Fuzzing",
            "Find hidden directories and files using wordlist-based fuzzing.",
            [("extensions", "Extensions", ".php,.html,.txt")]
        )
    
    def _create_dns_tab(self):
        self._create_scan_frame(
            "dns",
            "🌐 DNS Reconnaissance",
            "Enumerate DNS records including A, AAAA, MX, TXT, NS, CNAME, and more."
        )
    
    def _create_tech_tab(self):
        self._create_scan_frame(
            "tech",
            "🔧 Technology Detection",
            "Identify web technologies, CMS, frameworks, and servers."
        )
    
    def _create_headers_tab(self):
        self._create_scan_frame(
            "headers",
            "🔒 Security Headers",
            "Analyze HTTP security headers and identify missing protections."
        )
    
    def _create_ssl_tab(self):
        self._create_scan_frame(
            "ssl",
            "🔐 SSL/TLS Analysis",
            "Analyze SSL/TLS certificates, protocols, and cipher suites."
        )
    
    def _create_wayback_tab(self):
        self._create_scan_frame(
            "wayback",
            "⏪ Wayback Machine",
            "Extract historical URLs from the Wayback Machine archive.",
            [("limit", "URL Limit", "1000")]
        )
    
    def _create_params_tab(self):
        self._create_scan_frame(
            "params",
            "📋 Parameter Discovery",
            "Find URL parameters and classify potential injection points.",
            [("depth", "Crawl Depth", "2")]
        )
    
    def _create_vulns_tab(self):
        self._create_scan_frame(
            "vulns",
            "⚠️ Vulnerability Scan",
            "Check for common web vulnerabilities and misconfigurations."
        )
    
    def get_current_tab(self) -> str:
        """Get current tab ID."""
        return self.current_tab
    
    def set_scanning(self, tab_id: str, is_scanning: bool):
        """Update scan button state."""
        if tab_id in self.tab_frames:
            frame = self.tab_frames[tab_id]
            if hasattr(frame, 'scan_button'):
                if is_scanning:
                    frame.scan_button.configure(
                        text="⏹️ Scanning...",
                        fg_color=DarkTheme.WARNING,
                        state="disabled"
                    )
                else:
                    frame.scan_button.configure(
                        text="▶️ Start Scan",
                        fg_color=DarkTheme.ACCENT,
                        state="normal"
                    )
