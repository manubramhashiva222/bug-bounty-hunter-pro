"""
Main Window Component
Primary application window with sidebar navigation.
"""
import customtkinter as ctk
from typing import Dict, List, Any, Optional
import threading
from .themes import DarkTheme
from .scan_tabs import ScanTabs
from .results_viewer import ResultsViewer


class MainWindow(ctk.CTk):
    """Main application window."""
    
    def __init__(self):
        super().__init__()
        
        # Window settings
        self.title("🔒 Bug Bounty Hunter Pro")
        self.geometry("1400x900")
        self.minsize(1200, 700)
        
        # Configure appearance
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")
        
        self.configure(fg_color=DarkTheme.BG_DARK)
        
        # State
        self.target = ""
        self.current_scanner = None
        self.all_results: Dict[str, List[Dict]] = {}
        
        # Build UI
        self._create_ui()
    
    def _create_ui(self):
        """Create the main UI layout."""
        # Main container
        self.main_container = ctk.CTkFrame(self, fg_color="transparent")
        self.main_container.pack(fill="both", expand=True, padx=16, pady=16)
        
        # Header
        self._create_header()
        
        # Content area (sidebar + main)
        self.content = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.content.pack(fill="both", expand=True, pady=(16, 0))
        
        # Sidebar
        self._create_sidebar()
        
        # Main content area
        self.main_area = ctk.CTkFrame(self.content, fg_color="transparent")
        self.main_area.pack(side="left", fill="both", expand=True, padx=(16, 0))
        
        # Scan tabs
        self.scan_tabs = ScanTabs(self.main_area, on_scan_callback=self._on_scan)
        self.scan_tabs.pack(fill="x")
        
        # Results viewer
        self.results_viewer = ResultsViewer(self.main_area)
        self.results_viewer.pack(fill="both", expand=True, pady=(16, 0))
        
        # Status bar
        self._create_status_bar()
    
    def _create_header(self):
        """Create the header section."""
        header = ctk.CTkFrame(
            self.main_container,
            fg_color=DarkTheme.BG_SECONDARY,
            corner_radius=DarkTheme.RADIUS,
            height=80
        )
        header.pack(fill="x")
        header.pack_propagate(False)
        
        # Left: Logo and title
        title_frame = ctk.CTkFrame(header, fg_color="transparent")
        title_frame.pack(side="left", padx=24, pady=16)
        
        ctk.CTkLabel(
            title_frame,
            text="🔒 Bug Bounty Hunter Pro",
            font=(DarkTheme.FONT_FAMILY, 22, "bold"),
            text_color=DarkTheme.TEXT
        ).pack(side="left")
        
        ctk.CTkLabel(
            title_frame,
            text="v1.0",
            font=(DarkTheme.FONT_FAMILY, 12),
            text_color=DarkTheme.TEXT_SECONDARY
        ).pack(side="left", padx=(8, 0), anchor="s", pady=(0, 4))
        
        # Center: Target input
        target_frame = ctk.CTkFrame(header, fg_color="transparent")
        target_frame.pack(side="left", expand=True, fill="x", padx=32)
        
        ctk.CTkLabel(
            target_frame,
            text="🎯 Target:",
            font=(DarkTheme.FONT_FAMILY, 12, "bold"),
            text_color=DarkTheme.TEXT
        ).pack(side="left")
        
        self.target_entry = ctk.CTkEntry(
            target_frame,
            placeholder_text="Enter domain (e.g., example.com)",
            width=400,
            height=40,
            font=(DarkTheme.FONT_FAMILY, 13),
            **DarkTheme.get_entry_style()
        )
        self.target_entry.pack(side="left", padx=12)
        self.target_entry.bind("<Return>", lambda e: self._on_scan_all())
        
        # Quick scan all button
        ctk.CTkButton(
            target_frame,
            text="⚡ Quick Scan All",
            height=40,
            width=140,
            **DarkTheme.get_button_style(),
            command=self._on_scan_all
        ).pack(side="left")
        
        # Right: Export button
        ctk.CTkButton(
            header,
            text="📥 Export",
            height=36,
            width=100,
            **DarkTheme.get_secondary_button_style(),
            command=self._export_results
        ).pack(side="right", padx=24)
    
    def _create_sidebar(self):
        """Create the sidebar with quick actions."""
        sidebar = ctk.CTkFrame(
            self.content,
            fg_color=DarkTheme.BG_SECONDARY,
            corner_radius=DarkTheme.RADIUS,
            width=DarkTheme.SIDEBAR_WIDTH
        )
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        
        # Sidebar header
        ctk.CTkLabel(
            sidebar,
            text="📊 Quick Stats",
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE_LARGE, "bold"),
            text_color=DarkTheme.TEXT
        ).pack(padx=16, pady=(20, 12), anchor="w")
        
        # Stats cards
        self.stats_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        self.stats_frame.pack(fill="x", padx=16)
        
        self.stats = {}
        stat_items = [
            ("Subdomains", "🔍", "0"),
            ("Open Ports", "🔌", "0"),
            ("Directories", "📁", "0"),
            ("Vulnerabilities", "⚠️", "0"),
            ("Technologies", "🔧", "0")
        ]
        
        for label, icon, value in stat_items:
            stat_card = self._create_stat_card(self.stats_frame, icon, label, value)
            stat_card.pack(fill="x", pady=4)
            self.stats[label.lower()] = stat_card
        
        # Separator
        ctk.CTkFrame(sidebar, fg_color=DarkTheme.BORDER, height=1).pack(
            fill="x", padx=16, pady=20)
        
        # Recent targets
        ctk.CTkLabel(
            sidebar,
            text="🕒 Quick Actions",
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE_LARGE, "bold"),
            text_color=DarkTheme.TEXT
        ).pack(padx=16, pady=(0, 12), anchor="w")
        
        actions = [
            ("🔄 Clear Results", self._clear_results),
            ("💾 Save Session", self._save_session),
            ("📂 Load Session", self._load_session),
        ]
        
        for label, command in actions:
            ctk.CTkButton(
                sidebar,
                text=label,
                height=36,
                **DarkTheme.get_secondary_button_style(),
                command=command
            ).pack(fill="x", padx=16, pady=4)
        
        # Progress section at bottom
        progress_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        progress_frame.pack(side="bottom", fill="x", padx=16, pady=16)
        
        self.progress_label = ctk.CTkLabel(
            progress_frame,
            text="Ready",
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE_SMALL),
            text_color=DarkTheme.TEXT_SECONDARY
        )
        self.progress_label.pack(anchor="w")
        
        self.progress_bar = ctk.CTkProgressBar(
            progress_frame,
            fg_color=DarkTheme.BG_TERTIARY,
            progress_color=DarkTheme.ACCENT,
            height=6
        )
        self.progress_bar.pack(fill="x", pady=(8, 0))
        self.progress_bar.set(0)
    
    def _create_stat_card(self, parent, icon: str, label: str, value: str) -> ctk.CTkFrame:
        """Create a statistic card."""
        card = ctk.CTkFrame(parent, fg_color=DarkTheme.BG_TERTIARY,
                           corner_radius=8, height=50)
        card.pack_propagate(False)
        
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=12, pady=8)
        
        ctk.CTkLabel(
            inner,
            text=f"{icon} {label}",
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE_SMALL),
            text_color=DarkTheme.TEXT_SECONDARY
        ).pack(side="left")
        
        value_label = ctk.CTkLabel(
            inner,
            text=value,
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE_LARGE, "bold"),
            text_color=DarkTheme.ACCENT
        )
        value_label.pack(side="right")
        card.value_label = value_label
        
        return card
    
    def _create_status_bar(self):
        """Create the status bar."""
        status_bar = ctk.CTkFrame(
            self.main_container,
            fg_color=DarkTheme.BG_SECONDARY,
            corner_radius=DarkTheme.RADIUS,
            height=40
        )
        status_bar.pack(fill="x", pady=(16, 0))
        status_bar.pack_propagate(False)
        
        self.status_label = ctk.CTkLabel(
            status_bar,
            text="💡 Ready to scan. Enter a target domain above to begin.",
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE_SMALL),
            text_color=DarkTheme.TEXT_SECONDARY
        )
        self.status_label.pack(side="left", padx=16, pady=8)
        
        # Connection indicator
        self.conn_indicator = ctk.CTkLabel(
            status_bar,
            text="● Connected",
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE_SMALL),
            text_color=DarkTheme.SUCCESS
        )
        self.conn_indicator.pack(side="right", padx=16)
    
    def _on_scan(self, scan_type: str, options: Dict):
        """Handle scan request from tabs."""
        target = self.target_entry.get().strip()
        if not target:
            self._update_status("⚠️ Please enter a target domain", DarkTheme.WARNING)
            return
        
        self.target = target
        self._run_scan(scan_type, options)
    
    def _on_scan_all(self):
        """Run all scans on target."""
        target = self.target_entry.get().strip()
        if not target:
            self._update_status("⚠️ Please enter a target domain", DarkTheme.WARNING)
            return
        
        self.target = target
        # For now, just run the current tab's scan
        current = self.scan_tabs.get_current_tab()
        if current:
            self._run_scan(current, self.scan_tabs.tab_frames[current].options)
    
    def _run_scan(self, scan_type: str, options: Dict):
        """Run a specific scan."""
        from core import (SubdomainScanner, PortScanner, DirectoryFuzzer,
                         DNSRecon, TechDetector, HeaderAnalyzer, SSLAnalyzer,
                         WaybackExtractor, ParamDiscovery, VulnScanner)
        
        scanner_map = {
            "subdomain": SubdomainScanner,
            "ports": PortScanner,
            "directories": DirectoryFuzzer,
            "dns": DNSRecon,
            "tech": TechDetector,
            "headers": HeaderAnalyzer,
            "ssl": SSLAnalyzer,
            "wayback": WaybackExtractor,
            "params": ParamDiscovery,
            "vulns": VulnScanner
        }
        
        scanner_class = scanner_map.get(scan_type)
        if not scanner_class:
            return
        
        # Get options
        threads = int(options.get("threads", ctk.StringVar(value="10")).get() or 10)
        timeout = int(options.get("timeout", ctk.StringVar(value="5")).get() or 5)
        
        # Create scanner
        scanner = scanner_class(self.target, threads=threads, timeout=timeout)
        self.current_scanner = scanner
        
        # Set callbacks
        scanner.on_progress = self._on_progress
        scanner.on_result = self._on_result
        scanner.on_complete = lambda results: self._on_complete(scan_type, results)
        scanner.on_error = self._on_error
        
        # Update UI
        self.scan_tabs.set_scanning(scan_type, True)
        self.results_viewer.clear()
        self._update_status(f"🔄 Scanning {self.target}...", DarkTheme.ACCENT)
        self.progress_bar.set(0)
        self.progress_label.configure(text=f"Running {scan_type} scan...")
        
        # Start scan
        scanner.start()
    
    def _on_progress(self, progress: int, message: str):
        """Handle progress updates."""
        self.progress_bar.set(progress / 100)
        if message:
            self.progress_label.configure(text=message)
    
    def _on_result(self, result: Dict):
        """Handle individual result."""
        self.results_viewer.add_result(result)
    
    def _on_complete(self, scan_type: str, results: List[Dict]):
        """Handle scan completion."""
        self.all_results[scan_type] = results
        self.scan_tabs.set_scanning(scan_type, False)
        
        # Update stats
        self._update_stats()
        
        duration = self.current_scanner.get_duration() if self.current_scanner else 0
        self._update_status(
            f"✅ Scan complete! Found {len(results)} results in {duration:.1f}s",
            DarkTheme.SUCCESS
        )
        self.progress_bar.set(1)
        self.progress_label.configure(text="Scan complete")
    
    def _on_error(self, error: str):
        """Handle scan error."""
        self._update_status(f"❌ Error: {error}", DarkTheme.ERROR)
    
    def _update_stats(self):
        """Update sidebar statistics."""
        stats_map = {
            "subdomains": len(self.all_results.get("subdomain", [])),
            "open ports": len(self.all_results.get("ports", [])),
            "directories": len(self.all_results.get("directories", [])),
            "vulnerabilities": len(self.all_results.get("vulns", [])),
            "technologies": len(self.all_results.get("tech", []))
        }
        
        for key, value in stats_map.items():
            if key in self.stats:
                self.stats[key].value_label.configure(text=str(value))
    
    def _update_status(self, message: str, color: str = None):
        """Update status bar message."""
        self.status_label.configure(
            text=message,
            text_color=color or DarkTheme.TEXT_SECONDARY
        )
    
    def _export_results(self):
        """Export results to file."""
        if not self.all_results:
            self._update_status("⚠️ No results to export", DarkTheme.WARNING)
            return
        
        from tkinter import filedialog
        from utils.reporter import Reporter
        
        directory = filedialog.askdirectory(title="Select Export Directory")
        if directory:
            reporter = Reporter(self.all_results, self.target)
            results = reporter.export_all(directory)
            
            if all(results.values()):
                self._update_status(f"✅ Exported to {directory}", DarkTheme.SUCCESS)
            else:
                self._update_status("⚠️ Some exports failed", DarkTheme.WARNING)
    
    def _clear_results(self):
        """Clear all results."""
        self.all_results = {}
        self.results_viewer.clear()
        self._update_stats()
        self._update_status("🗑️ Results cleared", DarkTheme.TEXT_SECONDARY)
    
    def _save_session(self):
        """Save current session."""
        import json
        from tkinter import filedialog
        
        if not self.all_results:
            self._update_status("⚠️ No results to save", DarkTheme.WARNING)
            return
        
        filepath = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")],
            title="Save Session"
        )
        
        if filepath:
            session = {
                "target": self.target,
                "results": self.all_results
            }
            with open(filepath, "w") as f:
                json.dump(session, f, indent=2, default=str)
            self._update_status(f"💾 Session saved", DarkTheme.SUCCESS)
    
    def _load_session(self):
        """Load a saved session."""
        import json
        from tkinter import filedialog
        
        filepath = filedialog.askopenfilename(
            filetypes=[("JSON files", "*.json")],
            title="Load Session"
        )
        
        if filepath:
            try:
                with open(filepath, "r") as f:
                    session = json.load(f)
                
                self.target = session.get("target", "")
                self.target_entry.delete(0, "end")
                self.target_entry.insert(0, self.target)
                
                self.all_results = session.get("results", {})
                self._update_stats()
                
                # Display first result set
                if self.all_results:
                    first_key = list(self.all_results.keys())[0]
                    self.results_viewer.set_results(self.all_results[first_key])
                
                self._update_status(f"📂 Session loaded", DarkTheme.SUCCESS)
            except Exception as e:
                self._update_status(f"❌ Load failed: {e}", DarkTheme.ERROR)
