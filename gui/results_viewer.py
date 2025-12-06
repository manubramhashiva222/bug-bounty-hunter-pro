"""
Results viewer component.
"""
import customtkinter as ctk
from .themes import DarkTheme


class ResultsViewer(ctk.CTkFrame):
    """Results display component with filtering."""
    
    def __init__(self, parent, **kwargs):
        super().__init__(parent, fg_color=DarkTheme.BG_SECONDARY, 
                        corner_radius=DarkTheme.RADIUS, **kwargs)
        
        self.results = []
        self.filtered_results = []
        
        self._create_ui()
    
    def _create_ui(self):
        """Create the results viewer UI."""
        # Header with filter
        header_frame = ctk.CTkFrame(self, fg_color="transparent")
        header_frame.pack(fill="x", padx=16, pady=(16, 8))
        
        ctk.CTkLabel(
            header_frame,
            text="📊 Results",
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE_LARGE, "bold"),
            text_color=DarkTheme.TEXT
        ).pack(side="left")
        
        # Filter entry
        self.filter_entry = ctk.CTkEntry(
            header_frame,
            placeholder_text="🔍 Filter results...",
            width=200,
            **DarkTheme.get_entry_style()
        )
        self.filter_entry.pack(side="right", padx=(8, 0))
        self.filter_entry.bind("<KeyRelease>", self._on_filter)
        
        # Results count label
        self.count_label = ctk.CTkLabel(
            header_frame,
            text="0 results",
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE_SMALL),
            text_color=DarkTheme.TEXT_SECONDARY
        )
        self.count_label.pack(side="right", padx=8)
        
        # Results container with scrollbar
        self.textbox = ctk.CTkTextbox(
            self,
            font=(DarkTheme.FONT_FAMILY, DarkTheme.FONT_SIZE),
            fg_color=DarkTheme.BG_TERTIARY,
            text_color=DarkTheme.TEXT,
            corner_radius=DarkTheme.RADIUS,
            wrap="word"
        )
        self.textbox.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        
        # Make textbox read-only by default
        self.textbox.configure(state="disabled")
    
    def _on_filter(self, event=None):
        """Handle filter input."""
        filter_text = self.filter_entry.get().lower()
        
        if not filter_text:
            self.filtered_results = self.results
        else:
            self.filtered_results = [
                r for r in self.results 
                if filter_text in str(r).lower()
            ]
        
        self._display_results()
    
    def _display_results(self):
        """Display current results."""
        self.textbox.configure(state="normal")
        self.textbox.delete("1.0", "end")
        
        for result in self.filtered_results:
            self._format_result(result)
        
        self.textbox.configure(state="disabled")
        self.count_label.configure(text=f"{len(self.filtered_results)} results")
    
    def _format_result(self, result: dict):
        """Format a single result for display."""
        # Determine severity color
        severity = result.get("severity", result.get("status", "info"))
        color_map = {
            "high": DarkTheme.ERROR,
            "medium": DarkTheme.WARNING,
            "low": DarkTheme.SUCCESS,
            "info": DarkTheme.INFO,
            "pass": DarkTheme.SUCCESS,
            "fail": DarkTheme.ERROR,
            "warning": DarkTheme.WARNING
        }
        
        # Insert formatted result
        lines = []
        for key, value in result.items():
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value[:5])
            lines.append(f"  {key}: {value}")
        
        self.textbox.insert("end", "─" * 50 + "\n")
        
        # Add header with icon based on severity
        icon = "🔴" if severity in ["high", "fail"] else "🟡" if severity in ["medium", "warning"] else "🟢" if severity in ["pass", "low"] else "🔵"
        header = f"{icon} "
        
        # Try to find a good header field
        for field in ["vulnerability", "subdomain", "port", "path", "header", "technology", "parameter", "type"]:
            if field in result:
                header += f"{result[field]}"
                break
        else:
            header += str(list(result.values())[0])[:50] if result else "Result"
        
        self.textbox.insert("end", header + "\n")
        self.textbox.insert("end", "\n".join(lines) + "\n\n")
    
    def set_results(self, results: list):
        """Set results to display."""
        self.results = results
        self.filtered_results = results
        self._display_results()
    
    def add_result(self, result: dict):
        """Add a single result."""
        self.results.append(result)
        self.filtered_results = self.results
        
        # Append to display
        self.textbox.configure(state="normal")
        self._format_result(result)
        self.textbox.configure(state="disabled")
        self.textbox.see("end")
        
        self.count_label.configure(text=f"{len(self.results)} results")
    
    def clear(self):
        """Clear all results."""
        self.results = []
        self.filtered_results = []
        self.textbox.configure(state="normal")
        self.textbox.delete("1.0", "end")
        self.textbox.configure(state="disabled")
        self.count_label.configure(text="0 results")
