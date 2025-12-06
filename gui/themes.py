"""
Theme definitions for the application.
"""


class DarkTheme:
    """Dark theme color palette and styling."""
    
    # Core colors
    BG_DARK = "#0d1117"
    BG_SECONDARY = "#161b22"
    BG_TERTIARY = "#21262d"
    BG_HOVER = "#30363d"
    
    # Accent colors
    ACCENT = "#58a6ff"
    ACCENT_HOVER = "#79b8ff"
    ACCENT_PURPLE = "#a371f7"
    ACCENT_GRADIENT = "#238636"
    
    # Status colors
    SUCCESS = "#3fb950"
    WARNING = "#d29922"
    ERROR = "#f85149"
    INFO = "#58a6ff"
    
    # Text colors
    TEXT = "#c9d1d9"
    TEXT_SECONDARY = "#8b949e"
    TEXT_MUTED = "#6e7681"
    
    # Border
    BORDER = "#30363d"
    BORDER_LIGHT = "#484f58"
    
    # Font settings
    FONT_FAMILY = "Segoe UI"
    FONT_SIZE = 11
    FONT_SIZE_SMALL = 10
    FONT_SIZE_LARGE = 14
    FONT_SIZE_HEADER = 18
    FONT_SIZE_TITLE = 24
    
    # Dimensions
    SIDEBAR_WIDTH = 250
    HEADER_HEIGHT = 60
    PADDING = 16
    RADIUS = 8
    
    @classmethod
    def get_button_style(cls) -> dict:
        """Get button styling options."""
        return {
            "fg_color": cls.ACCENT,
            "hover_color": cls.ACCENT_HOVER,
            "text_color": "#ffffff",
            "corner_radius": cls.RADIUS,
            "font": (cls.FONT_FAMILY, cls.FONT_SIZE, "bold")
        }
    
    @classmethod
    def get_secondary_button_style(cls) -> dict:
        """Get secondary button styling."""
        return {
            "fg_color": cls.BG_TERTIARY,
            "hover_color": cls.BG_HOVER,
            "text_color": cls.TEXT,
            "corner_radius": cls.RADIUS,
            "border_width": 1,
            "border_color": cls.BORDER
        }
    
    @classmethod
    def get_entry_style(cls) -> dict:
        """Get entry/input field styling."""
        return {
            "fg_color": cls.BG_TERTIARY,
            "text_color": cls.TEXT,
            "border_color": cls.BORDER,
            "border_width": 1,
            "corner_radius": cls.RADIUS
        }
    
    @classmethod
    def get_frame_style(cls) -> dict:
        """Get frame styling."""
        return {
            "fg_color": cls.BG_SECONDARY,
            "corner_radius": cls.RADIUS
        }
