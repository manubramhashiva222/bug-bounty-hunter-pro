#!/usr/bin/env python3
"""
Bug Bounty Hunter Pro
=====================
A comprehensive security reconnaissance tool for bug bounty hunters.

Features:
- Subdomain enumeration
- Port scanning
- Directory fuzzing
- DNS reconnaissance
- Technology detection
- Security headers analysis
- SSL/TLS analysis
- Wayback Machine extraction
- Parameter discovery
- Vulnerability scanning

Usage:
    python bug_bounty_hunter.py

Author: Bug Bounty Hunter Pro Team
Version: 1.0.0
"""

import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def check_dependencies():
    """Check if required dependencies are installed."""
    required = ['customtkinter', 'requests', 'bs4']
    missing = []
    
    for module in required:
        try:
            __import__(module)
        except ImportError:
            missing.append(module)
    
    if missing:
        print("+------------------------------------------------------------+")
        print("|          Bug Bounty Hunter Pro - Dependency Check          |")
        print("+------------------------------------------------------------+")
        print("| Missing dependencies detected:                             |")
        for m in missing:
            print(f"|   - {m:<54} |")
        print("+------------------------------------------------------------+")
        print("| Please install dependencies with:                          |")
        print("|   pip install -r requirements.txt                          |")
        print("+------------------------------------------------------------+")
        return False
    return True


def main():
    """Main entry point."""
    print("""
    +===============================================================+
    |                                                               |
    |    ____  _   _  ____    ____   ___  _   _ _   _ _______   __  |
    |   | __ )| | | |/ ___|  | __ ) / _ \| | | | \ | |_   _\ \ / /  |
    |   |  _ \| | | | |  _   |  _ \| | | | | | |  \| | | |  \ V /   |
    |   | |_) | |_| | |_| |  | |_) | |_| | |_| | |\  | | |   | |    |
    |   |____/ \___/ \____|  |____/ \___/ \___/|_| \_| |_|   |_|    |
    |                                                               |
    |   _   _ _   _ _   _ _____ _____ ____    ____  ____   ___      |
    |  | | | | | | | \ | |_   _| ____|  _ \  |  _ \|  _ \ / _ \     |
    |  | |_| | | | |  \| | | | |  _| | |_) | | |_) | |_) | | | |    |
    |  |  _  | |_| | |\  | | | | |___|  _ <  |  __/|  _ <| |_| |    |
    |  |_| |_|\___/|_| \_| |_| |_____|_| \_\ |_|   |_| \_\\___/     |
    |                                                               |
    |                       P R O   v1.0.0                          |
    |                                                               |
    |   [!] Professional Bug Bounty Reconnaissance Tool             |
    |                                                               |
    +===============================================================+
    """)
    
    print("  [*] Checking dependencies...")
    if not check_dependencies():
        sys.exit(1)
    print("  [+] All dependencies satisfied")
    
    print("  [*] Initializing GUI...")
    try:
        from gui.main_window import MainWindow
        
        app = MainWindow()
        print("  [+] Application ready!")
        print("  [*] Launching window...\n")
        app.mainloop()
        
    except Exception as e:
        print(f"  [X] Error starting application: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
