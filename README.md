# Bug Bounty Hunter Pro 🔒

A comprehensive Python security reconnaissance tool with a modern dark-themed GUI for bug bounty hunters.

## Features

- **Subdomain Enumeration** - DNS brute-force + crt.sh certificate transparency
- **Port Scanning** - Multi-threaded TCP scanner with banner grabbing
- **Directory Fuzzing** - Wordlist-based directory/file discovery
- **DNS Reconnaissance** - A, AAAA, MX, NS, TXT, CNAME, zone transfer
- **Technology Detection** - CMS, framework, server fingerprinting
- **Security Headers** - Analysis with CORS misconfiguration check
- **SSL/TLS Analysis** - Certificate, protocols, cipher analysis
- **Wayback Extractor** - Historical URL extraction from archive.org
- **Parameter Discovery** - URL parameter finding with risk classification
- **Vulnerability Scanner** - CORS, sensitive files, info disclosure

## Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/bug-bounty-hunter-pro.git
cd bug-bounty-hunter-pro

# Install dependencies
pip install -r requirements.txt

# Run the application
python bug_bounty_hunter.py
```

## Requirements

- Python 3.8+
- See `requirements.txt` for dependencies

## Usage

1. Launch the application
2. Enter target domain in the header input
3. Select a scanner tab
4. Configure options (threads, timeout)
5. Click **Start Scan**
6. View results in real-time
7. Export to JSON/HTML/CSV

## Screenshots

*Coming soon*

## Disclaimer

⚠️ **This tool is for authorized security testing only.** Always obtain proper permission before scanning any targets. The developers are not responsible for any misuse of this tool.

## License

MIT License
