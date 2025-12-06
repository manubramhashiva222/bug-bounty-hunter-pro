"""
Report generation and export utilities.
"""
import json
import csv
import os
from datetime import datetime
from typing import Dict, List, Any


class Reporter:
    """Export reports in various formats."""
    
    def __init__(self, results: Dict[str, List[Dict]], target: str):
        self.results = results
        self.target = target
        self.timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    
    def export_json(self, filepath: str) -> bool:
        """Export results to JSON file."""
        try:
            report = {
                "meta": {
                    "target": self.target,
                    "generated": self.timestamp,
                    "tool": "Bug Bounty Hunter Pro"
                },
                "results": self.results
            }
            
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, default=str)
            return True
        except Exception as e:
            print(f"JSON export error: {e}")
            return False
    
    def export_csv(self, filepath: str) -> bool:
        """Export results to CSV file."""
        try:
            with open(filepath, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Scanner", "Key", "Value", "Details"])
                
                for scanner_name, scanner_results in self.results.items():
                    for result in scanner_results:
                        for key, value in result.items():
                            if isinstance(value, (list, dict)):
                                value = json.dumps(value)
                            writer.writerow([scanner_name, key, str(value), ""])
            return True
        except Exception as e:
            print(f"CSV export error: {e}")
            return False
    
    def export_html(self, filepath: str) -> bool:
        """Export results to HTML file."""
        try:
            html = self._generate_html()
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(html)
            return True
        except Exception as e:
            print(f"HTML export error: {e}")
            return False
    
    def _generate_html(self) -> str:
        """Generate HTML report content."""
        html = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Bug Bounty Report - {self.target}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #0d1117 0%, #161b22 100%);
            color: #c9d1d9;
            min-height: 100vh;
            padding: 40px;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        header {{
            background: linear-gradient(90deg, #58a6ff, #a371f7);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 40px;
        }}
        h1 {{ font-size: 2.5em; margin-bottom: 10px; }}
        .meta {{ color: #8b949e; font-size: 0.9em; }}
        .section {{
            background: rgba(22, 27, 34, 0.8);
            border: 1px solid #30363d;
            border-radius: 12px;
            padding: 24px;
            margin-bottom: 24px;
            backdrop-filter: blur(10px);
        }}
        .section h2 {{
            color: #58a6ff;
            margin-bottom: 16px;
            font-size: 1.3em;
            display: flex;
            align-items: center;
            gap: 8px;
        }}
        .section h2::before {{
            content: '◆';
            color: #a371f7;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #21262d;
        }}
        th {{
            background: #21262d;
            color: #58a6ff;
            font-weight: 600;
        }}
        tr:hover {{ background: rgba(88, 166, 255, 0.1); }}
        .severity-high {{ color: #f85149; font-weight: bold; }}
        .severity-medium {{ color: #d29922; font-weight: bold; }}
        .severity-low {{ color: #3fb950; }}
        .severity-info {{ color: #8b949e; }}
        .tag {{
            display: inline-block;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 0.8em;
            font-weight: 600;
        }}
        .tag-high {{ background: rgba(248, 81, 73, 0.2); color: #f85149; }}
        .tag-medium {{ background: rgba(210, 153, 34, 0.2); color: #d29922; }}
        .tag-low {{ background: rgba(63, 185, 80, 0.2); color: #3fb950; }}
        .summary-box {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }}
        .stat-card {{
            background: #21262d;
            border-radius: 8px;
            padding: 16px;
            text-align: center;
        }}
        .stat-value {{ font-size: 2em; font-weight: bold; color: #58a6ff; }}
        .stat-label {{ color: #8b949e; font-size: 0.9em; }}
        footer {{
            text-align: center;
            margin-top: 40px;
            padding-top: 24px;
            border-top: 1px solid #30363d;
            color: #8b949e;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🔒 Bug Bounty Report</h1>
            <p class="meta">Target: <strong>{self.target}</strong> | Generated: {self.timestamp}</p>
        </header>
        
        <div class="summary-box">
'''
        # Calculate summary stats
        total_findings = sum(len(r) for r in self.results.values())
        scanners_run = len(self.results)
        high_findings = sum(1 for r in self.results.values() for item in r 
                          if item.get("severity") == "high")
        
        html += f'''
            <div class="stat-card">
                <div class="stat-value">{scanners_run}</div>
                <div class="stat-label">Scanners Run</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{total_findings}</div>
                <div class="stat-label">Total Findings</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{high_findings}</div>
                <div class="stat-label">High Severity</div>
            </div>
        </div>
'''
        
        # Add sections for each scanner
        for scanner_name, scanner_results in self.results.items():
            if not scanner_results:
                continue
                
            html += f'''
        <div class="section">
            <h2>{scanner_name}</h2>
            <table>
                <thead>
                    <tr>
'''
            # Get columns from first result
            if scanner_results:
                columns = list(scanner_results[0].keys())[:5]  # Limit columns
                for col in columns:
                    html += f"<th>{col.replace('_', ' ').title()}</th>\n"
                html += "</tr></thead><tbody>"
                
                for result in scanner_results[:50]:  # Limit rows
                    html += "<tr>"
                    for col in columns:
                        value = result.get(col, "")
                        if isinstance(value, list):
                            value = ", ".join(str(v) for v in value[:3])
                        elif isinstance(value, dict):
                            value = json.dumps(value)[:50]
                        
                        # Apply severity styling
                        if col == "severity":
                            html += f'<td><span class="tag tag-{value}">{value}</span></td>'
                        else:
                            html += f"<td>{str(value)[:100]}</td>"
                    html += "</tr>\n"
            
            html += "</tbody></table></div>\n"
        
        html += '''
        <footer>
            <p>Generated by Bug Bounty Hunter Pro v1.0</p>
            <p style="margin-top: 8px; font-size: 0.8em;">
                ⚠️ This report is for authorized security testing only.
            </p>
        </footer>
    </div>
</body>
</html>'''
        
        return html
    
    def export_all(self, directory: str) -> Dict[str, bool]:
        """Export to all formats."""
        os.makedirs(directory, exist_ok=True)
        
        base_name = f"report_{self.target.replace('.', '_')}_{self.timestamp}"
        
        return {
            "json": self.export_json(os.path.join(directory, f"{base_name}.json")),
            "csv": self.export_csv(os.path.join(directory, f"{base_name}.csv")),
            "html": self.export_html(os.path.join(directory, f"{base_name}.html"))
        }
