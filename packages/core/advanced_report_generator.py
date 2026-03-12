"""
Advanced Report Generator
Gera relatórios em JSON, Markdown e HTML com checklist de vulnerabilidades
"""

import json
import html
from datetime import datetime
from typing import Dict, List, Any
from pathlib import Path
import logging

logger = logging.getLogger(__name__)


class AdvancedReportGenerator:
    """Gerador de relatórios avançado"""
    
    def __init__(self, scan_id: str, target_url: str):
        self.scan_id = scan_id
        self.target_url = target_url
        self.timestamp = datetime.now().isoformat()
        self.findings = []
        self.technologies = {}
        self.exploits = []
    
    def add_finding(self, finding: Dict):
        """Adicionar um achado"""
        self.findings.append(finding)
    
    def add_technology(self, tech_name: str, tech_data: Dict):
        """Adicionar uma tecnologia detectada"""
        self.technologies[tech_name] = tech_data
    
    def add_exploit_result(self, exploit: Dict):
        """Adicionar resultado de exploit"""
        self.exploits.append(exploit)
    
    def generate_json_report(self, output_path: str = None) -> str:
        """Gerar relatório em JSON"""
        report = {
            "scan_id": self.scan_id,
            "target": self.target_url,
            "timestamp": self.timestamp,
            "summary": {
                "total_findings": len(self.findings),
                "critical": len([f for f in self.findings if f.get("severity") == "CRITICAL"]),
                "high": len([f for f in self.findings if f.get("severity") == "HIGH"]),
                "medium": len([f for f in self.findings if f.get("severity") == "MEDIUM"]),
                "low": len([f for f in self.findings if f.get("severity") == "LOW"]),
                "technologies_detected": len(self.technologies),
                "exploits_tested": len(self.exploits),
                "vulnerabilities_found": len([e for e in self.exploits if e.get("vulnerable")]),
            },
            "technologies": self.technologies,
            "findings": self.findings,
            "exploits": self.exploits,
            "checklist": self._generate_checklist(),
        }
        
        json_str = json.dumps(report, indent=2, ensure_ascii=False)
        
        if output_path:
            Path(output_path).write_text(json_str, encoding='utf-8')
            logger.info(f"Relatório JSON salvo em: {output_path}")
        
        return json_str
    
    def generate_markdown_report(self, output_path: str = None) -> str:
        """Gerar relatório em Markdown"""
        md = f"""# Relatório de Segurança - {self.target_url}

**ID do Scan:** {self.scan_id}  
**Data:** {self.timestamp}

---

## Resumo Executivo

| Métrica | Valor |
|---------|-------|
| Total de Achados | {len(self.findings)} |
| Críticos | {len([f for f in self.findings if f.get('severity') == 'CRITICAL'])} |
| Altos | {len([f for f in self.findings if f.get('severity') == 'HIGH'])} |
| Médios | {len([f for f in self.findings if f.get('severity') == 'MEDIUM'])} |
| Baixos | {len([f for f in self.findings if f.get('severity') == 'LOW'])} |
| Tecnologias Detectadas | {len(self.technologies)} |
| Exploits Testados | {len(self.exploits)} |
| Vulnerabilidades Encontradas | {len([e for e in self.exploits if e.get('vulnerable')])} |

---

## Tecnologias Detectadas

"""
        
        for tech_name, tech_data in self.technologies.items():
            md += f"### {tech_name}\n"
            md += f"- **Categoria:** {tech_data.get('category', 'N/A')}\n"
            md += f"- **Confiança:** {tech_data.get('confidence', 0)}%\n"
            if tech_data.get('version'):
                md += f"- **Versão:** {tech_data['version']}\n"
            md += f"- **Evidência:** {', '.join(tech_data.get('evidence', [])[:2])}\n\n"
        
        md += "\n---\n\n## Vulnerabilidades Encontradas\n\n"
        
        for exploit in self.exploits:
            if exploit.get('vulnerable'):
                md += f"### {exploit.get('name', 'Unknown')}\n"
                md += f"- **Severidade:** {exploit.get('severity', 'N/A')}\n"
                md += f"- **Confiança:** {exploit.get('confidence', 0)}%\n"
                md += f"- **CWE:** {exploit.get('cwe', 'N/A')}\n"
                md += f"- **OWASP:** {exploit.get('owasp', 'N/A')}\n"
                md += f"- **Evidência:** {', '.join(exploit.get('evidence', [])[:2])}\n\n"
        
        md += "\n---\n\n## Checklist de Testes\n\n"
        md += self._generate_checklist_markdown()
        
        if output_path:
            Path(output_path).write_text(md, encoding='utf-8')
            logger.info(f"Relatório Markdown salvo em: {output_path}")
        
        return md
    
    def generate_html_report(self, output_path: str = None) -> str:
        """Gerar relatório em HTML"""
        vulnerabilities_html = ""
        for exploit in self.exploits:
            if exploit.get('vulnerable'):
                severity_color = {
                    "CRITICAL": "#dc3545",
                    "HIGH": "#fd7e14",
                    "MEDIUM": "#ffc107",
                    "LOW": "#17a2b8"
                }.get(exploit.get('severity'), '#6c757d')
                
                vulnerabilities_html += f"""
                <div class="vulnerability-card">
                    <div class="severity-badge" style="background-color: {severity_color};">
                        {exploit.get('severity', 'N/A')}
                    </div>
                    <h3>{html.escape(exploit.get('name', 'Unknown'))}</h3>
                    <p><strong>CWE:</strong> {exploit.get('cwe', 'N/A')}</p>
                    <p><strong>OWASP:</strong> {exploit.get('owasp', 'N/A')}</p>
                    <p><strong>Confiança:</strong> {exploit.get('confidence', 0)}%</p>
                    <p><strong>Evidência:</strong> {', '.join(exploit.get('evidence', [])[:2])}</p>
                </div>
                """
        
        technologies_html = ""
        for tech_name, tech_data in self.technologies.items():
            technologies_html += f"""
            <div class="tech-card">
                <h3>{html.escape(tech_name)}</h3>
                <p><strong>Categoria:</strong> {tech_data.get('category', 'N/A')}</p>
                <p><strong>Confiança:</strong> {tech_data.get('confidence', 0)}%</p>
                <p><strong>Evidência:</strong> {', '.join(tech_data.get('evidence', [])[:2])}</p>
            </div>
            """
        
        html_content = f"""
        <!DOCTYPE html>
        <html lang="pt-BR">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Relatório de Segurança - {html.escape(self.target_url)}</title>
            <style>
                * {{
                    margin: 0;
                    padding: 0;
                    box-sizing: border-box;
                }}
                
                body {{
                    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                    background: linear-gradient(135deg, #1e3c72 0%, #2a5298 100%);
                    color: #333;
                    line-height: 1.6;
                }}
                
                .container {{
                    max-width: 1200px;
                    margin: 0 auto;
                    padding: 20px;
                }}
                
                header {{
                    background: white;
                    padding: 30px;
                    border-radius: 10px;
                    box-shadow: 0 4px 6px rgba(0,0,0,0.1);
                    margin-bottom: 30px;
                }}
                
                header h1 {{
                    color: #1e3c72;
                    margin-bottom: 10px;
                }}
                
                .summary {{
                    display: grid;
                    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                    gap: 20px;
                    margin-top: 20px;
                }}
                
                .summary-card {{
                    background: #f8f9fa;
                    padding: 20px;
                    border-radius: 8px;
                    border-left: 4px solid #1e3c72;
                }}
                
                .summary-card h3 {{
                    color: #1e3c72;
                    font-size: 14px;
                    margin-bottom: 10px;
                }}
                
                .summary-card .value {{
                    font-size: 28px;
                    font-weight: bold;
                    color: #2a5298;
                }}
                
                .section {{
                    background: white;
                    padding: 30px;
                    border-radius: 10px;
                    box-shadow: 0 4px 6px rgba(0,0,0,0.1);
                    margin-bottom: 30px;
                }}
                
                .section h2 {{
                    color: #1e3c72;
                    margin-bottom: 20px;
                    border-bottom: 2px solid #2a5298;
                    padding-bottom: 10px;
                }}
                
                .vulnerability-card {{
                    background: #f8f9fa;
                    padding: 20px;
                    margin-bottom: 20px;
                    border-radius: 8px;
                    border-left: 4px solid #dc3545;
                    position: relative;
                }}
                
                .severity-badge {{
                    display: inline-block;
                    color: white;
                    padding: 5px 10px;
                    border-radius: 4px;
                    font-size: 12px;
                    font-weight: bold;
                    margin-bottom: 10px;
                }}
                
                .tech-card {{
                    background: #f0f7ff;
                    padding: 20px;
                    margin-bottom: 20px;
                    border-radius: 8px;
                    border-left: 4px solid #17a2b8;
                }}
                
                .checklist {{
                    display: grid;
                    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
                    gap: 20px;
                }}
                
                .checklist-item {{
                    background: #f8f9fa;
                    padding: 15px;
                    border-radius: 8px;
                    display: flex;
                    align-items: center;
                }}
                
                .checklist-item input[type="checkbox"] {{
                    margin-right: 10px;
                    width: 20px;
                    height: 20px;
                    cursor: pointer;
                }}
                
                footer {{
                    background: white;
                    padding: 20px;
                    border-radius: 10px;
                    text-align: center;
                    color: #666;
                    margin-top: 30px;
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <header>
                    <h1>🛡️ Relatório de Segurança</h1>
                    <p><strong>Alvo:</strong> {html.escape(self.target_url)}</p>
                    <p><strong>ID do Scan:</strong> {self.scan_id}</p>
                    <p><strong>Data:</strong> {self.timestamp}</p>
                    
                    <div class="summary">
                        <div class="summary-card">
                            <h3>Total de Achados</h3>
                            <div class="value">{len(self.findings)}</div>
                        </div>
                        <div class="summary-card">
                            <h3>Críticos</h3>
                            <div class="value" style="color: #dc3545;">{len([f for f in self.findings if f.get('severity') == 'CRITICAL'])}</div>
                        </div>
                        <div class="summary-card">
                            <h3>Altos</h3>
                            <div class="value" style="color: #fd7e14;">{len([f for f in self.findings if f.get('severity') == 'HIGH'])}</div>
                        </div>
                        <div class="summary-card">
                            <h3>Tecnologias</h3>
                            <div class="value">{len(self.technologies)}</div>
                        </div>
                    </div>
                </header>
                
                <div class="section">
                    <h2>Tecnologias Detectadas</h2>
                    <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px;">
                        {technologies_html}
                    </div>
                </div>
                
                <div class="section">
                    <h2>Vulnerabilidades Encontradas</h2>
                    {vulnerabilities_html if vulnerabilities_html else '<p>Nenhuma vulnerabilidade encontrada.</p>'}
                </div>
                
                <div class="section">
                    <h2>Checklist de Testes</h2>
                    <div class="checklist">
                        {self._generate_checklist_html()}
                    </div>
                </div>
                
                <footer>
                    <p>Relatório gerado automaticamente por SentinelScope Enhanced</p>
                    <p>&copy; 2026 - Todos os direitos reservados</p>
                </footer>
            </div>
        </body>
        </html>
        """
        
        if output_path:
            Path(output_path).write_text(html_content, encoding='utf-8')
            logger.info(f"Relatório HTML salvo em: {output_path}")
        
        return html_content
    
    def _generate_checklist(self) -> Dict[str, bool]:
        """Gerar checklist de testes"""
        checklist = {
            "SQL Injection": any(e.get('name') == 'SQL Injection' for e in self.exploits),
            "XSS (Cross-Site Scripting)": any(e.get('name') == 'XSS' for e in self.exploits),
            "Command Injection": any(e.get('name') == 'Command Injection' for e in self.exploits),
            "Weak Authentication": any(e.get('name') == 'Weak Authentication' for e in self.exploits),
            "Exposed Admin Panel": any(e.get('name') == 'Admin Panel' for e in self.exploits),
            "Directory Listing": any(e.get('name') == 'Directory Listing' for e in self.exploits),
            "Missing Security Headers": any(e.get('name') == 'Security Headers' for e in self.exploits),
            "Cache Poisoning": any(e.get('name') == 'Cache Poisoning' for e in self.exploits),
            "CORS Misconfiguration": any(e.get('name') == 'CORS' for e in self.exploits),
            "Information Disclosure": any(e.get('name') == 'Information Disclosure' for e in self.exploits),
        }
        return checklist
    
    def _generate_checklist_markdown(self) -> str:
        """Gerar checklist em Markdown"""
        checklist = self._generate_checklist()
        md = ""
        for test, status in checklist.items():
            checkbox = "✅" if status else "❌"
            md += f"- {checkbox} {test}\n"
        return md
    
    def _generate_checklist_html(self) -> str:
        """Gerar checklist em HTML"""
        checklist = self._generate_checklist()
        html = ""
        for test, status in checklist.items():
            checked = "checked" if status else ""
            html += f"""
            <div class="checklist-item">
                <input type="checkbox" {checked} disabled>
                <label>{test}</label>
            </div>
            """
        return html
