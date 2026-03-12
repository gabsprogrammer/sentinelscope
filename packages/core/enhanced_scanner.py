"""
Enhanced Scanner - Integração de todos os módulos avançados
"""

import asyncio
import logging
from typing import Dict, List
from datetime import datetime
import uuid

from .advanced_exploits import AdvancedExploits
from .tech_detector import TechDetector

# Importação da classe de relatório
try:
    from reporting.advanced_report_generator import AdvancedReportGenerator
except ImportError:
    from .advanced_report_generator import AdvancedReportGenerator

logger = logging.getLogger(__name__)


class EnhancedScanner:
    """Scanner aprimorado com exploits e detecção de tecnologias"""
    
    def __init__(self, target_url: str, output_dir: str = "./reports"):
        self.target_url = target_url
        self.output_dir = output_dir
        self.scan_id = str(uuid.uuid4())[:8]
        self.timestamp = datetime.now().isoformat()
        
        # Inicializar componentes
        self.exploits = AdvancedExploits(target_url)
        self.tech_detector = TechDetector()
        self.report_generator = AdvancedReportGenerator(self.scan_id, target_url)
        
        logger.info(f"Scanner Enhanced inicializado para: {target_url}")
        logger.info(f"Scan ID: {self.scan_id}")
    
    async def run_full_scan(self) -> Dict:
        """Executar scan completo"""
        logger.info("Iniciando scan completo...")
        
        # Fase 1: Detecção de tecnologias
        logger.info("\n[Fase 1] Detectando tecnologias...")
        tech_results = await self._detect_technologies()
        
        # Fase 2: Executar exploits
        logger.info("\n[Fase 2] Executando testes de vulnerabilidades...")
        exploit_results = await self._run_exploits()
        
        # Fase 3: Gerar relatórios
        logger.info("\n[Fase 3] Gerando relatórios...")
        report_paths = await self._generate_reports()
        
        # Retornar resumo
        return {
            "scan_id": self.scan_id,
            "target": self.target_url,
            "timestamp": self.timestamp,
            "technologies_detected": len(tech_results),
            "exploits_tested": len(exploit_results),
            "vulnerabilities_found": len([e for e in exploit_results if e.get('vulnerable')]),
            "report_paths": report_paths,
            "summary": {
                "technologies": tech_results,
                "vulnerabilities": [e for e in exploit_results if e.get('vulnerable')],
            }
        }
    
    async def _detect_technologies(self) -> Dict:
        """Detectar tecnologias usadas"""
        try:
            import httpx
            
            logger.info("Conectando ao alvo...")
            client = httpx.Client(verify=False, timeout=30)
            response = client.get(self.target_url, follow_redirects=True)
            
            logger.info("Analisando headers...")
            headers = dict(response.headers)
            
            logger.info("Analisando HTML...")
            html_content = response.text
            
            # Detectar tecnologias
            self.tech_detector.detect_from_url(
                self.target_url,
                html=html_content,
                headers=headers
            )
            
            # Adicionar ao relatório
            tech_summary = self.tech_detector.get_summary()
            for tech in tech_summary.get('technologies', []):
                self.report_generator.add_technology(tech['name'], tech)
            
            logger.info(f"✅ {len(tech_summary.get('technologies', []))} tecnologias detectadas")
            
            return tech_summary.get('technologies', [])
        
        except Exception as e:
            logger.error(f"Erro ao detectar tecnologias: {e}")
            return []
    
    async def _run_exploits(self) -> List[Dict]:
        """Executar todos os exploits"""
        try:
            logger.info("Executando testes de vulnerabilidades...")
            
            # Executar exploits
            results = await self.exploits.run_all_exploits()
            
            # Converter para dicionário e adicionar ao relatório
            exploit_dicts = []
            for result in results:
                exploit_dict = {
                    "name": result.name,
                    "category": result.category,
                    "severity": result.severity,
                    "vulnerable": result.vulnerable,
                    "confidence": result.confidence,
                    "evidence": result.evidence,
                    "payload_used": result.payload_used,
                    "response_code": result.response_code,
                    "cwe": result.cwe,
                    "owasp": result.owasp,
                    "remediation": result.remediation,
                }
                
                exploit_dicts.append(exploit_dict)
                self.report_generator.add_exploit_result(exploit_dict)
                
                # Log resultado
                status = "🔴 VULNERÁVEL" if result.vulnerable else "✅ OK"
                logger.info(f"{status} {result.name} ({result.severity})")
            
            # Resumo
            vulnerable_count = len([e for e in exploit_dicts if e.get('vulnerable')])
            logger.info(f"\n✅ {vulnerable_count} vulnerabilidades encontradas em {len(exploit_dicts)} testes")
            
            return exploit_dicts
        
        except Exception as e:
            logger.error(f"Erro ao executar exploits: {e}")
            return []
    
    async def _generate_reports(self) -> Dict[str, str]:
        """Gerar relatórios em múltiplos formatos"""
        try:
            from pathlib import Path
            
            # Criar diretório de saída
            output_path = Path(self.output_dir)
            output_path.mkdir(parents=True, exist_ok=True)
            
            # Gerar relatórios
            json_path = output_path / f"report_{self.scan_id}.json"
            md_path = output_path / f"report_{self.scan_id}.md"
            html_path = output_path / f"report_{self.scan_id}.html"
            
            logger.info(f"Gerando relatório JSON: {json_path}")
            self.report_generator.generate_json_report(str(json_path))
            
            logger.info(f"Gerando relatório Markdown: {md_path}")
            self.report_generator.generate_markdown_report(str(md_path))
            
            logger.info(f"Gerando relatório HTML: {html_path}")
            self.report_generator.generate_html_report(str(html_path))
            
            logger.info("✅ Relatórios gerados com sucesso!")
            
            return {
                "json": str(json_path),
                "markdown": str(md_path),
                "html": str(html_path),
            }
        
        except Exception as e:
            logger.error(f"Erro ao gerar relatórios: {e}")
            return {}
    
    def print_summary(self, results: Dict):
        """Imprimir resumo dos resultados"""
        print("\n" + "="*70)
        print("📊 RESUMO DO SCAN")
        print("="*70)
        print(f"Alvo: {self.target_url}")
        print(f"ID do Scan: {results['scan_id']}")
        print(f"Data: {results['timestamp']}")
        print("-"*70)
        print(f"Tecnologias Detectadas: {results['technologies_detected']}")
        print(f"Exploits Testados: {results['exploits_tested']}")
        print(f"Vulnerabilidades Encontradas: {results['vulnerabilities_found']}")
        print("-"*70)
        print("Relatórios Gerados:")
        for format_name, path in results['report_paths'].items():
            print(f"  📄 {format_name.upper()}: {path}")
        print("="*70 + "\n")


async def run_enhanced_scan(target_url: str, output_dir: str = "./reports") -> Dict:
    """Função auxiliar para executar scan aprimorado"""
    scanner = EnhancedScanner(target_url, output_dir)
    results = await scanner.run_full_scan()
    scanner.print_summary(results)
    return results
