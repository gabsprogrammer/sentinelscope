"""
SentinelScope - Complete Orchestrator
Executes all necessary functions for a specific target in the correct order
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime
from typing import Dict, List, Optional
import logging

from packages.core.practical_exploiter import PracticalExploiter
from packages.core.cloudflare_bypasser import CloudflareBypasser
from packages.core.ai_pattern_analyzer import AIPatternAnalyzer
from packages.core.business_logic_analyzer import BusinessLogicAnalyzer
from packages.core.waf_analyzer import WAFAnalyzer
from packages.core.sast_engine import SASTEngine
from packages.core.ai_detector_advanced import AdvancedAIDetector
from packages.common.logging import get_logger

logger = get_logger(__name__)


class CompleteOrchestrator:
    """
    Complete orchestrator that executes all necessary functions for a specific target.
    Runs all functional and necessary analyses in the correct order.
    """

    def __init__(self):
        self.practical_exploiter = PracticalExploiter()
        self.cloudflare_bypasser = CloudflareBypasser()
        self.ai_pattern_analyzer = AIPatternAnalyzer()
        self.business_logic_analyzer = BusinessLogicAnalyzer()
        self.waf_analyzer = WAFAnalyzer()
        self.sast_engine = SASTEngine()
        self.ai_detector_advanced = AdvancedAIDetector()
        
        self.results = {}
        self.start_time = None
        self.end_time = None

    async def run_complete_analysis(self, target_url: str, code_path: Optional[str] = None) -> Dict:
        """
        Execute complete analysis for a specific target.
        
        Execution order:
        1. Cloudflare detection & bypass
        2. WAF detection & analysis
        3. Practical exploitation
        4. Advanced AI detection
        5. SAST analysis (if code available)
        6. Business logic analysis (if code available)
        7. Summary and correlation
        
        Args:
            target_url: Target URL to scan
            code_path: Optional path to source code for SAST analysis
            
        Returns:
            Complete analysis results with all findings
        """
        self.start_time = time.time()
        logger.info("=" * 80)
        logger.info("🚀 INICIANDO ANÁLISE COMPLETA")
        logger.info("=" * 80)
        logger.info(f"Target: {target_url}")
        if code_path:
            logger.info(f"Code Path: {code_path}")
        logger.info("=" * 80)

        try:
            # Phase 1: Cloudflare Detection & Bypass
            logger.info("\n[FASE 1/7] Detectando e contornando Cloudflare...")
            self.results["cloudflare"] = await self._phase_cloudflare(target_url)

            # Phase 2: WAF Detection & Analysis
            logger.info("\n[FASE 2/7] Analisando WAF...")
            self.results["waf"] = await self._phase_waf(target_url)

            # Phase 3: Practical Exploitation
            logger.info("\n[FASE 3/7] Executando exploração prática...")
            self.results["exploitation"] = await self._phase_exploitation(target_url)

            # Phase 4: Advanced AI Detection
            logger.info("\n[FASE 4/7] Detectando IA/LLM avançado...")
            self.results["ai_detection"] = await self._phase_ai_detection(target_url)

            # Phase 5: SAST Analysis
            if code_path:
                logger.info("\n[FASE 5/7] Executando SAST avançado...")
                self.results["sast"] = await self._phase_sast(code_path)
            else:
                logger.info("\n[FASE 5/7] SAST skipped (no code path provided)")
                self.results["sast"] = {"skipped": True, "reason": "No code path provided"}

            # Phase 6: Business Logic Analysis
            if code_path:
                logger.info("\n[FASE 6/7] Analisando lógica de negócio...")
                self.results["business_logic"] = await self._phase_business_logic(code_path)
            else:
                logger.info("\n[FASE 6/7] Business logic analysis skipped (no code path provided)")
                self.results["business_logic"] = {"skipped": True, "reason": "No code path provided"}

            # Phase 7: Summary & Correlation
            logger.info("\n[FASE 7/7] Gerando resumo e correlação...")
            self.results["summary"] = self._phase_summary()

            self.end_time = time.time()
            duration = self.end_time - self.start_time

            logger.info("\n" + "=" * 80)
            logger.info("✅ ANÁLISE COMPLETA FINALIZADA")
            logger.info("=" * 80)
            logger.info(f"Duração total: {duration:.2f}s")
            logger.info("=" * 80)

            return {
                "status": "completed",
                "target": target_url,
                "duration_seconds": duration,
                "timestamp": datetime.now().isoformat(),
                "results": self.results
            }

        except Exception as e:
            logger.error(f"❌ Erro durante análise completa: {str(e)}")
            self.end_time = time.time()
            return {
                "status": "error",
                "target": target_url,
                "error": str(e),
                "duration_seconds": self.end_time - self.start_time,
                "timestamp": datetime.now().isoformat()
            }

    async def _phase_cloudflare(self, target_url: str) -> Dict:
        """Phase 1: Cloudflare detection and bypass"""
        try:
            result = await self.cloudflare_bypasser.run_all_bypass_techniques(target_url)
            
            if result["cloudflare_detected"]:
                logger.warning(f"🔴 Cloudflare detectado: {result.get('bypass_method', 'Unknown')}")
            else:
                logger.info("✅ Cloudflare não detectado")
            
            return result

        except Exception as e:
            logger.error(f"Erro em Cloudflare detection: {str(e)}")
            return {"error": str(e)}

    async def _phase_waf(self, target_url: str) -> Dict:
        """Phase 2: WAF detection and analysis"""
        try:
            result = await self.waf_analyzer.run_full_waf_analysis(target_url)
            
            if result["waf_detected"]:
                logger.warning(f"🔴 WAF detectado: {result['waf_type']}")
                logger.info(f"Técnicas de bypass encontradas: {result['total_bypasses']}")
            else:
                logger.info("✅ WAF não detectado")
            
            return result

        except Exception as e:
            logger.error(f"Erro em WAF analysis: {str(e)}")
            return {"error": str(e)}

    async def _phase_exploitation(self, target_url: str) -> Dict:
        """Phase 3: Practical exploitation"""
        try:
            findings = await self.practical_exploiter.run_all_exploits(target_url)
            
            logger.info(f"✅ Exploração completa: {len(findings)} vulnerabilidades encontradas")
            logger.info(f"Exploits bem-sucedidos: {len(self.practical_exploiter.successful_exploits)}")
            
            return {
                "total_vulnerabilities": len(findings),
                "successful_exploits": len(self.practical_exploiter.successful_exploits),
                "findings": [
                    {
                        "title": f.title,
                        "severity": f.severity.value,
                        "confidence": f.confidence.value,
                        "category": f.category.value,
                        "location": f.location,
                        "evidence": f.evidence,
                        "cwe": f.cwe,
                        "owasp": f.owasp
                    }
                    for f in findings
                ],
                "exploits": self.practical_exploiter.successful_exploits
            }

        except Exception as e:
            logger.error(f"Erro em exploitation: {str(e)}")
            return {"error": str(e)}

    async def _phase_ai_detection(self, target_url: str) -> Dict:
        """Phase 4: Advanced AI/LLM detection"""
        try:
            result = await self.ai_detector_advanced.analyze_target(target_url)
            
            logger.info(f"✅ Análise de IA completa")
            logger.info(f"Evidências encontradas: {result['total_evidence_points']}")
            logger.info(f"Confiança: {result['overall_confidence']}")
            
            return result

        except Exception as e:
            logger.error(f"Erro em AI detection: {str(e)}")
            return {"error": str(e)}

    async def _phase_sast(self, code_path: str) -> Dict:
        """Phase 5: SAST analysis with advanced engine"""
        try:
            result = await self.sast_engine.run_complete_analysis(code_path)
            
            logger.info(f"✅ SAST completo: {result['total_findings']} achados")
            logger.info(f"Críticos: {result['critical_count']}")
            logger.info(f"Altos: {result['high_count']}")
            
            return result

        except Exception as e:
            logger.error(f"Erro em SAST: {str(e)}")
            return {"error": str(e)}

    async def _phase_business_logic(self, code_path: str) -> Dict:
        """Phase 6: Business logic analysis"""
        try:
            # Read code from path
            import os
            code_content = ""
            
            if os.path.isfile(code_path):
                with open(code_path, 'r') as f:
                    code_content = f.read()
            elif os.path.isdir(code_path):
                # Read all Python files
                for root, dirs, files in os.walk(code_path):
                    for file in files:
                        if file.endswith('.py'):
                            with open(os.path.join(root, file), 'r') as f:
                                code_content += f.read() + "\n"
            
            result = self.business_logic_analyzer.run_all_analysis(code_content)
            
            total_issues = sum(len(v) for v in result.values())
            logger.info(f"✅ Análise de lógica de negócio: {total_issues} problemas encontrados")
            
            return result

        except Exception as e:
            logger.error(f"Erro em business logic analysis: {str(e)}")
            return {"error": str(e)}

    def _phase_summary(self) -> Dict:
        """Phase 7: Summary and correlation"""
        summary = {
            "total_phases_executed": 7,
            "phases_with_findings": 0,
            "total_vulnerabilities": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "info_count": 0,
            "correlations": [],
            "recommendations": []
        }

        # Count findings
        if "exploitation" in self.results and "findings" in self.results["exploitation"]:
            findings = self.results["exploitation"]["findings"]
            summary["total_vulnerabilities"] += len(findings)
            summary["phases_with_findings"] += 1
            
            for finding in findings:
                severity = finding["severity"].upper()
                if severity == "CRITICAL":
                    summary["critical_count"] += 1
                elif severity == "HIGH":
                    summary["high_count"] += 1
                elif severity == "MEDIUM":
                    summary["medium_count"] += 1
                elif severity == "LOW":
                    summary["low_count"] += 1
                else:
                    summary["info_count"] += 1

        # Cloudflare + Exploitation correlation
        if self.results.get("cloudflare", {}).get("cloudflare_detected"):
            summary["correlations"].append({
                "type": "Cloudflare + Exploitation",
                "description": "Cloudflare detectado mas exploração bem-sucedida",
                "severity": "HIGH",
                "recommendation": "Verificar configuração de WAF do Cloudflare"
            })

        # WAF + Exploitation correlation
        if self.results.get("waf", {}).get("waf_detected"):
            summary["correlations"].append({
                "type": "WAF + Exploitation",
                "description": "WAF detectado mas exploração bem-sucedida",
                "severity": "HIGH",
                "recommendation": "Revisar regras de WAF"
            })

        # AI Detection + Code Analysis correlation
        if self.results.get("ai_detection", {}).get("overall_confidence") == "HIGH":
            summary["correlations"].append({
                "type": "AI Detection + Code Analysis",
                "description": "Código gerado por IA detectado",
                "severity": "MEDIUM",
                "recommendation": "Revisar código gerado por IA"
            })

        # Recommendations
        if summary["critical_count"] > 0:
            summary["recommendations"].append("🔴 Resolver vulnerabilidades CRÍTICAS imediatamente")
        if summary["high_count"] > 0:
            summary["recommendations"].append("🟠 Resolver vulnerabilidades ALTAS em até 7 dias")
        if summary["medium_count"] > 0:
            summary["recommendations"].append("🟡 Resolver vulnerabilidades MÉDIAS em até 30 dias")
        if self.results.get("cloudflare", {}).get("cloudflare_detected"):
            summary["recommendations"].append("🔒 Revisar configuração de Cloudflare")
        if self.results.get("waf", {}).get("waf_detected"):
            summary["recommendations"].append("🔒 Revisar configuração de WAF")
        if self.results.get("ai_detection", {}).get("overall_confidence") == "HIGH":
            summary["recommendations"].append("🤖 Revisar código gerado por IA")

        return summary
