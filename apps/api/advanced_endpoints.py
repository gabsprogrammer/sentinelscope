"""
SentinelScope - Advanced API Endpoints
Additional endpoints for practical exploitation and advanced analysis
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import asyncio

from packages.core.practical_exploiter import PracticalExploiter
from packages.core.cloudflare_bypasser import CloudflareBypasser
from packages.core.ai_pattern_analyzer import AIPatternAnalyzer
from packages.core.business_logic_analyzer import BusinessLogicAnalyzer
from packages.core.waf_analyzer import WAFAnalyzer
from packages.common.logging import get_logger

logger = get_logger(__name__)


class PracticalExploitRequest(BaseModel):
    url: str
    include_file_access: bool = True
    include_sql_injection: bool = True
    include_xss: bool = True
    include_cache_poisoning: bool = True
    include_race_condition: bool = True


class CloudflareBypassRequest(BaseModel):
    url: str


class CodeAnalysisRequest(BaseModel):
    code: str
    language: str = "python"


class WAFAnalysisRequest(BaseModel):
    url: str


def setup_advanced_endpoints(app: FastAPI):
    """Setup advanced endpoints"""

    # ─── Practical Exploitation ──────────────────────────────────────
    @app.post("/exploits/practical", tags=["Advanced"])
    async def run_practical_exploits(request: PracticalExploitRequest):
        """Run practical exploitation against a target"""
        exploiter = PracticalExploiter()

        try:
            findings = await exploiter.run_all_exploits(request.url)

            return {
                "target": request.url,
                "total_exploits": len(exploiter.successful_exploits),
                "findings": [
                    {
                        "title": f.title,
                        "severity": f.severity.value,
                        "confidence": f.confidence.value,
                        "evidence": f.evidence,
                    }
                    for f in findings
                ],
                "successful_exploits": exploiter.successful_exploits,
            }

        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Exploitation failed: {str(e)}")

    # ─── Cloudflare Detection & Bypass ───────────────────────────────
    @app.post("/security/cloudflare-bypass", tags=["Advanced"])
    async def bypass_cloudflare(request: CloudflareBypassRequest):
        """Detect and bypass Cloudflare protection"""
        bypasser = CloudflareBypasser()

        try:
            result = await bypasser.run_all_bypass_techniques(request.url)

            return {
                "target": request.url,
                "cloudflare_detected": result["cloudflare_detected"],
                "bypass_successful": result["bypass_successful"],
                "bypass_method": result["bypass_method"],
            }

        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Bypass analysis failed: {str(e)}")

    # ─── AI Pattern Analysis ─────────────────────────────────────────
    @app.post("/analysis/ai-patterns", tags=["Advanced"])
    async def analyze_ai_patterns(request: CodeAnalysisRequest):
        """Analyze code for AI-generated patterns"""
        analyzer = AIPatternAnalyzer()

        try:
            if request.language == "python":
                findings = analyzer.analyze_python_code(request.code)
            elif request.language == "javascript":
                findings = analyzer.analyze_javascript_code(request.code)
            else:
                raise HTTPException(status_code=400, detail="Unsupported language")

            ai_patterns = analyzer.detect_ai_generated_patterns(request.code, request.language)
            code_quality = analyzer.analyze_code_quality(request.code)

            return {
                "language": request.language,
                "findings": findings,
                "ai_patterns_detected": ai_patterns,
                "code_quality": code_quality,
            }

        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

    # ─── Business Logic Analysis ────────────────────────────────────
    @app.post("/analysis/business-logic", tags=["Advanced"])
    async def analyze_business_logic(request: CodeAnalysisRequest):
        """Analyze code for business logic flaws"""
        analyzer = BusinessLogicAnalyzer()

        try:
            results = analyzer.run_all_analysis(request.code)

            return {
                "language": request.language,
                "payment_logic": results["payment_logic"],
                "access_control": results["access_control"],
                "authentication": results["authentication"],
                "workflow_logic": results["workflow_logic"],
                "data_validation": results["data_validation"],
                "error_handling": results["error_handling"],
            }

        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

    # ─── WAF Analysis ───────────────────────────────────────────────
    @app.post("/security/waf-analysis", tags=["Advanced"])
    async def analyze_waf(request: WAFAnalysisRequest):
        """Analyze WAF configuration and bypass techniques"""
        analyzer = WAFAnalyzer()

        try:
            result = await analyzer.run_full_waf_analysis(request.url)

            return {
                "target": request.url,
                "waf_detected": result["waf_detected"],
                "waf_type": result["waf_type"],
                "bypass_techniques": result["bypass_techniques"],
                "waf_rules": result["waf_rules"],
                "total_bypasses": result["total_bypasses"],
            }

        except Exception as e:
            raise HTTPException(status_code=500, detail=f"WAF analysis failed: {str(e)}")

    # ─── Combined Advanced Analysis ──────────────────────────────────
    @app.post("/analysis/complete-advanced", tags=["Advanced"])
    async def complete_advanced_analysis(request: PracticalExploitRequest):
        """Run complete advanced analysis including exploitation"""
        try:
            # Practical exploitation
            exploiter = PracticalExploiter()
            exploitation_findings = await exploiter.run_all_exploits(request.url)

            # Cloudflare bypass
            bypasser = CloudflareBypasser()
            cloudflare_result = await bypasser.run_all_bypass_techniques(request.url)

            # WAF analysis
            waf_analyzer = WAFAnalyzer()
            waf_result = await waf_analyzer.run_full_waf_analysis(request.url)

            return {
                "target": request.url,
                "exploitation": {
                    "total_exploits": len(exploiter.successful_exploits),
                    "findings": len(exploitation_findings),
                },
                "cloudflare": cloudflare_result,
                "waf": {
                    "waf_detected": waf_result["waf_detected"],
                    "waf_type": waf_result["waf_type"],
                    "bypass_techniques": len(waf_result["bypass_techniques"]),
                },
                "summary": {
                    "total_vulnerabilities": len(exploitation_findings),
                    "cloudflare_bypass_possible": cloudflare_result["bypass_successful"],
                    "waf_detected": waf_result["waf_detected"],
                },
            }

        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Advanced analysis failed: {str(e)}")
