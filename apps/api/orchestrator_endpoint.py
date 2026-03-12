"""
SentinelScope - Orchestrator Endpoint
Complete analysis execution for specific targets
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import asyncio

from packages.core.orchestrator import CompleteOrchestrator
from packages.common.logging import get_logger

logger = get_logger(__name__)


class CompleteAnalysisRequest(BaseModel):
    """Request model for complete analysis"""
    url: str
    code_path: str = None
    include_exploitation: bool = True
    include_cloudflare: bool = True
    include_waf: bool = True
    include_ai_detection: bool = True
    include_sast: bool = True
    include_business_logic: bool = True


def setup_orchestrator_endpoint(app: FastAPI):
    """Setup orchestrator endpoint"""

    @app.post("/analysis/complete", tags=["Complete Analysis"])
    async def run_complete_analysis(request: CompleteAnalysisRequest):
        """
        Run complete analysis for a specific target.
        
        Executes all necessary functions in the correct order:
        1. Cloudflare detection & bypass
        2. WAF detection & analysis
        3. Practical exploitation
        4. Advanced AI detection
        5. SAST analysis (if code available)
        6. Business logic analysis (if code available)
        7. Summary and correlation
        
        Args:
            url: Target URL to scan
            code_path: Optional path to source code for SAST analysis
            include_*: Flags to include/exclude specific analyses
            
        Returns:
            Complete analysis results with all findings
        """
        orchestrator = CompleteOrchestrator()

        try:
            result = await orchestrator.run_complete_analysis(
                target_url=request.url,
                code_path=request.code_path
            )

            return result

        except Exception as e:
            logger.error(f"Erro em análise completa: {str(e)}")
            raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

    @app.post("/analysis/complete-quick", tags=["Complete Analysis"])
    async def run_quick_analysis(request: CompleteAnalysisRequest):
        """
        Run quick analysis (without SAST/business logic).
        Focuses on practical exploitation and security analysis.
        """
        orchestrator = CompleteOrchestrator()

        try:
            # Run only the first 4 phases
            result = {
                "status": "completed",
                "target": request.url,
                "results": {}
            }

            # Phase 1: Cloudflare
            if request.include_cloudflare:
                result["results"]["cloudflare"] = await orchestrator._phase_cloudflare(request.url)

            # Phase 2: WAF
            if request.include_waf:
                result["results"]["waf"] = await orchestrator._phase_waf(request.url)

            # Phase 3: Exploitation
            if request.include_exploitation:
                result["results"]["exploitation"] = await orchestrator._phase_exploitation(request.url)

            # Phase 4: AI Detection
            if request.include_ai_detection:
                result["results"]["ai_detection"] = await orchestrator._phase_ai_detection(request.url)

            return result

        except Exception as e:
            logger.error(f"Erro em análise rápida: {str(e)}")
            raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

    @app.post("/analysis/sast-only", tags=["Complete Analysis"])
    async def run_sast_analysis(request: CompleteAnalysisRequest):
        """
        Run SAST analysis only.
        Requires code_path to be provided.
        """
        if not request.code_path:
            raise HTTPException(status_code=400, detail="code_path is required for SAST analysis")

        orchestrator = CompleteOrchestrator()

        try:
            result = await orchestrator._phase_sast(request.code_path)
            return result

        except Exception as e:
            logger.error(f"Erro em SAST: {str(e)}")
            raise HTTPException(status_code=500, detail=f"SAST analysis failed: {str(e)}")

    @app.post("/analysis/ai-only", tags=["Complete Analysis"])
    async def run_ai_analysis(request: CompleteAnalysisRequest):
        """
        Run AI/LLM detection only.
        """
        orchestrator = CompleteOrchestrator()

        try:
            result = await orchestrator._phase_ai_detection(request.url)
            return result

        except Exception as e:
            logger.error(f"Erro em AI detection: {str(e)}")
            raise HTTPException(status_code=500, detail=f"AI detection failed: {str(e)}")

    @app.get("/analysis/status", tags=["Complete Analysis"])
    async def get_analysis_status():
        """Get status of orchestrator"""
        return {
            "status": "ready",
            "version": "2.0.0",
            "modules": [
                "Cloudflare Bypass",
                "WAF Analysis",
                "Practical Exploitation",
                "Advanced AI Detection",
                "SAST Engine",
                "Business Logic Analysis",
                "Complete Orchestrator"
            ]
        }
