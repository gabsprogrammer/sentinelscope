"""
SentinelScope - Advanced AI/LLM Detector
Sophisticated detection with weighted evidence engine and explainability
"""

from __future__ import annotations

import re
import httpx
import asyncio
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
import logging

logger = logging.getLogger(__name__)


class ConfidenceLevel(Enum):
    """Confidence levels for AI detection"""
    MENTION = 0.2  # Apenas menção
    PROBABLE = 0.5  # Integração provável
    CONFIRMED = 0.9  # Uso confirmado por artefato público


@dataclass
class Evidence:
    """Single piece of evidence for AI detection"""
    name: str
    description: str
    confidence: ConfidenceLevel
    weight: float  # 0.0 to 1.0
    location: str  # Where this evidence was found
    details: str  # Additional details


class AdvancedAIDetector:
    """
    Advanced AI/LLM detector with:
    - Weighted evidence engine
    - Explainability per evidence
    - Classification: mention vs probable vs confirmed
    - Correlation between frontend, headers, XHR/fetch, and local code
    """

    def __init__(self, timeout: int = 15):
        self.timeout = timeout
        self.evidence_list: List[Evidence] = []
        self.total_weight = 0.0
        self.overall_confidence = "LOW"

    def _add_evidence(self, name: str, description: str, confidence: ConfidenceLevel, 
                     weight: float, location: str, details: str = "") -> None:
        """Add evidence to the detection"""
        evidence = Evidence(
            name=name,
            description=description,
            confidence=confidence,
            weight=weight,
            location=location,
            details=details
        )
        self.evidence_list.append(evidence)
        self.total_weight += weight

    def _analyze_html_content(self, html: str) -> None:
        """Analyze HTML content for AI indicators"""
        
        # OpenAI indicators
        if "openai" in html.lower():
            self._add_evidence(
                "OpenAI Reference",
                "Menção explícita de OpenAI",
                ConfidenceLevel.MENTION,
                0.3,
                "HTML content",
                "Found 'openai' in HTML"
            )

        # ChatGPT indicators
        if re.search(r"chatgpt|gpt-4|gpt-3\.5", html.lower()):
            self._add_evidence(
                "ChatGPT/GPT Reference",
                "Menção de ChatGPT ou GPT",
                ConfidenceLevel.MENTION,
                0.4,
                "HTML content",
                "Found ChatGPT/GPT reference"
            )

        # Anthropic Claude indicators
        if "claude" in html.lower():
            self._add_evidence(
                "Claude Reference",
                "Menção de Claude AI",
                ConfidenceLevel.MENTION,
                0.3,
                "HTML content",
                "Found 'claude' in HTML"
            )

        # Copilot indicators
        if "copilot" in html.lower():
            self._add_evidence(
                "Copilot Reference",
                "Menção de GitHub Copilot",
                ConfidenceLevel.MENTION,
                0.3,
                "HTML content",
                "Found 'copilot' in HTML"
            )

    def _analyze_javascript_bundles(self, html: str) -> None:
        """Analyze JavaScript bundles for AI libraries"""
        
        # OpenAI SDK
        if re.search(r"openai|openai\.com", html.lower()):
            self._add_evidence(
                "OpenAI SDK Integration",
                "Integração provável do SDK OpenAI",
                ConfidenceLevel.PROBABLE,
                0.6,
                "JavaScript bundles",
                "OpenAI SDK found in bundles"
            )

        # Anthropic SDK
        if re.search(r"anthropic|@anthropic-ai", html.lower()):
            self._add_evidence(
                "Anthropic SDK Integration",
                "Integração provável do SDK Anthropic",
                ConfidenceLevel.PROBABLE,
                0.6,
                "JavaScript bundles",
                "Anthropic SDK found in bundles"
            )

        # LangChain
        if re.search(r"langchain|@langchain", html.lower()):
            self._add_evidence(
                "LangChain Framework",
                "Uso provável de LangChain",
                ConfidenceLevel.PROBABLE,
                0.7,
                "JavaScript bundles",
                "LangChain framework detected"
            )

    def _analyze_api_endpoints(self, html: str) -> None:
        """Analyze API endpoints for AI service calls"""
        
        # OpenAI API endpoints
        if re.search(r"api\.openai\.com|openai\.com/v1", html.lower()):
            self._add_evidence(
                "OpenAI API Endpoint",
                "Uso confirmado de API OpenAI",
                ConfidenceLevel.CONFIRMED,
                0.9,
                "API endpoints",
                "OpenAI API endpoint found"
            )

        # Anthropic API endpoints
        if re.search(r"api\.anthropic\.com|messages\.anthropic\.com", html.lower()):
            self._add_evidence(
                "Anthropic API Endpoint",
                "Uso confirmado de API Anthropic",
                ConfidenceLevel.CONFIRMED,
                0.9,
                "API endpoints",
                "Anthropic API endpoint found"
            )

        # Google AI endpoints
        if re.search(r"generativelanguage\.googleapis\.com|palm\.googleapis\.com", html.lower()):
            self._add_evidence(
                "Google AI API Endpoint",
                "Uso confirmado de Google AI",
                ConfidenceLevel.CONFIRMED,
                0.9,
                "API endpoints",
                "Google AI API endpoint found"
            )

    def _analyze_headers(self, headers: Dict) -> None:
        """Analyze HTTP headers for AI service indicators"""
        
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
        
        # Check for AI service headers
        if any("openai" in v for v in headers_lower.values()):
            self._add_evidence(
                "OpenAI Header",
                "Integração provável (header)",
                ConfidenceLevel.PROBABLE,
                0.5,
                "HTTP headers",
                "OpenAI reference in headers"
            )

        # Check for API key patterns
        if any(re.search(r"sk-|bearer", v) for v in headers_lower.values()):
            self._add_evidence(
                "API Key Pattern",
                "Padrão de chave de API detectado",
                ConfidenceLevel.MENTION,
                0.3,
                "HTTP headers",
                "API key pattern found"
            )

    def _analyze_xhr_fetch_calls(self, html: str) -> None:
        """Analyze XHR/fetch calls for AI API requests"""
        
        # OpenAI fetch calls
        if re.search(r"fetch.*openai|fetch.*api\.openai", html.lower()):
            self._add_evidence(
                "OpenAI Fetch Call",
                "Uso confirmado de OpenAI via fetch",
                ConfidenceLevel.CONFIRMED,
                0.9,
                "XHR/Fetch calls",
                "OpenAI fetch call detected"
            )

        # Anthropic fetch calls
        if re.search(r"fetch.*anthropic|fetch.*messages\.anthropic", html.lower()):
            self._add_evidence(
                "Anthropic Fetch Call",
                "Uso confirmado de Anthropic via fetch",
                ConfidenceLevel.CONFIRMED,
                0.9,
                "XHR/Fetch calls",
                "Anthropic fetch call detected"
            )

        # Generic AI API calls
        if re.search(r"fetch.*api.*ai|fetch.*llm", html.lower()):
            self._add_evidence(
                "AI API Call",
                "Chamada de API de IA detectada",
                ConfidenceLevel.PROBABLE,
                0.6,
                "XHR/Fetch calls",
                "AI API call pattern found"
            )

    def _analyze_code_patterns(self, html: str) -> None:
        """Analyze code patterns typical of AI-generated code"""
        
        # Prompt engineering patterns
        if re.search(r"system.*prompt|prompt.*engineering|system.*message", html.lower()):
            self._add_evidence(
                "Prompt Engineering Pattern",
                "Padrão de engenharia de prompt detectado",
                ConfidenceLevel.PROBABLE,
                0.6,
                "Code patterns",
                "Prompt engineering pattern found"
            )

        # Token counting patterns
        if re.search(r"token.*count|count.*token|encoding\.", html.lower()):
            self._add_evidence(
                "Token Counting",
                "Contagem de tokens (típico de LLM)",
                ConfidenceLevel.PROBABLE,
                0.5,
                "Code patterns",
                "Token counting pattern found"
            )

        # Streaming patterns
        if re.search(r"stream.*true|streaming.*response|sse|server.*sent.*event", html.lower()):
            self._add_evidence(
                "Streaming Response",
                "Resposta em streaming (típico de LLM)",
                ConfidenceLevel.PROBABLE,
                0.5,
                "Code patterns",
                "Streaming pattern found"
            )

    def _analyze_model_references(self, html: str) -> None:
        """Analyze references to specific AI models"""
        
        models = [
            ("gpt-4", "GPT-4", 0.8),
            ("gpt-3.5", "GPT-3.5", 0.7),
            ("claude-3", "Claude 3", 0.8),
            ("claude-2", "Claude 2", 0.7),
            ("gemini", "Gemini", 0.7),
            ("palm", "PaLM", 0.7),
            ("llama", "Llama", 0.6),
            ("mistral", "Mistral", 0.6),
        ]
        
        for model_key, model_name, weight in models:
            if model_key in html.lower():
                self._add_evidence(
                    f"{model_name} Model",
                    f"Uso provável de {model_name}",
                    ConfidenceLevel.PROBABLE,
                    weight,
                    "Model references",
                    f"Found reference to {model_name}"
                )

    def _calculate_overall_confidence(self) -> str:
        """Calculate overall confidence based on weighted evidence"""
        if not self.evidence_list:
            return "LOW"

        # Calculate weighted average
        total_confidence = sum(e.confidence.value * e.weight for e in self.evidence_list)
        avg_confidence = total_confidence / self.total_weight if self.total_weight > 0 else 0

        # Count confirmed evidence
        confirmed_count = sum(1 for e in self.evidence_list if e.confidence == ConfidenceLevel.CONFIRMED)

        # Determine overall confidence
        if confirmed_count >= 2:
            return "CONFIRMED"
        elif avg_confidence >= 0.7:
            return "HIGH"
        elif avg_confidence >= 0.4:
            return "MEDIUM"
        else:
            return "LOW"

    async def analyze_target(self, target_url: str) -> Dict:
        """Analyze target for AI/LLM usage"""
        logger.info(f"🤖 Analisando {target_url} para uso de IA...")
        
        try:
            async with httpx.AsyncClient(verify=False, timeout=self.timeout) as client:
                response = await client.get(target_url)

                # Analyze different aspects
                self._analyze_html_content(response.text)
                self._analyze_javascript_bundles(response.text)
                self._analyze_api_endpoints(response.text)
                self._analyze_headers(response.headers)
                self._analyze_xhr_fetch_calls(response.text)
                self._analyze_code_patterns(response.text)
                self._analyze_model_references(response.text)

                # Calculate overall confidence
                self.overall_confidence = self._calculate_overall_confidence()

                logger.info(f"✅ Análise de IA completa: {self.overall_confidence}")

                return {
                    "target": target_url,
                    "overall_confidence": self.overall_confidence,
                    "total_evidence_points": len(self.evidence_list),
                    "total_weight": self.total_weight,
                    "evidence": [
                        {
                            "name": e.name,
                            "description": e.description,
                            "confidence": e.confidence.name,
                            "weight": e.weight,
                            "location": e.location,
                            "details": e.details
                        }
                        for e in self.evidence_list
                    ],
                    "summary": {
                        "confirmed_indicators": sum(1 for e in self.evidence_list if e.confidence == ConfidenceLevel.CONFIRMED),
                        "probable_indicators": sum(1 for e in self.evidence_list if e.confidence == ConfidenceLevel.PROBABLE),
                        "mention_indicators": sum(1 for e in self.evidence_list if e.confidence == ConfidenceLevel.MENTION),
                    }
                }

        except Exception as e:
            logger.error(f"Erro em análise de IA: {str(e)}")
            return {"error": str(e)}
