"""
SentinelScope - AI/LLM Footprint Detector
Detects public indicators of AI/LLM usage without any exploitation.

Detection is heuristic-based. All results are classified by confidence:
- probable: strong evidence from multiple indicators
- possible: moderate evidence, single strong indicator
- weak_indicator: minor signal, requires further investigation
- inconclusive: very weak or ambiguous signal

IMPORTANT: This module NEVER makes absolute claims about AI usage.
All findings are presented as "indicators" requiring human validation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from packages.common.logging import get_logger
from packages.common.models import AIIndicator, AIConfidenceLevel, ReconResult

logger = get_logger(__name__)


@dataclass
class HeuristicRule:
    """A heuristic rule for AI/LLM detection."""
    id: str
    name: str
    indicator_type: str
    description: str
    patterns: list[str]
    weight: float  # 0.0 to 1.0
    confidence_if_found: AIConfidenceLevel


# ─── Heuristic Rules ────────────────────────────────────────────────
AI_HEURISTICS: list[HeuristicRule] = [
    # SDK / API References
    HeuristicRule(
        id="ai-sdk-openai",
        name="OpenAI SDK/API Reference",
        indicator_type="sdk_string",
        description="References to OpenAI SDK or API detected in public assets",
        patterns=[
            r"openai",
            r"api\.openai\.com",
            r"sk-[a-zA-Z0-9]{20,}",
            r"gpt-[34]",
            r"gpt-4o",
            r"chatgpt",
            r"dall-?e",
            r"whisper",
        ],
        weight=0.85,
        confidence_if_found=AIConfidenceLevel.PROBABLE,
    ),
    HeuristicRule(
        id="ai-sdk-anthropic",
        name="Anthropic/Claude Reference",
        indicator_type="sdk_string",
        description="References to Anthropic or Claude detected in public assets",
        patterns=[
            r"anthropic",
            r"claude",
            r"api\.anthropic\.com",
            r"claude-[23]",
            r"claude-instant",
        ],
        weight=0.85,
        confidence_if_found=AIConfidenceLevel.PROBABLE,
    ),
    HeuristicRule(
        id="ai-sdk-google",
        name="Google AI/Gemini Reference",
        indicator_type="sdk_string",
        description="References to Google AI or Gemini detected in public assets",
        patterns=[
            r"gemini(?:-pro|-nano|-ultra)?",
            r"generativelanguage\.googleapis",
            r"google[_\-]?ai",
            r"palm(?:api)?",
            r"vertex[_\-]?ai",
        ],
        weight=0.80,
        confidence_if_found=AIConfidenceLevel.PROBABLE,
    ),
    HeuristicRule(
        id="ai-sdk-misc",
        name="Other AI Provider Reference",
        indicator_type="sdk_string",
        description="References to other AI/LLM providers detected in public assets",
        patterns=[
            r"mistral(?:ai)?",
            r"hugging\s?face",
            r"hf\.co",
            r"replicate\.com",
            r"cohere\.ai",
            r"together\.ai",
            r"perplexity",
            r"llama(?:[\-_]?\d)?",
            r"ollama",
            r"langchain",
            r"llamaindex",
            r"pinecone",
            r"weaviate",
            r"chroma(?:db)?",
            r"qdrant",
        ],
        weight=0.75,
        confidence_if_found=AIConfidenceLevel.POSSIBLE,
    ),

    # Endpoint Naming Patterns
    HeuristicRule(
        id="ai-endpoint-chat",
        name="AI-Related Endpoint Naming",
        indicator_type="endpoint_naming",
        description="Endpoints with AI/chatbot-related naming conventions",
        patterns=[
            r"[/\"](?:api/)?chat(?:/|[\"'])",
            r"[/\"](?:api/)?ai(?:/|[\"'])",
            r"[/\"](?:api/)?assistant(?:/|[\"'])",
            r"[/\"](?:api/)?copilot(?:/|[\"'])",
            r"[/\"](?:api/)?completion[s]?(?:/|[\"'])",
            r"[/\"](?:api/)?generate(?:/|[\"'])",
            r"[/\"](?:api/)?embed(?:ding)?[s]?(?:/|[\"'])",
            r"[/\"](?:api/)?prompt(?:/|[\"'])",
            r"[/\"](?:api/)?moderat(?:e|ion)(?:/|[\"'])",
            r"[/\"](?:api/)?vector(?:/|[\"'])",
            r"[/\"](?:api/)?retriev(?:e|al)(?:/|[\"'])",
            r"[/\"](?:api/)?rag(?:/|[\"'])",
        ],
        weight=0.65,
        confidence_if_found=AIConfidenceLevel.POSSIBLE,
    ),

    # UI Elements
    HeuristicRule(
        id="ai-ui-chatbot",
        name="Chatbot UI Elements",
        indicator_type="ui_element",
        description="HTML/CSS indicators of chatbot or AI assistant interface",
        patterns=[
            r"chat[\-_]?widget",
            r"chat[\-_]?bot",
            r"chat[\-_]?bubble",
            r"ai[\-_]?assistant",
            r"chat[\-_]?container",
            r"message[\-_]?input.*(?:send|submit)",
            r"intercom",
            r"drift",
            r"crisp",
            r"tidio",
            r"zendesk[\-_]?chat",
            r"livechat",
        ],
        weight=0.55,
        confidence_if_found=AIConfidenceLevel.POSSIBLE,
    ),

    # Configuration Objects
    HeuristicRule(
        id="ai-config-objects",
        name="AI Configuration Patterns",
        indicator_type="config_object",
        description="Configuration objects or variables suggesting AI/LLM integration",
        patterns=[
            r"temperature\s*[:=]\s*[\d\.]+",
            r"max[\-_]?tokens\s*[:=]",
            r"top[\-_]?p\s*[:=]",
            r"frequency[\-_]?penalty",
            r"presence[\-_]?penalty",
            r"system[\-_]?prompt",
            r"assistant[\-_]?id\s*[:=]",
            r"model[\-_]?name\s*[:=]\s*[\"'](?:gpt|claude|gemini|llama)",
            r"embedding[\-_]?model",
            r"vector[\-_]?store",
            r"chunk[\-_]?size\s*[:=]\s*\d{2,}",
            r"similarity[\-_]?threshold",
        ],
        weight=0.70,
        confidence_if_found=AIConfidenceLevel.POSSIBLE,
    ),

    # Bundle References
    HeuristicRule(
        id="ai-bundle-refs",
        name="AI Library Bundle References",
        indicator_type="bundle_reference",
        description="JavaScript bundle references to AI/ML libraries",
        patterns=[
            r"@openai/",
            r"openai-api",
            r"@anthropic",
            r"@google-ai",
            r"@google/generative-ai",
            r"langchain",
            r"llamaindex",
            r"ai[\-_]sdk",
            r"vercel[\-_]ai",
            r"@vercel/ai",
            r"transformers(?:\.js)?",
            r"tensorflow(?:\.js)?",
            r"ml5",
            r"brain\.js",
            r"onnxruntime",
        ],
        weight=0.80,
        confidence_if_found=AIConfidenceLevel.PROBABLE,
    ),

    # Streaming Patterns
    HeuristicRule(
        id="ai-streaming",
        name="AI Streaming Response Patterns",
        indicator_type="streaming_pattern",
        description="Patterns suggesting streaming AI/LLM responses",
        patterns=[
            r"text/event-stream",
            r"EventSource.*(?:chat|ai|completion|generate)",
            r"ReadableStream.*(?:chat|ai|completion)",
            r"stream(?:ing)?[\-_]?response",
            r"delta\.content",
            r"choices\[\d+\]\.delta",
            r"data:\s*\[DONE\]",
        ],
        weight=0.70,
        confidence_if_found=AIConfidenceLevel.POSSIBLE,
    ),

    # Naming Conventions in Code
    HeuristicRule(
        id="ai-naming-conventions",
        name="AI-Related Naming Conventions",
        indicator_type="naming_convention",
        description="Variable/function names suggesting AI/LLM integration",
        patterns=[
            r"(?:get|send|create)[\-_]?(?:completion|chat|prompt|embedding)",
            r"(?:ai|llm|ml)[\-_]?(?:response|result|output|config|service|client)",
            r"prompt[\-_]?(?:template|builder|manager|chain|engineering)",
            r"rag[\-_]?(?:pipeline|chain|query|retriever)",
            r"(?:fine[\-_]?tun|train)(?:e|ing|ed)",
            r"(?:semantic|vector)[\-_]?search",
            r"knowledge[\-_]?base",
            r"context[\-_]?window",
            r"token[\-_]?(?:count|limit|usage)",
        ],
        weight=0.50,
        confidence_if_found=AIConfidenceLevel.WEAK_INDICATOR,
    ),
]


class AIFootprintDetector:
    """
    Detects public indicators of AI/LLM usage in web applications.
    
    This detector:
    - Uses heuristic pattern matching on publicly visible content
    - NEVER makes absolute claims about AI usage
    - Classifies all findings by confidence level
    - Does not attempt any form of exploitation
    """

    def __init__(self) -> None:
        self.rules = AI_HEURISTICS

    def analyze(self, recon: ReconResult) -> list[AIIndicator]:
        """
        Analyze recon results for AI/LLM usage indicators.
        
        Args:
            recon: Results from passive reconnaissance.
            
        Returns:
            List of AI indicators found, sorted by confidence.
        """
        indicators: list[AIIndicator] = []

        # Build the corpus of text to analyze
        corpus_parts = [
            " ".join(recon.scripts),
            " ".join(f"{k}:{v}" for k, v in recon.response_headers.items()),
            " ".join(f"{k}:{v}" for k, v in recon.meta_tags.items()),
            " ".join(ep.url for ep in recon.endpoints),
        ]
        corpus = "\n".join(corpus_parts).lower()

        for rule in self.rules:
            matches_found = []
            for pattern in rule.patterns:
                for match in re.finditer(pattern, corpus, re.IGNORECASE):
                    context_start = max(0, match.start() - 40)
                    context_end = min(len(corpus), match.end() + 40)
                    context = corpus[context_start:context_end].strip()
                    matches_found.append({
                        "match": match.group(0),
                        "context": context,
                    })

            if matches_found:
                # Deduplicate matches
                unique_matches = list({m["match"]: m for m in matches_found}.values())
                evidence_parts = [
                    f"Match: '{m['match']}' in context: ...{m['context']}..."
                    for m in unique_matches[:5]  # Limit evidence entries
                ]
                evidence = "\n".join(evidence_parts)

                # Adjust confidence based on number of matches
                confidence = rule.confidence_if_found
                if len(unique_matches) >= 3 and confidence != AIConfidenceLevel.PROBABLE:
                    confidence = AIConfidenceLevel.POSSIBLE
                elif len(unique_matches) >= 5:
                    confidence = AIConfidenceLevel.PROBABLE

                indicators.append(AIIndicator(
                    indicator_type=rule.indicator_type,
                    description=rule.description,
                    evidence=evidence[:1000],
                    location=f"Detected in {len(unique_matches)} location(s)",
                    confidence_level=confidence,
                    weight=rule.weight * (1.0 if len(unique_matches) > 1 else 0.8),
                ))

        # Sort by confidence (most confident first)
        confidence_order = {
            AIConfidenceLevel.PROBABLE: 0,
            AIConfidenceLevel.POSSIBLE: 1,
            AIConfidenceLevel.WEAK_INDICATOR: 2,
            AIConfidenceLevel.INCONCLUSIVE: 3,
        }
        indicators.sort(key=lambda x: confidence_order.get(x.confidence_level, 4))

        logger.info("AI footprint analysis complete: %d indicators found.", len(indicators))
        return indicators

    def compute_ai_score(self, indicators: list[AIIndicator]) -> float:
        """
        Compute an overall AI usage probability score.
        
        Returns:
            Score from 0.0 to 1.0 reflecting likelihood of AI/LLM usage.
        """
        if not indicators:
            return 0.0

        total_weight = sum(ind.weight for ind in indicators)
        max_possible = len(self.rules)  # Maximum if all rules matched
        return min(1.0, total_weight / max(1.0, max_possible * 0.3))
