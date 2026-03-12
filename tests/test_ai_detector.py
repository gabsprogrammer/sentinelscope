"""
SentinelScope - AI Detector Tests
Tests for the AI/LLM footprint detection engine.
"""

import pytest

from packages.common.models import ReconResult, EndpointInfo
from packages.core.ai_detector import AIFootprintDetector


@pytest.fixture
def detector():
    return AIFootprintDetector()


class TestAIFootprintDetector:
    def test_detects_openai_reference(self, detector: AIFootprintDetector):
        recon = ReconResult(
            scripts=["https://example.com/js/app.js"],
            endpoints=[EndpointInfo(url="/api/chat", source="js_bundle")],
            response_headers={"content-type": "text/html"},
            meta_tags={},
        )
        # Add OpenAI reference to scripts content (simulated via corpus)
        recon.scripts.append("openai")
        indicators = detector.analyze(recon)
        assert len(indicators) >= 1
        assert any("openai" in ind.evidence.lower() for ind in indicators)

    def test_detects_ai_endpoints(self, detector: AIFootprintDetector):
        recon = ReconResult(
            scripts=[],
            endpoints=[
                EndpointInfo(url="/api/chat", source="js_bundle"),
                EndpointInfo(url="/api/completion", source="js_bundle"),
                EndpointInfo(url="/api/assistant", source="html"),
            ],
            response_headers={},
            meta_tags={},
        )
        indicators = detector.analyze(recon)
        assert len(indicators) >= 1
        assert any(ind.indicator_type == "endpoint_naming" for ind in indicators)

    def test_detects_ai_sdk_strings(self, detector: AIFootprintDetector):
        recon = ReconResult(
            scripts=["@google/generative-ai", "langchain", "vercel-ai"],
            endpoints=[],
            response_headers={},
            meta_tags={},
        )
        indicators = detector.analyze(recon)
        assert len(indicators) >= 1

    def test_detects_config_patterns(self, detector: AIFootprintDetector):
        recon = ReconResult(
            scripts=["temperature: 0.7", "max_tokens: 4096", "system_prompt: 'You are a helpful'"],
            endpoints=[],
            response_headers={},
            meta_tags={},
        )
        indicators = detector.analyze(recon)
        assert len(indicators) >= 1
        assert any(ind.indicator_type == "config_object" for ind in indicators)

    def test_no_indicators_clean_site(self, detector: AIFootprintDetector):
        recon = ReconResult(
            scripts=["https://example.com/jquery.min.js"],
            endpoints=[EndpointInfo(url="/api/users", source="js")],
            response_headers={"server": "nginx"},
            meta_tags={"description": "A normal website"},
        )
        indicators = detector.analyze(recon)
        # Should have no or very few indicators
        strong = [i for i in indicators if i.confidence_level.value in ("probable", "possible")]
        assert len(strong) == 0

    def test_confidence_levels_ordered(self, detector: AIFootprintDetector):
        recon = ReconResult(
            scripts=["openai", "langchain", "temperature: 0.5"],
            endpoints=[EndpointInfo(url="/api/chat", source="js")],
            response_headers={},
            meta_tags={},
        )
        indicators = detector.analyze(recon)
        # Should be sorted by confidence (most confident first)
        if len(indicators) > 1:
            conf_order = {"probable": 0, "possible": 1, "weak_indicator": 2, "inconclusive": 3}
            for i in range(len(indicators) - 1):
                a = conf_order.get(indicators[i].confidence_level.value, 4)
                b = conf_order.get(indicators[i + 1].confidence_level.value, 4)
                assert a <= b

    def test_ai_score_calculation(self, detector: AIFootprintDetector):
        recon = ReconResult(
            scripts=["openai", "langchain"],
            endpoints=[EndpointInfo(url="/api/chat", source="js")],
            response_headers={},
            meta_tags={},
        )
        indicators = detector.analyze(recon)
        score = detector.compute_ai_score(indicators)
        assert 0.0 <= score <= 1.0

    def test_ai_score_zero_for_empty(self, detector: AIFootprintDetector):
        score = detector.compute_ai_score([])
        assert score == 0.0
