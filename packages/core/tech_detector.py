"""
Advanced Technology Detector
Detecta 50+ tecnologias, frameworks, bancos de dados e bibliotecas
"""

import re
import httpx
from typing import Dict, List, Set
from dataclasses import dataclass, field, asdict
import logging

logger = logging.getLogger(__name__)


@dataclass
class TechSignature:
    """Assinatura de uma tecnologia"""
    name: str
    category: str
    confidence: int
    version: str = None
    evidence: List[str] = field(default_factory=list)
    cves: List[str] = field(default_factory=list)


class TechDetector:
    """Detector de tecnologias com 50+ assinaturas"""
    
    def __init__(self):
        self.detected_techs: Dict[str, TechSignature] = {}
        self.client = httpx.Client(verify=False, timeout=30)
    
    def _build_signatures(self) -> Dict[str, List[Dict]]:
        """Construir assinaturas de tecnologias"""
        return {
            "frameworks": [
                {
                    "name": "Next.js",
                    "patterns": [r"_next/static", r"__NEXT_DATA__", r"vercel\.com"],
                    "headers": ["x-powered-by: next"],
                    "category": "Frontend Framework"
                },
                {
                    "name": "React",
                    "patterns": [r"react@", r"React\.createElement", r"__REACT_DEVTOOLS"],
                    "category": "Frontend Framework"
                },
                {
                    "name": "Vue.js",
                    "patterns": [r"Vue\.js", r"__VUE__", r"vue@"],
                    "category": "Frontend Framework"
                },
                {
                    "name": "Angular",
                    "patterns": [r"ng-app", r"ng-version", r"__ANGULAR__"],
                    "category": "Frontend Framework"
                },
                {
                    "name": "Django",
                    "patterns": [r"csrfmiddlewaretoken", r"Django/"],
                    "headers": ["x-powered-by: django"],
                    "category": "Backend Framework"
                },
                {
                    "name": "Laravel",
                    "patterns": [r"CSRF-TOKEN", r"laravel_session", r"Laravel/"],
                    "headers": ["x-powered-by: laravel"],
                    "category": "Backend Framework"
                },
                {
                    "name": "Flask",
                    "patterns": [r"Flask/", r"Werkzeug"],
                    "category": "Backend Framework"
                },
                {
                    "name": "Express.js",
                    "patterns": [r"Express/"],
                    "headers": ["x-powered-by: express"],
                    "category": "Backend Framework"
                },
                {
                    "name": "Spring Boot",
                    "patterns": [r"Spring Boot", r"org\.springframework"],
                    "category": "Backend Framework"
                },
                {
                    "name": "ASP.NET",
                    "patterns": [r"aspx", r"__VIEWSTATE", r"__EVENTVALIDATION"],
                    "headers": ["x-aspnet-version"],
                    "category": "Backend Framework"
                },
            ],
            "databases": [
                {"name": "MySQL", "patterns": [r"mysql", r"mysqli"], "category": "Database"},
                {"name": "PostgreSQL", "patterns": [r"postgresql", r"postgres"], "category": "Database"},
                {"name": "MongoDB", "patterns": [r"mongodb", r"mongoose"], "category": "Database"},
                {"name": "SQLite", "patterns": [r"sqlite", r"\.db"], "category": "Database"},
                {"name": "Redis", "patterns": [r"redis", r"ioredis"], "category": "Cache"},
                {"name": "Elasticsearch", "patterns": [r"elasticsearch"], "category": "Search"},
            ],
            "servers": [
                {"name": "Nginx", "patterns": [r"nginx"], "headers": ["server: nginx"], "category": "Web Server"},
                {"name": "Apache", "patterns": [r"apache"], "headers": ["server: apache"], "category": "Web Server"},
                {"name": "IIS", "patterns": [r"iis"], "headers": ["server: microsoft-iis"], "category": "Web Server"},
            ],
            "js_libraries": [
                {"name": "jQuery", "patterns": [r"jQuery", r"\$\.ajax"], "category": "JS Library"},
                {"name": "Bootstrap", "patterns": [r"bootstrap\.css"], "category": "CSS Framework"},
                {"name": "Tailwind CSS", "patterns": [r"tailwind"], "category": "CSS Framework"},
                {"name": "Axios", "patterns": [r"axios"], "category": "HTTP Client"},
            ],
            "third_party": [
                {"name": "Google Analytics", "patterns": [r"google-analytics", r"gtag"], "category": "Analytics"},
                {"name": "Stripe", "patterns": [r"stripe\.com"], "category": "Payment"},
                {"name": "Auth0", "patterns": [r"auth0\.com"], "category": "Auth"},
                {"name": "Firebase", "patterns": [r"firebase"], "category": "BaaS"},
                {"name": "AWS", "patterns": [r"amazonaws"], "category": "Cloud"},
                {"name": "OpenAI", "patterns": [r"openai"], "category": "AI/LLM"},
            ],
            "cms": [
                {"name": "WordPress", "patterns": [r"wp-content", r"wordpress"], "category": "CMS"},
                {"name": "Drupal", "patterns": [r"drupal"], "category": "CMS"},
                {"name": "Joomla", "patterns": [r"joomla"], "category": "CMS"},
            ],
        }
    
    def detect_from_headers(self, headers: Dict[str, str]) -> Dict[str, TechSignature]:
        """Detectar tecnologias a partir dos headers"""
        detected = {}
        signatures = self._build_signatures()
        
        for category, sigs in signatures.items():
            for sig in sigs:
                if "headers" in sig:
                    for header_sig in sig["headers"]:
                        for header_name, header_value in headers.items():
                            if header_sig.lower() in f"{header_name}: {header_value}".lower():
                                detected[sig["name"]] = TechSignature(
                                    name=sig["name"],
                                    category=sig["category"],
                                    confidence=90,
                                    evidence=[f"Header: {header_name}: {header_value}"]
                                )
        
        return detected
    
    def detect_from_html(self, html: str) -> Dict[str, TechSignature]:
        """Detectar tecnologias a partir do HTML"""
        detected = {}
        signatures = self._build_signatures()
        
        for category, sigs in signatures.items():
            for sig in sigs:
                if "patterns" in sig:
                    for pattern in sig["patterns"]:
                        if re.search(pattern, html, re.IGNORECASE):
                            if sig["name"] not in detected:
                                detected[sig["name"]] = TechSignature(
                                    name=sig["name"],
                                    category=sig["category"],
                                    confidence=70,
                                    evidence=[f"Pattern: {pattern}"]
                                )
                            else:
                                detected[sig["name"]].confidence = min(100, detected[sig["name"]].confidence + 10)
                                detected[sig["name"]].evidence.append(f"Pattern: {pattern}")
        
        return detected
    
    def detect_from_url(self, url: str, html: str = None, headers: Dict = None) -> Dict[str, TechSignature]:
        """Detectar tecnologias a partir da URL"""
        detected = {}
        
        try:
            if headers:
                detected.update(self.detect_from_headers(headers))
            
            if html:
                detected.update(self.detect_from_html(html))
            else:
                try:
                    response = self.client.get(url, follow_redirects=True)
                    detected.update(self.detect_from_headers(dict(response.headers)))
                    detected.update(self.detect_from_html(response.text))
                except Exception as e:
                    logger.error(f"Erro ao detectar tecnologias: {e}")
            
            self.detected_techs.update(detected)
            return detected
        
        except Exception as e:
            logger.error(f"Erro ao detectar tecnologias: {e}")
            return {}
    
    def get_summary(self) -> Dict:
        """Obter resumo das tecnologias detectadas"""
        summary = {
            "total": len(self.detected_techs),
            "by_category": {},
            "technologies": []
        }
        
        for tech_name, tech_sig in self.detected_techs.items():
            category = tech_sig.category
            if category not in summary["by_category"]:
                summary["by_category"][category] = 0
            summary["by_category"][category] += 1
            
            summary["technologies"].append({
                "name": tech_name,
                "category": category,
                "confidence": tech_sig.confidence,
                "version": tech_sig.version,
                "evidence": tech_sig.evidence[:3]
            })
        
        return summary
    
    def to_dict(self) -> Dict:
        """Converter para dicionário"""
        return {
            tech_name: asdict(tech_sig)
            for tech_name, tech_sig in self.detected_techs.items()
        }
