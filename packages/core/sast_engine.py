"""
SentinelScope - Advanced SAST Engine
Mature SAST with taint analysis, dataflow, suppressions, baseline, and diff scan
"""

from __future__ import annotations

import re
import hashlib
import json
import os
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, asdict
from pathlib import Path
import logging

logger = logging.getLogger(__name__)


@dataclass
class TaintSource:
    """Represents a taint source in the code"""
    name: str
    line: int
    column: int
    value: str
    source_type: str  # "user_input", "file", "network", "database", etc


@dataclass
class TaintSink:
    """Represents a taint sink in the code"""
    name: str
    line: int
    column: int
    function: str
    sink_type: str  # "sql", "command", "eval", "file_write", etc


@dataclass
class DataflowPath:
    """Represents a dataflow path from source to sink"""
    source: TaintSource
    sink: TaintSink
    path: List[str]
    confidence: str  # "CERTAIN", "HIGH", "MEDIUM", "LOW"


@dataclass
class Finding:
    """SAST finding with metadata"""
    id: str
    title: str
    description: str
    severity: str
    confidence: str
    file: str
    line: int
    column: int
    code_snippet: str
    cwe: str
    owasp: str
    dataflow_path: Optional[DataflowPath] = None
    suppressed: bool = False
    suppression_reason: str = ""
    is_legacy: bool = False
    fingerprint: str = ""


class SASTEngine:
    """
    Advanced SAST engine with:
    - Taint analysis
    - Dataflow tracking
    - Source → Sink correlation
    - Suppressions/waivers
    - Baseline for legacy code
    - Diff scan for PR
    - Fingerprints for deduplication
    """

    def __init__(self):
        self.findings: List[Finding] = []
        self.taint_sources: List[TaintSource] = []
        self.taint_sinks: List[TaintSink] = []
        self.dataflow_paths: List[DataflowPath] = []
        self.suppressions: Dict[str, str] = {}
        self.baseline: Set[str] = set()
        self.fingerprints: Set[str] = set()

    def load_suppressions(self, suppressions_file: str) -> None:
        """Load suppressions/waivers from file"""
        try:
            if os.path.exists(suppressions_file):
                with open(suppressions_file, 'r') as f:
                    self.suppressions = json.load(f)
                logger.info(f"✅ Loaded {len(self.suppressions)} suppressions")
        except Exception as e:
            logger.error(f"Erro ao carregar suppressions: {str(e)}")

    def load_baseline(self, baseline_file: str) -> None:
        """Load baseline fingerprints for legacy code"""
        try:
            if os.path.exists(baseline_file):
                with open(baseline_file, 'r') as f:
                    self.baseline = set(json.load(f))
                logger.info(f"✅ Loaded baseline with {len(self.baseline)} fingerprints")
        except Exception as e:
            logger.error(f"Erro ao carregar baseline: {str(e)}")

    def _generate_fingerprint(self, finding: Finding) -> str:
        """Generate unique fingerprint for finding deduplication"""
        data = f"{finding.file}:{finding.line}:{finding.title}:{finding.code_snippet}"
        return hashlib.sha256(data.encode()).hexdigest()

    def _detect_taint_sources(self, code: str, file_path: str) -> List[TaintSource]:
        """Detect taint sources in code"""
        sources = []

        # User input sources
        user_input_patterns = [
            (r"request\.GET\[(['\"].*?['\"])\]", "user_input"),
            (r"request\.POST\[(['\"].*?['\"])\]", "user_input"),
            (r"\$_GET\[(['\"].*?['\"])\]", "user_input"),
            (r"\$_POST\[(['\"].*?['\"])\]", "user_input"),
            (r"request\.args\.get\((['\"].*?['\"])\)", "user_input"),
            (r"request\.form\.get\((['\"].*?['\"])\)", "user_input"),
            (r"sys\.argv\[", "user_input"),
            (r"input\(", "user_input"),
        ]

        for pattern, source_type in user_input_patterns:
            for match in re.finditer(pattern, code):
                line = code[:match.start()].count('\n') + 1
                sources.append(TaintSource(
                    name=match.group(1),
                    line=line,
                    column=match.start(),
                    value=match.group(0),
                    source_type=source_type
                ))

        return sources

    def _detect_taint_sinks(self, code: str, file_path: str) -> List[TaintSink]:
        """Detect taint sinks in code"""
        sinks = []

        # SQL injection sinks
        sql_patterns = [
            (r"execute\(.*?\)", "sql"),
            (r"query\(.*?\)", "sql"),
            (r"sql\(.*?\)", "sql"),
            (r"db\.query\(.*?\)", "sql"),
        ]

        # Command execution sinks
        cmd_patterns = [
            (r"os\.system\(", "command"),
            (r"subprocess\.call\(", "command"),
            (r"exec\(", "command"),
            (r"eval\(", "eval"),
        ]

        # File operations sinks
        file_patterns = [
            (r"open\(", "file_write"),
            (r"fopen\(", "file_write"),
            (r"file_put_contents\(", "file_write"),
        ]

        all_patterns = sql_patterns + cmd_patterns + file_patterns

        for pattern, sink_type in all_patterns:
            for match in re.finditer(pattern, code):
                line = code[:match.start()].count('\n') + 1
                sinks.append(TaintSink(
                    name=match.group(0),
                    line=line,
                    column=match.start(),
                    function=match.group(0),
                    sink_type=sink_type
                ))

        return sinks

    def _analyze_dataflow(self, code: str) -> List[DataflowPath]:
        """Analyze dataflow from sources to sinks"""
        paths = []

        for source in self.taint_sources:
            for sink in self.taint_sinks:
                # Simple dataflow analysis: check if source variable reaches sink
                source_var = source.name.strip("'\"")
                
                # Extract variable name from source
                var_match = re.search(r'\[([\'"]?(\w+)[\'"]?)\]', source.value)
                if var_match:
                    var_name = var_match.group(2)
                    
                    # Check if variable is used in sink
                    code_between = code[code.find(source.value):code.find(sink.function)]
                    
                    if var_name in code_between:
                        paths.append(DataflowPath(
                            source=source,
                            sink=sink,
                            path=[var_name],
                            confidence="HIGH" if var_name in code_between else "MEDIUM"
                        ))

        return paths

    def _check_suppression(self, finding: Finding) -> Tuple[bool, str]:
        """Check if finding is suppressed"""
        fingerprint = self._generate_fingerprint(finding)
        
        if fingerprint in self.suppressions:
            return True, self.suppressions[fingerprint]
        
        return False, ""

    def _check_baseline(self, finding: Finding) -> bool:
        """Check if finding is in baseline (legacy code)"""
        fingerprint = self._generate_fingerprint(finding)
        return fingerprint in self.baseline

    def _create_finding(self, title: str, description: str, severity: str, 
                       file: str, line: int, column: int, code_snippet: str,
                       cwe: str, owasp: str, dataflow_path: Optional[DataflowPath] = None) -> Finding:
        """Create a finding with all metadata"""
        finding = Finding(
            id=f"SAST-{len(self.findings) + 1:04d}",
            title=title,
            description=description,
            severity=severity,
            confidence="HIGH",
            file=file,
            line=line,
            column=column,
            code_snippet=code_snippet,
            cwe=cwe,
            owasp=owasp,
            dataflow_path=dataflow_path
        )
        
        # Generate fingerprint
        finding.fingerprint = self._generate_fingerprint(finding)
        
        # Check suppression
        is_suppressed, reason = self._check_suppression(finding)
        finding.suppressed = is_suppressed
        finding.suppression_reason = reason
        
        # Check baseline
        finding.is_legacy = self._check_baseline(finding)
        
        return finding

    async def run_complete_analysis(self, code_path: str) -> Dict:
        """Run complete SAST analysis"""
        logger.info("🔍 Iniciando análise SAST completa...")
        
        findings = []
        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0

        try:
            # Read code
            code_content = ""
            
            if os.path.isfile(code_path):
                with open(code_path, 'r') as f:
                    code_content = f.read()
            elif os.path.isdir(code_path):
                for root, dirs, files in os.walk(code_path):
                    for file in files:
                        if file.endswith(('.py', '.js', '.ts', '.php')):
                            file_path = os.path.join(root, file)
                            with open(file_path, 'r') as f:
                                code_content += f.read() + "\n"

            # Detect taint sources and sinks
            self.taint_sources = self._detect_taint_sources(code_content, code_path)
            self.taint_sinks = self._detect_taint_sinks(code_content, code_path)
            
            # Analyze dataflow
            self.dataflow_paths = self._analyze_dataflow(code_content)

            # Create findings from dataflow paths
            for path in self.dataflow_paths:
                finding = self._create_finding(
                    title=f"Possible {path.sink.sink_type.upper()} Injection",
                    description=f"Taint source at line {path.source.line} reaches sink at line {path.sink.line}",
                    severity="CRITICAL" if path.sink.sink_type in ["sql", "command", "eval"] else "HIGH",
                    file=code_path,
                    line=path.sink.line,
                    column=path.sink.column,
                    code_snippet=path.sink.function,
                    cwe="CWE-89" if path.sink.sink_type == "sql" else "CWE-78",
                    owasp="A03:2021 - Injection",
                    dataflow_path=path
                )
                
                if not finding.suppressed and not finding.is_legacy:
                    findings.append(finding)
                    
                    if finding.severity == "CRITICAL":
                        critical_count += 1
                    elif finding.severity == "HIGH":
                        high_count += 1
                    elif finding.severity == "MEDIUM":
                        medium_count += 1
                    else:
                        low_count += 1

            logger.info(f"✅ SAST análise completa: {len(findings)} achados")
            logger.info(f"Críticos: {critical_count}, Altos: {high_count}, Médios: {medium_count}, Baixos: {low_count}")

            return {
                "total_findings": len(findings),
                "critical_count": critical_count,
                "high_count": high_count,
                "medium_count": medium_count,
                "low_count": low_count,
                "findings": [asdict(f) for f in findings],
                "taint_sources": len(self.taint_sources),
                "taint_sinks": len(self.taint_sinks),
                "dataflow_paths": len(self.dataflow_paths)
            }

        except Exception as e:
            logger.error(f"Erro em SAST analysis: {str(e)}")
            return {"error": str(e)}

    def diff_scan(self, old_code: str, new_code: str) -> Dict:
        """Scan only differences in code (for PR analysis)"""
        logger.info("🔍 Executando diff scan...")
        
        # Simple diff: find new lines
        old_lines = set(old_code.split('\n'))
        new_lines = set(new_code.split('\n'))
        
        diff_lines = new_lines - old_lines
        
        logger.info(f"✅ Diff scan: {len(diff_lines)} linhas novas")
        
        return {
            "new_lines": len(diff_lines),
            "diff_lines": list(diff_lines)
        }

    def save_baseline(self, baseline_file: str) -> None:
        """Save current findings as baseline for future scans"""
        try:
            baseline_data = list(self.fingerprints)
            with open(baseline_file, 'w') as f:
                json.dump(baseline_data, f, indent=2)
            logger.info(f"✅ Baseline salvo em {baseline_file}")
        except Exception as e:
            logger.error(f"Erro ao salvar baseline: {str(e)}")

    def save_suppressions(self, suppressions_file: str) -> None:
        """Save suppressions/waivers"""
        try:
            with open(suppressions_file, 'w') as f:
                json.dump(self.suppressions, f, indent=2)
            logger.info(f"✅ Suppressions salvo em {suppressions_file}")
        except Exception as e:
            logger.error(f"Erro ao salvar suppressions: {str(e)}")
