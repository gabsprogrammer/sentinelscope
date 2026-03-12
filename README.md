<div align="center">

# 🛡️ SentinelScope

### Defensive Security Auditing & Triage Platform

[![CI](https://github.com/your-username/SentinelScope/actions/workflows/ci.yml/badge.svg)](https://github.com/your-username/SentinelScope/actions)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)

A comprehensive, **defensive-only** security auditing platform for authorized web applications and codebases.  
Passive reconnaissance • SAST for Python & JS • AI/LLM footprint detection • Risk scoring • Beautiful reports

<img src="https://img.shields.io/badge/⚠️_Authorized_Targets_Only-yellow?style=for-the-badge" />

</div>

---

## ⚡ Features

| Feature | Description |
|---------|-------------|
| 🔍 **Passive Reconnaissance** | HTTP headers, cookies, TLS, technology fingerprinting (25+ signatures), endpoint extraction |
| 🐍 **Python SAST** | 17 AST-based security rules: eval/exec, SQL injection, pickle, secrets, SSRF, XSS, and more |
| 📜 **JavaScript SAST** | 16 pattern-based rules: eval, innerHTML, DOM XSS, postMessage, localStorage secrets, npm scripts |
| 🤖 **AI/LLM Detection** | Heuristic detection of AI integration patterns (10 rule categories, weighted confidence scoring) |
| 🔒 **Security Posture** | Headers, cookies, TLS, exposed files (20+ paths), JS secrets, admin panels, debug modes |
| ⚖️ **Risk Scoring** | Composite 0-100 score with severity weighting, confidence multipliers, and category weights |
| 📊 **Reports** | JSON, Markdown, and styled HTML reports with findings, evidence, and CWE/OWASP references |
| 🖥️ **Dashboard** | React + Tailwind dark-themed dashboard with risk gauge, scan history, and settings |
| 🛡️ **Allowlist** | Mandatory domain authorization before any remote scanning |
| 🎯 **CLI** | Rich-styled Typer CLI with progress bars, colored output, and scan comparison |
| 🐳 **Docker** | Full Docker Compose setup for API, frontend, and demo app |

## 📋 Table of Contents

- [Quick Start](#-quick-start)
- [Architecture](#-architecture)
- [CLI Usage](#-cli-usage)
- [API Reference](#-api-reference)
- [SAST Rules](#-sast-rules)
- [AI Detection](#-ai-detection)
- [Reports](#-reports)
- [Development](#-development)
- [Security & Ethics](#-security--ethics)
- [License](#-license)

## 🚀 Quick Start

### Prerequisites

- **Python 3.12+** with pip
- **Node.js 20+** with npm (for the dashboard)
- **Docker** (optional, for containerized setup)

### Installation

```bash
# Clone the repository
git clone https://github.com/your-username/SentinelScope.git
cd SentinelScope

# Install Python dependencies
pip install -e ".[dev]"

# Initialize SentinelScope
sentinelscope init

# Add an authorized target
sentinelscope allowlist add example.com

# Run your first scan
sentinelscope scan url https://example.com

# Or analyze local code
sentinelscope scan code ./my-project
```

### Docker Quick Start

```bash
# Start all services (API, Dashboard, Demo App)
docker compose up -d

# API:       http://localhost:8000
# Dashboard: http://localhost:5173
# Demo App:  http://localhost:9000
```

## 🏗 Architecture

```
SentinelScope/
├── apps/
│   ├── api/              # FastAPI REST API
│   ├── cli/              # Typer CLI with Rich output
│   └── web/              # React + Vite + Tailwind dashboard
├── packages/
│   ├── common/           # Shared config, models, DB, allowlist
│   ├── core/             # Scanning orchestration & analysis modules
│   │   ├── passive_recon.py     # Passive web reconnaissance
│   │   ├── ai_detector.py       # AI/LLM footprint detection
│   │   ├── security_analyzer.py # Security posture analysis
│   │   ├── risk_scorer.py       # Composite risk scoring
│   │   ├── target_intake.py     # URL/path validation & allowlist enforcement
│   │   └── scanner.py           # Main scan orchestrator
│   ├── rules_python/     # Python SAST engine (17 AST rules)
│   ├── rules_js/         # JavaScript SAST engine (16 pattern rules)
│   └── reporting/        # Report generation (JSON, MD, HTML)
├── tests/                # Comprehensive test suite (80+ tests)
├── examples/             # Vulnerable demo app for testing
└── .github/workflows/    # CI/CD pipeline
```

### Data Flow

```
Target URL/Code → Target Intake (allowlist check) → Scanner Orchestrator
    ├── Passive Reconnaissance    → Headers, cookies, tech stack
    ├── AI/LLM Footprint Detector → AI usage indicators
    ├── Security Posture Analyzer → Security findings
    └── SAST Engines (Py/JS)      → Code vulnerabilities
                                   ↓
                          Risk Scorer (0-100) → Report Generator
                                   ↓
                    JSON / Markdown / HTML Reports + Database
```

## 🎯 CLI Usage

```bash
# Initialize the project
sentinelscope init

# Manage allowlist
sentinelscope allowlist add example.com
sentinelscope allowlist remove example.com
sentinelscope allowlist list

# Run scans
sentinelscope scan url https://example.com
sentinelscope scan code ./my-project

# View reports
sentinelscope report open             # Open latest report in browser
sentinelscope report open abc12345    # Open specific scan report

# Compare scans
sentinelscope diff <scan-id-1> <scan-id-2>

# Launch dashboard
sentinelscope dashboard
```

## 📡 API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | Health check |
| `POST` | `/targets` | Add authorized domain |
| `GET` | `/targets` | List authorized domains |
| `POST` | `/scans/url` | Start URL scan |
| `POST` | `/scans/code` | Start code scan |
| `GET` | `/scans` | List scans |
| `GET` | `/scans/{id}` | Get scan details |
| `GET` | `/scans/{id}/report?format=html` | Get report |
| `GET` | `/findings?severity=high` | Filter findings |
| `GET` | `/dashboard/summary` | Dashboard stats |

Start the API:
```bash
make api
# or
uvicorn apps.api.main:app --reload
```

## 🔍 SAST Rules

### Python Rules (17 rules)

| ID | Rule | Severity | CWE |
|----|------|----------|-----|
| PY001 | `eval()`/`exec()` usage | 🔴 HIGH | CWE-95 |
| PY002 | Subprocess with `shell=True` | 🔴 HIGH | CWE-78 |
| PY003 | `pickle` deserialization | 🔴 HIGH | CWE-502 |
| PY004 | Insecure `yaml.load()` | 🔴 HIGH | CWE-502 |
| PY005 | Hardcoded secrets | 🔴 HIGH | CWE-798 |
| PY006 | SQL injection (string concat) | 🔴 CRITICAL | CWE-89 |
| PY007 | TLS `verify=False` | 🔴 HIGH | CWE-295 |
| PY008 | Path traversal | 🔴 HIGH | CWE-22 |
| PY009 | SSRF sinks | 🔴 HIGH | CWE-918 |
| PY010 | Debug mode enabled | 🟡 MEDIUM | CWE-215 |
| PY011 | Permissive CORS | 🟡 MEDIUM | CWE-942 |
| PY012 | Weak JWT config | 🔴 HIGH | CWE-347 |
| PY013 | Insecure file upload | 🟡 MEDIUM | CWE-434 |
| PY014 | Sensitive data logging | 🟡 MEDIUM | CWE-532 |
| PY015 | Insecure deserialization | 🔴 HIGH | CWE-502 |
| PY016 | Excessive file permissions | 🟡 MEDIUM | CWE-732 |
| PY017 | HTTP requests (no TLS) | 🟡 MEDIUM | CWE-319 |

### JavaScript/TypeScript Rules (16 rules)

| ID | Rule | Severity | CWE |
|----|------|----------|-----|
| JS001 | `eval()`/`new Function()` | 🔴 HIGH | CWE-95 |
| JS002 | `innerHTML`/`document.write()` | 🔴 HIGH | CWE-79 |
| JS003 | DOM-based XSS sinks | 🔴 HIGH | CWE-79 |
| JS004 | Insecure `postMessage` | 🟡 MEDIUM | CWE-346 |
| JS005 | Secrets in localStorage | 🟡 MEDIUM | CWE-922 |
| JS006 | Hardcoded frontend secrets | 🔴 HIGH | CWE-798 |
| JS007 | Insecure fetch/axios | 🟡 MEDIUM | CWE-319 |
| JS008 | CSP bypass patterns | 🟡 MEDIUM | CWE-693 |
| JS009 | Suspicious npm scripts | 🟡 MEDIUM | CWE-506 |
| JS010 | Insecure Express.js config | 🟡 MEDIUM | CWE-16 |
| JS011 | Missing Helmet middleware | 🟡 MEDIUM | CWE-693 |
| JS012 | Permissive CORS | 🟡 MEDIUM | CWE-942 |
| JS013 | Weak JWT handling | 🔴 HIGH | CWE-347 |
| JS014 | Insecure file uploads | 🟡 MEDIUM | CWE-434 |
| JS015 | Template injection | 🔴 HIGH | CWE-94 |
| JS016 | ReDoS patterns | 🔵 LOW | CWE-1333 |

## 🤖 AI Detection

SentinelScope uses **heuristic analysis** (not definitive detection) to identify potential AI/LLM integration:

- **SDK References:** OpenAI, Anthropic, LangChain, Vercel AI SDK, Google Generative AI, etc.
- **Endpoint Naming:** `/api/chat`, `/completion`, `/embeddings`, `/assistant`
- **UI Patterns:** Chat interfaces, streaming indicators, prompt inputs
- **Config Objects:** `temperature`, `max_tokens`, `system_prompt`, `model_name`
- **Bundle References:** AI provider hostnames in JS bundles
- **Meta Tags:** AI-related metadata and descriptions

> ⚠️ All AI indicators include confidence levels and **require human validation**. No absolute claims about AI usage are made.

## 📊 Reports

Reports are generated in three formats:

- **JSON:** Machine-readable for CI/CD integration
- **Markdown:** GitHub-compatible with tables and badges
- **HTML:** Styled dark-themed report with severity tags, evidence boxes, and risk gauge

Reports include:
- Risk score (0-100) with color-coded severity
- Findings with CWE/OWASP references
- Reconnaissance summary with technology detection
- AI/LLM indicator analysis
- SAST scan results per language
- Actionable recommendations

## 🛠 Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
make test
# or
pytest tests/ -v --tb=short

# Lint
make lint
# or
ruff check .

# Format
make format
# or
ruff format .

# Start API (dev mode)
make api

# Start dashboard
cd apps/web && npm install && npm run dev
```

### Demo Application

A vulnerable demo app is included for safe testing:

```bash
# Via Docker
docker compose up demo-app
# Access: http://localhost:9000

# Then scan it
sentinelscope allowlist add localhost
sentinelscope scan url http://localhost:9000
sentinelscope scan code ./examples/vulnerable-demo
```

## 🔐 Security & Ethics

> **SentinelScope is a strictly defensive tool.**

### What it DOES ✅
- Passive HTTP analysis (headers, cookies, TLS)
- Static code analysis using AST (no code execution)
- Heuristic-based AI footprint detection
- Security posture evaluation with recommendations

### What it does NOT ❌
- **No exploitation** — No payloads, no injections, no brute force
- **No active scanning** — No port scanning, no fuzzing, no authentication testing
- **No data exfiltration** — Findings are stored locally only
- **No unauthorized access** — Mandatory allowlist enforcement

### Mandatory Controls
1. **Domain Allowlist** — Remote scanning is blocked unless the target domain is explicitly authorized
2. **Legal Disclaimers** — Shown on every scan and in all reports
3. **Non-intrusive Analysis** — All analysis is read-only and non-destructive

See [SECURITY.md](SECURITY.md) and [AUTHORIZED_TARGETS.md](AUTHORIZED_TARGETS.md) for details.

## 📄 License

[MIT License](LICENSE) — See the LICENSE file for details.

---

<div align="center">

**Built with 🛡️ for the security community**

*SentinelScope is for authorized, defensive security auditing only.*  
*Always obtain proper authorization before scanning any target.*

</div>
