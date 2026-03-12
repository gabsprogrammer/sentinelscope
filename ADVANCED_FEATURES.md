# 🚀 SentinelScope - Advanced Features Documentation

## Visão Geral

Este documento descreve as funcionalidades avançadas adicionadas à versão 2.0 do SentinelScope, incluindo:

1. **Orquestrador Completo** - Executa todas as funções necessárias para um site específico
2. **SAST Maduro** - Engine de análise estática com taint analysis, dataflow, e correlação source-sink
3. **Detecção de IA/LLM Sofisticada** - Engine de evidências ponderadas com explicabilidade

---

## 1. Orquestrador Completo (Complete Orchestrator)

### Descrição

O `CompleteOrchestrator` executa todas as funções necessárias para um site específico em 7 fases sequenciais:

1. **Fase 1:** Detecção e bypass de Cloudflare
2. **Fase 2:** Detecção e análise de WAF
3. **Fase 3:** Exploração prática
4. **Fase 4:** Detecção avançada de IA/LLM
5. **Fase 5:** Análise SAST (se código disponível)
6. **Fase 6:** Análise de lógica de negócio (se código disponível)
7. **Fase 7:** Resumo e correlação

### Como Usar

#### Análise Completa
```bash
curl -X POST http://localhost:8000/analysis/complete \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://seu-site.com",
    "code_path": "/path/to/code"
  }'
```

#### Análise Rápida (sem SAST/Business Logic)
```bash
curl -X POST http://localhost:8000/analysis/complete-quick \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://seu-site.com"
  }'
```

#### Análise SAST Apenas
```bash
curl -X POST http://localhost:8000/analysis/sast-only \
  -H "Content-Type: application/json" \
  -d '{
    "code_path": "/path/to/code"
  }'
```

#### Análise de IA Apenas
```bash
curl -X POST http://localhost:8000/analysis/ai-only \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://seu-site.com"
  }'
```

### Resultado

O resultado inclui:
- Status da análise
- Duração total
- Resultados de cada fase
- Correlações entre fases
- Recomendações

---

## 2. SAST Maduro (Advanced SAST Engine)

### Características

O `SASTEngine` implementa análise estática madura com:

#### 2.1 Taint Analysis
Detecta fontes de contaminação (taint sources) no código:
- Entrada do usuário (GET, POST, argv, input)
- Arquivo (file operations)
- Rede (network calls)
- Banco de dados (database queries)

#### 2.2 Dataflow Analysis
Analisa o fluxo de dados de fontes a sumidouros:
- Rastreia variáveis através do código
- Identifica caminhos de contaminação
- Calcula confiança do caminho

#### 2.3 Source → Sink Correlation
Correlaciona fontes com sumidouros (sinks):
- SQL Injection (execute, query, db.query)
- Command Execution (os.system, subprocess.call, exec)
- Eval (eval, new Function)
- File Operations (open, fopen, file_put_contents)

#### 2.4 Suppressions/Waivers
Permite suprimir achados com justificativa:
```json
{
  "fingerprint_hash": "Razão para suprimir"
}
```

#### 2.5 Baseline para Legado
Marca achados como legado (não reporta):
- Carrega baseline de scans anteriores
- Ignora achados conhecidos
- Permite focar em novos problemas

#### 2.6 Diff Scan para PR
Analisa apenas diferenças no código:
- Compara código antigo com novo
- Identifica linhas novas
- Reduz falsos positivos

#### 2.7 Fingerprints para Deduplicação
Gera fingerprints únicos para cada achado:
- SHA-256 do arquivo + linha + título + snippet
- Evita duplicatas
- Permite rastreamento

### Como Usar

```python
from packages.core.sast_engine import SASTEngine

engine = SASTEngine()

# Carregar suppressions
engine.load_suppressions("suppressions.json")

# Carregar baseline
engine.load_baseline("baseline.json")

# Executar análise
result = await engine.run_complete_analysis("/path/to/code")

# Salvar baseline
engine.save_baseline("baseline.json")

# Salvar suppressions
engine.save_suppressions("suppressions.json")

# Diff scan
diff_result = engine.diff_scan(old_code, new_code)
```

### Resultado

```json
{
  "total_findings": 5,
  "critical_count": 2,
  "high_count": 2,
  "medium_count": 1,
  "low_count": 0,
  "findings": [
    {
      "id": "SAST-0001",
      "title": "Possible SQL Injection",
      "severity": "CRITICAL",
      "file": "app.py",
      "line": 42,
      "dataflow_path": {
        "source": {"line": 10, "name": "user_input"},
        "sink": {"line": 42, "function": "execute()"},
        "path": ["user_input"],
        "confidence": "HIGH"
      },
      "fingerprint": "abc123...",
      "suppressed": false,
      "is_legacy": false
    }
  ],
  "taint_sources": 3,
  "taint_sinks": 5,
  "dataflow_paths": 2
}
```

---

## 3. Detecção de IA/LLM Sofisticada

### Características

O `AdvancedAIDetector` implementa detecção sofisticada com:

#### 3.1 Engine de Evidências Ponderadas
Cada evidência tem:
- **Nome:** Identificação da evidência
- **Descrição:** O que foi encontrado
- **Confiança:** MENTION (0.2), PROBABLE (0.5), CONFIRMED (0.9)
- **Peso:** 0.0 a 1.0 (importância relativa)
- **Localização:** Onde foi encontrado
- **Detalhes:** Informações adicionais

#### 3.2 Explicabilidade por Evidência
Cada achado é explicado:
- Por que foi detectado
- Qual é o nível de confiança
- Onde foi encontrado
- Detalhes técnicos

#### 3.3 Classificação de Confiança

| Nível | Valor | Significado |
|-------|-------|------------|
| **MENTION** | 0.2 | Apenas menção (string matching) |
| **PROBABLE** | 0.5 | Integração provável (padrão detectado) |
| **CONFIRMED** | 0.9 | Uso confirmado (artefato público) |

Exemplos:
- MENTION: "openai" no HTML
- PROBABLE: SDK OpenAI no bundle JavaScript
- CONFIRMED: Chamada real para api.openai.com

#### 3.4 Correlação Multi-Fonte

O detector analisa:
1. **HTML Content** - Menções diretas
2. **JavaScript Bundles** - SDKs e bibliotecas
3. **API Endpoints** - Chamadas reais
4. **HTTP Headers** - Indicadores em headers
5. **XHR/Fetch Calls** - Requisições AJAX
6. **Code Patterns** - Padrões de código
7. **Model References** - Referências a modelos específicos

#### 3.5 Cálculo de Confiança Geral

```
Confiança Geral = (Σ(confiança × peso)) / Σ(peso)

Se ≥ 2 evidências CONFIRMED → "CONFIRMED"
Se média ≥ 0.7 → "HIGH"
Se média ≥ 0.4 → "MEDIUM"
Senão → "LOW"
```

### Como Usar

```python
from packages.core.ai_detector_advanced import AdvancedAIDetector

detector = AdvancedAIDetector()
result = await detector.analyze_target("https://seu-site.com")
```

### Resultado

```json
{
  "target": "https://seu-site.com",
  "overall_confidence": "HIGH",
  "total_evidence_points": 5,
  "total_weight": 3.2,
  "evidence": [
    {
      "name": "OpenAI API Endpoint",
      "description": "Uso confirmado de API OpenAI",
      "confidence": "CONFIRMED",
      "weight": 0.9,
      "location": "API endpoints",
      "details": "OpenAI API endpoint found"
    },
    {
      "name": "OpenAI SDK Integration",
      "description": "Integração provável do SDK OpenAI",
      "confidence": "PROBABLE",
      "weight": 0.6,
      "location": "JavaScript bundles",
      "details": "OpenAI SDK found in bundles"
    },
    {
      "name": "OpenAI Fetch Call",
      "description": "Uso confirmado de OpenAI via fetch",
      "confidence": "CONFIRMED",
      "weight": 0.9,
      "location": "XHR/Fetch calls",
      "details": "OpenAI fetch call detected"
    }
  ],
  "summary": {
    "confirmed_indicators": 2,
    "probable_indicators": 1,
    "mention_indicators": 2
  }
}
```

---

## 4. Integração Completa

### Arquitetura

```
CompleteOrchestrator
├── Phase 1: CloudflareBypasser
├── Phase 2: WAFAnalyzer
├── Phase 3: PracticalExploiter
├── Phase 4: AdvancedAIDetector
├── Phase 5: SASTEngine
├── Phase 6: BusinessLogicAnalyzer
└── Phase 7: Summary & Correlation
```

### Endpoints Disponíveis

| Endpoint | Método | Descrição |
|----------|--------|-----------|
| `/analysis/complete` | POST | Análise completa |
| `/analysis/complete-quick` | POST | Análise rápida |
| `/analysis/sast-only` | POST | SAST apenas |
| `/analysis/ai-only` | POST | IA/LLM apenas |
| `/analysis/status` | GET | Status do orquestrador |

---

## 5. Métricas de Melhoria

| Métrica | Antes | Depois | Crescimento |
|---------|-------|--------|------------|
| **Linhas de Código** | 5.555 | 8.026 | +2.471 (+44.5%) |
| **Arquivos Python** | 38 | 47 | +9 arquivos |
| **Tamanho Total** | 912 KB | 1.1 MB | +188 KB |
| **Módulos Core** | 7 | 16 | +9 módulos |
| **Endpoints** | 6 | 10 | +4 endpoints |

---

## 6. Casos de Uso

### Caso 1: Auditoria Completa de Site

```bash
curl -X POST http://localhost:8000/analysis/complete \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://exemplo.com",
    "code_path": "/home/user/projeto"
  }'
```

**Resultado:** Análise completa com todas as 7 fases

### Caso 2: Análise Rápida de Segurança

```bash
curl -X POST http://localhost:8000/analysis/complete-quick \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://exemplo.com"
  }'
```

**Resultado:** Análise rápida sem SAST/Business Logic

### Caso 3: Análise de Código Legado

```bash
curl -X POST http://localhost:8000/analysis/sast-only \
  -H "Content-Type: application/json" \
  -d '{
    "code_path": "/home/user/projeto-legado"
  }'
```

**Resultado:** SAST com baseline para ignorar problemas conhecidos

### Caso 4: Detecção de IA em Site

```bash
curl -X POST http://localhost:8000/analysis/ai-only \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://exemplo.com"
  }'
```

**Resultado:** Análise detalhada de uso de IA/LLM

---

## 7. Boas Práticas

### SAST

1. **Carregar Suppressions** - Antes de executar análise
2. **Usar Baseline** - Para ignorar problemas legados
3. **Revisar Fingerprints** - Para evitar duplicatas
4. **Usar Diff Scan** - Para PRs e CI/CD

### AI Detection

1. **Analisar Múltiplas Fontes** - HTML, JS, Headers, XHR
2. **Considerar Peso** - Evidências com peso maior
3. **Verificar Confiança** - CONFIRMED > PROBABLE > MENTION
4. **Correlacionar** - Frontend + Backend + Headers

### Orchestrator

1. **Usar Análise Completa** - Para auditoria profunda
2. **Usar Análise Rápida** - Para CI/CD
3. **Revisar Correlações** - Entre fases
4. **Seguir Recomendações** - Baseadas em achados

---

## 8. Próximas Melhorias

1. **Machine Learning** - Classificação automática
2. **Integração com Ferramentas** - Burp Suite, OWASP ZAP
3. **Relatórios Avançados** - Gráficos interativos
4. **CI/CD Integration** - GitHub Actions, GitLab CI
5. **Notificações** - Webhooks, Slack, Discord

---

## 📄 Licença

MIT License - Veja LICENSE para detalhes

---

**Versão:** 2.0.0 (Advanced Edition)  
**Data:** 2026-03-09  
**Desenvolvido por:** SentinelScope Team
