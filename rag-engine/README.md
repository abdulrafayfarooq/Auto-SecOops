# LOG GUARDIAN — Complete Technical Documentation

> **Version:** 2.0.0 | **Stack:** Python · FastAPI · ChromaDB · Gemini · Ollama
> **Purpose:** Windows Event Log threat analysis using RAG pipeline

---

## Table of Contents

1. [What is RAG?](#what-is-rag)
2. [System Architecture](#system-architecture)
3. [Full Data Flow](#full-data-flow)
4. [Component Breakdown](#component-breakdown)
5. [Tools & Technologies](#tools--technologies)
6. [Techniques Used](#techniques-used)
7. [API Reference](#api-reference)
8. [Integration Guide (MERN)](#integration-guide-mern)
9. [Environment Setup](#environment-setup)
10. [Quick Start](#quick-start)
11. [Project File Structure](#project-file-structure)

---

## What is RAG?

**RAG = Retrieval-Augmented Generation**

```
Normal LLM:  Question → LLM → Answer  (only from training data — guesses)
RAG:         Question → Search DB → Relevant docs → LLM → Grounded Answer
```

LLM alone hallucinates. RAG first finds **real matching data**, then passes
it to the LLM — so the answer is grounded in actual evidence, not guesswork.

---

## System Architecture

```
User Log Input (any format)
        │
        ▼
┌──────────────────────────┐
│  GUARDRAIL               │  src/guardrail.py
│  Pure regex, <1ms        │  Rejects off-topic input instantly
│  No LLM call wasted      │  27 accept patterns, 14 reject patterns
└───────────┬──────────────┘
            │ allowed
            ▼
┌──────────────────────────┐
│  LAYER 1 — RULE ENGINE   │  src/agent.py → _run_rule_engine()
│  27 deterministic rules  │  Runs in <5ms, no network call
│  Sets SEVERITY FLOOR     │  LLM can NEVER lower this decision
└───────────┬──────────────┘
            │
            ├── confidence >= 0.88 ──► FAST PATH (~5ms, LLM skipped)
            │
            │ confidence < 0.88
            ▼
┌──────────────────────────┐
│  LAYER 2 — RAG RETRIEVAL │  src/vectorstore.py
│  ChromaDB vector search  │  Finds top-10 similar historical logs
│  Hybrid: semantic+keyword│  nomic-embed-text embeddings (768-dim)
└───────────┬──────────────┘
            │
            ▼
┌──────────────────────────┐
│  LAYER 3 — LLM PROVIDER  │  src/llm_provider.py
│  Gemini Key 1 (primary)  │  ~3-10s response
│  Gemini Key 2 (rotate)   │  auto-rotate on rate-limit
│  Gemini Key 3 (rotate)   │  60s cooldown per failed key
│  Ollama llama3.2 (local) │  fallback if all Gemini keys fail
└───────────┬──────────────┘
            │
            ▼
┌──────────────────────────┐
│  MERGE LAYER             │  src/agent.py → _merge_rule_and_llm()
│  max(rule, llm) wins     │  Rules always win on severity/MITRE
│  LLM adds: description,  │  justification, activity_type, action
│  justification, action   │
└───────────┬──────────────┘
            │
            ▼
┌──────────────────────────┐
│  EXPLAINER               │  src/explainer.py
│  Builds human-readable   │  verdict, explanation, source, action
│  structured JSON response│  auto-extracts hostname/IP/username
└───────────┬──────────────┘
            │
            ▼
      Final JSON Response
```

---

## Full Data Flow

### Offline (one-time indexing)

```
data/atomic/*.zip + data/compound/*.jsonl
        │
        ▼  src/dataset_loader.py
Discover files → unzip → parse (JSON/CSV/EVTX)
        │
        ▼  src/log_normalizer.py
Clean + normalize + assign threat_tag (suspicious/normal/unknown)
        │
        ▼  src/corpus.py
Deduplicate + filter noise + prepare embedding text
        │
        ▼  src/vectorstore.py → OllamaEmbedder
nomic-embed-text → 768-dimension float vector
        │
        ▼
ChromaDB (disk persistent) — 2600+ vectors stored
```

### Online (every API request)

```
POST /analyze  {"log": "..."}
  → guardrail check          (<1ms)
  → rule engine              (<5ms)
  → [fast path if conf>=0.88] → return in ~5ms
  → ChromaDB cosine search   (~50ms)
  → LLM call (Gemini/Ollama) (~3-60s)
  → merge rule + LLM         (<1ms)
  → build explanation        (<1ms)
  → JSON response
```

---

## Component Breakdown

### 1. Data Pipeline — `src/dataset_loader.py` + `src/log_normalizer.py`

Handles all raw data ingestion before indexing.

- Discovers ZIP, JSONL, CSV, EVTX files recursively
- Parses Windows `.evtx` binary using `python-evtx`
- Normalizes heterogeneous formats (Windows Event, Sysmon, Zeek) into one schema
- Assigns `threat_tag`: suspicious / normal / unknown
- Deduplicates using SHA-256 fingerprint of content

**Data sources indexed:**
- `data/atomic/` — Atomic Red Team real attack simulation logs
- `data/compound/` — Complex multi-step attack scenario logs
- 365,000+ atomic + 999,000+ compound records (top 5000 each indexed for speed)

---

### 2. Embedding — `src/vectorstore.py` → `OllamaEmbedder`

Converts log text into a 768-dimensional float vector.

**Model:** `nomic-embed-text` (runs locally via Ollama — no API key, no internet)

**Key technique — semantic enrichment:**
Instead of embedding raw log text, MITRE context is injected:

```
"timestamp: 2026-06-13 | source: sysmon/execution |
 threat_tag: suspicious | message: powershell -enc JABj... |
 EventID: 1 | mitre_tactic: Execution |
 mitre_technique: Command and Scripting Interpreter |
 mitre_technique_id: T1059.001 |
 mitre_context: Sysmon Process Create — inspect CommandLine"
```

This means vectors cluster by **threat meaning**, not just text similarity.

---

### 3. Vector Store — ChromaDB

Local persistent vector database. No cloud. No API key.

```
Collection : "windows_event_logs"
Distance   : cosine similarity (1 - distance = similarity score)
Storage    : chroma_db/ folder on disk
Metadata   : event_id, channel, threat_tag, source, dataset_category
```

**Hybrid search** — semantic + keyword boost:
```
EventID match in retrieved doc     → +0.15 score boost
threat_tag = "suspicious"          → +0.05 boost
known IOC keywords (lsass, rclone) → +0.05 each keyword
dataset = atomic/compound          → +0.02 boost
```

Returns top-10 most relevant historical attack logs.

---

### 4. Rule Engine — `src/agent.py` → `_run_rule_engine()`

27 deterministic regex rules. No AI. Instant. Always correct.

**CRITICAL rules (confidence 0.95–0.98):**
```
\bmimikatz\b|\bsekurlsa\b    → Credential Access  T1003.001
\blsass\b                    → Credential Access  T1003.001
-enc\b|-EncodedCommand\b     → Execution          T1059.001
IEX\s*\(                     → Execution          T1059.001
\brclone\b                   → Exfiltration       T1048
\bpsexec\b|\bwmiexec\b       → Lateral Movement   T1021.002
svchost_fake|svch0st          → Defense Evasion    T1036.005
```

**HIGH rules (confidence 0.85–0.92):**
```
LogonType[:\s]+10\b          → Lateral Movement   T1021.001  (RDP)
CurrentVersion\\Run\b        → Persistence        T1547.001
EventID[:\s]+1102\b          → Defense Evasion    T1070.001  (log cleared)
EventID[:\s]+4698\b          → Persistence        T1053.005
EventID[:\s]+4720\b          → Persistence        T1136.001
EventID[:\s]+7045\b          → Persistence        T1543.003
```

**MEDIUM rules (confidence 0.65–0.75):**
```
EventID[:\s]+4625\b          → Credential Access  T1110  (failed login)
EventID[:\s]+6416\b          → Collection         T1025  (USB)
```

**LOW anchors (benign, prevent false positives):**
```
EventID 4624 + LogonType 2   → Interactive local logon (benign)
EventID 19 + KB\d{7}         → Windows Update (benign)
EventID 22 + google.com      → Benign DNS query
```

**Fast path:** If `rule_confidence >= 0.88` → LLM completely skipped → response in ~5ms

---

### 5. LLM Provider — `src/llm_provider.py`

Gemini-primary, Ollama-fallback with automatic key rotation.

```
Priority 1: Gemini Key 1  →  gemini-2.5-flash  →  ~3-10s
Priority 2: Gemini Key 2  →  rotate on 429/auth error
Priority 3: Gemini Key 3  →  rotate on 429/auth error
Priority 4: Ollama local  →  llama3.2  →  ~30-60s
```

**Rate limit handling:**
- Key hits 429 or auth error → placed on 60-second cooldown
- Next key tried immediately
- Cooldown expires → key becomes available again automatically

**LLM's only job:**
- Write `event_description` (what this event type means)
- Write `activity_type` (plain English: "Brute Force Login Attack")
- Write `justification` (why this is suspicious)
- Write `recommended_action` (what analyst should do)

Severity, MITRE tactic, technique ID — rule engine decides, LLM never overrides.

---

### 6. Merge Layer — `src/agent.py` → `_merge_rule_and_llm()`

Combines rule engine floor with LLM enrichment.

```python
final_severity   = max(rule_severity,   llm_severity)   # higher wins
final_confidence = max(rule_confidence, llm_confidence) # higher wins
final_tactic     = rule_tactic or llm_tactic            # rule wins
final_tid        = rule_tid    or llm_tid               # rule wins
# LLM contributes: event_description, activity_type, justification, action
```

LLM **can never lower** what rule engine decided.

---

### 7. Explainer — `src/explainer.py`

Converts raw classification into clean structured response.

Auto-extracts from log text using regex:
- `hostname` from `Computer:`, `Hostname:`, `WorkstationName:`
- `username` from `TargetUserName:`, `SubjectUserName:`, `User:`
- `ip_address` from `IpAddress:`, `SourceNetworkAddress:`, `DestinationIp:`
- `timestamp` from `timestamp:`, `TimeCreated:`, `UtcTime:` (multiple formats)
- `channel` from `Channel:` field

Adds UI-ready fields: `color` (hex), `heading`, `urgency`, `severity_emoji`

---

### 8. Guardrail — `src/guardrail.py`

Strict domain enforcement. Zero LLM cost on invalid input.

```
Input
  │
  ▼
Hard reject check first:
  "my name is"     → 422
  "hello/hi/hey"   → 422
  jailbreak text   → 422
  off-topic topics → 422
  │ no match
  ▼
Accept pattern check:
  EventID: \d+     → allowed
  Channel:         → allowed
  MITRE/T1xxx      → allowed
  IOC keywords     → allowed
  timestamp format → allowed
  │ no match
  ▼
422 "no log content detected"
```

---

## Tools & Technologies

| Tool / Library | Version | Purpose |
|---|---|---|
| **FastAPI** | latest | REST API framework (async, auto Swagger) |
| **Uvicorn** | latest | ASGI production server |
| **Pydantic v2** | latest | Request/response validation + serialization |
| **ChromaDB** | latest | Local persistent vector database |
| **google-genai** | 2.8.0 | Official Google Gemini Python SDK |
| **Ollama** | local | Local LLM + embedding server |
| **nomic-embed-text** | via Ollama | Text embedding model (768 dimensions) |
| **llama3.2** | via Ollama | Local LLM (Gemini fallback) |
| **gemini-2.5-flash** | Google Cloud | Primary LLM (fast + cheap) |
| **python-dotenv** | latest | `.env` file loader for API keys |
| **requests** | latest | HTTP calls to Ollama REST API |
| **python-evtx** | 0.7.4 | Parse Windows `.evtx` binary files |
| **re (regex)** | stdlib | Rule engine + guardrail (zero deps) |
| **json** | stdlib | Response parsing + JSON repair |
| **hashlib** | stdlib | SHA-256 deduplication fingerprints |
| **pathlib** | stdlib | Cross-platform file path handling |

---

## Techniques Used

| Technique | Where | Why |
|---|---|---|
| **RAG** (Retrieval-Augmented Generation) | Core pipeline | Ground LLM in real attack data |
| **Vector Embeddings** | Indexing + search | Convert logs to searchable math |
| **Cosine Similarity** | ChromaDB search | Find semantically similar logs |
| **Hybrid Search** | vectorstore.py | Semantic + keyword boost combined |
| **Semantic Enrichment** | to_embedding_text() | MITRE context in embeddings |
| **Deterministic Rule Engine** | agent.py | Pre-LLM severity floor guarantee |
| **Fast Path Optimization** | agent.py | Skip LLM when rules are confident |
| **Severity Floor Guarantee** | merge layer | Rule decisions are immutable |
| **LLM Key Rotation** | llm_provider.py | 3 Gemini keys + cooldown logic |
| **Gemini → Ollama Failover** | llm_provider.py | 100% uptime even offline |
| **MITRE ATT&CK Mapping** | config.py + rules | Industry-standard threat taxonomy |
| **JSON Forced Output** | Gemini config | `response_mime_type: application/json` |
| **Context Guardrail** | guardrail.py | Domain enforcement, no wasted compute |
| **Threat Tagging** | log_normalizer.py | suspicious/normal/unknown labels |
| **SHA-256 Deduplication** | corpus.py | Prevent duplicate vectors |
| **Auto Metadata Extraction** | explainer.py | hostname/IP/user from raw log text |
| **CORS Middleware** | server.py | Cross-origin requests from MERN frontend |

---

## API Reference

**Base URL:** `http://localhost:8000`
**Interactive docs:** `http://localhost:8000/docs`

---

### POST `/analyze` — Main RAG Endpoint

The only endpoint your SIEM frontend needs for full analysis.

**Request:**
```json
{
  "log": "EventID: 4625 | Computer: DC-01 | TargetUserName: admin | IpAddress: 10.0.0.99 | Channel: Security",
  "context": "production DC (optional)",
  "include_raw": false
}
```

**Response:**
```json
{
  "analyzed_at": "2026-06-17T18:00:00+00:00",
  "model": "llama3.2",

  "verdict": {
    "severity": "MEDIUM",
    "is_suspicious": true,
    "activity_type": "Brute Force Login Attack",
    "confidence_pct": 85,
    "confidence_label": "High",
    "heading": "Medium Risk — Review Today",
    "urgency": "Review by end of day.",
    "color": "#ca8a04"
  },

  "explanation": {
    "what_happened": "Brute Force Login Attack detected on DC-01 from 10.0.0.99...",
    "where_it_came_from": "Windows Security event log on DC-01",
    "evidence": "Repeated failed logons with bad password from external IP"
  },

  "mitre": {
    "tactic": "Credential Access",
    "tactic_plain": "The attacker is trying to steal usernames and passwords.",
    "technique": "Brute Force",
    "technique_id": "T1110",
    "technique_url": "https://attack.mitre.org/techniques/T1110"
  },

  "source": {
    "event_id": "4625",
    "hostname": "DC-01",
    "username": "admin",
    "ip_address": "10.0.0.99",
    "timestamp": null,
    "channel": "Security",
    "process": null
  },

  "action": {
    "steps": "Review by end of day. Check for repeated failures from same IP...",
    "priority": "MEDIUM"
  },

  "detection": {
    "method": "rule_engine + rag + llm",
    "rule_fired": true,
    "rule_severity": "MEDIUM",
    "rules_matched": ["[MEDIUM] Failed logon — potential brute force"],
    "rag_similar_logs": 10,
    "rag_best_match": 82,
    "rag_match_label": "Strong match in knowledge base",
    "provider": "gemini_key_1",
    "llm_ms": 4230
  }
}
```

---

### POST `/analyze/batch` — Batch Analysis

Analyze up to 20 logs in one request.

**Request:**
```json
{
  "logs": [
    "EventID: 4624 | Computer: WS-01 | LogonType: 2 | Channel: Security",
    "EventID: 4625 | Computer: DC-01 | TargetUserName: admin | Channel: Security",
    "EventID: 1 | Image: powershell.exe | CommandLine: powershell -enc JABj | Channel: Sysmon"
  ]
}
```

**Response:**
```json
{
  "analyzed_at": "...",
  "summary": {
    "total": 3, "critical": 1, "high": 0, "medium": 1, "low": 1, "errors": 0
  },
  "results": [ {...}, {...}, {...} ]
}
```

---

### POST `/search` — Knowledge Base Search

Semantic search over indexed corpus. Powers "Ask AI" threat hunting.

**Request:**
```json
{
  "query": "mimikatz lsass credential dump",
  "k": 5
}
```

**Response:**
```json
{
  "query": "mimikatz lsass credential dump",
  "found": 5,
  "results": [
    {
      "rank": 1,
      "similarity_pct": 91,
      "threat_tag": "suspicious",
      "event_id": "4663",
      "channel": "Security",
      "log_preview": "EventID: 4663 | ObjectName: lsass.exe..."
    }
  ]
}
```

---

### GET `/health` — Health Check

```json
{
  "status": "healthy",
  "ollama": { "status": "online", "model": "llama3.2" },
  "vector_db": { "status": "ready", "indexed_logs": 2600 },
  "rule_engine": { "status": "always_on", "rules": 27 }
}
```

---

### GET `/stats` — Database Statistics

```json
{
  "total_logs": 2600,
  "event_ids": ["1", "1102", "4624", "4625", "4688", "4698"],
  "channels": ["Security", "Sysmon", "System"],
  "threat_tags": ["normal", "suspicious", "unknown"]
}
```

---

## Severity Levels

| Value | Color | Meaning | Action |
|---|---|---|---|
| `CRITICAL` | `#dc2626` | Active attack / definitive IOC | Isolate host immediately |
| `HIGH` | `#ea580c` | Serious risk / strong indicator | Investigate within 1 hour |
| `MEDIUM` | `#ca8a04` | Suspicious / worth reviewing | Review by end of day |
| `LOW` | `#16a34a` | Normal / benign activity | No action required |

---

## Error Codes

| HTTP | Error | Reason |
|---|---|---|
| `400` | — | Empty log / empty array |
| `422` | `out_of_scope` | Guardrail rejected (not log-related) |
| `422` | `no_log_content` | No log patterns detected |
| `503` | — | All LLM providers offline |
| `500` | — | Internal server error |

---

## Integration Guide (MERN)

### Node.js / Express

```js
// Analyze a single log
const analyzeLog = async (logText) => {
  const res = await fetch('http://localhost:8000/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ log: logText })
  });

  if (res.status === 422) {
    const err = await res.json();
    throw new Error(err.detail.message); // guardrail message
  }

  return res.json();
};

// Usage
const data = await analyzeLog('EventID: 4625 | Computer: DC-01 | ...');
console.log(data.verdict.severity);          // "MEDIUM"
console.log(data.verdict.activity_type);     // "Brute Force Login Attack"
console.log(data.explanation.what_happened); // plain English
console.log(data.mitre?.technique_id);       // "T1110"
console.log(data.action.steps);             // analyst steps
console.log(data.verdict.color);            // "#ca8a04" for UI badge
```

### React — Verdict Badge

```jsx
const SEVERITY_STYLE = {
  CRITICAL: { bg: '#7f1d1d', border: '#dc2626', text: '#fca5a5' },
  HIGH:     { bg: '#7c2d12', border: '#ea580c', text: '#fdba74' },
  MEDIUM:   { bg: '#713f12', border: '#ca8a04', text: '#fde047' },
  LOW:      { bg: '#14532d', border: '#16a34a', text: '#86efac' },
};

function VerdictBadge({ verdict }) {
  const style = SEVERITY_STYLE[verdict.severity];
  return (
    <div style={{ background: style.bg, border: `2px solid ${style.border}`,
                  color: style.text, padding: '16px', borderRadius: '12px' }}>
      <h3>{verdict.heading}</h3>
      <p>{verdict.activity_type}</p>
      <p>Confidence: {verdict.confidence_pct}% ({verdict.confidence_label})</p>
      <p>{verdict.urgency}</p>
    </div>
  );
}
```

### Health Check on Startup

```js
const checkServer = async () => {
  try {
    const res = await fetch('http://localhost:8000/health');
    const { status, vector_db } = await res.json();
    if (status === 'degraded') console.warn('LOG GUARDIAN degraded mode');
    console.log(`VectorDB: ${vector_db.indexed_logs} logs indexed`);
  } catch {
    console.error('LOG GUARDIAN server unreachable — start with: python server.py');
  }
};
```

---

## Environment Setup

```bash
# .env file (never commit this)
GEMINI_KEY_1=AIzaSy_your_first_key_here
GEMINI_KEY_2=AIzaSy_your_second_key_here
GEMINI_KEY_3=AIzaSy_your_third_key_here
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=llama3.2
```

Get Gemini keys from: https://aistudio.google.com/app/apikey

---

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Start Ollama
ollama serve
ollama pull llama3.2
ollama pull nomic-embed-text

# 3. Set up .env with Gemini keys
cp .env.example .env

# 4. Index log corpus (one time)
python reindex.py

# 5. Start API server
python server.py
# → http://localhost:8000
# → http://localhost:8000/docs  (Swagger UI)
```

---

## Project File Structure

```
log-rag-system-FINAL/
│
├── server.py              ← API server — start here
├── reindex.py             ← Build ChromaDB vector index
├── benchmark.py           ← LLM latency benchmark tool
├── config.py              ← All constants (MITRE rules, prompts, paths)
├── requirements.txt       ← Python dependencies
├── .env                   ← API keys (gitignored)
├── .env.example           ← Key format template
├── api.http               ← VS Code REST Client test file
├── README.md              ← This file
│
├── src/
│   ├── agent.py           ← 3-layer pipeline + rule engine + merge
│   ├── llm_provider.py    ← Gemini rotation + Ollama fallback
│   ├── guardrail.py       ← Context enforcement (domain guardrail)
│   ├── explainer.py       ← Human-readable JSON response builder
│   ├── vectorstore.py     ← ChromaDB + hybrid search + embedder
│   ├── log_normalizer.py  ← Normalize + tag heterogeneous logs
│   ├── corpus.py          ← Load + filter + deduplicate corpus
│   ├── dataset_loader.py  ← Ingest ZIP/JSONL/EVTX datasets
│   └── parser.py          ← EVTX binary + JSONL parsers
│
├── data/
│   ├── atomic/            ← Atomic Red Team attack logs
│   ├── compound/          ← Multi-step attack scenarios
│   └── processed/         ← Normalized JSONL corpus files
│
└── chroma_db/             ← ChromaDB persistent storage (gitignored)
```
