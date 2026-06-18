"""
LOG GUARDIAN — Pure REST API Backend
======================================
No UI. Only JSON in, JSON out.

Start:   python server.py
Docs:    http://localhost:8000/docs      (Swagger — auto-generated)

MERN Integration:
  fetch('http://localhost:8000/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ log: '<log text here>' })
  })

Endpoints:
  POST /analyze           → Analyze a single log  (MAIN)
  POST /analyze/batch     → Analyze up to 20 logs at once
  POST /search            → Search knowledge base
  GET  /health            → Server + component status
  GET  /stats             → Database statistics
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime, timezone

from src.agent import ForensicRAGAgent
from src.vectorstore import LogVectorStore
from src.explainer import build_explanation
from src.guardrail import check as guardrail_check
from config import API_HOST, API_PORT, OLLAMA_MODEL

# ─────────────────────────────────────────────────────────
app = FastAPI(
    title="LOG GUARDIAN API",
    description="RAG-powered Windows log analysis backend. Integrates with any SIEM or MERN project.",
    version="2.0.0",
)

# CORS — allow your MERN frontend (any origin in dev, restrict in prod)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],          # change to ["http://localhost:3000"] in production
    allow_methods=["*"],
    allow_headers=["*"],
)

_agent: Optional[ForensicRAGAgent] = None

def get_agent() -> ForensicRAGAgent:
    global _agent
    if _agent is None:
        _agent = ForensicRAGAgent()
    return _agent


# ─────────────────────────────────────────────────────────
# SCHEMAS
# ─────────────────────────────────────────────────────────

class AnalyzeRequest(BaseModel):
    log: str = Field(
        ...,
        description="Raw log string — Windows Event, Sysmon, or any text format",
        json_schema_extra={"example": "EventID: 4625 | Computer: DC-01 | TargetUserName: admin | IpAddress: 10.0.0.99 | FailureReason: Bad password | Channel: Security"}
    )
    context: Optional[str] = Field(
        default=None,
        description="Optional extra context — e.g. 'production DC', 'finance user'"
    )
    include_raw: bool = Field(
        default=False,
        description="Include raw internal classification data in response"
    )

class BatchAnalyzeRequest(BaseModel):
    logs: List[str] = Field(
        ...,
        description="Array of log strings to analyze (max 20 per request)"
    )
    include_raw: bool = Field(default=False)

class SearchRequest(BaseModel):
    query: str = Field(
        ...,
        description="Natural language or keyword query",
        json_schema_extra={"example": "PowerShell encoded command execution"}
    )
    k: int = Field(default=5, ge=1, le=20, description="Number of results to return")


# ─────────────────────────────────────────────────────────
# RESPONSE BUILDER
# ─────────────────────────────────────────────────────────

def _build_response(log_text: str, agent_result: dict, include_raw: bool = False) -> dict:
    c         = agent_result.get("classification", {})
    retrieved = agent_result.get("retrieved_context_count", 0)
    relevance = agent_result.get("relevance_score", 0.0)
    rule_info = agent_result.get("rule_engine", {})
    error     = agent_result.get("error")

    expl = build_explanation(
        log_text        = log_text,
        classification  = c,
        retrieved_count = retrieved,
        relevance_score = relevance,
    )

    response = {
        "analyzed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model":       OLLAMA_MODEL,

        "verdict": {
            "severity":         expl["verdict"]["severity"],
            "is_suspicious":    expl["verdict"]["is_suspicious"],
            "activity_type":    expl["verdict"]["activity_type"],
            "confidence_pct":   expl["verdict"]["confidence_pct"],
            "confidence_label": expl["verdict"]["confidence_label"],
            "heading":          expl["verdict"]["heading"],
            "urgency":          expl["verdict"]["urgency"],
            "color":            expl["verdict"]["color"],
        },

        "explanation": {
            "what_happened":      expl["explanation"]["what_happened"],
            "where_it_came_from": expl["explanation"]["where_it_came_from"],
            "evidence":           expl["explanation"]["evidence"],
        },

        "mitre": expl["mitre"],

        "source": {
            "event_id":   expl["source"]["event_id"],
            "hostname":   expl["source"]["hostname"],
            "username":   expl["source"]["username"],
            "ip_address": expl["source"]["ip_address"],
            "timestamp":  expl["source"]["timestamp"],
            "channel":    expl["source"]["channel"],
            "process":    expl["source"]["process"],
        },

        "action": {
            "steps":    expl["action"]["steps"],
            "priority": expl["action"]["priority"],
        },

        "detection": {
            "method":           "rule_engine + rag + llm",
            "rule_fired":       rule_info.get("fired", False),
            "rule_severity":    rule_info.get("severity"),
            "rules_matched":    rule_info.get("matched", []),
            "rag_similar_logs": retrieved,
            "rag_best_match":   round(relevance * 100),
            "rag_match_label":  expl["rag_context"]["match_label"],
            "provider":         c.get("_provider", "unknown"),
            "llm_ms":           c.get("_llm_ms", 0),
        },
    }

    if include_raw:
        response["_raw"] = {"classification": c, "log_text": log_text}
    if error:
        response["_warning"] = f"Partial result — {error}"

    return response


# ─────────────────────────────────────────────────────────
# ENDPOINT 1 — POST /analyze
# ─────────────────────────────────────────────────────────

@app.post("/analyze")
async def analyze(req: AnalyzeRequest):
    """
    ## Analyze a single log

    **Purpose:** Main endpoint. Send one log, get full AI-powered analysis.

    **What it does inside:**
    1. Runs 27 deterministic regex rules (instant severity floor)
    2. Searches 10,000+ similar logs in ChromaDB (RAG retrieval)
    3. Sends context to LLM (llama3.2) for plain-English explanation
    4. Merges everything — rules can never be overridden by LLM

    **Request:**
    ```json
    {
      "log": "EventID: 4625 | Computer: DC-01 | TargetUserName: admin | IpAddress: 10.0.0.99",
      "context": "production domain controller",   // optional
      "include_raw": false                          // optional
    }
    ```

    **Response fields:**
    - `verdict.severity` → `LOW | MEDIUM | HIGH | CRITICAL`
    - `verdict.is_suspicious` → `true | false`
    - `verdict.activity_type` → plain-English name e.g. `"Brute Force Login Attack"`
    - `verdict.confidence_pct` → `0–100`
    - `verdict.heading` → e.g. `"High Risk — Investigate Immediately"`
    - `verdict.urgency` → e.g. `"Act within 1 hour."`
    - `verdict.color` → hex color for UI badge e.g. `"#ea580c"`
    - `explanation.what_happened` → full plain-English narrative
    - `explanation.where_it_came_from` → which log source, which host
    - `explanation.evidence` → specific fields that triggered the alert
    - `mitre.tactic` → e.g. `"Credential Access"` (null if benign)
    - `mitre.tactic_plain` → e.g. `"Attacker trying to steal passwords"`
    - `mitre.technique` → e.g. `"Brute Force"`
    - `mitre.technique_id` → e.g. `"T1110"`
    - `mitre.technique_url` → direct MITRE ATT&CK link
    - `source.hostname` → auto-extracted from log
    - `source.username` → auto-extracted from log
    - `source.ip_address` → auto-extracted from log
    - `source.timestamp` → auto-extracted from log
    - `source.channel` → Security / System / Sysmon / Application
    - `action.steps` → what the analyst should do
    - `action.priority` → same as severity
    - `detection.rule_fired` → `true` if a hard rule matched
    - `detection.rules_matched` → list of rule labels that fired
    - `detection.rag_similar_logs` → how many similar logs were found
    - `detection.rag_best_match` → similarity score 0–100
    """
    log_text = req.log.strip()
    if not log_text:
        raise HTTPException(status_code=400, detail="log field cannot be empty")

    # ── Guardrail: only log-related input allowed ─────────
    guard = guardrail_check(log_text)
    if not guard.allowed:
        raise HTTPException(
            status_code=422,
            detail={
                "error":   "out_of_scope",
                "reason":  guard.reason,
                "message": guard.reject_message,
            }
        )

    if req.context:
        log_text = f"{log_text} | context: {req.context}"
    try:
        result = get_agent().analyze(log_text)
        return _build_response(log_text, result, req.include_raw)
    except ConnectionError:
        raise HTTPException(status_code=503, detail="Ollama offline — run: ollama serve")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────────────────
# ENDPOINT 2 — POST /analyze/batch
# ─────────────────────────────────────────────────────────

@app.post("/analyze/batch")
async def analyze_batch(req: BatchAnalyzeRequest):
    """
    ## Analyze multiple logs at once

    **Purpose:** When your SIEM gets a burst of logs and you want to analyze
    them all in one API call instead of making 20 separate requests.

    **Request:**
    ```json
    {
      "logs": [
        "EventID: 4625 | Computer: DC-01 | ...",
        "EventID: 4688 | CommandLine: powershell -enc ...",
        "EventID: 4624 | LogonType: 2 | ..."
      ],
      "include_raw": false
    }
    ```

    **Response:**
    - `summary` → count of CRITICAL / HIGH / MEDIUM / LOW across all logs
    - `results` → array of full analysis objects (same shape as `/analyze`)

    Results are in the **same order** as the input logs.
    Max 20 logs per request.
    """
    if not req.logs:
        raise HTTPException(status_code=400, detail="logs array is empty")
    if len(req.logs) > 20:
        raise HTTPException(status_code=400, detail="Maximum 20 logs per batch")

    agent   = get_agent()
    results = []

    for log in req.logs:
        log = log.strip()
        if not log:
            results.append({"error": "empty log entry"})
            continue
        # Guardrail per entry — off-topic entries return error, don't crash batch
        guard = guardrail_check(log)
        if not guard.allowed:
            results.append({
                "error":  "out_of_scope",
                "reason": guard.reason,
                "message": guard.reject_message,
                "log_preview": log[:80],
            })
            continue
        try:
            r = agent.analyze(log)
            results.append(_build_response(log, r, req.include_raw))
        except Exception as e:
            results.append({"error": str(e), "log_preview": log[:100]})

    sevs = [r["verdict"]["severity"] for r in results if "verdict" in r]

    return {
        "analyzed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {
            "total":    len(req.logs),
            "critical": sevs.count("CRITICAL"),
            "high":     sevs.count("HIGH"),
            "medium":   sevs.count("MEDIUM"),
            "low":      sevs.count("LOW"),
            "errors":   sum(1 for r in results if "error" in r),
        },
        "results": results,
    }


# ─────────────────────────────────────────────────────────
# ENDPOINT 3 — POST /search
# ─────────────────────────────────────────────────────────

@app.post("/search")
async def search(req: SearchRequest):
    """
    ## Search the knowledge base

    **Purpose:** Find similar historical attack logs from the indexed corpus.
    Useful for your SIEM's "Ask AI" / threat hunting page.

    **What it does:** Converts your query to a vector embedding and finds
    the most semantically similar logs in ChromaDB.

    **Request:**
    ```json
    {
      "query": "PowerShell encoded command lateral movement",
      "k": 5
    }
    ```

    **Use cases:**
    - User types "show me LSASS dump examples" → returns real attack logs
    - User types "what does EventID 4625 look like?" → returns similar logs
    - Threat hunter queries "mimikatz credential access" → finds matching logs

    **Response:**
    - `found` → number of results returned
    - `results[].rank` → 1 = most similar
    - `results[].similarity_pct` → 0–100 how similar
    - `results[].threat_tag` → `suspicious / normal / unknown`
    - `results[].event_id` → Windows Event ID if available
    - `results[].channel` → Security / System / Sysmon
    - `results[].log_preview` → first 300 chars of the matched log
    """
    if not req.query.strip():
        raise HTTPException(status_code=400, detail="query cannot be empty")

    # Guardrail: search queries must be log/security related
    guard = guardrail_check(req.query)
    if not guard.allowed:
        raise HTTPException(
            status_code=422,
            detail={
                "error":   "out_of_scope",
                "reason":  guard.reason,
                "message": guard.reject_message,
            }
        )

    try:
        hits = LogVectorStore().search(req.query, k=req.k)
        return {
            "query":   req.query,
            "found":   len(hits),
            "results": [
                {
                    "rank":           i + 1,
                    "similarity_pct": round(r["similarity_score"] * 100),
                    "threat_tag":     r["metadata"].get("threat_tag"),
                    "event_id":       r["metadata"].get("event_id"),
                    "channel":        r["metadata"].get("channel"),
                    "log_preview":    r["text"][:300],
                }
                for i, r in enumerate(hits)
            ],
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────────────────
# ENDPOINT 4 — GET /health
# ─────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    """
    ## Health check

    **Purpose:** Check if all components are running.
    Use this in your MERN backend to verify the Python server is up
    before sending logs to `/analyze`.

    **Response:**
    - `status` → `healthy | degraded`
    - `ollama.status` → `online | offline`
    - `ollama.model` → current LLM model name
    - `vector_db.status` → `ready | error`
    - `vector_db.indexed_logs` → number of logs in knowledge base
    - `rule_engine.status` → always `always_on` (no LLM dependency)
    - `rule_engine.rules` → number of detection rules loaded

    **Use in your Node.js SIEM:**
    ```js
    const res = await fetch('http://localhost:8000/health');
    const { status } = await res.json();
    if (status !== 'healthy') showWarning('AI analysis degraded');
    ```
    """
    import requests as _req
    try:
        r      = _req.get("http://localhost:11434/api/tags", timeout=3)
        models = [m["name"] for m in r.json().get("models", [])]
        ollama = "online"
    except Exception:
        models, ollama = [], "offline"

    try:
        count = LogVectorStore().collection.count()
        db    = "ready"
    except Exception as e:
        count, db = 0, f"error: {e}"

    return {
        "status":      "healthy" if (ollama == "online" and db == "ready") else "degraded",
        "ollama":      {"status": ollama, "model": OLLAMA_MODEL, "models": models},
        "vector_db":   {"status": db, "indexed_logs": count},
        "rule_engine": {"status": "always_on", "rules": 27},
        "checked_at":  datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


# ─────────────────────────────────────────────────────────
# ENDPOINT 5 — GET /stats
# ─────────────────────────────────────────────────────────

@app.get("/stats")
async def stats():
    """
    ## Knowledge base statistics

    **Purpose:** Show what's in the vector database.
    Use this in your SIEM dashboard to display corpus info.

    **Response:**
    - `total_logs` → total indexed logs
    - `event_ids` → which Windows Event IDs are covered
    - `channels` → Security / System / Sysmon etc.
    - `threat_tags` → suspicious / normal / unknown distribution
    - `dataset_categories` → atomic / compound (dataset names)
    """
    try:
        return LogVectorStore().stats()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────────────────
# START
# ─────────────────────────────────────────────────────────

if __name__ == "__main__":
    print()
    print("=" * 52)
    print("  LOG GUARDIAN — REST API Backend")
    print("=" * 52)
    print(f"  POST /analyze        -> Analyze a log")
    print(f"  POST /analyze/batch  -> Batch analyze (max 20)")
    print(f"  POST /search         -> Search knowledge base")
    print(f"  GET  /health         -> Server health check")
    print(f"  GET  /stats          -> DB statistics")
    print(f"  GET  /docs           -> Swagger UI (auto-docs)")
    print(f"  Base URL: http://localhost:{API_PORT}")
    print("=" * 52)
    print()
    uvicorn.run("server:app", host=API_HOST, port=API_PORT, reload=False)
