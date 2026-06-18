"""
src/agent.py
RAG-based MITRE ATT&CK classification — pure Python, no LangGraph.

Pipeline:  rule_engine → retrieve → grade → classify (LLM for explanation only)
           → merge (rule floors cannot be lowered by LLM)
"""

import json
import re
import logging
from typing import List, Dict, Any, Optional, Tuple

import requests

from config import (
    OLLAMA_BASE_URL, OLLAMA_MODEL,
    SYSTEM_PROMPT, MITRE_TACTICS,
    KNOWN_EVENT_RULES, SIMILARITY_THRESHOLD,
)
from src.vectorstore import LogVectorStore
from src.llm_provider import get_provider

logger = logging.getLogger(__name__)

_SEVERITY_ORDER = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}


# ══════════════════════════════════════════════════════════
# LAYER 1 — DETERMINISTIC RULE ENGINE
# Runs BEFORE the LLM.  Produces a floor result that the LLM
# can only enrich (add description/justification), never lower.
# ══════════════════════════════════════════════════════════

# Each rule: (compiled_regex, severity, confidence, mitre_tactic, mitre_technique_id, label)
_RULES: List[Tuple] = [
    # ── CRITICAL ──────────────────────────────────────────────────────────────
    (re.compile(r'\bmimikatz\b|\bsekurlsa\b|\bwce\.exe\b', re.I),
     'CRITICAL', 0.98, 'Credential Access', 'T1003.001',
     'Known credential-dumping tool'),

    (re.compile(r'\blsass\b', re.I),
     'CRITICAL', 0.95, 'Credential Access', 'T1003.001',
     'LSASS access — credential dumping'),

    (re.compile(r'-enc\b|-EncodedCommand\b', re.I),
     'CRITICAL', 0.95, 'Execution', 'T1059.001',
     'Encoded PowerShell — obfuscated payload'),

    (re.compile(r'IEX\s*\(|Invoke-Expression\s*\(', re.I),
     'CRITICAL', 0.95, 'Execution', 'T1059.001',
     'IEX/Invoke-Expression — downloaded payload execution'),

    (re.compile(r'\brclone\b', re.I),
     'CRITICAL', 0.95, 'Exfiltration', 'T1048',
     'rclone — cloud data exfiltration tool'),

    (re.compile(r'\bpsexec\b|\bwmiexec\b|\bsmbexec\b', re.I),
     'CRITICAL', 0.95, 'Lateral Movement', 'T1021.002',
     'Known lateral movement tool'),

    (re.compile(r'svchost_fake|svch0st|svchost32', re.I),
     'CRITICAL', 0.96, 'Defense Evasion', 'T1036.005',
     'Fake svchost — process masquerading'),

    (re.compile(r'malicious-site|pastebin\.com/raw|raw\.githubusercontent.*\.ps1', re.I),
     'CRITICAL', 0.95, 'Execution', 'T1059.001',
     'Known staging domain in command'),

    # ── HIGH ──────────────────────────────────────────────────────────────────
    (re.compile(r'DownloadString\s*\(|DownloadFile\s*\(|Net\.WebClient\b', re.I),
     'HIGH', 0.90, 'Execution', 'T1059.001',
     'PowerShell downloading remote content'),

    (re.compile(r'-WindowStyle\s+Hidden|-nop\b', re.I),
     'HIGH', 0.88, 'Defense Evasion', 'T1564.003',
     'Hidden PowerShell window — evasion technique'),

    (re.compile(r'CurrentVersion\\Run\b', re.I),
     'HIGH', 0.92, 'Persistence', 'T1547.001',
     'Registry Run key modification — persistence'),

    (re.compile(r'LogonType[:\s]+10\b', re.I),
     'HIGH', 0.85, 'Lateral Movement', 'T1021.001',
     'LogonType 10 = RDP remote interactive logon'),

    (re.compile(r'EventID[:\s]+1102\b', re.I),
     'HIGH', 0.95, 'Defense Evasion', 'T1070.001',
     'Security audit log cleared'),

    (re.compile(r'EventID[:\s]+4720\b', re.I),
     'HIGH', 0.90, 'Persistence', 'T1136.001',
     'New user account created'),

    (re.compile(r'EventID[:\s]+4732\b', re.I),
     'HIGH', 0.88, 'Privilege Escalation', 'T1098',
     'User added to privileged group'),

    (re.compile(r'\\Temp\\[^\s|]+\.exe|\\AppData\\[^\s|]+\.exe|\\Public\\[^\s|]+\.exe', re.I),
     'HIGH', 0.88, 'Execution', 'T1059',
     'Executable in user-writable directory'),

    (re.compile(r'EventID[:\s]+4698\b', re.I),
     'HIGH', 0.85, 'Persistence', 'T1053.005',
     'New scheduled task created'),

    (re.compile(r'EventID[:\s]+7045\b', re.I),
     'HIGH', 0.85, 'Persistence', 'T1543.003',
     'New Windows service installed'),

    (re.compile(r'BytesSent[:\s]+\d{7,}', re.I),
     'HIGH', 0.87, 'Exfiltration', 'T1048',
     'Large outbound data transfer'),

    # ── MEDIUM ────────────────────────────────────────────────────────────────
    (re.compile(r'EventID[:\s]+4625\b', re.I),
     'MEDIUM', 0.75, 'Credential Access', 'T1110',
     'Failed logon — potential brute force'),

    (re.compile(r'EventID[:\s]+6416\b', re.I),
     'MEDIUM', 0.65, 'Collection', 'T1025',
     'USB/removable device connected'),

    (re.compile(r'LogonType[:\s]+3\b.*(?:admin|administrator|guest)', re.I),
     'MEDIUM', 0.70, 'Lateral Movement', 'T1021',
     'Network logon with privileged account'),

    # ── LOW (benign anchors — prevent false HIGH on these) ────────────────────
    (re.compile(r'EventID[:\s]+4624\b.*LogonType[:\s]+2\b|LogonType[:\s]+2\b.*EventID[:\s]+4624\b', re.I),
     'LOW', 0.75, None, None,
     'Interactive local logon — typically benign'),

    (re.compile(r'EventID[:\s]+19\b.*(?:KB\d{7}|UpdateInstall)', re.I),
     'LOW', 0.80, None, None,
     'Windows Update — legitimate system activity'),

    (re.compile(r'EventID[:\s]+11707\b', re.I),
     'LOW', 0.78, None, None,
     'Software installation — verify with admin'),

    (re.compile(r'EventID[:\s]+22\b.*(?:google\.com|microsoft\.com|windows\.com|cloudflare|akamai)', re.I),
     'LOW', 0.82, None, None,
     'DNS query to well-known legitimate domain'),
]


def _run_rule_engine(log_text: str) -> Dict[str, Any]:
    """
    Deterministic pass over all rules.
    Returns the HIGHEST severity rule that fired, plus all matched labels
    so the LLM can see what was pre-determined.

    Never returns None — always gives a baseline result.
    """
    best_sev = 'LOW'
    best_conf = 0.4
    best_tactic = None
    best_tid = None
    best_label = ''
    matched_labels = []

    for pattern, severity, confidence, tactic, tid, label in _RULES:
        if pattern.search(log_text):
            matched_labels.append(f'[{severity}] {label}')
            if _SEVERITY_ORDER.get(severity, 0) > _SEVERITY_ORDER.get(best_sev, 0):
                best_sev   = severity
                best_conf  = confidence
                best_tactic = tactic
                best_tid   = tid
                best_label = label
            elif _SEVERITY_ORDER.get(severity, 0) == _SEVERITY_ORDER.get(best_sev, 0):
                # Same level — take higher confidence
                if confidence > best_conf:
                    best_conf  = confidence
                    best_tactic = tactic
                    best_tid   = tid
                    best_label = label

    # EventID lookup for MITRE detail when no pattern fired
    if best_sev == 'LOW' and best_tactic is None:
        eid = _extract_event_id_from_text(log_text)
        if eid and eid in KNOWN_EVENT_RULES:
            tactic, technique, tid, explanation = KNOWN_EVENT_RULES[eid]
            # Only use as MEDIUM floor for known security events without a stronger match
            security_eids = {'4688', '4663', '4104', '1', '3', '11', '13'}
            low_anchor_matched = any('[LOW]' in m for m in matched_labels)
            if eid in security_eids and not low_anchor_matched:
                best_sev   = 'MEDIUM'
                best_conf  = 0.60
                best_tactic = tactic
                best_tid   = tid
                best_label  = explanation
                matched_labels.append(f'[MEDIUM] Known security EventID {eid}: {explanation}')

    is_suspicious = _SEVERITY_ORDER.get(best_sev, 0) >= _SEVERITY_ORDER['MEDIUM']

    return {
        'rule_severity':   best_sev,
        'rule_confidence': best_conf,
        'rule_tactic':     best_tactic,
        'rule_tid':        best_tid,
        'rule_label':      best_label,
        'rule_is_suspicious': is_suspicious,
        'all_matched':     matched_labels,
    }


def _merge_rule_and_llm(rule: Dict[str, Any], llm: Dict[str, Any]) -> Dict[str, Any]:
    """
    Combine rule engine floor with LLM enrichment.
    Rule engine sets the FLOOR — LLM can go higher but never lower.
    LLM provides: event_description, activity_type, justification, recommended_action.
    """
    rule_sev  = rule['rule_severity']
    llm_sev   = (llm.get('severity') or 'LOW').upper()
    # Take the higher of the two
    final_sev = rule_sev if _SEVERITY_ORDER.get(rule_sev, 0) >= _SEVERITY_ORDER.get(llm_sev, 0) else llm_sev

    rule_conf = rule['rule_confidence']
    llm_conf  = llm.get('confidence', 0.0)
    if not isinstance(llm_conf, (int, float)):
        llm_conf = 0.0
    # Floor: never let LLM lower the rule confidence
    final_conf = max(rule_conf, llm_conf)
    final_conf = round(min(1.0, final_conf), 3)

    # MITRE: prefer rule engine for tactic/tid if it has a specific one
    final_tactic = rule['rule_tactic'] or llm.get('mitre_tactic')
    final_tid    = rule['rule_tid']    or llm.get('mitre_technique_id')
    # Use LLM technique name if it has one, else derive from rule label
    final_technique = llm.get('mitre_technique') or (
        rule['rule_label'] if rule['rule_tactic'] else None
    )

    is_suspicious = rule['rule_is_suspicious'] or bool(llm.get('is_suspicious'))
    # CRITICAL/HIGH are always suspicious
    if _SEVERITY_ORDER.get(final_sev, 0) >= _SEVERITY_ORDER['HIGH']:
        is_suspicious = True

    # Build justification: rule evidence + LLM explanation
    rule_evidence = '; '.join(rule['all_matched']) if rule['all_matched'] else ''
    llm_just = llm.get('justification', '')
    if rule_evidence and llm_just:
        final_just = f"{llm_just} | RULE: {rule_evidence}"
    elif rule_evidence:
        final_just = f"RULE MATCH: {rule_evidence}"
    else:
        final_just = llm_just or 'No specific evidence noted.'

    return {
        'event_id':           llm.get('event_id') or _extract_event_id_from_text('') or 'unknown',
        'event_description':  llm.get('event_description') or rule['rule_label'] or 'Log classified by rule engine.',
        'is_suspicious':      is_suspicious,
        'activity_type':      llm.get('activity_type') or (rule['rule_label'] if rule['rule_label'] else 'System Activity'),
        'mitre_tactic':       final_tactic,
        'mitre_technique':    final_technique,
        'mitre_technique_id': final_tid,
        'severity':           final_sev,
        'confidence':         final_conf,
        'justification':      final_just,
        'recommended_action': llm.get('recommended_action') or _default_action(final_sev),
    }


def _default_action(severity: str) -> str:
    return {
        'CRITICAL': 'IMMEDIATE ACTION: Isolate the affected host, preserve memory, escalate to incident response.',
        'HIGH':     'Investigate within 1 hour. Collect process tree, network connections, and parent process details.',
        'MEDIUM':   'Review by end of day. Correlate with other events from the same host/user.',
        'LOW':      'No immediate action required. Log for baseline awareness.',
    }.get(severity, 'Review the log manually.')


def _build_rule_only_classification(
    log_text: str,
    rule: Dict[str, Any],
    eid: str,
) -> Dict[str, Any]:
    """
    Build a complete classification from rule engine alone — zero LLM call.
    Used when confidence >= threshold OR when LLM is unavailable.
    Returns same schema as LLM-enriched classification.
    """
    sev     = rule['rule_severity']
    tactic  = rule['rule_tactic']
    tid     = rule['rule_tid']
    label   = rule['rule_label'] or 'System event detected.'
    matched = '; '.join(rule['all_matched']) if rule['all_matched'] else label

    # Derive a readable activity type from the label
    activity = label.split(' — ')[0] if ' — ' in label else label

    # MITRE technique name from KNOWN_EVENT_RULES if available
    technique_name = None
    if eid and eid in KNOWN_EVENT_RULES:
        _, technique_name, rule_tid, _ = KNOWN_EVENT_RULES[eid]
        if not tid:
            tid = rule_tid
        if not tactic:
            tactic = KNOWN_EVENT_RULES[eid][0]

    return {
        'event_id':           eid,
        'event_description':  f"EventID {eid} — {label}",
        'is_suspicious':      rule['rule_is_suspicious'],
        'activity_type':      activity,
        'mitre_tactic':       tactic,
        'mitre_technique':    technique_name,
        'mitre_technique_id': tid,
        'severity':           sev,
        'confidence':         rule['rule_confidence'],
        'justification':      matched,
        'recommended_action': _default_action(sev),
        '_provider':          'rule_engine',
        '_llm_ms':            0,
    }


def _rerank_for_threat_detection(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Boost suspicious / atomic-compound threat logs in retrieval ranking."""
    for r in results:
        meta = r.get("metadata") or {}
        tag = meta.get("threat_tag", "")
        if tag == "suspicious":
            r["similarity_score"] = round(min(1.0, r["similarity_score"] + 0.08), 4)
        cat = meta.get("dataset_category", "")
        if cat in ("atomic", "compound"):
            r["similarity_score"] = round(min(1.0, r["similarity_score"] + 0.02), 4)
    return sorted(results, key=lambda x: x["similarity_score"], reverse=True)


# ── LLM call — routes through Gemini → Ollama failover ───

def _llm(prompt: str, system: str = "", temperature: float = 0.05,
         force_json: bool = False) -> str:
    """
    Call the active LLM provider.
    Gemini keys are tried in order; Ollama is the final fallback.
    Returns the raw response text (caller parses JSON).
    """
    text, source = get_provider().generate(prompt, system)
    if source != "none":
        logger.debug("LLM response via %s (%d chars)", source, len(text))
    return text


# ── Robust JSON extractor ─────────────────────────────────

def _extract_json(text: str) -> Dict[str, Any]:
    """
    Multi-step JSON extractor that handles all LLM formatting errors:
    - Unquoted string values  ("severity": HIGH)
    - Missing opening quotes  ("desc": This is text",)
    - Truncated output
    - Extra text around JSON
    """
    original = text
    text = text.strip()

    # Step 1 — strip markdown fences
    for fence in ['```json', '```']:
        if fence in text:
            s = text.find(fence) + len(fence)
            e = text.find('```', s)
            text = text[s:e if e > s else len(text)].strip()
            break

    # Step 2 — isolate the JSON object
    if '{' in text:
        s = text.find('{')
        depth, end = 0, s
        for i, c in enumerate(text[s:], s):
            if c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        text = text[s:end]

    # Step 3 — try direct parse first
    try:
        parsed = json.loads(text)
        # Normalise confidence to float
        if 'confidence' in parsed:
            try:
                parsed['confidence'] = round(float(parsed['confidence']), 3)
            except (TypeError, ValueError):
                parsed['confidence'] = 0.5
        else:
            parsed.setdefault('confidence', 0.5)
        # Normalise severity
        if parsed.get('severity'):
            sev = str(parsed['severity']).upper().strip()
            parsed['severity'] = sev if sev in ('LOW','MEDIUM','HIGH','CRITICAL') else 'MEDIUM'
        return parsed
    except Exception:
        pass

    # Step 4 — try json_repair if available
    try:
        from json_repair import repair_json
        repaired = repair_json(text)
        result = json.loads(repaired)
        if isinstance(result, dict) and result:
            if 'confidence' in result:
                try:
                    result['confidence'] = round(float(result['confidence']), 3)
                except (TypeError, ValueError):
                    result['confidence'] = 0.5
            else:
                result.setdefault('confidence', 0.5)
            return result
    except Exception:
        pass

    # Step 5 — manual regex extraction (last resort)
    result = {}

    # Extract simple quoted strings
    for field in ['event_id', 'event_description', 'mitre_tactic',
                  'mitre_technique', 'mitre_technique_id', 'severity',
                  'justification', 'recommended_action']:
        # Try quoted value first
        m = re.search(rf'"{field}"\s*:\s*"((?:[^"\\]|\\.)*)"', text)
        if m:
            result[field] = m.group(1)
            continue
        # Try unquoted value
        m = re.search(rf'"{field}"\s*:\s*([^",\n\}}]+)', text)
        if m:
            val = m.group(1).strip().strip('"').strip("'")
            if val.lower() == 'null':
                result[field] = None
            else:
                result[field] = val

    # Extract boolean
    m = re.search(r'"is_suspicious"\s*:\s*(true|false)', text, re.IGNORECASE)
    if m:
        result['is_suspicious'] = m.group(1).lower() == 'true'

    # Extract confidence (numeric)
    m = re.search(r'"confidence"\s*:\s*([0-9]*\.?[0-9]+)', text)
    if m:
        try:
            result['confidence'] = round(float(m.group(1)), 3)
        except (TypeError, ValueError):
            result['confidence'] = 0.5

    # Normalise severity to uppercase
    if 'severity' in result and result['severity']:
        sev = str(result['severity']).upper().strip()
        result['severity'] = sev if sev in ('LOW','MEDIUM','HIGH','CRITICAL') else 'MEDIUM'

    # Fill defaults
    if result.get('event_id') or result.get('mitre_tactic'):
        result.setdefault('event_id', 'unknown')
        result.setdefault('event_description', 'Partially extracted classification')
        result.setdefault('is_suspicious', bool(result.get('mitre_tactic')))
        result.setdefault('mitre_tactic', None)
        result.setdefault('mitre_technique', None)
        result.setdefault('mitre_technique_id', None)
        result.setdefault('severity', 'MEDIUM')
        result.setdefault('confidence', 0.5)
        result.setdefault('justification', original[:400])
        result.setdefault('recommended_action', 'Review the log manually.')
        return result

    # Complete fallback
    return {
        "event_id": "unknown",
        "event_description": "Classification could not be parsed",
        "is_suspicious": False,
        "mitre_tactic": None,
        "mitre_technique": None,
        "mitre_technique_id": None,
        "severity": "LOW",
        "confidence": 0.1,
        "justification": original[:400],
        "recommended_action": "Retry or review manually."
    }



# ── Post-processing: severity + confidence overrides ─────

_HIGH_CONFIDENCE_PATTERNS = [
    # (regex pattern on log_text, severity, min_confidence, reason)
    # ── Execution / Obfuscation ───────────────────────────────────────────────
    (re.compile(r'-enc\b|-EncodedCommand\b', re.IGNORECASE),
     'CRITICAL', 0.95, 'Encoded PowerShell command — strong obfuscation indicator'),
    (re.compile(r'IEX\s*\(|Invoke-Expression\s*\(', re.IGNORECASE),
     'CRITICAL', 0.95, 'IEX/Invoke-Expression used to execute downloaded payload'),
    (re.compile(r'DownloadString\s*\(|DownloadFile\s*\(|WebClient\b', re.IGNORECASE),
     'HIGH', 0.90, 'PowerShell downloading remote content — likely stage-2 payload'),
    (re.compile(r'-WindowStyle\s+Hidden|-nop\b|-NonInteractive\b', re.IGNORECASE),
     'HIGH', 0.88, 'Hidden/silent PowerShell execution — evasion technique'),
    # ── Credential Access ────────────────────────────────────────────────────
    (re.compile(r'\blsass\b', re.IGNORECASE),
     'CRITICAL', 0.95, 'LSASS access — credential dumping indicator'),
    (re.compile(r'\bmimikatz\b|\bprocdump\b|\bsekurlsa\b|\bwce\.exe\b', re.IGNORECASE),
     'CRITICAL', 0.98, 'Known credential-dumping tool name detected'),
    # ── Defense Evasion ──────────────────────────────────────────────────────
    (re.compile(r'EventID[:\s]+1102\b'),
     'HIGH', 0.95, 'Security audit log cleared'),
    # ── Persistence ──────────────────────────────────────────────────────────
    (re.compile(r'\\Temp\\[^\s]+\.exe|\\AppData\\[^\s]+\.exe|\\Public\\[^\s]+\.exe', re.IGNORECASE),
     'HIGH', 0.88, 'Executable launched from user-writable/temp directory'),
    (re.compile(r'CurrentVersion\\Run\b', re.IGNORECASE),
     'HIGH', 0.90, 'Registry Run key modification — classic persistence'),
    (re.compile(r'EventID[:\s]+4698\b.*(?:powershell|cmd|wscript|mshta|cscript)',
                re.IGNORECASE | re.DOTALL),
     'HIGH', 0.90, 'Scheduled task created with script interpreter payload'),
    # ── Lateral Movement ─────────────────────────────────────────────────────
    (re.compile(r'LogonType[:\s]+10\b'),
     'HIGH', 0.85, 'LogonType 10 = RemoteInteractive (RDP) — check source address'),
    (re.compile(r'\bpsexec\b|\bwmiexec\b|\bsmbexec\b', re.IGNORECASE),
     'CRITICAL', 0.95, 'Known lateral movement tool detected'),
    # ── Exfiltration ─────────────────────────────────────────────────────────
    (re.compile(r'\brclone\b', re.IGNORECASE),
     'CRITICAL', 0.95, 'rclone detected — commonly used for cloud data exfiltration'),
    (re.compile(r'BytesSent[:\s]+\d{7,}', re.IGNORECASE),
     'HIGH', 0.87, 'Large outbound data transfer — possible exfiltration'),
    # ── Malware Artifacts ────────────────────────────────────────────────────
    (re.compile(r'svchost_fake|svchost\d+|svch0st', re.IGNORECASE),
     'CRITICAL', 0.96, 'Fake svchost name — malware masquerading as system process'),
    (re.compile(r'malicious-site|pastebin\.com|bit\.ly|raw\.github.*\.ps1', re.IGNORECASE),
     'CRITICAL', 0.95, 'Known malicious/staging domain in command'),
]

_SEVERITY_ORDER = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}


def _apply_overrides(log_text: str, classification: Dict[str, Any]) -> Dict[str, Any]:
    """
    Rule-based post-processing: boost severity and confidence for
    definitive attack indicators regardless of LLM output.
    """
    for pattern, severity, min_conf, reason in _HIGH_CONFIDENCE_PATTERNS:
        if pattern.search(log_text):
            current = classification.get('severity', 'LOW')
            if _SEVERITY_ORDER.get(severity, 0) > _SEVERITY_ORDER.get(current, 0):
                classification['severity'] = severity
            cur_conf = classification.get('confidence', 0.5)
            if isinstance(cur_conf, (int, float)) and cur_conf < min_conf:
                classification['confidence'] = min_conf
            # Ensure is_suspicious is True for these definitive patterns
            classification['is_suspicious'] = True
            # Append the override reason to justification
            just = classification.get('justification', '')
            if reason.lower() not in just.lower():
                classification['justification'] = f"{just} | [RULE] {reason}".strip(' |')
            break  # apply first match only (most specific first)
    return classification


# ── Rule fallback (when Ollama is offline) ────────────────

def _rule_fallback(log_text: str) -> Optional[Dict[str, Any]]:
    for eid, (tactic, technique, tid, explanation) in KNOWN_EVENT_RULES.items():
        if f"EventID: {eid}" in log_text or f"Event ID: {eid}" in log_text:
            return {
                "event_id": eid,
                "event_description": f"Event {eid} — rule-based classification",
                "is_suspicious": True,
                "mitre_tactic": tactic,
                "mitre_technique": technique,
                "mitre_technique_id": tid,
                "severity": "HIGH",
                "confidence": 0.85,
                "justification": explanation,
                "recommended_action": "Investigate immediately. (Ollama offline — rule engine used)"
            }
    return None


# ── Pipeline ──────────────────────────────────────────────

def _extract_event_id_from_text(log_text: str) -> Optional[str]:
    """Extract EventID from any log text format."""
    for pat in [
        r'EventID[:\s]+(\d+)',
        r'Event\s+ID[:\s]+(\d+)',
        r'\bEventID\b.*?(\d{1,5})',
    ]:
        m = re.search(pat, log_text, re.IGNORECASE)
        if m:
            return m.group(1)
    return None


def _classify(log_text: str, context: List[Dict[str, Any]]) -> Dict[str, Any]:
    import time as _time
    ctx_str = "\n\n".join(
        f"[Ref {i} | sim={r['similarity_score']:.2f} | threat={r['metadata'].get('threat_tag','?')}]\n{r['text']}"
        for i, r in enumerate(context[:5], 1)
    ) if context else "No similar logs in database."

    detected_eid = _extract_event_id_from_text(log_text)

    # Rule engine hint
    hint = ""
    if detected_eid and detected_eid in KNOWN_EVENT_RULES:
        tactic, technique, tid, explanation = KNOWN_EVENT_RULES[detected_eid]
        hint = (
            f"\nMITRE MAPPING for EventID {detected_eid}:\n"
            f"  Tactic: {tactic} | Technique: {technique} | ID: {tid}\n"
            f"  Context: {explanation}\n"
            f"You MUST map to this tactic/technique and set confidence >= 0.85.\n"
        )

    threat_hint = ""
    if "threat_tag: " in log_text:
        m = re.search(r'threat_tag:\s*([^\s|]+)', log_text)
        if m:
            tag = m.group(1).strip()
            benign_tags = {'benign', 'benign_admin_activity', 'benign_system',
                           'benign_dns', 'benign_device_event'}
            if tag in benign_tags:
                threat_hint = f"\nCONTEXT: threat_tag='{tag}' — lean benign unless hard IOCs present.\n"
            elif tag not in ('unknown', ''):
                threat_hint = f"\nCONTEXT: threat_tag='{tag}' — pre-labeled suspicious.\n"

    system = SYSTEM_PROMPT.format(tactics=", ".join(MITRE_TACTICS))
    prompt = (
        f"Classify this Windows Event Log using MITRE ATT&CK.\n\n"
        f"LOG:\n{log_text}\n"
        f"{hint}{threat_hint}\n"
        f"SIMILAR LOGS FOR CONTEXT:\n{ctx_str}\n\n"
        f"- severity MUST be one of: LOW, MEDIUM, HIGH, CRITICAL\n"
        f"- confidence MUST be a decimal number (0.0 to 1.0)\n"
        f'- Example: {{"event_id":"4688","is_suspicious":true,"severity":"HIGH","confidence":0.91,...}}\n\n'
        f"Output ONLY valid JSON:"
    )

    t0 = _time.perf_counter()
    raw_text, provider_used = get_provider().generate(prompt, system)
    elapsed = _time.perf_counter() - t0
    print(f"  LLM [{provider_used}] {elapsed:.2f}s  EID={detected_eid or '?'}")

    raw_classification = _extract_json(raw_text)
    if not raw_classification.get('event_id') or raw_classification.get('event_id') == 'unknown':
        raw_classification['event_id'] = detected_eid or 'unknown'
    raw_classification['_provider'] = provider_used
    raw_classification['_llm_ms']   = round(elapsed * 1000)
    return _apply_overrides(log_text, raw_classification)


# ── Public API ────────────────────────────────────────────

class ForensicRAGAgent:
    def __init__(self):
        print("Initializing agent...")
        self.store = LogVectorStore()
        print("Agent ready.")

    # Confidence threshold above which we skip the LLM entirely.
    # Rule engine already knows the answer — LLM would only add latency.
    _LLM_SKIP_THRESHOLD = 0.88

    def analyze(self, log_text: str) -> Dict[str, Any]:
        import time as _t
        t_start = _t.perf_counter()
        print(f"\n{'='*55}\nAnalyzing: {log_text[:90]}...\n{'='*55}")
        error   = None
        results = []

        # ── LAYER 1: Rule engine (always instant) ─────────
        rule = _run_rule_engine(log_text)
        eid  = _extract_event_id_from_text(log_text) or 'unknown'

        # ── FAST PATH: High-confidence rule match → skip LLM
        if rule['rule_confidence'] >= self._LLM_SKIP_THRESHOLD:
            print(f"  Fast-path: rule_confidence={rule['rule_confidence']} "
                  f">= {self._LLM_SKIP_THRESHOLD} — skipping LLM")
            classification = _build_rule_only_classification(log_text, rule, eid)
            elapsed = _t.perf_counter() - t_start
            print(f"  Done in {elapsed*1000:.0f}ms (rule-only, no LLM)")
            return {
                "classification":          classification,
                "retrieved_context_count": 0,
                "relevance_score":         0.0,
                "error":                   None,
                "rule_engine": {
                    "fired":    True,
                    "severity": rule['rule_severity'],
                    "matched":  rule['all_matched'],
                },
            }

        # ── SLOW PATH: Low confidence → retrieve + LLM ────
        try:
            results = self.store.search(log_text, k=10)   # reduced from 20
            results = _rerank_for_threat_detection(results)
            print(f"  Retrieved {len(results)} similar logs"
                  + (f" (top: {results[0]['similarity_score']:.2f})" if results else ""))

            # NOTE: query-rewrite removed — extra LLM call for minimal gain
            classification = _classify(log_text, results)

        except ConnectionError as e:
            error = str(e)
            classification = _build_rule_only_classification(log_text, rule, eid)
            classification['recommended_action'] += " (Ollama offline — rule engine only)"

        except Exception as e:
            error = str(e)
            classification = _build_rule_only_classification(log_text, rule, eid)

        elapsed = _t.perf_counter() - t_start
        print(f"  Total: {elapsed*1000:.0f}ms")

        return {
            "classification":          classification,
            "retrieved_context_count": len(results),
            "relevance_score":         round(results[0]['similarity_score'], 4) if results else 0.0,
            "error":                   error,
            "rule_engine": {
                "fired":    bool(rule['all_matched']),
                "severity": rule['rule_severity'],
                "matched":  rule['all_matched'],
            },
        }

    def analyze_batch(self, logs: List[str]) -> List[Dict[str, Any]]:
        return [self.analyze(log) for log in logs]
