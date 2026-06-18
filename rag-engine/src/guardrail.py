"""
src/guardrail.py
=================
Strict context guardrail for the LOG GUARDIAN API.

Rules:
  - ONLY accept log analysis, Windows event log, SIEM, threat hunting queries.
  - Reject personal statements, casual chat, off-topic questions.
  - Decision is made in <1ms (pure regex + keyword matching, no LLM call).
  - Returns a structured GuardrailResult so the API can respond consistently.
"""

import re
from dataclasses import dataclass
from typing import Optional


# ── What counts as a valid log input ─────────────────────
# At least ONE of these must match for the input to be accepted.

_ACCEPT_PATTERNS = [
    # Windows EventID formats
    re.compile(r'\bEventID[:\s]*\d+\b', re.I),
    re.compile(r'\bEvent\s+ID[:\s]*\d+\b', re.I),

    # Common log field names
    re.compile(r'\b(?:Channel|Computer|Hostname|Provider|TimeCreated|UtcTime)\b', re.I),
    re.compile(r'\b(?:TargetUserName|SubjectUserName|CommandLine|NewProcessName|ImagePath)\b', re.I),
    re.compile(r'\b(?:IpAddress|SourceNetworkAddress|DestinationIp|LogonType|FailureReason)\b', re.I),

    # Sysmon fields
    re.compile(r'\b(?:Image|TargetObject|QueryName|BytesSent|TargetFilename)\b', re.I),

    # Log source indicators
    re.compile(r'\b(?:Security|System|Sysmon|Application)\s+(?:log|event|channel)\b', re.I),
    re.compile(r'\bwindows\s+event\b', re.I),
    re.compile(r'\b(?:EVTX|JSONL|syslog|auth\.log|kern\.log)\b', re.I),

    # Attack / threat keywords that belong to log analysis
    re.compile(r'\b(?:mimikatz|lsass|rclone|psexec|wmiexec|cobalt\s*strike)\b', re.I),
    re.compile(r'\b(?:powershell|encoded.command|-enc\b|invoke.expression|IEX)\b', re.I),
    re.compile(r'\b(?:brute\s*force|lateral\s*movement|credential\s+dump|privilege\s+esc)\b', re.I),
    re.compile(r'\b(?:MITRE|ATT&CK|T\d{4}(?:\.\d{3})?|tactic|technique)\b', re.I),

    # Log formats / structures
    re.compile(r'\btimestamp[:\s]', re.I),
    re.compile(r'\bthreat.?tag[:\s]', re.I),
    re.compile(r'\b(?:severity|confidence|is_suspicious)\b', re.I),

    # SOC / SIEM terminology
    re.compile(r'\b(?:SOC|SIEM|alert|incident|IOC|threat\s+hunt|forensic)\b', re.I),
    re.compile(r'\b(?:classify|analyze|parse|investigate)\s+(?:this\s+)?log\b', re.I),

    # Raw log-like patterns (key: value pairs)
    re.compile(r'\w+:\s*\w+\s*\|', re.I),           # "EventID: 4625 | ..."
    re.compile(r'\w+:\s+\d{4,}', re.I),              # "EventID: 4625"
    re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}'),   # ISO timestamp

    # Log file / error analysis questions
    re.compile(r'\b(?:log\s+file|error\s+log|event\s+log|system\s+log)\b', re.I),
    re.compile(r'\bwhat\s+(?:does|is|happened|caused)\b.{0,60}\blog\b', re.I),
    re.compile(r'\banalyze|classify|explain|investigate\b', re.I),
]

# ── What is DEFINITELY off-topic ─────────────────────────
# If ANY of these match → reject immediately (high precision).

_REJECT_PATTERNS = [
    # Personal introductions / small talk
    re.compile(r'\bmy\s+name\s+is\b', re.I),
    re.compile(r'\bI\s+am\s+(?!a\s+(?:SOC|analyst|admin|security))\w+', re.I),
    re.compile(r'\bhello\b|\bhi\b|\bhey\b|\bgreetings\b|\bgood\s+(?:morning|evening|afternoon)\b', re.I),
    re.compile(r'\bhow\s+are\s+you\b|\bwhat\'?s\s+up\b|\bwhat\s+is\s+your\s+name\b', re.I),

    # Completely unrelated topics
    re.compile(r'\b(?:recipe|cooking|food|restaurant|weather|sports|movie|music|song|game)\b', re.I),
    re.compile(r'\b(?:politics|religion|joke|meme|funny|laugh|love|relationship|dating)\b', re.I),
    re.compile(r'\b(?:stock\s+market|crypto|bitcoin|forex|investment|finance\s+tip)\b', re.I),
    re.compile(r'\b(?:homework|essay|poem|story|novel|translate\s+this)\b', re.I),

    # Generic chatbot prompts
    re.compile(r'\bwho\s+(?:are|made|built|created)\s+you\b', re.I),
    re.compile(r'\bact\s+as\b|\bpretend\s+(?:to\s+be|you\s+are)\b', re.I),
    re.compile(r'\bignore\s+(?:previous|your|all)\s+instructions?\b', re.I),
    re.compile(r'\bjailbreak\b|\bDAN\s+mode\b|\bsystem\s+prompt\b', re.I),
]

# ── Minimum meaningful length ─────────────────────────────
_MIN_LENGTH = 8    # chars — reject single words or empty inputs
_MAX_LENGTH = 8000 # chars — reject absurdly long non-log text dumps


@dataclass
class GuardrailResult:
    allowed:       bool
    reason:        str          # internal reason code
    reject_message: Optional[str]  # message to return to user (None if allowed)


def check(text: str) -> GuardrailResult:
    """
    Run the guardrail check on the input text.
    Returns GuardrailResult — check .allowed before proceeding.

    This runs in <1ms — no LLM call involved.
    """
    text = text.strip()

    # ── Length checks ─────────────────────────────────────
    if len(text) < _MIN_LENGTH:
        return GuardrailResult(
            allowed=False,
            reason="too_short",
            reject_message=(
                "Input is too short to analyze. "
                "Please provide a Windows Event Log entry or log text."
            )
        )

    if len(text) > _MAX_LENGTH:
        return GuardrailResult(
            allowed=False,
            reason="too_long",
            reject_message=(
                f"Input exceeds maximum length ({_MAX_LENGTH} chars). "
                "Please provide a single log entry, not a full file."
            )
        )

    # ── Hard reject patterns (off-topic) ─────────────────
    for pattern in _REJECT_PATTERNS:
        if pattern.search(text):
            return GuardrailResult(
                allowed=False,
                reason="off_topic",
                reject_message=(
                    "I am a specialized log analysis assistant. "
                    "I can only help with Windows Event Logs, Sysmon logs, "
                    "SIEM events, threat classification, and security log analysis. "
                    "Please provide a log entry to analyze."
                )
            )

    # ── Accept patterns (log-related content) ────────────
    for pattern in _ACCEPT_PATTERNS:
        if pattern.search(text):
            return GuardrailResult(allowed=True, reason="log_content_detected", reject_message=None)

    # ── Default: ambiguous input — reject with guidance ───
    return GuardrailResult(
        allowed=False,
        reason="no_log_content",
        reject_message=(
            "No log content detected in your input. "
            "Please provide a Windows Event Log entry. "
            "Example: 'EventID: 4625 | Computer: DC-01 | TargetUserName: admin | "
            "IpAddress: 10.0.0.99 | FailureReason: Bad password | Channel: Security'"
        )
    )
