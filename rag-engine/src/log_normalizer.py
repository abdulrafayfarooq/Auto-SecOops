"""
src/log_normalizer.py
Validate, clean, normalize, and tag logs from heterogeneous sources.
"""

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from config import (
    CORPUS_MIN_TEXT_LEN,
    FILTER_IRRELEVANT_LOGS,
    KNOWN_EVENT_RULES,
    NOISE_EVENT_IDS,
    SECURITY_EVENT_IDS,
    SUSPICIOUS_ZEEK_STREAMS,
    ZEEK_LOW_VALUE_STREAMS,
)

_WS_RE = re.compile(r"\s+")
_NOISE_RE = re.compile(r"[^\w\s\.\-:@/\\|_,;=\[\](){}<>\"']+")


def clean_text(text: str) -> str:
    if not text:
        return ""
    text = text.replace("\r\n", " ").replace("\n", " ").replace("\t", " ")
    text = _NOISE_RE.sub(" ", text)
    return _WS_RE.sub(" ", text).strip()


def _parse_timestamp(raw: Any) -> Optional[str]:
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)):
        try:
            return datetime.fromtimestamp(float(raw), tz=timezone.utc).isoformat()
        except (OSError, OverflowError, ValueError):
            return None
    s = str(raw).strip()
    if not s:
        return None
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ):
        try:
            dt = datetime.strptime(s.replace("Z", ""), fmt.replace("Z", "").replace(".%f", ""))
            return dt.replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    return s


def _extract_event_id(raw: Dict[str, Any]) -> Optional[int]:
    for key in ("EventID", "event_id", "eventId", "EventId"):
        val = raw.get(key)
        if val is not None:
            try:
                return int(val)
            except (TypeError, ValueError):
                pass
    return None


def _build_message(raw: Dict[str, Any], log_type: str) -> str:
    if raw.get("Message"):
        return clean_text(str(raw["Message"]))
    if raw.get("message"):
        return clean_text(str(raw["message"]))

    if log_type == "zeek":
        stream = str(raw.get("@stream", "unknown"))
        parts = [f"Zeek {stream} log"]
        for key in (
            "id_orig_h", "id_orig_p", "id_resp_h", "id_resp_p", "proto", "service",
            "query", "qtype_name", "host", "uri", "method", "status_code", "name",
            "notice", "msg", "conn_state",
        ):
            if raw.get(key) not in (None, ""):
                parts.append(f"{key}: {raw[key]}")
        return clean_text(" | ".join(parts))

    parts = []
    for key in (
        "EventID", "Channel", "Hostname", "Computer", "SourceName", "Provider",
        "CommandLine", "NewProcessName", "TargetUserName", "IpAddress", "TaskName",
        "ServiceName", "ImagePath", "ObjectName",
    ):
        if raw.get(key) not in (None, ""):
            parts.append(f"{key}: {raw[key]}")
    return clean_text(" | ".join(parts))


def infer_log_type(raw: Dict[str, Any], source_path: str) -> str:
    if raw.get("@stream") or "zeek" in source_path.lower():
        return "zeek"
    if _extract_event_id(raw) is not None or raw.get("Channel"):
        return "windows_event"
    return "generic"


def tag_threat(raw: Dict[str, Any], log_type: str, message: str) -> str:
    event_id = _extract_event_id(raw)
    if event_id is not None:
        if str(event_id) in KNOWN_EVENT_RULES or event_id in SECURITY_EVENT_IDS:
            return "suspicious"
        if event_id in NOISE_EVENT_IDS:
            return "normal"

    if log_type == "zeek":
        stream = str(raw.get("@stream", ""))
        if stream in SUSPICIOUS_ZEEK_STREAMS:
            return "suspicious"
        service = str(raw.get("service", ""))
        if any(x in service for x in ("smb", "krb", "gssapi", "dce_rpc")):
            return "suspicious"
        if stream in ZEEK_LOW_VALUE_STREAMS:
            return "normal"

    msg_lower = message.lower()
    suspicious_markers = (
        "-enc", "encodedcommand", "mimikatz", "powershell -w hidden",
        "audit log was cleared", "brute force", "psexec", "cobalt",
    )
    if any(m in msg_lower for m in suspicious_markers):
        return "suspicious"

    if event_id == 4624:
        return "normal"
    return "unknown"


def validate_raw(raw: Dict[str, Any], message: str, timestamp: Optional[str]) -> Optional[str]:
    if not raw:
        return "empty_record"
    if not message or len(message) < CORPUS_MIN_TEXT_LEN:
        return "missing_message"
    if not timestamp:
        return "missing_timestamp"
    return None


def normalize_record(
    raw: Dict[str, Any],
    source_path: str,
    dataset_category: str,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Normalize a raw log dict into unified schema.
    Returns (record, skip_reason).
    """
    log_type = infer_log_type(raw, source_path)

    timestamp = _parse_timestamp(
        raw.get("@timestamp")
        or raw.get("TimeCreated")
        or raw.get("EventTime")
        or raw.get("EventReceivedTime")
        or raw.get("ts")
        or raw.get("timestamp")
    )
    message = _build_message(raw, log_type)
    skip = validate_raw(raw, message, timestamp)
    if skip:
        return None, skip

    event_id = _extract_event_id(raw)
    threat_tag = tag_threat(raw, log_type, message)

    metadata = dict(raw)
    metadata["log_type"] = log_type
    metadata["dataset_category"] = dataset_category

    record = {
        "timestamp": timestamp,
        "source": source_path.replace("\\", "/"),
        "message": message,
        "metadata": metadata,
        "threat_tag": threat_tag,
        # Backward-compatible fields for existing RAG components
        "EventID": event_id,
        "TimeCreated": timestamp,
        "Channel": raw.get("Channel") or raw.get("@stream") or "",
        "Computer": raw.get("Hostname") or raw.get("Computer") or raw.get("host") or "",
        "Level": raw.get("Level") or raw.get("Severity") or raw.get("EventType") or "",
        "Provider": raw.get("SourceName") or raw.get("Provider") or raw.get("@proc") or "",
        "_source_file": source_path.replace("\\", "/"),
        "_dataset_category": dataset_category,
        "_threat_tag": threat_tag,
        "_log_type": log_type,
    }
    record["_text"] = to_embedding_text(record)
    return record, None


def to_embedding_text(record: Dict[str, Any]) -> str:
    """Build a semantically rich string for vector embedding.

    Includes MITRE ATT&CK context for known event IDs so the embedding
    space captures threat semantics, not just raw log text.
    """
    parts = [
        f"timestamp: {record.get('timestamp', '')}",
        f"source: {record.get('source', '')}",
        f"threat_tag: {record.get('threat_tag', 'unknown')}",
        f"message: {record.get('message', '')}",
    ]
    meta = record.get("metadata") or {}
    for key in ("EventID", "Channel", "Hostname", "@stream", "service", "Category"):
        if meta.get(key) not in (None, ""):
            parts.append(f"{key}: {meta[key]}")

    # Inject MITRE ATT&CK context for known event IDs to improve embedding quality
    event_id = record.get("EventID")
    if event_id is not None:
        eid_str = str(event_id)
        if eid_str in KNOWN_EVENT_RULES:
            tactic, technique, tid, explanation = KNOWN_EVENT_RULES[eid_str]
            parts.append(f"mitre_tactic: {tactic}")
            parts.append(f"mitre_technique: {technique}")
            parts.append(f"mitre_technique_id: {tid}")
            parts.append(f"mitre_context: {explanation}")

    return clean_text(" | ".join(parts))


def is_relevant_normalized(record: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """Post-normalization relevance filter for threat detection."""
    if not FILTER_IRRELEVANT_LOGS:
        return True, None

    threat = record.get("threat_tag", "unknown")
    event_id = record.get("EventID")
    log_type = record.get("_log_type", "")

    if event_id in NOISE_EVENT_IDS and threat != "suspicious":
        return False, "noise_event_id"

    if log_type == "zeek":
        stream = str((record.get("metadata") or {}).get("@stream", ""))
        if stream in ZEEK_LOW_VALUE_STREAMS:
            return False, "low_value_zeek_stream"

    text = record.get("_text") or record.get("message") or ""
    if len(text.strip()) < CORPUS_MIN_TEXT_LEN:
        return False, "too_short"

    source = str(record.get("_source_file", ""))
    if "sample_data" in source or source.endswith("sample_logs.jsonl"):
        return False, "sample_artifact"

    return True, None
