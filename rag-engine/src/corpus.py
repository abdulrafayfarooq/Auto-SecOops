"""
src/corpus.py
Load, filter, and deduplicate real log records for the RAG corpus.
Supports EVTX-derived JSONL and atomic/compound dataset JSONL.
"""

import hashlib
import json
from pathlib import Path
from typing import Dict, Any, Generator, Iterable, List, Optional, Set

from config import (
    CORPUS_CHANNELS,
    CORPUS_EXCLUDED_EVENT_IDS,
    CORPUS_EXCLUDED_JSONL,
    CORPUS_MIN_TEXT_LEN,
    DEDUP_LOGS,
    FILTER_IRRELEVANT_LOGS,
    PROCESSED_DIR,
    RAW_EVTX_DIR,
)


def record_fingerprint(rec: Dict[str, Any]) -> str:
    """Stable hash for deduplication across files and re-index runs."""
    text = rec.get("_text") or rec.get("message") or ""
    if not text:
        from src.parser import _to_text
        text = _to_text(rec)
    payload = "|".join([
        str(rec.get("EventID", "")),
        str(rec.get("timestamp") or rec.get("TimeCreated", "")),
        str(rec.get("Computer", "")),
        text,
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def prepare_record(rec: Dict[str, Any], source_file: str = "") -> Dict[str, Any]:
    """Ensure each record has embedding text and source metadata."""
    out = dict(rec)
    if not out.get("_text"):
        if out.get("message"):
            from src.log_normalizer import to_embedding_text
            out["_text"] = to_embedding_text(out)
        else:
            from src.parser import _to_text
            out["_text"] = _to_text(out)
    if source_file and not out.get("_source_file"):
        out["_source_file"] = source_file
    return out


def is_relevant_log(rec: Dict[str, Any]) -> bool:
    """Return False for records that should not be embedded."""
    if rec.get("_dataset_category") or rec.get("metadata"):
        from src.log_normalizer import is_relevant_normalized
        ok, _ = is_relevant_normalized(rec)
        return ok

    if not FILTER_IRRELEVANT_LOGS:
        return True

    from src.parser import _to_text

    event_id = rec.get("EventID")
    if event_id is None:
        return False

    try:
        event_id = int(event_id)
    except (TypeError, ValueError):
        return False

    if CORPUS_EXCLUDED_EVENT_IDS and event_id in CORPUS_EXCLUDED_EVENT_IDS:
        return False

    channel = str(rec.get("Channel", "")).strip()
    if CORPUS_CHANNELS and channel and channel not in CORPUS_CHANNELS:
        return False

    text = rec.get("_text") or _to_text(rec)
    if len(text.strip()) < CORPUS_MIN_TEXT_LEN:
        return False

    source = str(rec.get("_source_file", ""))
    if source in ("sample_data", "sample_logs.jsonl"):
        return False

    return True


def discover_corpus_jsonl(processed_dir: Optional[Path] = None) -> List[Path]:
    """Find JSONL files that belong to the log corpus (exclude runtime artifacts)."""
    root = Path(processed_dir or PROCESSED_DIR)
    if not root.exists():
        return []

    files = sorted(
        p for p in root.glob("*.jsonl")
        if p.name not in CORPUS_EXCLUDED_JSONL
    )
    return files


def discover_evtx_files(raw_dir: Optional[Path] = None) -> List[Path]:
    """Find EVTX files under the configured raw dataset directory."""
    root = Path(raw_dir or RAW_EVTX_DIR)
    if not root.exists():
        return []
    return sorted(set(root.rglob("*.evtx")) | set(root.rglob("*.EVTX")))


def iter_corpus_records(
    jsonl_files: Optional[Iterable[Path]] = None,
    seen: Optional[Set[str]] = None,
) -> Generator[Dict[str, Any], None, None]:
    """
    Stream prepared, filtered, deduplicated records from corpus JSONL files.
    Yields records ready for embedding.
    """
    files = list(jsonl_files) if jsonl_files is not None else discover_corpus_jsonl()
    dedup_seen = seen if seen is not None else set()
    stats = {"loaded": 0, "filtered": 0, "deduped": 0}
    from src.parser import load_jsonl

    for path in files:
        print(f"  Loading corpus file: {path.name}")
        file_count = 0
        for rec in load_jsonl(str(path)):
            stats["loaded"] += 1
            file_count += 1
            rec = prepare_record(rec, source_file=rec.get("_source_file") or path.name)
            if not is_relevant_log(rec):
                stats["filtered"] += 1
                continue
            if DEDUP_LOGS:
                fp = record_fingerprint(rec)
                if fp in dedup_seen:
                    stats["deduped"] += 1
                    continue
                dedup_seen.add(fp)
                rec["_fingerprint"] = fp
            yield rec
        print(f"    {file_count} raw records read from {path.name}")

    print(
        f"  Corpus load summary: {stats['loaded']} read, "
        f"{stats['filtered']} filtered, {stats['deduped']} duplicates skipped"
    )


def load_corpus_records(jsonl_files: Optional[Iterable[Path]] = None) -> List[Dict[str, Any]]:
    """Materialize the full corpus (use iter_corpus_records for large datasets)."""
    return list(iter_corpus_records(jsonl_files=jsonl_files))


def corpus_status(processed_dir: Optional[Path] = None, raw_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Summarize available real dataset sources."""
    from src.dataset_loader import dataset_status

    processed = Path(processed_dir or PROCESSED_DIR)
    raw = Path(raw_dir or RAW_EVTX_DIR)
    jsonl_files = discover_corpus_jsonl(processed)
    evtx_files = discover_evtx_files(raw)

    jsonl_counts = {}
    category_counts = {"atomic": 0, "compound": 0, "other": 0}
    for f in jsonl_files:
        try:
            n = sum(1 for line in f.open(encoding="utf-8") if line.strip())
            jsonl_counts[f.name] = n
            if "atomic" in f.name:
                category_counts["atomic"] += n
            elif "compound" in f.name:
                category_counts["compound"] += n
            else:
                category_counts["other"] += n
        except OSError:
            jsonl_counts[f.name] = 0

    return {
        "raw_evtx_dir": str(raw),
        "processed_dir": str(processed),
        "evtx_files": [p.name for p in evtx_files],
        "evtx_count": len(evtx_files),
        "corpus_jsonl_files": [p.name for p in jsonl_files],
        "corpus_jsonl_counts": jsonl_counts,
        "records_by_category": category_counts,
        "datasets": dataset_status(),
    }
