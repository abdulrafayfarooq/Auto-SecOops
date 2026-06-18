"""
src/dataset_loader.py
Discover and stream logs from data/atomic and data/compound (and extensible folders).
"""

import csv
import gzip
import io
import json
import zipfile
from pathlib import Path
from typing import Any, Dict, Generator, Iterable, List, Optional, Set, Tuple

from config import (
    ARCHIVE_EXTENSIONS,
    DATA_DIR,
    DATASET_FOLDERS,
    DATASET_SKIP_DIR_NAMES,
    DATASET_SKIP_NAME_PATTERNS,
    LOG_FILE_EXTENSIONS,
    PROCESSED_DIR,
)
from src.corpus import record_fingerprint
from src.log_normalizer import is_relevant_normalized, normalize_record


class IngestStats:
    def __init__(self, category: str):
        self.category = category
        self.files_seen = 0
        self.files_loaded = 0
        self.records_read = 0
        self.records_kept = 0
        self.skipped: Dict[str, int] = {}
        self.deduped = 0

    def skip(self, reason: str, n: int = 1):
        self.skipped[reason] = self.skipped.get(reason, 0) + n

    def summary(self) -> Dict[str, Any]:
        return {
            "category": self.category,
            "files_seen": self.files_seen,
            "files_loaded": self.files_loaded,
            "records_read": self.records_read,
            "records_kept": self.records_kept,
            "deduped": self.deduped,
            "skipped": dict(self.skipped),
        }


def discover_dataset_roots(data_dir: Optional[Path] = None) -> List[Tuple[str, Path]]:
    """Return (category_name, path) for each configured dataset folder."""
    root = Path(data_dir or DATA_DIR)
    found = []
    for name in DATASET_FOLDERS:
        path = root / name
        if path.is_dir():
            found.append((name, path))
    return found


def _should_skip_path(path: Path) -> bool:
    if any(part in DATASET_SKIP_DIR_NAMES for part in path.parts):
        return True
    name_lower = path.as_posix().lower()
    return any(pat in name_lower for pat in DATASET_SKIP_NAME_PATTERNS)


def discover_log_files(category: str, root: Path) -> List[Path]:
    """Find loadable log and archive files under a dataset category folder."""
    files: List[Path] = []
    for path in root.rglob("*"):
        if not path.is_file() or _should_skip_path(path.relative_to(root)):
            continue
        ext = path.suffix.lower()
        if ext in LOG_FILE_EXTENSIONS or ext in ARCHIVE_EXTENSIONS:
            files.append(path)
    return sorted(files)


def _iter_ndjson_lines(text_stream: io.TextIOBase) -> Generator[Dict[str, Any], None, None]:
    first_chunk = text_stream.read(4096)
    text_stream.seek(0)
    stripped = first_chunk.lstrip()
    if stripped.startswith("["):
        try:
            data = json.load(text_stream)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        yield item
                return
        except json.JSONDecodeError:
            text_stream.seek(0)

    for line in text_stream:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                yield obj
        except json.JSONDecodeError:
            continue


def _iter_csv_rows(text_stream: io.TextIOBase) -> Generator[Dict[str, Any], None, None]:
    reader = csv.DictReader(text_stream)
    for row in reader:
        if row:
            yield dict(row)


def _iter_plain_lines(text_stream: io.TextIOBase) -> Generator[Dict[str, Any], None, None]:
    for i, line in enumerate(text_stream, 1):
        line = line.strip()
        if len(line) < 20:
            continue
        yield {"message": line, "line_number": i}


def iter_raw_records_from_text(
    text_stream: io.TextIOBase,
    suffix: str,
) -> Generator[Dict[str, Any], None, None]:
    ext = suffix.lower()
    if ext in (".json", ".jsonl", ".log"):
        yield from _iter_ndjson_lines(text_stream)
    elif ext == ".csv":
        yield from _iter_csv_rows(text_stream)
    elif ext == ".txt":
        yield from _iter_plain_lines(text_stream)
    else:
        yield from _iter_ndjson_lines(text_stream)


def iter_raw_records_from_path(path: Path) -> Generator[Dict[str, Any], None, None]:
    ext = path.suffix.lower()
    if ext == ".gz" and path.name.endswith(".tar.gz"):
        return
    if ext == ".gz":
        inner_ext = path.stem[path.stem.rfind("."):] if "." in path.stem else ".json"
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
            yield from iter_raw_records_from_text(f, inner_ext)
        return

    if ext == ".zip":
        with zipfile.ZipFile(path) as zf:
            for name in zf.namelist():
                if name.endswith("/"):
                    continue
                inner_ext = Path(name).suffix.lower()
                if inner_ext not in LOG_FILE_EXTENSIONS:
                    continue
                with zf.open(name) as bf:
                    text = io.TextIOWrapper(bf, encoding="utf-8", errors="replace")
                    yield from iter_raw_records_from_text(text, inner_ext)
        return

    if ext == ".evtx":
        from src.parser import parse_evtx_file
        for rec in parse_evtx_file(str(path)):
            yield rec
        return

    with path.open("r", encoding="utf-8", errors="replace") as f:
        yield from iter_raw_records_from_text(f, ext)


def iter_dataset_records(
    category: str,
    root: Path,
    seen: Optional[Set[str]] = None,
    dedup: bool = True,
) -> Generator[Dict[str, Any], None, None]:
    """
    Stream normalized, validated records from one dataset category (atomic/compound).
    """
    stats = IngestStats(category)
    dedup_seen = seen if seen is not None else set()
    log_files = discover_log_files(category, root)

    print(f"\n[{category}] Scanning {root} — {len(log_files)} log/archive file(s)")
    stats.files_seen = len(log_files)

    for path in log_files:
        rel = path.relative_to(root).as_posix()
        outer = f"{category}/{rel}"
        file_kept = 0
        try:
            for raw in iter_raw_records_from_path(path):
                stats.records_read += 1
                if stats.records_read % 10000 == 0:
                    print(f"    ... {stats.records_read} parsed from {rel}", flush=True)
                record, skip = normalize_record(raw, outer, category)
                if skip:
                    stats.skip(skip)
                    continue
                ok, filter_reason = is_relevant_normalized(record)
                if not ok:
                    stats.skip(filter_reason or "filtered")
                    continue
                if dedup:
                    fp = record_fingerprint(record)
                    if fp in dedup_seen:
                        stats.deduped += 1
                        continue
                    dedup_seen.add(fp)
                    record["_fingerprint"] = fp
                file_kept += 1
                stats.records_kept += 1
                yield record
        except Exception as exc:
            stats.skip("file_error")
            print(f"  [WARN] {outer}: {exc}")
            continue

        if file_kept:
            stats.files_loaded += 1
            print(f"  [OK] {rel} -> {file_kept} records")

    s = stats.summary()
    print(
        f"[{category}] Summary: {s['files_loaded']}/{s['files_seen']} files, "
        f"{s['records_kept']} kept, {s['records_read']} read, {s['deduped']} deduped"
    )
    if s["skipped"]:
        print(f"[{category}] Skipped breakdown: {s['skipped']}")


def iter_all_dataset_records(
    data_dir: Optional[Path] = None,
    categories: Optional[Iterable[str]] = None,
    dedup: bool = True,
) -> Generator[Dict[str, Any], None, None]:
    """Unified stream from all configured dataset folders."""
    roots = discover_dataset_roots(data_dir)
    if categories:
        allowed = set(categories)
        roots = [(c, p) for c, p in roots if c in allowed]

    if not roots:
        print("No dataset folders found. Expected under DATA_DIR:", list(DATASET_FOLDERS))
        return

    seen: Set[str] = set()
    for category, path in roots:
        yield from iter_dataset_records(category, path, seen=seen, dedup=dedup)


def ingest_datasets_to_jsonl(
    output_dir: Optional[Path] = None,
    per_category: bool = True,
) -> Dict[str, Any]:
    """
    Write normalized corpus JSONL files to PROCESSED_DIR.
    Returns ingest statistics per category.
    """
    out_dir = Path(output_dir or PROCESSED_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    results: Dict[str, Any] = {"categories": {}, "total_written": 0}
    seen: Set[str] = set()

    for category, root in discover_dataset_roots():
        out_path = out_dir / f"dataset_{category}.jsonl"
        count = 0
        print(f"\nWriting {out_path.name}...")
        with out_path.open("w", encoding="utf-8") as out:
            for rec in iter_dataset_records(category, root, seen=seen, dedup=True):
                out.write(json.dumps(rec, ensure_ascii=False) + "\n")
                count += 1
                if count % 5000 == 0:
                    print(f"  {count} records written to {out_path.name}...")
        results["categories"][category] = {"file": out_path.name, "records": count}
        results["total_written"] += count
        print(f"  -> {count} records in {out_path.name}")

    return results


def dataset_status(data_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Summarize discoverable files per dataset category."""
    info: Dict[str, Any] = {"dataset_folders": {}, "data_dir": str(data_dir or DATA_DIR)}
    for category, root in discover_dataset_roots(data_dir):
        files = discover_log_files(category, root)
        info["dataset_folders"][category] = {
            "path": str(root),
            "log_files": len(files),
            "sample_files": [f.relative_to(root).as_posix() for f in files[:5]],
        }
    return info
