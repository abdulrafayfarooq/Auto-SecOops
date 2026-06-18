"""
reindex.py — Re-index corpus into a fresh ChromaDB.
Indexes top N records per file (fast mode) or all records (full mode).

Usage:
  python reindex.py          # fast: 5000 per file
  python reindex.py --full   # full: all records (slow)
"""
import sys, os
os.environ["TEMP"] = "D:\\temp"
os.environ["TMP"]  = "D:\\temp"
os.makedirs("D:\\temp", exist_ok=True)
sys.path.insert(0, ".")

from pathlib import Path
from itertools import islice
from config import PROCESSED_DIR
from src.vectorstore import LogVectorStore
from src.corpus import iter_corpus_records

FULL_MODE   = "--full" in sys.argv
MAX_PER_FILE = None if FULL_MODE else 5000

TARGET_FILES = [
    PROCESSED_DIR / "dataset_atomic.jsonl",
    PROCESSED_DIR / "dataset_compound.jsonl",
]
existing = [f for f in TARGET_FILES if f.exists()]
if not existing:
    print("ERROR: No corpus JSONL files found.")
    print("Run first: python index.py --ingest")
    sys.exit(1)

print("=" * 55)
print(f"  Indexing mode: {'FULL' if FULL_MODE else f'FAST (top {MAX_PER_FILE} per file)'}")
print("=" * 55)
for f in existing:
    total = sum(1 for l in open(f, encoding="utf-8") if l.strip())
    cap   = total if FULL_MODE else min(MAX_PER_FILE, total)
    print(f"  {f.name}: {total:,} records → indexing {cap:,}")

store = LogVectorStore()
print(f"\nStarting count: {store.collection.count()}")

total_added = 0
for fpath in existing:
    print(f"\n--- {fpath.name} ---")
    records = iter_corpus_records(jsonl_files=[fpath])
    if MAX_PER_FILE:
        records = islice(records, MAX_PER_FILE)
    added = store.add_logs(records)
    total_added += added
    print(f"Added {added} | Running total: {store.collection.count()}")

print("\n" + "=" * 55)
print(f"  DONE. Total indexed: {store.collection.count():,}")
print(f"  Now run: python app/api.py")
print("=" * 55)
