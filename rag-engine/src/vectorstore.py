"""
src/vectorstore.py
ChromaDB vector store with Ollama embeddings.
Uses direct embedding passing — works with ALL chromadb versions.
No EmbeddingFunction class inheritance required.
"""

import hashlib
import json
import time
from typing import List, Dict, Any, Optional, Iterable

import chromadb
import requests

from config import (
    CHROMA_COLLECTION, CHROMA_PATH,
    OLLAMA_BASE_URL, OLLAMA_EMBED_MODEL,
    RETRIEVAL_K, INDEX_BATCH_SIZE, INDEX_PROGRESS_EVERY,
)


# ── Ollama Embedder ───────────────────────────────────────

class OllamaEmbedder:
    """
    Generates embeddings via Ollama's local API.
    No API key. No internet. Fully offline.
    """

    def __init__(self):
        self.model = OLLAMA_EMBED_MODEL
        self.url   = f"{OLLAMA_BASE_URL}/api/embeddings"
        self._verify()

    def _verify(self):
        try:
            resp = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=5)
            models = [m['name'] for m in resp.json().get('models', [])]
            if not any(self.model in m for m in models):
                print(f"WARNING: '{self.model}' not found in Ollama.")
                print(f"         Run: ollama pull {self.model}")
        except requests.ConnectionError:
            raise ConnectionError(
                "Ollama is not running! Start it with: ollama serve"
            )

    def embed(self, text: str) -> List[float]:
        """Get embedding vector for a single text."""
        resp = requests.post(
            self.url,
            json={"model": self.model, "prompt": str(text)},
            timeout=60
        )
        resp.raise_for_status()
        return resp.json()['embedding']

    def embed_batch(self, texts: List[str]) -> List[List[float]]:
        """Get embeddings for multiple texts."""
        results = []
        for i, text in enumerate(texts):
            results.append(self.embed(text))
            if (i + 1) % 20 == 0:
                print(f"  Embedded {i+1}/{len(texts)}...")
            time.sleep(0.02)
        return results


# ── Vector Store ──────────────────────────────────────────

class LogVectorStore:
    """
    Persistent vector store for Windows Event Logs.
    Uses ChromaDB for storage and Ollama for embeddings.
    Compatible with chromadb 0.5.x and 1.x.
    """

    def __init__(self):
        self.embedder = OllamaEmbedder()

        # Create ChromaDB client — works with both old and new API
        try:
            # chromadb 1.x
            self.client = chromadb.PersistentClient(path=CHROMA_PATH)
        except TypeError:
            # chromadb 0.x fallback
            from chromadb.config import Settings
            self.client = chromadb.Client(Settings(
                chroma_db_impl="duckdb+parquet",
                persist_directory=CHROMA_PATH,
                anonymized_telemetry=False
            ))

        # Get or create collection — NO embedding_function param
        # We pass embeddings manually instead
        self.collection = self.client.get_or_create_collection(
            name=CHROMA_COLLECTION,
            metadata={"hnsw:space": "cosine"}
        )

        print(f"Vector store ready — {self.collection.count()} real logs indexed")

    # ── Add logs ─────────────────────────────────────────

    def _record_id(self, rec: Dict[str, Any], text: str) -> str:
        fp = rec.get("_fingerprint")
        if fp:
            return f"log_{fp[:16]}"
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
        return f"log_{digest}"

    def add_logs(
        self,
        records: Iterable[Dict[str, Any]],
        batch_size: int = INDEX_BATCH_SIZE,
    ) -> int:
        """
        Index log records into ChromaDB (streaming-friendly).
        Embeddings are computed locally via Ollama.
        Returns number of records added.
        """
        added = 0
        batch_docs, batch_metas, batch_ids = [], [], []

        for i, rec in enumerate(records, 1):
            text = rec.get('_text', json.dumps(rec, ensure_ascii=False))
            if not text.strip():
                continue

            meta = {
                'event_id':    str(rec.get('EventID', '')),
                'computer':    str(rec.get('Computer', '')),
                'channel':     str(rec.get('Channel', '')),
                'level':       str(rec.get('Level', '')),
                'time':        str(rec.get('TimeCreated') or rec.get('timestamp', '')),
                'source':      str(rec.get('_source_file', '')),
                'provider':    str(rec.get('Provider', '')),
                'threat_tag':  str(rec.get('_threat_tag', rec.get('threat_tag', ''))),
                'dataset_category': str(rec.get('_dataset_category', '')),
                'log_type':    str(rec.get('_log_type', '')),
            }
            uid = self._record_id(rec, text)

            batch_docs.append(text)
            batch_metas.append(meta)
            batch_ids.append(uid)

            if len(batch_docs) >= batch_size:
                self._flush(batch_docs, batch_metas, batch_ids)
                added += len(batch_docs)
                if added % INDEX_PROGRESS_EVERY == 0 or len(batch_docs) == batch_size:
                    print(f"  {added} logs indexed...")
                batch_docs, batch_metas, batch_ids = [], [], []

        if batch_docs:
            self._flush(batch_docs, batch_metas, batch_ids)
            added += len(batch_docs)

        print(f"Done — {added} logs added. Total in store: {self.collection.count()}")
        return added

    def _flush(self, docs, metas, ids):
        """Compute embeddings and upsert a batch."""
        try:
            embeddings = self.embedder.embed_batch(docs)
            self.collection.upsert(
                embeddings=embeddings,
                documents=docs,
                metadatas=metas,
                ids=ids
            )
        except Exception as e:
            print(f"WARNING: Batch upsert failed: {e}")

    # ── Search ───────────────────────────────────────────

    def search(
        self,
        query: str,
        k: int = RETRIEVAL_K,
        event_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Hybrid search: semantic similarity + EventID keyword boost.
        Returns list of dicts with 'text', 'metadata', 'similarity_score'.
        """
        total = self.collection.count()
        if total == 0:
            return []

        where = {'event_id': event_id} if event_id else None

        # --- Semantic search ---
        try:
            query_emb = self.embedder.embed(query)
            results   = self.collection.query(
                query_embeddings=[query_emb],
                n_results=min(max(k * 3, 15), total),  # fetch more for re-ranking
                where=where,
                include=['documents', 'metadatas', 'distances']
            )
            semantic_hits = []
            for doc, meta, dist in zip(
                results['documents'][0],
                results['metadatas'][0],
                results['distances'][0]
            ):
                score = round(1.0 - float(dist), 4)
                semantic_hits.append({'text': doc, 'metadata': meta, 'similarity_score': score})
        except Exception as e:
            print(f"Search error: {e}")
            return []

        # --- Keyword boost: EventID and threat indicators ---
        keyword_boost = _build_keyword_boost(query)
        for hit in semantic_hits:
            boost = 0.0
            meta = hit.get('metadata', {})
            doc_lower = hit['text'].lower()
            # Boost if EventID in query matches EventID in doc
            if keyword_boost['event_id'] and meta.get('event_id') == keyword_boost['event_id']:
                boost += 0.15
            # Boost for threat keywords found in document
            for kw in keyword_boost['threat_keywords']:
                if kw in doc_lower:
                    boost += 0.05
            # Boost suspicious/atomic records
            if meta.get('threat_tag') == 'suspicious':
                boost += 0.05
            if meta.get('dataset_category') in ('atomic', 'compound'):
                boost += 0.02
            if boost:
                hit['similarity_score'] = round(min(1.0, hit['similarity_score'] + boost), 4)

        # De-duplicate by document text, keep highest score
        seen_docs: dict = {}
        for hit in semantic_hits:
            key = hit['text'][:200]
            if key not in seen_docs or hit['similarity_score'] > seen_docs[key]['similarity_score']:
                seen_docs[key] = hit

        ranked = sorted(seen_docs.values(), key=lambda x: x['similarity_score'], reverse=True)
        return ranked[:k]

    # ── Stats ─────────────────────────────────────────────

    def stats(self) -> Dict[str, Any]:
        count = self.collection.count()
        info  = {'total_logs': count, 'collection': CHROMA_COLLECTION}
        if count > 0:
            sample = self.collection.get(limit=min(500, count), include=['metadatas'])
            metas = sample['metadatas']
            info['event_ids'] = sorted({m['event_id'] for m in metas if m.get('event_id')})
            info['channels']  = sorted({m['channel']  for m in metas if m.get('channel')})
            info['threat_tags'] = sorted({m['threat_tag'] for m in metas if m.get('threat_tag')})
            info['dataset_categories'] = sorted(
                {m['dataset_category'] for m in metas if m.get('dataset_category')}
            )
        return info

    def reset(self):
        self.client.delete_collection(CHROMA_COLLECTION)
        print("Collection deleted.")


def _build_keyword_boost(query: str) -> Dict[str, Any]:
    """Extract EventID and threat indicator keywords from the query string."""
    import re as _re
    boost: Dict[str, Any] = {'event_id': None, 'threat_keywords': []}

    # Extract EventID
    m = _re.search(r'EventID:\s*(\d+)|Event\s+ID[:\s]+(\d+)', query)
    if m:
        boost['event_id'] = m.group(1) or m.group(2)

    # Common threat indicator keywords
    indicators = [
        'powershell', '-enc', 'encodedcommand', 'lsass', 'mimikatz',
        'procdump', 'cobalt', 'psexec', 'wscript', 'cscript', 'mshta',
        'rundll32', 'regsvr32', 'certutil', '-windowstyle', 'hidden',
        'brute', 'force', 'failed logon', 'audit log', 'cleared',
        'scheduled task', 'new service', 'new account',
    ]
    query_lower = query.lower()
    boost['threat_keywords'] = [kw for kw in indicators if kw in query_lower]
    return boost
