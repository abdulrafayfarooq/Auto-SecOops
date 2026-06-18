"""
src/llm_provider.py
====================
Hybrid LLM provider: Gemini (primary) → Ollama (fallback).

Priority order:
  1. Gemini Key 1  (gemini-2.5-flash — ~3s response)
  2. Gemini Key 2  (same model, rotate on rate-limit/error)
  3. Gemini Key 3  (same model, rotate on rate-limit/error)
  4. Ollama local  (llama3.2 — ~180s, always available)

Keys are loaded from .env — never hardcoded in source.
"""

import os
import time
import logging
from typing import Optional

import requests
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────

GEMINI_MODEL    = "gemini-2.5-flash"
GEMINI_TIMEOUT  = 30          # seconds — Gemini is fast; fail fast if stuck
OLLAMA_TIMEOUT  = 240         # seconds — local model is slow but reliable
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL    = os.getenv("OLLAMA_MODEL", "llama3.2")

# Gemini keys from .env — fail gracefully if not set
_GEMINI_KEYS: list[str] = [
    k for k in [
        os.getenv("GEMINI_KEY_1", "").strip(),
        os.getenv("GEMINI_KEY_2", "").strip(),
        os.getenv("GEMINI_KEY_3", "").strip(),
    ]
    if k  # drop empty strings
]

# Per-key cooldown tracking — if a key hits rate-limit, back off for 60s
_KEY_COOLDOWN: dict[str, float] = {}
_COOLDOWN_SECS = 60


# ── Internal helpers ──────────────────────────────────────

def _is_on_cooldown(key: str) -> bool:
    until = _KEY_COOLDOWN.get(key, 0)
    return time.time() < until


def _set_cooldown(key: str) -> None:
    _KEY_COOLDOWN[key] = time.time() + _COOLDOWN_SECS
    logger.warning("Gemini key ...%s placed on %ds cooldown", key[-6:], _COOLDOWN_SECS)


def _call_gemini(key: str, prompt: str, system: str) -> Optional[str]:
    """
    Single Gemini API call via google-genai SDK.
    Returns response text or None on any failure.
    """
    try:
        from google import genai
        from google.genai import types

        client   = genai.Client(api_key=key)
        contents = [types.Content(role="user", parts=[types.Part(text=prompt)])]
        config   = types.GenerateContentConfig(
            system_instruction = system or None,
            temperature        = 0.05,
            max_output_tokens  = 1500,
            response_mime_type = "application/json",   # force JSON output
        )

        response = client.models.generate_content(
            model    = GEMINI_MODEL,
            contents = contents,
            config   = config,
        )
        return response.text

    except Exception as exc:
        msg = str(exc).lower()
        if any(kw in msg for kw in ("quota", "rate", "429", "resource_exhausted")):
            _set_cooldown(key)
            logger.warning("Gemini key ...%s rate-limited: %s", key[-6:], exc)
        elif any(kw in msg for kw in ("api_key", "invalid", "401", "403", "permission")):
            _set_cooldown(key)           # bad key — penalize it
            logger.error("Gemini key ...%s auth error: %s", key[-6:], exc)
        else:
            logger.warning("Gemini key ...%s failed: %s", key[-6:], exc)
        return None


def _call_ollama(prompt: str, system: str) -> Optional[str]:
    """Ollama fallback — always tries, returns None only on connection failure."""
    try:
        payload = {
            "model":   OLLAMA_MODEL,
            "prompt":  prompt,
            "system":  system,
            "stream":  False,
            "format":  "json",
            "options": {"temperature": 0.05, "num_predict": 1500},
        }
        resp = requests.post(
            f"{OLLAMA_BASE_URL}/api/generate",
            json    = payload,
            timeout = OLLAMA_TIMEOUT,
        )
        resp.raise_for_status()
        return resp.json().get("response", "")
    except requests.ConnectionError:
        logger.error("Ollama offline at %s", OLLAMA_BASE_URL)
        return None
    except Exception as exc:
        logger.error("Ollama error: %s", exc)
        return None


# ── Public API ────────────────────────────────────────────

class LLMProvider:
    """
    Stateless LLM provider with Gemini key rotation and Ollama fallback.

    Usage:
        provider = LLMProvider()
        text, source = provider.generate(prompt, system)
        # source is one of: "gemini_key_1", "gemini_key_2", "gemini_key_3", "ollama", "rule_only"
    """

    def generate(self, prompt: str, system: str = "") -> tuple[str, str]:
        """
        Try each Gemini key in order, fall back to Ollama.

        Returns:
            (response_text, source_label)
        """
        # ── Try Gemini keys in order ───────────────────────
        for idx, key in enumerate(_GEMINI_KEYS, start=1):
            if _is_on_cooldown(key):
                logger.info("Skipping Gemini key %d (on cooldown)", idx)
                continue

            t0   = time.perf_counter()
            text = _call_gemini(key, prompt, system)
            elapsed = time.perf_counter() - t0

            if text is not None:
                logger.info("Gemini key %d responded in %.2fs", idx, elapsed)
                return text, f"gemini_key_{idx}"

            logger.warning("Gemini key %d failed — trying next", idx)

        # ── All Gemini keys failed — try Ollama ────────────
        logger.warning("All Gemini keys exhausted — falling back to Ollama")
        t0   = time.perf_counter()
        text = _call_ollama(prompt, system)
        elapsed = time.perf_counter() - t0

        if text is not None:
            logger.info("Ollama responded in %.2fs", elapsed)
            return text, "ollama"

        # ── Total failure — return empty string ────────────
        logger.error("All LLM providers failed")
        return "", "none"

    def status(self) -> dict:
        """Return current provider status — useful for /health endpoint."""
        gemini_keys_status = []
        for idx, key in enumerate(_GEMINI_KEYS, start=1):
            on_cd   = _is_on_cooldown(key)
            until   = _KEY_COOLDOWN.get(key, 0)
            gemini_keys_status.append({
                "key_index":    idx,
                "available":    not on_cd,
                "cooldown_ends": round(until - time.time()) if on_cd else 0,
            })

        # Check Ollama reachability
        try:
            r = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=3)
            ollama_online = r.status_code == 200
        except Exception:
            ollama_online = False

        return {
            "primary":      "gemini",
            "model":        GEMINI_MODEL,
            "gemini_keys":  len(_GEMINI_KEYS),
            "keys_status":  gemini_keys_status,
            "ollama":       {"online": ollama_online, "model": OLLAMA_MODEL},
        }


# Module-level singleton
_provider: Optional[LLMProvider] = None

def get_provider() -> LLMProvider:
    global _provider
    if _provider is None:
        _provider = LLMProvider()
    return _provider
