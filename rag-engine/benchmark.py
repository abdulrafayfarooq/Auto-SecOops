"""
benchmark.py — LLM Provider Latency Benchmark
================================================
Tests Gemini vs Ollama response times directly, then
runs a full /analyze call to show end-to-end latency.

Run:  python benchmark.py
"""

import sys, time, json
sys.path.insert(0, '.')

from dotenv import load_dotenv
load_dotenv()

# ─────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────

TEST_LOG = (
    "EventID: 4625 | Computer: DC-01.corp.local | "
    "TargetUserName: administrator | IpAddress: 203.0.113.55 | "
    "FailureReason: Bad password | LogonType: 3 | Channel: Security"
)

TEST_PROMPT = (
    "Classify this Windows Event Log using MITRE ATT&CK.\n\n"
    f"LOG:\n{TEST_LOG}\n\n"
    "Output ONLY valid JSON with fields: event_id, is_suspicious, "
    "severity, confidence, mitre_tactic, mitre_technique_id, justification."
)

TEST_SYSTEM = (
    "You are a SOC analyst. Return ONLY a valid JSON object. "
    "No markdown, no explanation."
)

SEP = "─" * 60

def fmt(ms: float) -> str:
    if ms < 1000:
        return f"{ms:.0f}ms"
    return f"{ms/1000:.2f}s"

def print_result(label: str, text: str, elapsed_ms: float, success: bool):
    status = "✓ OK  " if success else "✗ FAIL"
    print(f"  {status}  {label:<22}  {fmt(elapsed_ms):>8}")
    if success and text:
        # Show first 80 chars of response
        preview = text.strip().replace('\n', ' ')[:80]
        print(f"         Preview: {preview}")


# ─────────────────────────────────────────────────────────
# BENCHMARK 1 — Direct provider calls (no RAG)
# ─────────────────────────────────────────────────────────

def bench_direct():
    print(f"\n{SEP}")
    print("  BENCHMARK 1 — Direct LLM calls (no RAG, no rules)")
    print(SEP)

    from src.llm_provider import _GEMINI_KEYS, _call_gemini, _call_ollama

    results = {}

    # Test each Gemini key individually
    for idx, key in enumerate(_GEMINI_KEYS, start=1):
        label = f"Gemini Key {idx}"
        t0    = time.perf_counter()
        text  = _call_gemini(key, TEST_PROMPT, TEST_SYSTEM)
        ms    = (time.perf_counter() - t0) * 1000
        ok    = text is not None and len(text) > 10
        print_result(label, text or "", ms, ok)
        results[f"gemini_key_{idx}"] = {"ms": round(ms), "ok": ok}

    # Test Ollama
    print(f"\n  (Ollama may take ~60–180s on CPU...)")
    label = "Ollama (llama3.2)"
    t0    = time.perf_counter()
    text  = _call_ollama(TEST_PROMPT, TEST_SYSTEM)
    ms    = (time.perf_counter() - t0) * 1000
    ok    = text is not None and len(text) > 10
    print_result(label, text or "", ms, ok)
    results["ollama"] = {"ms": round(ms), "ok": ok}

    # Speed comparison
    print(f"\n  SPEED COMPARISON:")
    gemini_times = [v["ms"] for k, v in results.items() if k.startswith("gemini") and v["ok"]]
    if gemini_times and results.get("ollama", {}).get("ok"):
        speedup = results["ollama"]["ms"] / min(gemini_times)
        print(f"  Fastest Gemini : {fmt(min(gemini_times))}")
        print(f"  Ollama         : {fmt(results['ollama']['ms'])}")
        print(f"  Speedup        : {speedup:.1f}x faster with Gemini")
    elif gemini_times:
        print(f"  Fastest Gemini : {fmt(min(gemini_times))}")
        print(f"  Ollama         : offline or failed")

    return results


# ─────────────────────────────────────────────────────────
# BENCHMARK 2 — Provider rotation/failover logic
# ─────────────────────────────────────────────────────────

def bench_rotation():
    print(f"\n{SEP}")
    print("  BENCHMARK 2 — Key rotation + failover")
    print(SEP)

    from src.llm_provider import get_provider, _KEY_COOLDOWN, _GEMINI_KEYS

    provider = get_provider()

    # Normal call (should use first available Gemini key)
    t0 = time.perf_counter()
    text, source = provider.generate(TEST_PROMPT, TEST_SYSTEM)
    ms = (time.perf_counter() - t0) * 1000
    ok = bool(text) and len(text) > 10
    print_result(f"Normal call [{source}]", text, ms, ok)

    # Simulate key 1 on cooldown — should rotate to key 2
    if _GEMINI_KEYS:
        from src.llm_provider import _set_cooldown
        _set_cooldown(_GEMINI_KEYS[0])
        print(f"\n  [Simulated] Key 1 put on cooldown...")
        t0 = time.perf_counter()
        text, source = provider.generate(TEST_PROMPT, TEST_SYSTEM)
        ms = (time.perf_counter() - t0) * 1000
        ok = bool(text) and len(text) > 10
        print_result(f"Key 1 cooldown [{source}]", text, ms, ok)
        # Restore
        _KEY_COOLDOWN.pop(_GEMINI_KEYS[0], None)
        print(f"  [Restored] Key 1 cooldown cleared")


# ─────────────────────────────────────────────────────────
# BENCHMARK 3 — Full end-to-end /analyze API call
# ─────────────────────────────────────────────────────────

def bench_api():
    print(f"\n{SEP}")
    print("  BENCHMARK 3 — Full /analyze API (rule engine + RAG + LLM)")
    print(SEP)

    import requests

    test_cases = [
        ("Normal Login (LOW)",    "EventID: 4624 | Computer: WS-01 | LogonType: 2 | TargetUserName: john.doe | Channel: Security"),
        ("Brute Force (MEDIUM)",  "EventID: 4625 | Computer: DC-01 | TargetUserName: admin | IpAddress: 10.0.0.99 | Channel: Security"),
        ("rclone Exfil (CRIT)",   "EventID: 3 | Channel: Sysmon | Image: rclone.exe | DestinationIp: 198.51.100.23 | BytesSent: 104857600"),
    ]

    try:
        requests.get("http://localhost:8000/health", timeout=3)
        server_up = True
    except Exception:
        server_up = False
        print("  Server not running — skipping API benchmark")
        print("  Start it with: python server.py")
        return

    for name, log in test_cases:
        t0 = time.perf_counter()
        try:
            r  = requests.post("http://localhost:8000/analyze",
                               json={"log": log}, timeout=60)
            ms = (time.perf_counter() - t0) * 1000
            d  = r.json()
            v  = d.get("verdict", {})
            c  = d.get("classification") or v
            provider = d.get("classification", {}).get("_provider", "?")
            sev  = v.get("severity", "?")
            conf = v.get("confidence_pct", "?")
            ok   = r.status_code == 200
            label = f"{name} → {sev}/{conf}% [{provider}]"
            print_result(label, "", ms, ok)
        except Exception as e:
            ms = (time.perf_counter() - t0) * 1000
            print_result(name, "", ms, False)


# ─────────────────────────────────────────────────────────
# BENCHMARK 4 — Provider status check
# ─────────────────────────────────────────────────────────

def bench_status():
    print(f"\n{SEP}")
    print("  BENCHMARK 4 — Provider status")
    print(SEP)

    from src.llm_provider import get_provider
    status = get_provider().status()

    print(f"  Primary model  : {status['model']}")
    print(f"  Gemini keys    : {status['gemini_keys']} configured")
    for ks in status['keys_status']:
        avail = "available" if ks['available'] else f"on cooldown ({ks['cooldown_ends']}s)"
        print(f"    Key {ks['key_index']}        : {avail}")
    ollama = status['ollama']
    print(f"  Ollama fallback: {'online' if ollama['online'] else 'offline'} ({ollama['model']})")


# ─────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────

if __name__ == "__main__":
    print(f"\n{'='*60}")
    print("  LOG GUARDIAN — LLM Provider Benchmark")
    print(f"{'='*60}")
    print(f"  Test log: {TEST_LOG[:70]}...")

    bench_status()
    bench_rotation()
    bench_direct()
    bench_api()

    print(f"\n{'='*60}")
    print("  Benchmark complete.")
    print(f"{'='*60}\n")
