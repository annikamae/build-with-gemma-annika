# ⚡ Supabase Client & Safe Offline Fallback (CodeGuard)
# Handles secure zero-leak telemetry logging to Supabase Cloud with automatic JSONL fallback.

import os
import json
from datetime import datetime, timezone
from pathlib import Path

# On Vercel, the filesystem is read-only except /tmp
if os.getenv("VERCEL") == "1":
    DATA_DIR = Path("/tmp")
else:
    DATA_DIR = Path(__file__).resolve().parent.parent / "data"

try:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
except Exception:
    pass

LOCAL_SCAN_LOG = DATA_DIR / "supabase_scan_buffer.jsonl"
LOCAL_BENCH_LOG = DATA_DIR / "supabase_benchmark_buffer.jsonl"

def _resolve_supabase_key():
    """Resolve a Supabase key from any of the supported env var formats.

    Supports:
      - SUPABASE_SERVICE_ROLE_KEY (server-side service role key, preferred on Vercel)
      - SUPABASE_ANON_KEY (client-side anon key, fallback)
      - sb_secret_... (Supabase project secret key format)
      - sb_publishable_... (Supabase publishable key format)
    Returns (key, source_name) or (None, None) when none are configured.
    """
    candidates = [
        ("SUPABASE_SERVICE_ROLE_KEY", os.getenv("SUPABASE_SERVICE_ROLE_KEY")),
        ("SUPABASE_ANON_KEY", os.getenv("SUPABASE_ANON_KEY")),
    ]
    for name in os.environ:
        value = os.getenv(name)
        if not value:
            continue
        if name.startswith("sb_secret_") or name.startswith("sb_publishable_"):
            candidates.append((name, value))

    for source_name, key in candidates:
        if key:
            return key, source_name
    return None, None


def get_supabase_client():
    """Initializes and returns the Supabase client if credentials are configured."""
    supabase_url = os.getenv("SUPABASE_URL")
    supabase_key, _ = _resolve_supabase_key()

    if not supabase_url or not supabase_key:
        return None

    try:
        from supabase import create_client, Client
        client: Client = create_client(supabase_url, supabase_key)
        return client
    except Exception:
        return None

def log_scan_to_supabase(scan_mode: str, risk_score: int, summary: str, severity_counts: dict, model: str, target_hash: str = "local-dev"):
    """
    Logs anonymized scan metadata to Supabase.
    Never stores raw source code snippets or secret values to maintain zero-leak privacy.
    """
    event = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scan_mode": scan_mode,
        "risk_score": risk_score,
        "summary": summary,
        "severity_counts": severity_counts,
        "target_hash": target_hash,
        "model_name": model,
        "runtime_mode": "demo" if os.getenv("DEMO_MODE", "false").lower() == "true" else "live"
    }

    client = get_supabase_client()
    success = False

    if client:
        try:
            res = client.table("scan_logs").insert(event).execute()
            if res:
                success = True
        except Exception:
            success = False

    # Always write to local offline JSONL fallback buffer
    try:
        with open(LOCAL_SCAN_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    except Exception:
        pass

    return {
        "status": "logged",
        "storage_mode": "Supabase Cloud" if success else "Local Offline Buffer (JSONL)",
        "event": event
    }

def save_benchmark_to_supabase(benchmark_data: dict):
    """Saves Kaggle benchmark summary metrics to Supabase."""
    event = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "model_name": benchmark_data.get("model_name", "gemma3:4b"),
        "total_samples": benchmark_data.get("total_samples", 0),
        "schema_valid_rate": benchmark_data.get("schema_valid_rate", 0.0),
        "avg_latency_ms": benchmark_data.get("avg_latency_ms", 0.0),
        "coverage_summary": benchmark_data.get("coverage_summary", {})
    }

    client = get_supabase_client()
    success = False

    if client:
        try:
            res = client.table("kaggle_benchmarks").insert(event).execute()
            if res:
                success = True
        except Exception:
            success = False

    try:
        with open(LOCAL_BENCH_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    except Exception:
        pass

    return {
        "status": "logged",
        "storage_mode": "Supabase Cloud" if success else "Local Offline Buffer (JSONL)",
        "event": event
    }

def get_supabase_history():
    """Retrieves recent scan logs and storage connection status."""
    client = get_supabase_client()
    events = []
    storage_mode = "Local Offline Buffer (JSONL)"

    if os.getenv("SUPABASE_URL") and (os.getenv("SUPABASE_SERVICE_ROLE_KEY") or os.getenv("SUPABASE_ANON_KEY")):
        storage_mode = "Supabase Cloud (Configured w/ Local Fallback)"

    if client:
        try:
            res = client.table("scan_logs").select("*").order("created_at", desc=True).limit(20).execute()
            if res and res.data:
                events = res.data
                storage_mode = "Supabase Cloud Connected"
        except Exception:
            pass

    # If cloud fetch failed or client not configured, read from local fallback buffer
    if not events and LOCAL_SCAN_LOG.exists():
        try:
            with open(LOCAL_SCAN_LOG, "r", encoding="utf-8") as f:
                lines = f.readlines()
                for line in lines[-20:]:
                    if line.strip():
                        events.append(json.loads(line.strip()))
            events = events[::-1] # Newest first
        except Exception:
            pass

    return {
        "storage_mode": storage_mode,
        "total_scans": len(events),
        "recent_scans": events
    }
