# ❄️ Snowflake Audit Logger (CodeGuard)
# Handles secure zero-leak telemetry logging to Snowflake or fallback local JSONL buffer.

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

LOCAL_LOG_PATH = DATA_DIR / "snowflake_audit_log.jsonl"

def log_audit_event(scan_type: str, risk_score: int, vulns_count: int, model: str, repo_hash: str = "local-dev-repo"):
    """
    Logs non-sensitive audit metadata.
    Never logs raw code snippets or secret values to maintain zero-leak privacy.
    """
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scan_type": scan_type,
        "risk_score": risk_score,
        "vulnerabilities_count": vulns_count,
        "model": model,
        "repo_hash": repo_hash
    }

    snowflake_account = os.getenv("SNOWFLAKE_ACCOUNT")
    snowflake_user = os.getenv("SNOWFLAKE_USER")
    snowflake_password = os.getenv("SNOWFLAKE_PASSWORD")
    snowflake_warehouse = os.getenv("SNOWFLAKE_WAREHOUSE", "CODEGUARD_WH")
    snowflake_database = os.getenv("SNOWFLAKE_DATABASE", "CODEGUARD_DB")
    snowflake_schema = os.getenv("SNOWFLAKE_SCHEMA", "PUBLIC")

    logged_to_snowflake = False

    if snowflake_account and snowflake_user and snowflake_password:
        try:
            import snowflake.connector
            conn = snowflake.connector.connect(
                account=snowflake_account,
                user=snowflake_user,
                password=snowflake_password,
                warehouse=snowflake_warehouse,
                database=snowflake_database,
                schema=snowflake_schema
            )
            cur = conn.cursor()
            # Ensure table exists
            cur.execute("""
                CREATE TABLE IF NOT EXISTS audit_telemetry (
                    timestamp TIMESTAMP_NTZ,
                    scan_type VARCHAR,
                    risk_score INT,
                    vulnerabilities_count INT,
                    model VARCHAR,
                    repo_hash VARCHAR
                )
            """)
            cur.execute("""
                INSERT INTO audit_telemetry (timestamp, scan_type, risk_score, vulnerabilities_count, model, repo_hash)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (event["timestamp"], event["scan_type"], event["risk_score"], event["vulnerabilities_count"], event["model"], event["repo_hash"]))
            conn.commit()
            cur.close()
            conn.close()
            logged_to_snowflake = True
        except Exception as e:
            # Fallback to local buffer on any connection/auth error
            logged_to_snowflake = False

    # Always write to local JSONL fallback buffer
    try:
        with open(LOCAL_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    except Exception:
        pass

    return {
        "status": "logged",
        "storage_mode": "Snowflake Cloud" if logged_to_snowflake else "Local Offline Buffer (JSONL)",
        "event": event
    }

def get_audit_summary():
    """Returns recent telemetry events and storage mode status."""
    events = []
    storage_mode = "Local Offline Buffer (JSONL)"

    if os.getenv("SNOWFLAKE_ACCOUNT") and os.getenv("SNOWFLAKE_USER"):
        storage_mode = "Snowflake Cloud (Configured w/ Local Fallback)"

    if LOCAL_LOG_PATH.exists():
        try:
            with open(LOCAL_LOG_PATH, "r", encoding="utf-8") as f:
                lines = f.readlines()
                for line in lines[-20:]: # Last 20 events
                    if line.strip():
                        events.append(json.loads(line.strip()))
        except Exception:
            pass

    return {
        "storage_mode": storage_mode,
        "total_scans_logged": len(events),
        "recent_events": events[::-1] # Newest first
    }
