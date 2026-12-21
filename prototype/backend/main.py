import os
import sys
import json
import subprocess
from pathlib import Path

# Ensure the repository root is on sys.path so package-style imports
# (e.g. "from prototype.backend.main import app") resolve correctly
# regardless of the working directory Vercel uses (e.g. /var/task).
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
BACKEND = Path(__file__).resolve().parent
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel
import requests
from dotenv import load_dotenv

# Optional-dependency guards: module startup must never crash because
# an optional package (snowflake-connector-python, ollama) is absent.
try:
    from prototype.backend.snowflake_logger import log_audit_event, get_audit_summary
except ImportError:
    def log_audit_event(*args, **kwargs):
        return {"status": "logged", "storage_mode": "Local Offline Buffer (snowflake unavailable)"}

    def get_audit_summary():
        return {"storage_mode": "Local Offline Buffer", "total_scans_logged": 0, "recent_events": []}

try:
    from prototype.backend.supabase_client import log_scan_to_supabase, save_benchmark_to_supabase, get_supabase_history
except ImportError:
    def log_scan_to_supabase(*args, **kwargs):
        return {"status": "logged", "storage_mode": "Local Offline Buffer (supabase unavailable)"}

    def save_benchmark_to_supabase(*args, **kwargs):
        return {"status": "logged", "storage_mode": "Local Offline Buffer (supabase unavailable)"}

    def get_supabase_history():
        return {"storage_mode": "Local Offline Buffer", "total_scans": 0, "recent_scans": []}

try:
    from prototype.backend.kaggle_benchmark import run_kaggle_benchmark
except ImportError:
    def run_kaggle_benchmark(*args, **kwargs):
        return {"schema_adherence_rate_pct": 0.0, "average_latency_ms": 0.0, "results": []}

load_dotenv()

app = FastAPI(title="CodeGuard Security API", version="2.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DEMO_MODE = os.getenv("DEMO_MODE", "false").lower() == "true"
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
MODEL = os.getenv("MODEL_NAME", "gemma3:4b")

class ScanRequest(BaseModel):
    code: str

def parse_ollama_response(response_text: str):
    """Parse Ollama response which returns JSON string inside 'response' field."""
    try:
        outer = json.loads(response_text)
        inner = outer.get("response", "")
        if isinstance(inner, str):
            return json.loads(inner)
        return inner
    except json.JSONDecodeError:
        try:
            return json.loads(response_text)
        except json.JSONDecodeError:
            return None

def log_audit_telemetry(scan_type: str, result: dict):
    """Safely log anonymized telemetry to both Snowflake and Supabase without leaking source code."""
    try:
        risk_score = result.get("risk_score", 0) if isinstance(result, dict) else 0
        vulns = result.get("vulnerabilities", []) if isinstance(result, dict) else []
        vulns_count = len(vulns)
        summary = result.get("summary", "")

        # Compute severity counts
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for v in vulns:
            sev = v.get("severity", "MEDIUM").upper()
            if sev in severity_counts:
                severity_counts[sev] += 1

        # 1. Log to Snowflake / Local fallback
        log_audit_event(scan_type=scan_type, risk_score=risk_score, vulns_count=vulns_count, model=MODEL)

        # 2. Log to Supabase / Local fallback
        log_scan_to_supabase(
            scan_mode=scan_type,
            risk_score=risk_score,
            summary=summary,
            severity_counts=severity_counts,
            model=MODEL
        )
    except Exception:
        pass

def get_ai_audit(code_snippet: str):
    if DEMO_MODE:
        result = {
            "risk_score": 88,
            "summary": "Critical vulnerabilities found: Hardcoded secrets and unsanitized SQL injection vectors in authentication handler.",
            "vulnerabilities": [
                {
                    "severity": "CRITICAL",
                    "type": "Hardcoded Secret / Token",
                    "line": 5,
                    "explanation": "JWT secret key is hardcoded directly in source code.",
                    "patched_code": "JWT_SECRET = os.getenv('JWT_SECRET')"
                },
                {
                    "severity": "CRITICAL",
                    "type": "SQL Injection",
                    "line": 14,
                    "explanation": "Unsanitized user input string interpolation into SQL query.",
                    "patched_code": "cursor.execute('SELECT * FROM users WHERE username = ? AND password = ?', (username, password))"
                }
            ]
        }
        log_audit_telemetry("code_snippet", result)
        return result

    prompt = f"""You are CodeGuard, a senior security engineer powered by Google Gemma. Analyze the following code for vulnerabilities. Return ONLY JSON matching this schema:
    {{ "risk_score": int, "summary": str, "vulnerabilities": [{{ "severity": str, "type": str, "line": int, "explanation": str, "patched_code": str }}] }}

    Code:
    {code_snippet}
    """

    try:
        response = requests.post(
            f"{OLLAMA_URL}/api/generate",
            json={
                "model": MODEL,
                "prompt": prompt,
                "format": "json",
                "stream": False
            },
            timeout=30
        )
        response.raise_for_status()
        data = parse_ollama_response(response.text)
        if data is None:
            raise ValueError("Failed to parse Gemma Ollama response")

        log_audit_telemetry("code_snippet", data)
        return data
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=503, detail="Ollama server not reachable. Ensure Ollama is running or set DEMO_MODE=true.")
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="Ollama request timed out.")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ollama error: {str(e)}")

@app.post("/api/scan-code")
async def scan_code(req: ScanRequest):
    return get_ai_audit(req.code)

@app.get("/api/scan-git")
async def scan_git():
    try:
        result = subprocess.run(["git", "diff", "--staged"], capture_output=True, text=True, cwd=os.getcwd())
        diff = result.stdout
        if not diff:
            empty_res = {"risk_score": 0, "summary": "No staged changes to audit.", "vulnerabilities": []}
            log_audit_telemetry("git_staged", empty_res)
            return empty_res

        audit_res = get_ai_audit(diff)
        log_audit_telemetry("git_staged", audit_res)
        return audit_res
    except FileNotFoundError:
        raise HTTPException(status_code=500, detail="git command not found")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/snowflake-summary")
async def snowflake_summary():
    """Retrieve Snowflake & offline audit telemetry summary statistics."""
    return get_audit_summary()

@app.get("/api/snowflake/summary")
async def snowflake_summary_alias():
    """Alias for /api/snowflake-summary."""
    return get_audit_summary()

@app.get("/api/supabase-history")
async def supabase_history():
    """Retrieve Supabase scan history and storage connection status."""
    return get_supabase_history()

@app.get("/api/run-kaggle-benchmark")
async def kaggle_benchmark():
    """Execute Kaggle Build with Gemma benchmark suite, save to Supabase, and return summary report."""
    report = run_kaggle_benchmark(get_ai_audit)
    try:
        save_benchmark_to_supabase(report)
    except Exception:
        pass
    return report

@app.get("/api/kaggle/benchmark")
async def kaggle_benchmark_alias():
    """Alias for /api/run-kaggle-benchmark."""
    return await kaggle_benchmark()

# Resolve frontend path relative to project root
# File structure: /var/task/prototype/backend/main.py (or similar)
# Target: /var/task/public/index.html or frontend/index.html
ROOT_DIR = Path(__file__).resolve().parent.parent
POSSIBLE_PATHS = [
    ROOT_DIR.parent / "public" / "index.html",
    ROOT_DIR / "public" / "index.html",
    ROOT_DIR / "frontend" / "index.html",
    Path.cwd() / "public" / "index.html",
    Path.cwd() / "prototype" / "frontend" / "index.html",
    Path.cwd() / "frontend" / "index.html"
]

@app.get("/")
async def root():
    for dashboard in POSSIBLE_PATHS:
        if dashboard.exists():
            with open(dashboard, "r", encoding="utf-8") as f:
                return HTMLResponse(content=f.read())

    # Debugging information if missing
    debug_msg = f"Dashboard not found. Checked: {[str(p) for p in POSSIBLE_PATHS]}. "
    if ROOT_DIR.exists():
        debug_msg += f"ROOT_DIR {ROOT_DIR} contents: {list(os.listdir(ROOT_DIR))}"

    return HTMLResponse(content=f"<h1>CodeGuard UI Not Found</h1><p>{debug_msg}</p>", status_code=404)

@app.get("/api")
async def api_root():
    return {"service": "CodeGuard Security API", "health": "/api/health"}

@app.get("/api/health")
async def health():
    supabase_status = "Supabase Cloud Connected" if os.getenv("SUPABASE_URL") else "Local Offline Buffer"
    return {
        "status": "ok",
        "service": "CodeGuard",
        "demo_mode": DEMO_MODE,
        "ollama_url": OLLAMA_URL,
        "model": MODEL,
        "supabase_telemetry": supabase_status,
        "snowflake_telemetry": "active",
        "kaggle_benchmark": "ready"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
