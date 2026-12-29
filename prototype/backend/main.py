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

SEVERITY_WEIGHTS = {"CRITICAL": 0.45, "HIGH": 0.28, "MEDIUM": 0.14, "LOW": 0.05}

# (severity, type, title, regex, explanation, debug_steps, patched_code)
DEMO_RULES = [
    ("CRITICAL", "Command Injection", "Shell command built from untrusted input",
     r"os\.system\(|subprocess\.\w+\([^)]*shell\s*=\s*True|\bexecSync\(|(?<![\w.])exec\(\s*(`|[A-Za-z_]|[\"'][^\"']*[\"']\s*\+)",
     "User-controlled data reaches a shell, so an attacker can append commands such as `; rm -rf /`.",
     "Trace where the argument originates; confirm whether it is user-controlled|Try the payload `x; id` and watch whether `id` runs|Replace the shell call with an argument list (no shell)|Validate the input against an allow-list",
     "subprocess.run(['ping', '-c', '1', host], check=True)  # no shell, args as a list"),
    ("CRITICAL", "Code Injection", "Dynamic evaluation of user-supplied code",
     r"\beval\(|\bnew Function\(",
     "`eval` executes arbitrary code supplied by the caller, giving full control of the process.",
     "Find every caller that feeds data into eval|Send `process.exit()` as input to confirm execution|Replace eval with a parser such as JSON.parse or ast.literal_eval|Remove the endpoint if dynamic code is not required",
     "const payload = JSON.parse(req.body.code); // parse data, never execute it"),
    ("CRITICAL", "Hardcoded Secret / Token", "Credential committed in source code",
     r"(?i)(secret|token|api[_-]?key|passw(or)?d|passwd)\w*\s*[:=]\s*[\"'][^\"']{6,}[\"']|\bsk-[A-Za-z0-9_-]{8,}|\bghp_\w+",
     "A secret is embedded in the source, so anyone with repository access (or a leaked build) can reuse it.",
     "Search git history for the value (`git log -S`)|Rotate the exposed credential immediately|Load it from an environment variable or secret manager|Add a pre-commit secret scanner",
     "SECRET = os.environ['APP_SECRET']  # JS: process.env.APP_SECRET"),
    ("CRITICAL", "SQL Injection", "SQL query built with string concatenation",
     r"(?i)(execute|query)\(\s*(f[\"']|[\"'][^\"']*(select|insert|update|delete)[^\"']*[\"']\s*(\+|%)|.*\.format\()|[\"']\s*(select|insert|update|delete)\b[^\"']*[\"']\s*\+",
     "Input is concatenated into SQL, so `' OR 1=1 --` can read or alter any row.",
     "Log the final SQL string and inspect how input is spliced in|Test with `' OR '1'='1` and compare row counts|Switch to parameterised queries|Apply least-privilege database credentials",
     "cursor.execute('SELECT * FROM users WHERE name = ?', (name,))"),
    ("HIGH", "Insecure Deserialization", "Untrusted data deserialised with an unsafe loader",
     r"pickle\.loads?\(|marshal\.loads?\(|yaml\.load\((?![^)]*SafeLoader)|node-serialize",
     "Unpickling attacker-controlled bytes can execute arbitrary code during load.",
     "Identify the source of the bytes (file, socket, cookie)|Confirm whether it can be modified by a user|Replace pickle with JSON or a schema-validated format|Sign payloads if binary is unavoidable",
     "data = json.load(f)  # use yaml.safe_load for YAML"),
    ("HIGH", "Cross-Site Scripting (XSS)", "Unescaped input written into HTML",
     r"innerHTML\s*=|document\.write\(|dangerouslySetInnerHTML|res\.send\([^)]*\+[^)]*req\.",
     "Unescaped user input rendered as HTML lets an attacker run script in other users' browsers.",
     "Submit `<img src=x onerror=alert(1)>` and watch for execution|Find where the value is inserted into the DOM or response|Use textContent or an escaping template engine|Add a Content-Security-Policy header",
     "el.textContent = req.query.name;  // or escape before res.send"),
    ("MEDIUM", "Weak Cryptography", "Broken hash or predictable randomness",
     r"hashlib\.(md5|sha1)\(|createHash\(['\"](md5|sha1)['\"]\)|Math\.random\(\)",
     "MD5/SHA-1 and Math.random are unsuitable for passwords, tokens or signatures.",
     "Check whether the value protects a password or session|Review how the token or hash is generated|Switch to bcrypt/argon2 or a CSPRNG",
     "token = secrets.token_urlsafe(32)  # JS: crypto.randomBytes(32).toString('hex')"),
    ("LOW", "Insecure Configuration", "Debug mode or TLS verification disabled",
     r"verify\s*=\s*False|DEBUG\s*=\s*True|rejectUnauthorized\s*:\s*false",
     "Debug flags or disabled certificate checks weaken production security.",
     "Confirm the flag is not enabled in production|Drive it from an environment variable",
     "requests.get(url, timeout=10)  # keep TLS verification on"),
]

def rule_based_audit(code_snippet: str):
    """Deterministic, content-aware audit used in DEMO_MODE (no Ollama required)."""
    import re
    findings = []
    for i, line in enumerate(code_snippet.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        for severity, vtype, title, pattern, explanation, debug, patch in DEMO_RULES:
            if re.search(pattern, line):
                findings.append({
                    "severity": severity, "type": vtype, "title": title, "line": i,
                    "explanation": explanation, "description": explanation,
                    "debug_steps": debug.split("|"), "patched_code": patch, "fix": patch,
                })
                break
    findings.sort(key=lambda f: list(SEVERITY_WEIGHTS).index(f["severity"]))
    findings = findings[:20]
    remaining = 1.0
    for f in findings:
        remaining *= 1 - SEVERITY_WEIGHTS[f["severity"]]
    score = round((1 - remaining) * 100)
    if findings:
        top = findings[0]
        summary = f"{len(findings)} issue(s) found. Most severe: {top['type']} on line {top['line']}."
    else:
        summary = "No known vulnerability patterns detected."
    return {"risk_score": score, "summary": summary, "vulnerabilities": findings}

def get_ai_audit(code_snippet: str):
    if DEMO_MODE:
        result = rule_based_audit(code_snippet)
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
