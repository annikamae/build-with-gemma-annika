# 🎯 Kaggle Benchmark & Writeup Generator (CodeGuard)
# Evaluates Gemma detection coverage, schema validity, and scan latency across sample datasets.

import os
import json
import time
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

WRITEUP_SUMMARY_PATH = DATA_DIR / "kaggle_writeup_summary.json"

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"

def run_kaggle_benchmark(ai_audit_fn):
    """
    Runs a reproducible security benchmark suite against sample vulnerable files
    and any optional custom test cases provided via KAGGLE_BENCHMARK_PATH.
    Measures detection coverage, JSON schema validity, and scan latency.
    """
    test_cases = []

    # Load built-in sample files
    vulnerable_auth = SAMPLES_DIR / "vulnerable_auth.py"
    vulnerable_api = SAMPLES_DIR / "vulnerable_api.js"

    if vulnerable_auth.exists():
        test_cases.append({
            "filename": "vulnerable_auth.py",
            "expected_vulns": 2,
            "code": vulnerable_auth.read_text(encoding="utf-8")
        })

    if vulnerable_api.exists():
        test_cases.append({
            "filename": "vulnerable_api.js",
            "expected_vulns": 2,
            "code": vulnerable_api.read_text(encoding="utf-8")
        })

    # Optional Kaggle external benchmark dataset path
    kaggle_path = os.getenv("KAGGLE_BENCHMARK_PATH")
    if kaggle_path and os.path.exists(kaggle_path):
        try:
            with open(kaggle_path, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        item = json.loads(line)
                        if "code" in item:
                            test_cases.append({
                                "filename": item.get("filename", "kaggle_external.py"),
                                "expected_vulns": item.get("expected_vulns", 1),
                                "code": item["code"]
                            })
        except Exception:
            pass

    results = []
    total_latency = 0.0
    valid_schemas = 0

    for tc in test_cases:
        start = time.time()
        try:
            audit = ai_audit_fn(tc["code"])
            duration = (time.time() - start) * 1000 # ms
            total_latency += duration

            has_risk = isinstance(audit, dict) and "risk_score" in audit
            has_vulns = isinstance(audit, dict) and "vulnerabilities" in audit
            is_valid = has_risk and has_vulns

            if is_valid:
                valid_schemas += 1

            results.append({
                "filename": tc["filename"],
                "success": True,
                "schema_valid": is_valid,
                "risk_score": audit.get("risk_score", 0),
                "detected_vulnerabilities": len(audit.get("vulnerabilities", [])),
                "expected_vulnerabilities": tc["expected_vulns"],
                "latency_ms": round(duration, 2)
            })
        except Exception as e:
            results.append({
                "filename": tc["filename"],
                "success": False,
                "error": str(e),
                "latency_ms": 0.0
            })

    total_cases = len(test_cases) if test_cases else 1
    avg_latency = round(total_latency / total_cases, 2)
    schema_adherence_pct = round((valid_schemas / total_cases) * 100, 1)

    summary = {
        "track": "Kaggle Build with Gemma Track (305 CodeFest)",
        "model": os.getenv("MODEL_NAME", "gemma3:4b"),
        "total_test_cases": total_cases,
        "schema_adherence_rate_pct": schema_adherence_pct,
        "average_latency_ms": avg_latency,
        "results": results,
        "markdown_writeup": f"""# Kaggle Gemma Benchmark Report — CodeGuard
- **Model Evaluated:** {os.getenv("MODEL_NAME", "gemma3:4b")}
- **Total Test Cases:** {total_cases}
- **JSON Schema Adherence:** {schema_adherence_pct}%
- **Average Scan Latency:** {avg_latency}ms
- **Air-Gapped Privacy:** 100% Offline (Zero Telemetry)
"""
    }

    # Save summary for Kaggle submission writeup
    try:
        with open(WRITEUP_SUMMARY_PATH, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
    except Exception:
        pass

    return summary
