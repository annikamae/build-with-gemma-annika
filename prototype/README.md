# Knight Gemma — Local Zero-Leak Code & PR Security Auditor

**Powered by Google Gemma 3 via Ollama** — 100% Offline, Zero Data Leaks, MIT License · 305 CodeFest 2026

## 🛡️ Project Overview

Knight Gemma is a **privacy-first** code security auditor that runs entirely on your local machine. Using the open-weight **CodeGemma** model loaded via **Ollama**, it scans Python, JavaScript, and Git diffs for hardcoded secrets, SQL/command injection, XSS, and insecure configurations — without sending any bytes to the cloud.

All processing happens offline: `CodeGemma` → structured JSON audit → auto-patch suggestions → diff viewer. Perfect for hackathons, enterprise security, or air-gapped development.

## 📦 Quick Start (Windows)

1. **Install [Ollama](https://ollama.com/)** and run it (it starts as a tray app)
2. **Pull the model:**
   ```powershell
   ollama pull gemma3:4b
   ```
3. **Clone / open this repo** and open a PowerShell terminal in `prototype/backend/`
4. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
5. **Start the backend:**
   ```powershell
   # Normal (requires Ollama running):
   python main.py
   
   # Demo mode (pre-cached results, no Ollama needed):
   $env:DEMO_MODE="true"; python main.py
   ```
6. **Open the dashboard:** navigate to `http://localhost:8000` in your browser
7. **Or open the static dashboard directly:** `open prototype/frontend/index.html`

## 🎯 Features

- **Air-gapped Scanning**: 100% local — no external calls, no data leaks
- **Auto-Patching**: Gemma suggests fixes for detected vulnerabilities
- **Demo Mode**: Pre-cached audit results for testing without local AI setup
- **Git Diff Scanning**: Scan staged/unstaged changes directly from your repo
- **Multi-Language Support**: Python, JavaScript, shell scripts
- **Risk Score Gauge**: 0-100 color-coded (green/yellow/red)
- **Severity Badges**: CRITICAL / HIGH / MEDIUM / LOW
- **Copy Fix**: One-click copy of auto-patched code

## 📡 API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/api/scan-code` | POST | Scan a code snippet for vulnerabilities |
| `/api/scan-git` | GET | Scan staged Git diff for vulnerabilities |
| `/health` | GET | Health check (returns `{"status":"ok"}`) |

### `/api/scan-code`

```json
POST { "code": "<your code snippet>" }
```

Returns:
```json
{
  "risk_score": 0-100,
  "summary": "Human-readable summary of findings",
  "vulnerabilities": [
    {
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "type": "Hardcoded Secret / SQL Injection / Command Injection / XSS / Insecure Config",
      "line": int,
      "explanation": "What's wrong and why",
      "patched_code": "Suggested fix with vulnerability removed"
    }
  ]
}
```

### `/api/scan-git`

Runs `git diff --staged` (or `git diff` for unstaged) and sends the diff to the AI auditor.

### Demo Mode

Set `DEMO_MODE=true` environment variable to return pre-cached results without requiring Ollama. Useful for presentations and judging demos.

## 🛠️ Supported Vulnerability Classes

| Type | Example | Patched Pattern |
|---|---|---|
| **Hardcoded Secret / Token** | `API_KEY = "sk-..."` | `API_KEY = os.getenv('API_KEY')` |
| **SQL Injection** | `f"SELECT * FROM users WHERE username = '{username}'"` | `cursor.execute('SELECT * FROM users WHERE username = ? AND password = ?', (username, password))` |
| **Command Injection** | `exec(\`ping -c 1 ${host}\`)` | `execFile('ping', ['-c', '1', host], ...)` |
| **XSS** | `innerHTML = userInput` | `textContent = userInput` or `sanitizeHtml(userInput)` |
| **Insecure CORS Config** | `allow_origins: ["*"]` | Restrict to specific trusted origins |

## 📊 Sample Gemma JSON Security Report

<details>
<summary>▶️ View a sample audit report from CodeGemma</summary>

```json
{
  "risk_score": 85,
  "summary": "Detected hardcoded API key and SQL injection vulnerability.",
  "vulnerabilities": [
    {
      "severity": "CRITICAL",
      "type": "Hardcoded Secret",
      "line": 5,
      "explanation": "API key found directly in source code. This credential could be exposed if the code is shared or committed to a repository.",
      "patched_code": "API_KEY = os.getenv('API_KEY')"
    },
    {
      "severity": "CRITICAL",
      "type": "SQL Injection",
      "line": 14,
      "explanation": "User input is interpolated directly into a SQL query without parameterization, enabling injection attacks.",
      "patched_code": "cursor.execute('SELECT * FROM users WHERE username = ? AND password = ?', (username, password))"
    }
  ]
}
```
</details>

## 🏗️ Architecture

```mermaid
flowchart TD
    subgraph Local Environment [Your Machine]
        A[Developer Code / Git Diff] --> B[FastAPI Backend]
        B --> C[Ollama Runtime]
        C --> D[CodeGemma (open weights)]
        D --> E[Structured JSON Audit]
    end
    E --> F[Knight Gemma Dashboard]
    F --> G[Risk Gauge + Severity Badges]
    G --> H[Auto-Patch Diff Viewer]

    style Local Environment fill:#0e0b16,stroke:#8b5cf6
    style FastAPI fill:#171227,stroke:#7c3aed
    style Ollama fill:#2a2245,stroke:#a78bfa
    style CodeGemma fill:#8b5cf6,stroke:#f472b6
    style Dashboard fill:#1e1b4b,stroke:#d946ef
```

## 📦 Project Structure

```
prototype/
├── backend/          # FastAPI + Ollama integration
│   ├── main.py       # Scanner endpoints
│   ├── requirements.txt
│   └── .env.example
├── frontend/         # Knight Gemma web dashboard
│   └── index.html    # Vanilla JS / Tailwind / Canvas particles
└── samples/          # Vulnerable code samples for demo
    ├── vulnerable_auth.py
    └── vulnerable_api.js
```

## 📝 Submission Docs

- **Root README.md** — Awesome-README style with shields.io badges, Mermaid flowcharts, collapsible sections
- **devpost/README.md** — Devpost fields: Elevator Pitch, Inspiration, What it does, How we built it, Challenges, Accomplishments, What we learned, What's next, Built With

## 👤 Team

**Solo Builder**: Annika Mae Pasaje

305 CodeFest December 2026 — Build with Gemma track

---

*Knight Gemma: Because your code — and your secrets — should stay local.*