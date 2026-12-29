# CodeGuard (formerly Knight Gemma) — Air-Gapped Code Security Auditor

**Powered by Google Gemma 3 via Ollama** — 100% Offline, Zero Data Leaks, MIT License · 305 CodeFest 2026

## 🛡️ Project Overview

**CodeGuard** is a **privacy-first** code security auditor that runs entirely on your local machine. Using the **Gemma 3** model loaded via **Ollama**, it scans Python, JavaScript, and shell scripts for hardcoded secrets, SQL/command injection, XSS, and insecure configurations — without sending any bytes to the cloud.

All processing happens offline: `Gemma 3` → structured JSON audit → auto-patch suggestions → split-pane interactive dashboard. Perfect for hackathons, enterprise security, or air-gapped development.

## 📦 Quick Start

1. **Install [Ollama](https://ollama.com/)** and run it.
2. **Pull the model:**
   ```bash
   ollama pull gemma3:4b
   ```
3. **Run the local server:**
   ```bash
   # Using the Vercel CLI for local development
   vercel dev
   ```
4. **Access the auditor:** Open `http://localhost:3000`

## 🎯 Features

*   **Air-gapped Scanning**: 100% local — zero network calls, zero data leaks.
*   **Auto-Patching**: Gemma suggests fixes for detected vulnerabilities.
*   **Git Diff Scanning**: Scan staged/unstaged changes directly from your repository.
*   **Split-Pane Workspace**: Edit code on the left; get security insights on the right.
*   **Risk Analysis**: Color-coded gauge (0-100) and severity breakdown (Critical/High/Medium/Low).
*   **One-Click Copy**: Copy debug prompts and patched code snippets with visual "Copied!" feedback.
*   **Modern UI**: Glassmorphism dashboard, particle background, skippable intro overlay.

## 📡 API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/api/scan-code` | POST | Scan code snippet for vulnerabilities |
| `/api/scan-git` | GET | Scan staged Git diff |
| `/api/health` | GET | Health check / telemetry status |
| `/api/supabase-history`| GET | Fetch recent scan history |

## 🛠️ Supported Vulnerability Classes

| Type | Example | Patched Pattern |
|---|---|---|
| **Hardcoded Secret** | `API_KEY = "sk-..."` | `API_KEY = os.getenv('API_KEY')` |
| **SQL Injection** | `SELECT * FROM users WHERE u = '{user}'` | Parameterized Query |
| **Command Injection** | `eval(req.body.code)` | `execFile` with arguments |
| **XSS** | `innerHTML = user_input` | `textContent = user_input` |

## 🏗️ Architecture

```mermaid
flowchart TD
    subgraph Local Environment
        A[User Code / Git Diff] --> B[Vercel Serverless API]
        B --> C[Ollama Runtime]
        C --> D[Gemma 3]
        D --> E[JSON Audit]
    end
    E --> F[Interactive Dashboard]
    F --> G[Risk Gauge + Debug Section]
    G --> H[One-Click Patch Copy]
```

## 👤 Team
**Solo Builder**: Annika Mae Pasaje
*305 CodeFest December 2026 — Build with Gemma track*
