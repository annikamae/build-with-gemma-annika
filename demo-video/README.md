# 🎬 CodeGuard — Demo Video Script & Playbook

**Target Length:** 2–3 minutes  
**Target Audience:** Hackathon Judges & Security Engineers

---

## 🎯 Script & Timing

| Timestamp | Visual Cue | Narration |
|---|---|---|
| **0:00–0:15** | Intro overlay with float particle animations | "Every line of code you ship could be a vulnerability. Meet CodeGuard — an air-gapped security auditor running locally." |
| **0:15–0:35** | Top bar, model info (`gemma3:4b`), status pills | "CodeGuard runs 100% locally with Gemma 3 via Ollama. No data leaks, no cloud dependencies. All processing stays on your machine." |
| **0:35–0:55** | Click "Load Vuln. Python", editor fills, preview syncs | "Load code into the editor. Notice the live line-numbered Code Preview that updates instantly as you edit." |
| **0:55–1:25** | Click "Run Security Audit", progress bar, risk gauge animates | "Click 'Run Security Audit'. Gemma analyzes your code locally, producing an animated Risk Score gauge and a primary fix method." |
| **1:25–1:50** | Findings cards, severity badges, "How to Debug It" | "Findings are sorted critical-first. Each item details the vulnerability, gives step-by-step debugging guides, and provides a patched snippet." |
| **1:50–2:10** | Click "Copy Fix", visual checkmark, toast popup | "One-click copy for patched code snippets with visual toast feedback. The preview panel highlights flagged lines in red." |
| **2:10–2:30** | History list, Supabase/Local Buffer status | "Recent scans are automatically archived locally with full risk metrics and severity counts." |
| **2:30–2:45** | Full workspace zoom-out | "CodeGuard: local, air-gapped security analysis for developers who value privacy." |

---

## 🛠 Setup & Recording Checklist

- [x] Resolution: 1080p, 60fps
- [x] Run `vercel dev` locally
- [x] Clear browser cache/history before recording
- [x] Confirm `gemma3:4b` model is loaded in Ollama
- [x] Test toast notifications & clipboard permissions
- [x] Upload to YouTube as **Unlisted** (or public) and link in Devpost

---

*Refer to `demo-script.html` for a full printable storyboard script.*
