<h1 align="center">🛡️ CodeGuard — AI Security Auditor</h1>
<h3 align="center"><em>100% air-gapped, local AI code security analysis powered by Google Gemma 3 via Ollama</em></h3>

---

## 🚀 Quick Start

```bash
# 1. Clone
git clone https://github.com/annikamae/build-with-gemma-annika.git
cd build-with-gemma-annika

# 2. Install Ollama + Gemma 3
# https://ollama.com
ollama pull gemma3:4b

# 3. Run locally
npm install
vercel dev   # or: python -m http.server 8000 in public/
```

Open **http://localhost:3000** (or :8000). Paste code → click **Run Security Audit**.

---

## 🗺 Repository Map

```
build-with-gemma-annika/
├── README.md                ← project overview (this file)
├── public/
│   ├── index.html           ← single-page split-pane UI
│   ├── styles.css           ← compiled Tailwind CSS (no CDN warning)
│   └── meta.json            ← project metadata
├── api/
│   └── index.py             ← Vercel serverless backend (Gemma inference + Supabase)
├── vercel.json              ← rewrites /api/(.*) → /api/index.py
├── devpost/                 ← Devpost submission guide
├── prototype/               ← setup & judging guide
├── presentation/            ← pitch deck structure
└── demo-video/              ← demo video script & recording playbook
```

---

## 📋 What CodeGuard Does

**CodeGuard** is a local, air-gapped code security auditor. You paste code into the left pane, click **Run Security Audit**, and the right pane instantly shows:

1. **Risk Score (0–100)** — conic-gradient gauge, color-coded by severity
2. **Severity Summary** — Critical / High / Medium / Low badges
3. **Findings List** — grouped by severity, each with:
   - Vulnerability title, type, and description
   - **How to Debug It** — concrete reproduction, inspection, and verification steps
   - **Copy Fix** — one-click copy of a patched code snippet with visual "Copied!" feedback
4. **Code Snippet Preview** — line-numbered preview with red-highlighted flagged lines
5. **Recent Scans** — local history with risk score, severity counts, and timestamps

All inference runs locally via Ollama (`gemma3:4b`). No code leaves your machine.

---

## 🔧 How We Built It

| Layer | Tech | Purpose |
|-------|------|---------|
| **Frontend** | Vanilla HTML + compiled Tailwind CSS (`public/styles.css`) | Split-pane glassmorphism UI, 5s intro overlay (skippable), particle canvas, local scan history (localStorage) |
| **Backend** | Python serverless (`api/index.py`) on Vercel | Routes to Ollama for Gemma 3 inference; Supabase telemetry |
| **AI Model** | Google Gemma 3 (`gemma3:4b`) via Ollama | Local, air-gapped vulnerability analysis |
| **Database** | Supabase (optional) | Scan history persistence; falls back to local buffer |
| **Hosting** | Vercel | Static frontend + serverless API rewrites |

**Key Design Decisions:**
- **Demo-safe fallback** — if /api/* is slow or unreachable, the UI falls back to a built-in rule engine (clearly labelled) so it never stays blank
- **No Tailwind CDN** — compiled CSS eliminates the production warning
- **Split-pane layout** — `grid-template-columns: minmax(0, 1.05fr) minmax(0, 0.95fr)` keeps editor and results side-by-side on desktop, stacking on mobile
- **`overflow: hidden`** on glass cards prevents border/gradient bleed
- **`tabular-nums`** on all numeric displays for clean alignment

---

## 🧗 Challenges We Ran Into

- **Tab switching UX** — Initial tabbed layout confused users; refactored to a single scrollable split-pane for better spatial awareness.
- **Code preview sync** — Ensuring the line-numbered preview highlighted flagged lines correctly required fallback logic (line number → code snippet matching).
- **Layout clipping** — Risk Analysis gauge was getting clipped at the bottom; fixed by removing fixed-height constraints on the right column.

---

## 🏅 Accomplishments

- Fully functional end-to-end AI security auditor running 100% locally
- Zero cloud dependencies for inference — true air-gapped operation
- Modern glassmorphism UI with particle background, skippable intro overlay, animated risk gauge, and Copy Fix toast
- One-click copy of patched code snippets with visual feedback

---

## 📚 What We Learned

- **Prompt engineering is 90% testing** — getting Gemma 3 to return structured vulnerability JSON required extensive prompt tuning.
- **Whitespace is design** — increasing spacing (`space-y-16`, `gap-20px`) dramatically improved readability.
- **Local-first AI** is viable for security tools where data privacy is non-negotiable.

---

## 🔮 What's Next

- **Next week:** Support for more languages (Go, Rust, Java)
- **Next month:** VS Code extension for inline scanning
- **The dream:** Default security auditor for every dev environment

---

## 👥 Team

| Name | Role | Owned |
|------|------|-------|
| Annika Mae Pasaje | Full-stack + AI | Frontend UI, backend API, Gemma integration, deployment |

---

## 📁 Supporting Guides

| Guide | Path | Contents |
|-------|------|----------|
| Devpost Submission | [devpost/README.md](devpost/README.md) | Step-by-step submission + write-up template |
| Prototype Setup | [prototype/README.md](prototype/README.md) | Setup docs, .env safety, judge-proof fallbacks |
| Presentation | [presentation/README.md](presentation/README.md) | 8-slide pitch structure, timing, Q&A prep |
| Demo Video | [demo-video/README.md](demo-video/README.md) | Timestamped script, recording & upload checklist |

---

## ✅ Submission Checklist

- [x] Repository is public
- [x] Main README filled in
- [x] Code pushed and runs locally
- [x] Devpost guide completed
- [x] Prototype setup documented
- [x] Slides ready
- [x] Demo video script prepared
- [ ] All links tested in incognito mode
- [ ] Submitted on Devpost before deadline

---

<p align="center"><strong>Built with ❤️ for the Hackathon — powered by Google Gemma 3 & Ollama</strong></p>