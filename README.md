# AI Scam Shield

**Detect, Explain & Prevent Digital Scams**

AI Scam Shield is a zero-dependency web application that analyzes suspicious SMS/chat messages, emails, website URLs, and job/financial offers to identify scam indicators, explain *why* the content appears risky, and provide actionable next steps.

## Features

- **Multi-Channel Detection (`scam_engine.py`)**:
  - **Social Engineering & Phishing**: Detects artificial urgency, fear/authority impersonation, secrecy/channel-switching, credential/OTP harvesting, fake delivery alerts, and tech-support traps.
  - **URL & Domain Forensics**: Identifies typosquatted brand domains (Levenshtein distance), raw IP addresses, punycode (`xn--`) homoglyphs, `@` URL tricks, URL shorteners, and high-risk TLDs.
  - **Email Spoofing Checks**: Flags brand impersonation sent from free consumer email providers or look-alike domains.
- **Explainable Risk Assessment**:
  - 0–100 risk score gauge, threat level badge, scam category classification, inline highlighted text with tooltips, and per-signal evidence chips.
- **Actionable Safety Guidance**:
  - Tailored **What to Do**, **What to Avoid**, **If You Already Clicked or Paid**, and **Safe Verification Tip** recommendations.
- **Optional Gemini AI Enrichment**:
  - Runs 100% locally out of the box. Optionally set `GEMINI_API_KEY` (or enter it in the UI **AI Settings** modal) to add Gemini contextual reasoning.

## Quick Start

```powershell
cd "C:\Users\Jay Sah\.gemini\antigravity\scratch\ai-scam-shield"
python server.py
```

Open `http://127.0.0.1:8765` in your browser.

## Run Tests

```powershell
python -m unittest test_scam_engine.py -v
```

## Configuring `GEMINI_API_KEY` (Hybrid Engine)

AI Scam Shield uses a **hybrid engine**: deterministic rule checks run first, followed by **Gemini (`gemini-3.5-flash`)** for contextual reasoning, Hinglish/multilingual support, and plain-language explanations.

Set the key in your environment (never hardcode it in source files):

```powershell
$env:GEMINI_API_KEY="your-api-key-here"
python server.py
```

When `GEMINI_API_KEY` is set, `/api/health` reports `gemini_env_configured: true` and the UI displays **Hybrid engine: rules + Gemini AI**. If the key is absent or the API times out, the app automatically falls back to **Rules engine (AI offline)** without failing requests.

## Deploy on Render

- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `python server.py`
- **Environment Variable:** Set `GEMINI_API_KEY` in the Render dashboard (never commit it).
