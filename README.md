---
title: AEGIS AI
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: docker
app_port: 7860
pinned: false
---
# AEGIS — 3D Cyber Threat Intelligence Website & Live IOC Investigation Platform

AEGIS is an evidence-driven Cyber Threat Intelligence (CTI) and Indicators of Compromise (IOC) investigation web platform featuring explainable risk points, vulnerability detection, AbuseIPDB live enrichment with safe offline fallback/caching, full Evidence-to-Investigation traceability, and a **100% 3D Interactive Threat & Evidence Graph**.

## Setup

1. Activate the Python virtual environment (`.venv_new`):
   ```powershell
   .\.venv_new\Scripts\Activate.ps1
   ```
2. Install dependencies if needed:
   ```powershell
   pip install -r requirements.txt
   ```

## AbuseIPDB API Key Configuration (Server-Side Only)

Configure `.env` at the project root (keys are never exposed to the browser):
```env
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
ABUSEIPDB_BASE_URL=https://api.abuseipdb.com/api/v2/check
ENABLE_ABUSEIPDB_ENRICHMENT=true
```
- When `ABUSEIPDB_API_KEY` is configured and online, live ad-hoc searches query AbuseIPDB and cache results to `data/processed/live_enrichment_cache.json`.
- When offline, rate-limited (`HTTP 429`), or unkeyed, AEGIS automatically falls back to cached telemetry or deterministic offline threat & structural analysis.

## Running the Test Suite

Run all 115 tests (107 original baseline tests + 8 portal/3D/batch/security/UTF-8 tests):
```powershell
$env:PYTHONPATH="src"
.\.venv_new\Scripts\python.exe -m pytest -v
```

## Launching the AEGIS 3D Website

Start the FastAPI server from the project root:
```powershell
$env:PYTHONPATH="src"
.\.venv_new\Scripts\python.exe -m uvicorn webapp.main:app --host 127.0.0.1 --port 8000 --reload
```
Then open:
- **AEGIS 3D Threat Intelligence Website:** `http://127.0.0.1:8000/` (or `/portal`)
- **PDF Investigation Report:** `http://127.0.0.1:8000/report`
- **System Health & Security Posture:** `http://127.0.0.1:8000/health` and `/api/diagnostics`

## Demo Workflow

1. **Single IOC or Batch Dataset Investigation:** Use the **Live Investigation Input Portal** to submit any single IP/URL/domain/hash, upload a `.csv`/`.txt` dataset, or click **Generate Random Dataset** and run **Run Batch Investigation & Spawn 3D**.
2. **Explore in 3D:** Use `＋ Zoom In`, `－ Zoom Out`, `⊞ Fit All`, `↺ Reset View`, `◎ Auto-Rotate`, drag-to-orbit, Shift+drag to pan, or click any node to inspect and fly to it.
3. **Inspect Clickable Risk & Vulnerability Cards:** Click any top KPI card (**Risk Score & Points**, **Risk Level**, **Vulnerabilities Detected**, **Investigated IOCs**) to open its animated detail breakdown drawer.
4. **Audit & Security:** Review the **Evidence Traceability Ledger** (`Evidence → IOC → Risk Score → Investigation`), export a formula-neutralized CSV, and verify active security controls (CSP, XSS/SQLi/SSRF guards, rate limiting, UTF-8).
