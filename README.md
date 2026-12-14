# PURPLELAB — Integrated Cyber Security & IDS Platform (v0.4)

A local-first security operations platform: real endpoint telemetry (OS, running processes, listening TCP ports, CPU/RAM), internal private-network discovery, external HTTP/TLS posture checks, CVE/CVSS vulnerability assessment, Threat Intelligence (IOC), Live Attack Map, User Behavior Analytics (UBA), Digital Forensics with SHA-256 chain of custody, MITRE ATT&CK mapping, connected Detection → Incident → Verified Remediation pipeline, AI Security Copilot, Multi-User RBAC + TOTP MFA, tamper-evident hash-chained Audit Log, Executive HTML/Markdown/CSV/JSON reports, Backup & Restore, and Docker support.

## Clean-Start Behavior

- By default, PURPLELAB starts **100% clean** with zero pre-seeded synthetic events, assets, or alerts.
- Click **Scan This Machine** in **Endpoint Security** (or run `agents\endpoint_agent.py`) to stream real live OS, process, listening-port, CPU, and RAM telemetry from your machine.
- Optional synthetic attack drills remain available on-demand in **Live Monitoring & IDS Simulator** (always labeled `SIMULATED`).
- Your Admin Token (stored in `data\admin_token.txt`) is entered **once** in the unlock modal and remembered in `localStorage`.

## Run on Windows 10/11

1. Extract this folder and double-click `run_windows.bat`.
2. Open `http://127.0.0.1:8000` and paste the token from `data\admin_token.txt` once.
3. Optional: run the real endpoint telemetry agent in a second terminal:

```powershell
py agents\endpoint_agent.py --interval 60
```

## Run with Docker

```bash
docker compose up --build -d
```

## Optional LLM Support for AI Copilot

By default, `PURPLELAB AI Copilot` runs 100% offline using live SQLite queries. To optionally enhance natural-language answers with an external LLM grounded in your SQLite snapshot, set either `GEMINI_API_KEY` or `OPENAI_API_KEY` in `.env`.

## Run Automated Tests

```powershell
.\.venv\Scripts\python.exe tests\run_suite.py
```
