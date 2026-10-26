# SecuScan OpenCode Kit — start here

This kit lets the OpenCode coding agent build the whole SecuScan project from an empty folder:
Flask backend, scanner engine, auth, admin panel, remediation engine, PDF reports, web UI, tests,
docs and a viva guide. Nine phases, each with acceptance criteria, tested automatically between phases.

## 1. Install (Windows PowerShell)
You already installed Python, Node, Git and Docker.
```
npm install -g opencode-ai
opencode --version
```
(Other install options: https://opencode.ai. If anything misbehaves in PowerShell, run the same steps inside WSL.)

## 2. Connect a model (once)
```
opencode
```
Then type `/connect`, pick a provider and paste your key. `/models` shows what you can choose.
Cost depends on the model you pick, so check pricing before a long run. The whole project is
nine long agent sessions, which can use a lot of tokens.

## 3. Run everything
1. Unzip this kit and open PowerShell inside the `secuscan-opencode-kit` folder.
2. `Set-ExecutionPolicy -Scope Process Bypass`
3. `.\scripts\run_all.ps1`

It runs `prompts/phase-00` to `phase-08` in order, runs pytest after each one, asks the agent to
repair failures (2 tries), then commits. If a phase fails, fix or rerun from it:
`.\scripts\run_all.ps1 -StartAt 3`. Linux/macOS/WSL: `bash scripts/run_all.sh`.

Interactive alternative: run `opencode` in this folder and paste:
> Read AGENTS.md. Then execute prompts/phase-00 to phase-08 in order. After each phase run
> pytest, fix failures, and commit before starting the next.

## 4. After it finishes
`README.md` (written by the agent) has run steps. Short version:
```
.venv\Scripts\python.exe scripts\seed_demo_data.py
.venv\Scripts\python.exe run.py        # then open http://127.0.0.1:5000
docker compose up -d                   # optional: DVWA on :8080, Juice Shop on :3000
```
Demo logins (local only): admin@secuscan.dev / Admin@12345 and user@student.com / Demo@12345.

## Be realistic
- "100% automated" means hands-off between phases. It does not mean error-free. Expect to
  review diffs, rerun a phase now and then, and fix small things yourselves.
- Read the code. Your teacher will ask how it works. `docs/VIVA_GUIDE.md` (generated in Phase 8)
  helps, but it does not replace understanding. Tell your guide you used an AI coding agent.
- Scan only your own apps and practice targets (DVWA, Juice Shop, testphp.vulnweb.com).
  Scanning anyone else's site without written permission is illegal.
- The agent runs commands on your PC with edit/bash permissions allowed (see `opencode.json`).
  Run it inside this folder only, and skim the git history after each phase.
- The CVE list the agent creates (`backend/app/scanner/vuln_db.json`) is small on purpose. Verify entries on NVD before relying on it.

## Files
- `AGENTS.md`: project rules OpenCode reads automatically
- `opencode.json`: permissions (delete it if your version rejects it and approve prompts by hand)
- `prompts/phase-*.md`: the nine build phases
- `scripts/run_all.ps1`, `scripts/run_all.sh`: the automation
