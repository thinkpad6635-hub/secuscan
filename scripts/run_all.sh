#!/usr/bin/env bash
# SecuScan x OpenCode: runs every phase prompt in order, tests between phases.
# Usage: bash scripts/run_all.sh [start_phase]      Optional: OC_MODEL="provider/model"
set -euo pipefail
cd "$(dirname "$0")/.."
START="${1:-0}"

command -v opencode >/dev/null || { echo "Missing: opencode"; exit 1; }
command -v git >/dev/null || { echo "Missing: git"; exit 1; }
[ -d .git ] || git init >/dev/null

oc() { # oc "message" [file]
  local args=(run "$1")
  [ -n "${OC_MODEL:-}" ] && args+=(--model "$OC_MODEL")
  [ -n "${2:-}" ] && args+=(--file "$2")
  opencode "${args[@]}"
}
gate() {
  local py=""
  for p in .venv/bin/python .venv/Scripts/python.exe; do [ -x "$p" ] && py="$p" && break; done
  [ -z "$py" ] || [ ! -d tests ] && return 0
  "$py" -m pytest -q
}

for f in prompts/phase-*.md; do
  n=$((10#$(basename "$f" | sed -E 's/^phase-([0-9]+).*/\1/')))
  [ "$n" -lt "$START" ] && continue
  echo; echo "=== $f ==="
  oc "Execute the phase described in the attached file, following AGENTS.md. Do not start the next phase." "$f"
  tries=0
  until gate; do
    tries=$((tries+1))
    [ "$tries" -gt 2 ] && { echo "Phase $n still failing. Fix manually, rerun with: bash scripts/run_all.sh $n"; exit 1; }
    echo "Tests failing, repair attempt $tries of 2..."
    oc "The test suite is failing. Run pytest, read the failures, fix the root causes in the code, and re-run until green. Never delete or weaken tests."
  done
  git add -A
  git diff --cached --quiet || git commit -q -m "phase ${n}: automated run"
  echo "Phase $n passed."
done
echo "All phases complete. Open README.md for run instructions."
