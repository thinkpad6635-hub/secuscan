<#
  SecuScan x OpenCode: runs every phase prompt in order, tests between phases.
  Usage (PowerShell, from anywhere):   .\scripts\run_all.ps1
  Resume from phase 3:                 .\scripts\run_all.ps1 -StartAt 3
  Pick a model:                        .\scripts\run_all.ps1 -Model "provider/model-name"
  If scripts are blocked:              Set-ExecutionPolicy -Scope Process Bypass
#>
param([int]$StartAt = 0, [string]$Model = $env:OC_MODEL)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

function Need($cmd) {
  if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "Missing required tool: $cmd" }
}
Need opencode; Need git
if (-not (Get-Command python -ErrorAction SilentlyContinue) -and -not (Get-Command py -ErrorAction SilentlyContinue)) {
  throw "Python not found. Install Python 3.11+ and tick 'Add python.exe to PATH'."
}
if (-not (Test-Path ".git")) { git init | Out-Null }

function Invoke-OpenCode([string]$Message, [string]$File) {
  $a = @("run", $Message)
  if ($Model) { $a += @("--model", $Model) }
  if ($File)  { $a += @("--file", $File) }
  & opencode @a
  if ($LASTEXITCODE -ne 0) { throw "opencode exited with code $LASTEXITCODE" }
}

function Get-VenvPython {
  foreach ($p in @(".venv\Scripts\python.exe", ".venv/bin/python")) { if (Test-Path $p) { return $p } }
  return $null
}

function Test-Gate {
  $py = Get-VenvPython
  if (-not $py -or -not (Test-Path "tests")) { return $true }
  & $py -m pytest -q
  return ($LASTEXITCODE -eq 0)
}

$phases = Get-ChildItem -Path "prompts" -Filter "phase-*.md" | Sort-Object Name
foreach ($p in $phases) {
  $n = [int]($p.BaseName -replace '^phase-(\d+).*', '$1')
  if ($n -lt $StartAt) { continue }

  Write-Host "`n=== $($p.Name) ===" -ForegroundColor Cyan
  Invoke-OpenCode "Execute the phase described in the attached file, following AGENTS.md. Do not start the next phase." $p.FullName

  $ok = Test-Gate
  $tries = 0
  while (-not $ok -and $tries -lt 2) {
    $tries++
    Write-Host "Tests failing, repair attempt $tries of 2..." -ForegroundColor Yellow
    Invoke-OpenCode "The test suite is failing. Run pytest, read the failures, fix the root causes in the code, and re-run until green. Never delete or weaken tests." $null
    $ok = Test-Gate
  }
  if (-not $ok) { throw "Phase $n still failing after 2 repair attempts. Fix manually, then rerun with -StartAt $n" }

  git add -A
  git diff --cached --quiet
  if ($LASTEXITCODE -ne 0) { git commit -q -m "phase ${n}: automated run" }
  Write-Host "Phase $n passed." -ForegroundColor Green
}
Write-Host "`nAll phases complete. Open README.md for run instructions." -ForegroundColor Green
