# One-line run:  powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/let-the-dreamers-rise/pqcutover/main/tools/research/run_research.ps1 | iex"
$ErrorActionPreference = "Stop"
$out = Join-Path $env:USERPROFILE "OneDrive\Desktop\GRANTS\pq-research"
New-Item -ItemType Directory -Force -Path $out | Out-Null
$py = Join-Path $out "run_research.py"
irm "https://raw.githubusercontent.com/let-the-dreamers-rise/pqcutover/main/tools/research/run_research.py" -OutFile $py
python -m pip install --quiet --upgrade anthropic
if (-not $env:ANTHROPIC_API_KEY) { Write-Host "ANTHROPIC_API_KEY not set. Trying 'ant auth login' profile if you have one..." }
python $py $out
