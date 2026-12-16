$ErrorActionPreference = 'Stop'
Set-Location "$PSScriptRoot/.."
if (!(Test-Path apps/dashboard/dist/index.html)) { throw 'Run scripts/setup.ps1 first' }
Write-Host 'NEXUS http://127.0.0.1:8765/  Health http://127.0.0.1:8765/api/v1/health'
& .venv/Scripts/python.exe -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8765 --no-access-log
exit $LASTEXITCODE
