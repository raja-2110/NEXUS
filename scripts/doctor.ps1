Set-Location "$PSScriptRoot/.."
& .venv/Scripts/python.exe --version
node --version
& .venv/Scripts/python.exe -m pip check
foreach ($file in 'apps/dashboard/dist/index.html','apps/extension/dist/manifest.json','.local/nexus.db') {
    Write-Host $file (Test-Path $file)
}
if (Test-Path .local/nexus.db) {
    & .venv/Scripts/python.exe -c "import sqlite3; d=sqlite3.connect('file:.local/nexus.db?mode=ro',uri=True); print('Schema',d.execute('pragma user_version').fetchone()[0],d.execute('pragma quick_check').fetchone()[0])"
}
if (Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue) {
    Invoke-RestMethod http://127.0.0.1:8765/api/v1/health -TimeoutSec 3
} else { Write-Host 'Port 8765 available. Service stopped.' }
