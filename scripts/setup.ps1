$ErrorActionPreference = 'Stop'
Set-Location "$PSScriptRoot/.."
function Invoke-Checked($Exe, [string[]]$Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed with exit code $LASTEXITCODE" }
}
if (!(Get-Command py -ErrorAction SilentlyContinue)) { throw 'Install Python 3.12 with the launcher from https://python.org/downloads/windows/' }
if (!(Get-Command npm.cmd -ErrorAction SilentlyContinue)) { throw 'Install Node.js 22 or 24 LTS from https://nodejs.org/' }
if ([int](node -p "process.versions.node.split('.')[0]") -lt 22) { throw 'Node.js 22+ required' }
Invoke-Checked py @('-3.12','-m','venv','.venv')
Invoke-Checked .venv/Scripts/python.exe @('-m','pip','install','-r','requirements.txt')
foreach ($app in 'dashboard','extension') {
    Invoke-Checked npm.cmd @('--prefix',"apps/$app",'ci')
    Invoke-Checked npm.cmd @('--prefix',"apps/$app",'run','build')
}
Invoke-Checked .venv/Scripts/python.exe @('-c','from apps.api.main import init; init()')
Write-Host 'Ready. Run powershell -File scripts/start.ps1'
