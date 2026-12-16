param([switch]$Browser)
$ErrorActionPreference = 'Stop'
Set-Location "$PSScriptRoot/.."
& .venv/Scripts/python.exe -m pytest apps/api -q
if ($LASTEXITCODE) { exit $LASTEXITCODE }
foreach ($app in 'dashboard','extension') {
    npm.cmd --prefix "apps/$app" run build
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    npm.cmd --prefix "apps/$app" test
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
if ($Browser) {
    & apps/extension/node_modules/.bin/playwright.cmd install chromium
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    node apps/extension/browser.cjs --dashboard
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    node apps/extension/browser.cjs --fixture-permissions
    exit $LASTEXITCODE
}
