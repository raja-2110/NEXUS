# Local release checklist

Use a successful workflow run and match its commit to REVISION.txt in the inner ZIP. The checksum detects damaged downloads. It is not a signature.

## Install the prebuilt package on Windows

Extract the GitHub artifact into an empty directory. From that directory run these commands in PowerShell with Python 3.12 and its Windows launcher installed.

```powershell
$ErrorActionPreference = 'Stop'
$zip = Get-Item .\NEXUS-*.zip
$expected = ((Get-Content "$($zip.FullName).sha256") -split ' ')[0]
if ((Get-FileHash $zip.FullName -Algorithm SHA256).Hash -ne $expected) { throw 'Checksum mismatch' }
if (Test-Path .\NEXUS) { throw 'Choose an empty directory' }
Expand-Archive $zip.FullName .\NEXUS
Set-Location .\NEXUS
py -3.12 -m venv .venv
if ($LASTEXITCODE) { throw 'Python setup failed' }
.venv\Scripts\python.exe -m pip install -r requirements.txt
if ($LASTEXITCODE) { throw 'Package installation failed' }
powershell -File scripts/start.ps1
```

On Linux, run `sha256sum -c NEXUS-*.zip.sha256`, extract to a new directory and follow the Linux instructions in README.md. The npm commands can be skipped for prebuilt packages. Both platforms require access to the Python package registry for installation.

## Acceptance checks

- [ ] On a clean target machine record OS, browser version, Python version and revision. Confirm the dashboard opens at http://127.0.0.1:8765 and the health endpoint responds. On Windows run scripts/doctor.ps1 in a second terminal.
- [ ] Follow the README pairing steps in a fresh Chrome profile using the original extension. Deny the optional permission first and confirm no events arrive. Grant it and check a controlled navigation. Remove permission in Chrome and confirm collection stops.
- [ ] Use the pinned toolbar popup to scan a benign page and summarize it locally. Verify keyboard navigation, visible focus and text contrast on the target display.
- [ ] Test an offline private check. Enable monitoring, stop the API, navigate on a controlled page and restart the API. Confirm the queue drains without duplicate events. Disable monitoring, export and verify the absence of query strings and paths. Delete the test account.
- [ ] Run the sustained test on the target hardware. Keep the results with the revision. Record outstanding issues before wider distribution.

## Repeatable checks

A clean checkout with both apps built and Python dependencies installed can run `python -m scripts.package_rc` from the repository root using the project virtual environment. It packages committed source and the current build outputs, extracts into a temporary directory and exercises the dashboard root, account creation, pairing, ten events and stream delivery. Build immediately before packaging. CI builds from clean checkouts and also checks the browser flows. The extension browser test uses a temporary copy with pre-granted permissions.

Run `python -m scripts.endurance` for 1,000 events at 100 per minute or use the manual workflow dispatch. This test binds an ephemeral loopback port, creates a disposable database and checks ordered stream delivery against persisted record IDs and origin redaction. API and stream p95 start at request dispatch. Peak outstanding counts sent events awaiting stream delivery sampled after each POST. It does not measure browser rendering or extension queue length.

## Rollback

Stop the API, disable the extension and preserve the entire .local directory securely. Keep release directories separate. Return to the previous application directory and its matching pre-upgrade data, then load the previous extension build. Verify health and pair again if required. Restoring a backup can resurrect deleted records and credentials and discard newer activity. Never point the older legacy app at this database.

## Reconnect and duplicate-delivery checks

Use `python -m scripts.replay_soak --smoke` for two rounds or `python -m scripts.replay_soak --minutes 41` for the extended run. Use the local virtual environment without server settings. The script starts its own loopback service on a random port and creates three test accounts in a temporary database. Every three seconds each client submits five synthetic navigations twice, then reconnects from its last sequence. Each export must have the same ordered record IDs as that account's stream, the original event IDs exactly once and only that account's expected origin. The replay timer includes the original request, retry, reconnect and heartbeat. Timing excludes browser rendering.

The dashboard asks for a snapshot watermark on first connection, then resumes from its last sequence. Clients can still request full replay with numeric zero. An expired or future cursor receives resync_required with the current watermark. Reload the HTTP snapshot on this message.

## SQLite backup and recovery

For the single-machine version, run the following from the repository root with the project virtual environment active. Use an existing access-controlled directory on encrypted storage. Choose a different filename for each snapshot. Keep recovery files outside the project and away from synced folders. Use the same NEXUS_DB setting as the service or add `--source path/to/nexus.db`.

```sh
python -m scripts.local_backup /secure/nexus-recovery.db
python -m scripts.local_backup /secure/nexus-recovery.db --verify
```

The SQLite backup API includes committed transactions from the write-ahead log. It can run while NEXUS is online. The tool checks the schema, integrity and foreign keys, removes expired records, session and device credentials, invitations and replay history, disables network checks, cancels pending lookups, compacts the copy and verifies it again. Publishing the snapshot requires a filesystem supporting hard links. An existing destination is never overwritten.

Recovery files are **not encrypted** by this tool. They still contain emails, password hashes, retained activity and preferences. Store the printed SHA-256 separately and compare it before recovery. Only open backups you trust. Expire copies promptly, including after a user requests deletion.

To rehearse recovery, verify the copy, duplicate it to a fresh private directory without any database sidecar files, point NEXUS_DB at that duplicate and start the service on loopback. Avoid overwriting a running database. Check account access and history. Log in again and pair each device from scratch. A backup can restore old passwords and previously deleted records. Review retention and authorization before replacing the original. PostgreSQL deployments use the [Compose backup procedure](compose.md).
