$ErrorActionPreference = 'Stop'
if (!(Test-Path '.venv\Scripts\python.exe')) { throw 'Run .\setup.ps1 first.' }
.\.venv\Scripts\python.exe -m pki.cli init
if ($LASTEXITCODE -ne 0) { throw 'PKI initialization failed.' }
Write-Host 'PKI created. Keep runtime\offline-root\private offline and never upload runtime/.'
