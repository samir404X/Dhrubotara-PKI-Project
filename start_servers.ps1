$ErrorActionPreference = 'Stop'
if (!(Test-Path '.venv\Scripts\python.exe')) { throw 'Run .\setup.ps1 first.' }
.\.venv\Scripts\python.exe -m app.server
