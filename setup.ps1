$ErrorActionPreference = 'Stop'
$launcher = Get-Command py -ErrorAction SilentlyContinue
if (-not $launcher) { throw 'Python Launcher (py.exe) not found. Install Python 3.11 or 3.12 from https://www.python.org/downloads/windows/ and enable the launcher.' }
$pythonVersion = py -3.11 --version 2>$null
if ($LASTEXITCODE -eq 0) {
    $pythonTag = '-3.11'
} else {
    $pythonVersion = py -3.12 --version 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Install Python 3.11 or 3.12 from https://www.python.org/downloads/windows/.' }
    $pythonTag = '-3.12'
}
Write-Host "Using Python $pythonVersion"
if (!(Test-Path '.venv')) { py $pythonTag -m venv .venv }
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Write-Host 'Setup complete. Next run: .\setup_pki.ps1'
