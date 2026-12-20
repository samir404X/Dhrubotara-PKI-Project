param(
  [ValidateSet('mohammadpur','banasree','jatrabari','dhanmondi')]
  [string]$Branch = 'mohammadpur'
)
$ErrorActionPreference = 'Stop'
.\.venv\Scripts\python.exe -m client.upload $Branch
