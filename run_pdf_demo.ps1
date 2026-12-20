$ErrorActionPreference = 'Stop'
$python = '.\.venv\Scripts\python.exe'

Write-Host '[1/5] Creating synthetic PDF'
& $python -m pdf_signing.create_sample
if ($LASTEXITCODE -ne 0) {
    throw 'PDF generation failed.'
}

Write-Host '[2/5] Signing PDF'
& $python -m pdf_signing.sign_report
if ($LASTEXITCODE -ne 0) {
    throw 'Digital signing failed. Check the passphrase.'
}

Write-Host '[3/5] Verifying genuine PDF'
& $python -m pdf_signing.verify_report
if ($LASTEXITCODE -ne 0) {
    throw 'Genuine PDF verification failed.'
}

Write-Host '[4/5] Creating tampered copy'
& $python -m pdf_signing.tamper_report
if ($LASTEXITCODE -ne 0) {
    throw 'Tampered copy generation failed.'
}

Write-Host '[5/5] Verifying tampered PDF'
$result = & $python -m pdf_signing.verify_report runtime\sample-report.tampered.pdf
$exitCode = $LASTEXITCODE
$result | Write-Host

if ($exitCode -eq 0) {
    throw 'Tampered PDF unexpectedly verified.'
}

if (($result -join "`n") -notmatch "'valid': False") {
    throw 'Tampered PDF rejection could not be confirmed.'
}

Write-Host 'PASS: Genuine PDF verified; tampered PDF rejected.' -ForegroundColor Green
