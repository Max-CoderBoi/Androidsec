# AndroidSec local launcher for Windows PowerShell (no Docker).
# Starts the FastAPI backend (Uvicorn) and the Next.js frontend in separate windows.
# Prerequisites: Python 3.11+, Node.js 20+, a filled-in root .env file.
# Configure MOBSF_URL and MOBSF_API_KEY in androidsec/.env for a hosted HTTPS MobSF service.

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if (-not (Test-Path (Join-Path $Root ".env"))) {
    throw ".env not found. Copy .env.example to .env and fill in the local values first."
}

# Read BACKEND_PORT from .env without printing any other value.
$BackendPort = "8001"
foreach ($line in Get-Content (Join-Path $Root ".env")) {
    if ($line -match "^\s*BACKEND_PORT\s*=\s*(\d+)\s*$") { $BackendPort = $Matches[1] }
}

$VenvDir = Join-Path $Root "backend\.venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Host "Creating Python virtual environment..." -ForegroundColor Cyan
    python -m venv $VenvDir
    & $VenvPython -m pip install -r (Join-Path $Root "backend\requirements.txt")
}

if (-not (Test-Path (Join-Path $Root "frontend\node_modules"))) {
    Write-Host "Installing frontend dependencies..." -ForegroundColor Cyan
    Push-Location (Join-Path $Root "frontend")
    try { npm install } finally { Pop-Location }
}

$BackendCommand = "Set-Location '$Root\backend'; & '$VenvPython' -m uvicorn app.main:app --host 127.0.0.1 --port $BackendPort --reload"
Start-Process powershell -ArgumentList @("-NoExit", "-Command", $BackendCommand)

$FrontendCommand = "Set-Location '$Root\frontend'; npm run dev"
Start-Process powershell -ArgumentList @("-NoExit", "-Command", $FrontendCommand)

Write-Host ""
Write-Host "AndroidSec is starting:" -ForegroundColor Green
Write-Host "  Frontend: http://localhost:3000"
Write-Host "  API docs: http://127.0.0.1:$BackendPort/docs"
Write-Host "Create the first admin with:  cd backend; .\.venv\Scripts\python.exe -m scripts.create_admin"
