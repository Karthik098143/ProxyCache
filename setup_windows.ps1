# ProxyCache Windows Setup Script
# Run from the ProxyCache directory in PowerShell

Write-Host "=== ProxyCache Windows Setup ===" -ForegroundColor Cyan

if (-not (Test-Path ".venv")) {
    Write-Host "Creating Python virtual environment..." -ForegroundColor Yellow
    python -m venv --system-site-packages .venv
}

Write-Host "Installing dependencies..." -ForegroundColor Yellow
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Created .env from .env.example" -ForegroundColor Green
}

Write-Host "Initializing database and data directories..." -ForegroundColor Yellow
.\.venv\Scripts\python.exe -c "from database.db_manager import DatabaseManager; from config.settings import load_settings; s = load_settings(); db = DatabaseManager(s.db_path); db.initialize()"

Write-Host ""
Write-Host "Setup complete!" -ForegroundColor Green
Write-Host "Terminal 1 (Proxy Server): .\.venv\Scripts\python.exe main.py" -ForegroundColor Cyan
Write-Host "Terminal 2 (Dashboard):    .\.venv\Scripts\python.exe -m streamlit run app.py" -ForegroundColor Cyan
