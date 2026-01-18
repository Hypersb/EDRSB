# Quick Start Installation Guide (Non-Admin User)

Write-Host "=== EDR System Quick Start Installation ===" -ForegroundColor Cyan
Write-Host ""

# Check Python
Write-Host "[Step 1/5] Checking Python..." -ForegroundColor Yellow
$pythonFound = $false
$pythonCmd = $null

foreach ($cmd in @("python", "py", "python3")) {
    try {
        $version = & $cmd --version 2>&1
        if ($version -match "Python (\d+\.\d+)") {
            $pythonCmd = $cmd
            $pythonFound = $true
            Write-Host "✓ Found: $version" -ForegroundColor Green
            break
        }
    } catch {
        # Command not found, continue to next
    }
}

if (-not $pythonFound) {
    Write-Host "✗ Python not found!" -ForegroundColor Red
    Write-Host ""
    Write-Host "Please install Python 3.10 or higher:" -ForegroundColor Yellow
    Write-Host "1. Visit: https://www.python.org/downloads/" -ForegroundColor White
    Write-Host "2. Download Python 3.12.x installer" -ForegroundColor White
    Write-Host "3. Run installer and check 'Add Python to PATH'" -ForegroundColor White
    Write-Host "4. Restart PowerShell and run this script again" -ForegroundColor White
    Write-Host ""
    Read-Host "Press Enter to exit"
    exit 1
}

# Install pip packages (user mode - no admin needed)
Write-Host "`n[Step 2/5] Installing Python packages..." -ForegroundColor Yellow

# Upgrade pip
Write-Host "Upgrading pip..." -ForegroundColor Gray
& $pythonCmd -m pip install --upgrade pip --user --quiet

# Install agent dependencies
if (Test-Path "$PSScriptRoot\..\agent\requirements.txt") {
    Write-Host "Installing agent dependencies..." -ForegroundColor Gray
    & $pythonCmd -m pip install -r "$PSScriptRoot\..\agent\requirements.txt" --user
    Write-Host "✓ Agent dependencies installed" -ForegroundColor Green
}

# Install backend dependencies  
if (Test-Path "$PSScriptRoot\..\backend\requirements.txt") {
    Write-Host "Installing backend dependencies..." -ForegroundColor Gray
    & $pythonCmd -m pip install -r "$PSScriptRoot\..\backend\requirements.txt" --user
    Write-Host "✓ Backend dependencies installed" -ForegroundColor Green
}

Write-Host "`n[Step 3/5] Checking Elasticsearch..." -ForegroundColor Yellow
try {
    $elasticCheck = Invoke-WebRequest -Uri "http://localhost:9200" -TimeoutSec 2 -ErrorAction SilentlyContinue
    Write-Host "✓ Elasticsearch is running" -ForegroundColor Green
} catch {
    Write-Host "✗ Elasticsearch not running" -ForegroundColor Yellow
    Write-Host "  For testing, you can use Docker:" -ForegroundColor Gray
    Write-Host "  docker run -d -p 9200:9200 -e 'discovery.type=single-node' -e 'xpack.security.enabled=false' elasticsearch:8.11.0" -ForegroundColor Gray
}

Write-Host "`n[Step 4/5] Checking Redis..." -ForegroundColor Yellow
try {
    $redisTest = Test-NetConnection -ComputerName localhost -Port 6379 -WarningAction SilentlyContinue -ErrorAction SilentlyContinue
    if ($redisTest.TcpTestSucceeded) {
        Write-Host "✓ Redis is running" -ForegroundColor Green
    } else {
        throw "Not running"
    }
} catch {
    Write-Host "✗ Redis not running" -ForegroundColor Yellow
    Write-Host "  For testing, you can use Docker:" -ForegroundColor Gray
    Write-Host "  docker run -d -p 6379:6379 redis:alpine" -ForegroundColor Gray
}

Write-Host "`n[Step 5/5] Verifying installation..." -ForegroundColor Yellow

# List installed packages
Write-Host "`nInstalled Python packages:" -ForegroundColor Gray
& $pythonCmd -m pip list | Select-String -Pattern "fastapi|elasticsearch|redis|psutil|pywin32|pyyaml|cryptography"

Write-Host "`n=== Installation Status ===" -ForegroundColor Cyan
Write-Host ""
Write-Host "✓ Python and pip packages installed" -ForegroundColor Green
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host ""
Write-Host "For TESTING (without admin):" -ForegroundColor White
Write-Host "-----------------------------" -ForegroundColor Gray
Write-Host "1. Run backend in test mode:" -ForegroundColor White
Write-Host "   cd backend" -ForegroundColor Gray
Write-Host "   $pythonCmd server.py" -ForegroundColor Gray
Write-Host ""
Write-Host "2. Run agent in test mode (separate terminal):" -ForegroundColor White
Write-Host "   cd agent" -ForegroundColor Gray
Write-Host "   $pythonCmd main.py" -ForegroundColor Gray
Write-Host ""
Write-Host "For PRODUCTION (requires admin):" -ForegroundColor White
Write-Host "--------------------------------" -ForegroundColor Gray
Write-Host "1. Open PowerShell as Administrator" -ForegroundColor White
Write-Host "2. Run: .\scripts\install-prerequisites.ps1" -ForegroundColor White
Write-Host "3. Follow the complete installation guide: INSTALLATION.md" -ForegroundColor White
Write-Host ""

Write-Host "Installation completed!" -ForegroundColor Green
Write-Host ""
