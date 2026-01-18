# EDR System Prerequisites Installation Script
# Run this script as Administrator

param(
    [switch]$SkipPython,
    [switch]$SkipElasticsearch,
    [switch]$SkipRedis,
    [switch]$InstallDependenciesOnly
)

Write-Host "=== EDR System Prerequisites Installation ===" -ForegroundColor Cyan
Write-Host ""

# Check if running as Administrator
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "ERROR: This script must be run as Administrator!" -ForegroundColor Red
    Write-Host "Right-click PowerShell and select 'Run as Administrator', then run this script again." -ForegroundColor Yellow
    exit 1
}

$ErrorActionPreference = "Stop"
$ProgressPreference = 'SilentlyContinue'

# Create downloads directory
$downloadsDir = "$PSScriptRoot\..\downloads"
if (-not (Test-Path $downloadsDir)) {
    New-Item -ItemType Directory -Path $downloadsDir -Force | Out-Null
}

# Function to check if Python is installed
function Test-PythonInstalled {
    try {
        $pythonVersion = & python --version 2>&1
        if ($pythonVersion -match "Python (\d+\.\d+)") {
            $version = [version]$matches[1]
            if ($version -ge [version]"3.10") {
                Write-Host "✓ Python $version is already installed" -ForegroundColor Green
                return $true
            }
        }
    } catch {}
    return $false
}

# Install Python
if (-not $SkipPython -and -not $InstallDependenciesOnly) {
    Write-Host "`n[1/5] Installing Python 3.12..." -ForegroundColor Yellow
    
    if (Test-PythonInstalled) {
        Write-Host "Skipping Python installation." -ForegroundColor Gray
    } else {
        Write-Host "Downloading Python 3.12.1..." -ForegroundColor Gray
        $pythonInstaller = "$downloadsDir\python-3.12.1-amd64.exe"
        
        if (-not (Test-Path $pythonInstaller)) {
            Invoke-WebRequest -Uri "https://www.python.org/ftp/python/3.12.1/python-3.12.1-amd64.exe" `
                -OutFile $pythonInstaller -UseBasicParsing
        }
        
        Write-Host "Installing Python (this may take a few minutes)..." -ForegroundColor Gray
        Start-Process -FilePath $pythonInstaller -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_pip=1" -Wait
        
        # Refresh environment variables
        $env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
        
        Write-Host "✓ Python installed successfully" -ForegroundColor Green
    }
}

# Install Chocolatey (for easier package management)
Write-Host "`n[2/5] Setting up Chocolatey package manager..." -ForegroundColor Yellow
try {
    $chocoCmd = Get-Command choco -ErrorAction SilentlyContinue
    if ($chocoCmd) {
        Write-Host "✓ Chocolatey is already installed" -ForegroundColor Green
    } else {
        Write-Host "Installing Chocolatey..." -ForegroundColor Gray
        Set-ExecutionPolicy Bypass -Scope Process -Force
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072
        Invoke-Expression ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))
        
        # Refresh environment
        $env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
        Write-Host "✓ Chocolatey installed successfully" -ForegroundColor Green
    }
} catch {
    Write-Host "! Chocolatey installation skipped (optional)" -ForegroundColor Yellow
}

# Install Elasticsearch
if (-not $SkipElasticsearch -and -not $InstallDependenciesOnly) {
    Write-Host "`n[3/5] Installing Elasticsearch..." -ForegroundColor Yellow
    
    $elasticService = Get-Service -Name "Elasticsearch" -ErrorAction SilentlyContinue
    if ($elasticService) {
        Write-Host "✓ Elasticsearch service already exists" -ForegroundColor Green
    } else {
        Write-Host "Downloading Elasticsearch 8.11.0..." -ForegroundColor Gray
        $elasticZip = "$downloadsDir\elasticsearch-8.11.0-windows-x86_64.zip"
        
        if (-not (Test-Path $elasticZip)) {
            Invoke-WebRequest -Uri "https://artifacts.elastic.co/downloads/elasticsearch/elasticsearch-8.11.0-windows-x86_64.zip" `
                -OutFile $elasticZip -UseBasicParsing
        }
        
        Write-Host "Extracting Elasticsearch..." -ForegroundColor Gray
        $elasticPath = "C:\elasticsearch"
        if (-not (Test-Path $elasticPath)) {
            Expand-Archive -Path $elasticZip -DestinationPath $elasticPath -Force
        }
        
        Write-Host "Configuring Elasticsearch..." -ForegroundColor Gray
        $elasticConfig = "$elasticPath\elasticsearch-8.11.0\config\elasticsearch.yml"
        
        # Backup original config
        if (-not (Test-Path "$elasticConfig.backup")) {
            Copy-Item $elasticConfig "$elasticConfig.backup"
        }
        
        # Add basic configuration
        Add-Content -Path $elasticConfig -Value @"

# EDR Configuration
cluster.name: edr-cluster
node.name: edr-node-1
network.host: 0.0.0.0
http.port: 9200
xpack.security.enabled: true
"@
        
        Write-Host "Installing Elasticsearch as Windows service..." -ForegroundColor Gray
        Set-Location "$elasticPath\elasticsearch-8.11.0\bin"
        & .\elasticsearch-service.bat install
        
        Write-Host "✓ Elasticsearch installed (not started yet)" -ForegroundColor Green
        Write-Host "  Note: Start with: Start-Service Elasticsearch" -ForegroundColor Gray
    }
}

# Install Redis
if (-not $SkipRedis -and -not $InstallDependenciesOnly) {
    Write-Host "`n[4/5] Installing Redis..." -ForegroundColor Yellow
    
    $redisService = Get-Service -Name "Redis" -ErrorAction SilentlyContinue
    if ($redisService) {
        Write-Host "✓ Redis service already exists" -ForegroundColor Green
    } else {
        Write-Host "Redis requires manual installation on Windows." -ForegroundColor Yellow
        Write-Host "Options:" -ForegroundColor Gray
        Write-Host "  1. Use WSL2 with Redis: wsl --install, then sudo apt-get install redis-server" -ForegroundColor Gray
        Write-Host "  2. Use Memurai (Redis-compatible for Windows): https://www.memurai.com/" -ForegroundColor Gray
        Write-Host "  3. Use Docker: docker run -d -p 6379:6379 redis:alpine" -ForegroundColor Gray
        Write-Host "  4. Download from: https://github.com/tporadowski/redis/releases" -ForegroundColor Gray
    }
}

# Install Python dependencies
Write-Host "`n[5/5] Installing Python dependencies..." -ForegroundColor Yellow

# Agent dependencies
if (Test-Path "$PSScriptRoot\..\agent\requirements.txt") {
    Write-Host "Installing agent dependencies..." -ForegroundColor Gray
    Set-Location "$PSScriptRoot\..\agent"
    & python -m pip install --upgrade pip setuptools wheel
    & python -m pip install -r requirements.txt
    Write-Host "✓ Agent dependencies installed" -ForegroundColor Green
}

# Backend dependencies
if (Test-Path "$PSScriptRoot\..\backend\requirements.txt") {
    Write-Host "Installing backend dependencies..." -ForegroundColor Gray
    Set-Location "$PSScriptRoot\..\backend"
    & python -m pip install --upgrade pip setuptools wheel
    & python -m pip install -r requirements.txt
    Write-Host "✓ Backend dependencies installed" -ForegroundColor Green
}

# Install NSSM (for Windows service management)
Write-Host "`nInstalling NSSM (Non-Sucking Service Manager)..." -ForegroundColor Yellow
$nssmPath = "C:\Program Files\nssm"
if (Test-Path "$nssmPath\nssm.exe") {
    Write-Host "✓ NSSM is already installed" -ForegroundColor Green
} else {
    try {
        Write-Host "Downloading NSSM..." -ForegroundColor Gray
        $nssmZip = "$downloadsDir\nssm-2.24.zip"
        if (-not (Test-Path $nssmZip)) {
            Invoke-WebRequest -Uri "https://nssm.cc/release/nssm-2.24.zip" -OutFile $nssmZip -UseBasicParsing
        }
        
        Write-Host "Extracting NSSM..." -ForegroundColor Gray
        Expand-Archive -Path $nssmZip -DestinationPath $downloadsDir -Force
        
        # Copy to Program Files
        New-Item -ItemType Directory -Path $nssmPath -Force | Out-Null
        Copy-Item "$downloadsDir\nssm-2.24\win64\nssm.exe" "$nssmPath\" -Force
        
        # Add to PATH
        $currentPath = [Environment]::GetEnvironmentVariable("Path", "Machine")
        if ($currentPath -notlike "*$nssmPath*") {
            [Environment]::SetEnvironmentVariable("Path", "$currentPath;$nssmPath", "Machine")
            $env:Path += ";$nssmPath"
        }
        
        Write-Host "✓ NSSM installed successfully" -ForegroundColor Green
    } catch {
        Write-Host "! NSSM installation failed (optional): $_" -ForegroundColor Yellow
    }
}

# Summary
Write-Host "`n=== Installation Summary ===" -ForegroundColor Cyan
Write-Host ""

$pythonInstalled = Test-PythonInstalled
$elasticExists = Test-Path "C:\elasticsearch\elasticsearch-8.11.0"
$nssmExists = Test-Path "C:\Program Files\nssm\nssm.exe"

Write-Host "Python 3.10+:      $(if($pythonInstalled){'✓ Installed'}else{'✗ Not installed'})" -ForegroundColor $(if($pythonInstalled){'Green'}else{'Red'})
Write-Host "Elasticsearch:     $(if($elasticExists){'✓ Installed'}else{'✗ Not installed'})" -ForegroundColor $(if($elasticExists){'Green'}else{'Yellow'})
Write-Host "Redis:             Manual installation required" -ForegroundColor Yellow
Write-Host "NSSM:              $(if($nssmExists){'✓ Installed'}else{'✗ Not installed'})" -ForegroundColor $(if($nssmExists){'Green'}else{'Yellow'})
Write-Host "Python packages:   Check above output" -ForegroundColor Gray

Write-Host "`n=== Next Steps ===" -ForegroundColor Cyan
Write-Host ""
Write-Host "1. Install Redis (see options above)" -ForegroundColor White
Write-Host "2. Start Elasticsearch:" -ForegroundColor White
Write-Host "   Start-Service Elasticsearch" -ForegroundColor Gray
Write-Host ""
Write-Host "3. Download and install Sysmon:" -ForegroundColor White
Write-Host "   Invoke-WebRequest -Uri https://live.sysinternals.com/Sysmon64.exe -OutFile Sysmon64.exe" -ForegroundColor Gray
Write-Host "   .\Sysmon64.exe -accepteula -i config\sysmon-config.xml" -ForegroundColor Gray
Write-Host ""
Write-Host "4. Download and install OSQuery:" -ForegroundColor White
Write-Host "   https://osquery.io/downloads/" -ForegroundColor Gray
Write-Host ""
Write-Host "5. Configure the backend:" -ForegroundColor White
Write-Host "   Edit backend\config\server_config.yaml" -ForegroundColor Gray
Write-Host ""
Write-Host "6. Start the backend server:" -ForegroundColor White
Write-Host "   cd backend" -ForegroundColor Gray
Write-Host "   python server.py" -ForegroundColor Gray
Write-Host ""
Write-Host "7. Install and start the agent:" -ForegroundColor White
Write-Host "   cd scripts" -ForegroundColor Gray
Write-Host "   .\deploy.ps1 -Component Agent -ServerUrl https://localhost:8443 -ApiKey your-key" -ForegroundColor Gray
Write-Host ""

Write-Host "Installation script completed!" -ForegroundColor Green
