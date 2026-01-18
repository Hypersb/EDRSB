# EDR System Deployment Script
# PowerShell script for automated deployment

<#
.SYNOPSIS
    Deploys the EDRSB EDR system components

.DESCRIPTION
    This script automates the deployment of:
    - Sysmon with EDR configuration
    - OSQuery
    - EDR Agent
    - Backend server (optional)

.PARAMETER Component
    Which component to deploy: Agent, Backend, Sysmon, OSQuery, All

.PARAMETER ServerUrl
    Backend server URL for agent configuration

.PARAMETER ApiKey
    API key for agent authentication

.EXAMPLE
    .\deploy.ps1 -Component Agent -ServerUrl "https://edr.corp.local:8443" -ApiKey "your-api-key"

.EXAMPLE
    .\deploy.ps1 -Component All -ServerUrl "https://edr.corp.local:8443"
#>

param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("Agent", "Backend", "Sysmon", "OSQuery", "All")]
    [string]$Component,
    
    [Parameter(Mandatory=$false)]
    [string]$ServerUrl = "",
    
    [Parameter(Mandatory=$false)]
    [string]$ApiKey = ""
)

# Requires elevation
#Requires -RunAsAdministrator

$ErrorActionPreference = "Stop"

# Configuration
$SYSMON_URL = "https://live.sysinternals.com/Sysmon64.exe"
$SYSMON_CONFIG = "..\config\sysmon-config.xml"
$OSQUERY_URL = "https://pkg.osquery.io/windows/osquery-5.10.2.msi"
$AGENT_PATH = "..\agent"
$BACKEND_PATH = "..\backend"

# Colors for output
function Write-Success { Write-Host $args -ForegroundColor Green }
function Write-Info { Write-Host $args -ForegroundColor Cyan }
function Write-Warning { Write-Host $args -ForegroundColor Yellow }
function Write-Error { Write-Host $args -ForegroundColor Red }

Write-Info "=========================================="
Write-Info "  EDR System Deployment Script"
Write-Info "=========================================="
Write-Info ""

# Check prerequisites
function Test-Prerequisites {
    Write-Info "Checking prerequisites..."
    
    # Check Python
    try {
        $pythonVersion = python --version 2>&1
        if ($pythonVersion -match "Python 3\.([0-9]+)") {
            $minor = [int]$Matches[1]
            if ($minor -lt 10) {
                Write-Error "Python 3.10+ required. Found: $pythonVersion"
                exit 1
            }
        }
        Write-Success "✓ Python: $pythonVersion"
    } catch {
        Write-Error "Python not found. Please install Python 3.10+"
        exit 1
    }
    
    # Check Administrator
    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Write-Error "This script must be run as Administrator"
        exit 1
    }
    Write-Success "✓ Running as Administrator"
    
    Write-Info ""
}

# Install Sysmon
function Install-Sysmon {
    Write-Info "Installing Sysmon..."
    
    # Check if already installed
    $sysmonService = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
    if ($sysmonService) {
        Write-Warning "Sysmon already installed. Updating configuration..."
        & Sysmon64.exe -c $SYSMON_CONFIG
        Write-Success "✓ Sysmon configuration updated"
        return
    }
    
    # Download Sysmon
    Write-Info "Downloading Sysmon..."
    $sysmonPath = "$env:TEMP\Sysmon64.exe"
    Invoke-WebRequest -Uri $SYSMON_URL -OutFile $sysmonPath
    
    # Install with config
    Write-Info "Installing Sysmon with EDR configuration..."
    & $sysmonPath -accepteula -i $SYSMON_CONFIG
    
    if ($LASTEXITCODE -eq 0) {
        Write-Success "✓ Sysmon installed successfully"
    } else {
        Write-Error "Failed to install Sysmon"
        exit 1
    }
    
    # Verify installation
    $sysmonService = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
    if ($sysmonService -and $sysmonService.Status -eq 'Running') {
        Write-Success "✓ Sysmon service is running"
    } else {
        Write-Error "Sysmon service not running"
        exit 1
    }
}

# Install OSQuery
function Install-OSQuery {
    Write-Info "Installing OSQuery..."
    
    # Check if already installed
    $osqueryPath = "C:\Program Files\osquery\osqueryi.exe"
    if (Test-Path $osqueryPath) {
        Write-Warning "OSQuery already installed"
        Write-Success "✓ OSQuery found at: $osqueryPath"
        return
    }
    
    # Download OSQuery
    Write-Info "Downloading OSQuery..."
    $osqueryMsi = "$env:TEMP\osquery.msi"
    Invoke-WebRequest -Uri $OSQUERY_URL -OutFile $osqueryMsi
    
    # Install
    Write-Info "Installing OSQuery..."
    Start-Process msiexec.exe -ArgumentList "/i `"$osqueryMsi`" /quiet /norestart" -Wait
    
    if (Test-Path $osqueryPath) {
        Write-Success "✓ OSQuery installed successfully"
    } else {
        Write-Error "Failed to install OSQuery"
        exit 1
    }
}

# Install EDR Agent
function Install-Agent {
    param(
        [string]$ServerUrl,
        [string]$ApiKey
    )
    
    Write-Info "Installing EDR Agent..."
    
    if (-not $ServerUrl) {
        $ServerUrl = Read-Host "Enter backend server URL (e.g., https://edr.corp.local:8443)"
    }
    
    if (-not $ApiKey) {
        $ApiKey = Read-Host "Enter agent API key"
    }
    
    # Install Python dependencies
    Write-Info "Installing Python dependencies..."
    Push-Location $AGENT_PATH
    python -m pip install -r requirements.txt --quiet
    Pop-Location
    
    Write-Success "✓ Dependencies installed"
    
    # Update configuration
    Write-Info "Configuring agent..."
    $configPath = Join-Path $AGENT_PATH "config\agent_config.yaml"
    $config = Get-Content $configPath -Raw
    $config = $config -replace 'url: ".*"', "url: `"$ServerUrl`""
    $config = $config -replace 'api_key: ".*"', "api_key: `"$ApiKey`""
    $config | Set-Content $configPath
    
    Write-Success "✓ Configuration updated"
    
    # Create Windows Service
    Write-Info "Creating Windows service..."
    $serviceName = "EDRAgent"
    $serviceDisplayName = "EDR Agent"
    $serviceDescription = "Endpoint Detection and Response Agent"
    $pythonPath = (Get-Command python).Source
    $scriptPath = Join-Path $AGENT_PATH "main.py"
    
    # Check if service exists
    $existingService = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($existingService) {
        Write-Warning "Service already exists. Stopping and removing..."
        Stop-Service -Name $serviceName -Force
        & sc.exe delete $serviceName
        Start-Sleep -Seconds 2
    }
    
    # Create service using NSSM (if available) or sc.exe
    $nssmPath = "C:\nssm\nssm.exe"
    if (Test-Path $nssmPath) {
        & $nssmPath install $serviceName $pythonPath $scriptPath
        & $nssmPath set $serviceName AppDirectory $AGENT_PATH
        & $nssmPath set $serviceName DisplayName $serviceDisplayName
        & $nssmPath set $serviceName Description $serviceDescription
        & $nssmPath set $serviceName Start SERVICE_AUTO_START
    } else {
        Write-Warning "NSSM not found. Using sc.exe (limited functionality)"
        & sc.exe create $serviceName binPath= "`"$pythonPath`" `"$scriptPath`"" DisplayName= $serviceDisplayName start= auto
        & sc.exe description $serviceName $serviceDescription
    }
    
    # Start service
    Write-Info "Starting EDR Agent service..."
    Start-Service -Name $serviceName
    
    Start-Sleep -Seconds 3
    
    $service = Get-Service -Name $serviceName
    if ($service.Status -eq 'Running') {
        Write-Success "✓ EDR Agent service is running"
    } else {
        Write-Error "Failed to start EDR Agent service"
        exit 1
    }
    
    Write-Success "✓ EDR Agent installed successfully"
}

# Install Backend
function Install-Backend {
    Write-Info "Installing EDR Backend..."
    
    # Install Python dependencies
    Write-Info "Installing Python dependencies..."
    Push-Location $BACKEND_PATH
    python -m pip install -r requirements.txt --quiet
    Pop-Location
    
    Write-Success "✓ Dependencies installed"
    
    # Check Elasticsearch
    Write-Info "Checking Elasticsearch connection..."
    Write-Warning "Please ensure Elasticsearch is running and configured in config\server_config.yaml"
    
    # Generate SSL certificates (self-signed for development)
    $certsDir = Join-Path $BACKEND_PATH "certs"
    if (-not (Test-Path $certsDir)) {
        New-Item -ItemType Directory -Path $certsDir | Out-Null
        Write-Info "Generating self-signed certificates for development..."
        Write-Warning "For production, use proper CA-signed certificates"
        
        # This is a placeholder - in production use proper certificate generation
        Write-Info "Certificate directory created: $certsDir"
        Write-Info "Place your SSL certificates in this directory:"
        Write-Info "  - server.crt (SSL certificate)"
        Write-Info "  - server.key (SSL private key)"
        Write-Info "  - ca.crt (CA certificate, if using)"
    }
    
    Write-Success "✓ EDR Backend prepared"
    Write-Info "To start the backend server:"
    Write-Info "  cd $BACKEND_PATH"
    Write-Info "  python server.py"
}

# Main deployment logic
function Start-Deployment {
    Test-Prerequisites
    
    switch ($Component) {
        "Sysmon" {
            Install-Sysmon
        }
        "OSQuery" {
            Install-OSQuery
        }
        "Agent" {
            Install-Sysmon
            Install-OSQuery
            Install-Agent -ServerUrl $ServerUrl -ApiKey $ApiKey
        }
        "Backend" {
            Install-Backend
        }
        "All" {
            Install-Sysmon
            Install-OSQuery
            Install-Backend
            Install-Agent -ServerUrl $ServerUrl -ApiKey $ApiKey
        }
    }
    
    Write-Info ""
    Write-Info "=========================================="
    Write-Success "  Deployment Completed Successfully!"
    Write-Info "=========================================="
    Write-Info ""
    
    # Display next steps
    Write-Info "Next Steps:"
    
    if ($Component -in @("Agent", "All")) {
        Write-Info "1. Verify agent is sending telemetry:"
        Write-Info "   - Check backend logs"
        Write-Info "   - Review agent logs: C:\ProgramData\EDR\logs\agent.log"
        Write-Info ""
        Write-Info "2. Test detection:"
        Write-Info "   - Open PowerShell and run a test command"
        Write-Info "   - Check for alerts in dashboard"
        Write-Info ""
    }
    
    if ($Component -in @("Backend", "All")) {
        Write-Info "3. Start backend server:"
        Write-Info "   cd $BACKEND_PATH"
        Write-Info "   python server.py"
        Write-Info ""
        Write-Info "4. Access API documentation:"
        Write-Info "   https://localhost:8443/docs"
        Write-Info ""
    }
    
    Write-Info "5. Review documentation:"
    Write-Info "   - README.md - System overview"
    Write-Info "   - docs\architecture.md - Detailed architecture"
    Write-Info "   - docs\response_playbooks.md - Incident response"
    Write-Info "   - docs\threat_model.md - Security analysis"
    Write-Info ""
}

# Execute deployment
try {
    Start-Deployment
} catch {
    Write-Error "Deployment failed: $_"
    Write-Error $_.ScriptStackTrace
    exit 1
}
