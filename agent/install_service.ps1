param(
    [ValidateSet("install", "uninstall")]
    [string]$Action = "install"
)

$ErrorActionPreference = "Stop"
$serviceName = "EndpointAuditAgent"
$displayName = "Enterprise Endpoint Audit Agent"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$exePath = Join-Path $scriptDir "EndpointAuditAgent.exe"

if ($Action -eq "uninstall") {
    Write-Host "Stopping and removing service $serviceName ..."
    sc.exe stop $serviceName | Out-Null
    Start-Sleep -Seconds 2
    sc.exe delete $serviceName
    Write-Host "Service removed."
    exit 0
}

if (-not (Test-Path $exePath)) {
    Write-Error "EndpointAuditAgent.exe not found. Please run build_agent.ps1 first."
    exit 1
}

$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Existing service found, stopping and recreating..."
    sc.exe stop $serviceName | Out-Null
    Start-Sleep -Seconds 2
    sc.exe delete $serviceName | Out-Null
    Start-Sleep -Seconds 1
}

sc.exe create $serviceName binPath= "`"$exePath`"" start= auto DisplayName= "`"$displayName`""
sc.exe description $serviceName "Internal IT security audit agent for software execution and data migration tracking."
sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/10000/restart/30000
sc.exe start $serviceName

Write-Host "Service $serviceName installed and started successfully."
