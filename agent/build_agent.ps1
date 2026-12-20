$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$cscPath = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"

if (-not (Test-Path $cscPath)) {
    $cscPath = "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"
}

if (-not (Test-Path $cscPath)) {
    Write-Error "Cannot find .NET Framework csc.exe compiler."
    exit 1
}

$srcFile = Join-Path $scriptDir "EndpointAuditAgent.cs"
$outFile = Join-Path $scriptDir "EndpointAuditAgent.exe"

Write-Host "Compiling EndpointAuditAgent.cs using $cscPath ..."
& $cscPath `
    /nologo `
    /optimize+ `
    /platform:anycpu `
    /target:exe `
    /out:$outFile `
    /reference:System.dll `
    /reference:System.Core.dll `
    /reference:System.Management.dll `
    /reference:System.ServiceProcess.dll `
    /reference:System.Web.Extensions.dll `
    $srcFile

if ($LASTEXITCODE -ne 0) {
    Write-Error "Compilation failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host "Build succeeded: $outFile"
