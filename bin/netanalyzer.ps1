# bin/netanalyzer.ps1 (Windows Admin için)
$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$libPath = Join-Path (Split-Path -Parent $scriptDir) "lib"

# Admin kontrolü
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")

if (-not $isAdmin -and $args -contains "--stealth") {
    Write-Host "Administrator rights required for stealth scan" -ForegroundColor Red
    exit 1
}

# Ruby ile çalıştır
$rubyArgs = @("-I", $libPath, (Join-Path $scriptDir "netanalyzer")) + $args
& ruby @rubyArgs