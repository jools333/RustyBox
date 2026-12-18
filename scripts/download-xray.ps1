<#
.SYNOPSIS
Downloads the official Xray-core binary for Windows (used as a local sidecar for VLESS Encryption / finalmask profiles).
#>
param(
    [string]$Version = "26.11.9",
    [string]$TargetDir = "bin"
)

$ErrorActionPreference = "Stop"

Write-Host "=== RustyBox: Downloading Xray-core v$Version for Windows ===" -ForegroundColor Cyan

if (-not (Test-Path $TargetDir)) {
    New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
}

$xrayZip = Join-Path $TargetDir "xray.zip"
$xrayUrl = "https://github.com/XTLS/Xray-core/releases/download/v$Version/Xray-windows-64.zip"

Write-Host "Downloading xray from $xrayUrl..."
Invoke-WebRequest -Uri $xrayUrl -OutFile $xrayZip -UseBasicParsing

$tempExtract = Join-Path $TargetDir "temp_xray"
Expand-Archive -Path $xrayZip -DestinationPath $tempExtract -Force
$exe = Get-ChildItem -Path $tempExtract -Filter "xray.exe" -Recurse | Select-Object -First 1
if (-not $exe) {
    throw "Failed to find xray.exe inside $xrayZip"
}
Move-Item -Path $exe.FullName -Destination (Join-Path $TargetDir "xray.exe") -Force
Remove-Item -Recurse -Force $xrayZip, $tempExtract

Write-Host "Installed xray.exe in ${TargetDir}" -ForegroundColor Green
Get-ChildItem -Path (Join-Path $TargetDir "xray.exe") | Format-Table Name, Length, LastWriteTime
