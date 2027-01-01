$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Src = Join-Path $Root "operguard.exe"
if (-not (Test-Path $Src)) {
  throw "operguard.exe not found next to install.ps1"
}
$DestDir = Join-Path $env:LOCALAPPDATA "Programs\OperGuard"
New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
Copy-Item -Force $Src (Join-Path $DestDir "operguard.exe")
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath) { $UserPath = "" }
if ($UserPath -notlike "*$DestDir*") {
  $NewPath = if ($UserPath.Trim()) { "$UserPath;$DestDir" } else { $DestDir }
  [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
}
Write-Host "Installed $(Join-Path $DestDir 'operguard.exe')"
Write-Host "Open a new terminal, then run: operguard doctor"
Write-Host "Hook setup: operguard init all --root C:\path\to\workspace"
