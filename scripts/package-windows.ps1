param(
    [string]$Version = "0.1.0"
)
$ErrorActionPreference = "Stop"

cargo build --release -p kordet-cli -p kordet-gui

$OutDir = "dist\kordet-$Version-windows-x86_64"
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Copy-Item target\release\kordet.exe $OutDir\
Copy-Item target\release\kordet-gui.exe $OutDir\
Copy-Item LICENSE, README.md $OutDir\

$ZipPath = "dist\kordet-$Version-windows-x86_64.zip"
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path "$OutDir\*" -DestinationPath $ZipPath
Write-Host "Packaged: $ZipPath"
