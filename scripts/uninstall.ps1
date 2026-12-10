#Requires -RunAsAdministrator
param([string] $BuildDirectory = "$PSScriptRoot\..\build")
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Run from 64-bit PowerShell.' }
& "$BuildDirectory\bridge-register.exe" unregister
if ($LASTEXITCODE -ne 0) { throw "Unregister failed ($LASTEXITCODE); files/configuration retained." }
Remove-Item -LiteralPath "$env:windir\System32\PKCS11KSP.dll"
Remove-Item -Path 'HKLM:\SOFTWARE\PKCS11-CNG-Bridge' -Recurse
Write-Host 'Provider removed. Existing certificates in CurrentUser\My were retained.'
