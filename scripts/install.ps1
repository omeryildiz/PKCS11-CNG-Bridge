#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string] $ModulePath,
    [Parameter(Mandatory)][string] $TokenLabel,
    [string] $BuildDirectory = "$PSScriptRoot\..\build"
)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Run from 64-bit PowerShell.' }
$module = (Resolve-Path -LiteralPath $ModulePath).Path
if ($module.StartsWith('\\')) { throw 'Use a trusted local vendor DLL, not a network share.' }
if ([string]::IsNullOrWhiteSpace($TokenLabel)) { throw 'TokenLabel is required.' }
$dll = (Resolve-Path -LiteralPath "$BuildDirectory\PKCS11KSP.dll").Path
$register = (Resolve-Path -LiteralPath "$BuildDirectory\bridge-register.exe").Path
$destination = "$env:windir\System32\PKCS11KSP.dll"
if (Test-Path -LiteralPath $destination) { throw 'Provider already installed. Uninstall it and close its clients before upgrading.' }
$key = 'HKLM:\SOFTWARE\PKCS11-CNG-Bridge'
if (Test-Path $key) { throw 'Existing configuration found; review it before reinstalling.' }
try {
    Copy-Item -LiteralPath $dll -Destination $destination
    New-Item -Path $key -Force | Out-Null
    New-ItemProperty -Path $key -Name ModulePath -Value $module -PropertyType String | Out-Null
    New-ItemProperty -Path $key -Name TokenLabel -Value $TokenLabel -PropertyType String | Out-Null
    & $register register
    if ($LASTEXITCODE -ne 0) { throw "Provider registration failed ($LASTEXITCODE)." }
} catch {
    Remove-Item -LiteralPath $destination -ErrorAction SilentlyContinue
    Remove-Item -Path $key -Recurse -ErrorAction SilentlyContinue
    throw
}
Write-Host 'Installed PKCS11 CNG Bridge (x64). PINs are requested at runtime and are not saved.'
