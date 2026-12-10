param(
    [Parameter(Mandatory)][string] $CpdkIncludeDirectory,
    [Parameter(Mandatory)][string] $Pkcs11IncludeDirectory,
    [ValidateSet('Debug', 'Release')][string] $Configuration = 'Release'
)
$ErrorActionPreference = 'Stop'
# Run from an x64 Native Tools Command Prompt/PowerShell. Use a fresh build dir.
cmake -S "$PSScriptRoot/.." -B "$PSScriptRoot/../build" -G Ninja "-DCMAKE_BUILD_TYPE=$Configuration" "-DCPDK_INCLUDE_DIR=$CpdkIncludeDirectory" "-DPKCS11_INCLUDE_DIR=$Pkcs11IncludeDirectory" -DPKCS11_CNG_BUILD_KSP=ON
if ($LASTEXITCODE -ne 0) { throw 'CMake configuration failed.' }
cmake --build "$PSScriptRoot/../build"
if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
ctest --test-dir "$PSScriptRoot/../build" --output-on-failure
if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
