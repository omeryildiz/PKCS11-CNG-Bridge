param([string] $BuildDirectory = "$PSScriptRoot/../build")
$ErrorActionPreference = 'Stop'
cmake --build $BuildDirectory
if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
ctest --test-dir $BuildDirectory --output-on-failure
if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
