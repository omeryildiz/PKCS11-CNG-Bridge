param(
    [ValidateSet('Debug', 'Release')]
    [string] $Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=$Configuration
cmake --build build --config $Configuration

