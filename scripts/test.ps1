$ErrorActionPreference = 'Stop'
cmake --preset default
cmake --build --preset default
ctest --preset default

