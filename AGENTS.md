# Development notes

- Keep private-key operations in the PKCS#11 backend; never add a software
  private-key fallback.
- Do not invent Microsoft KSP ABI definitions. Windows provider code must use
  official Windows SDK/CPDK headers supplied by the build environment.
- Do not commit vendor DLLs, credentials, PINs, generated binaries or the
  development task file.
- Run `cmake --preset default && cmake --build --preset default && ctest --preset default`
  before committing portable changes.
- Windows-only results must be reported separately from Linux results.

