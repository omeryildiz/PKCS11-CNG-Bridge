# PKCS11-CNG-Bridge

[Türkçe sürüm](README.tr.md)

Vendor-independent Windows CNG Key Storage Provider bridge for PKCS#11 HSMs,
smart cards and tokens.

> Status: early development. The portable registry, error mapping, secure
> module-path validation and Linux unit checks are implemented. The official
> Microsoft CPDK KSP ABI, Windows registration, token sessions, signing,
> certificate integration and Windows interoperability are not yet verified.

## Architecture

```text
Windows application -> NCrypt -> PKCS11KSP.dll -> typed algorithm registry
                                      -> PKCS#11 module -> token/HSM
```

The vendor module is trusted native code loaded in-process. Private key
operations must remain in the token; this project has no software fallback and
never persists PINs.

## Build and test (portable checks)

Requirements: CMake 3.23+, Ninja and a C++17 compiler.

```sh
cmake --preset default
cmake --build --preset default
ctest --preset default
```

Windows KSP builds additionally require the Windows SDK and authorized CPDK
headers. The provider ABI will use those official definitions; restricted CPDK
headers are not included in this repository.

## Current support matrix

| Area | Status |
|---|---|
| Typed RSA/ECDSA algorithm registry | Implemented and unit-tested |
| PKCS#11 error mapping | Implemented and unit-tested |
| Secure absolute-path module loading | Implemented; Windows runtime untested here |
| CNG KSP DLL and registration | Planned; Windows-only |
| RSA PKCS#1/PSS token signing | Planned; requires Windows/PKCS#11 integration |
| ECDSA token signing | Planned; requires Windows/PKCS#11 integration |
| Certificate store and SignTool | Planned; Windows-only |

See [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md), [docs/architecture.md](docs/architecture.md)
and [docs/compatibility.md](docs/compatibility.md) for verification boundaries.

