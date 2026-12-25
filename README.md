# PKCS11-CNG-Bridge

[Türkçe](README.tr.md) · [Usage guide (Turkish)](docs/usage.tr.md)

A Windows CNG KSP for signing with existing PKCS#11 RSA/ECDSA keys. Private-key
operations stay in the configured PKCS#11 backend. There is no software
private-key fallback and PINs are not persisted.

**Status:** the Linux backend passes isolated SoftHSM/OpenSSL integration tests.
Windows KSP, registration, certificate association and acceptance tools are
implemented but have NOT been compiled or executed in this Linux environment.
Windows CI and runtime acceptance must pass before claiming interoperability.

## Build/test on Linux

Requires CMake 3.25+, Ninja, C++17 and external PKCS#11 headers.
On Ubuntu/Debian, install `build-essential cmake ninja-build libsofthsm2-dev
softhsm2 opensc openssl python3`, then:

```sh
cmake --preset default -DPKCS11_CNG_SOFTHSM_TESTS=ON
cmake --build --preset default
ctest --preset default
```

The optional integration test uses a temporary token directory and random,
disposable PINs. It independently verifies 15 RSA PKCS#1/PSS and ECDSA signatures
with OpenSSL, plus failure cases and concurrent session lifetime. It does not
modify existing tokens. Without SoftHSM, omit the option to run unit tests only.
Set `PKCS11_INCLUDE_DIR` if headers are not in the default search paths.

## Use an existing token

```sh
./build/bridge-cli list /absolute/path/vendor-pkcs11.so 'Token Label'
openssl dgst -sha256 -binary document.txt > digest.bin
./build/bridge-cli sign /absolute/path/vendor-pkcs11.so 'Token Label' 01 SHA256 PKCS1 0 digest.bin signature.bin
```

The key name is the hex CKA_ID; if no key has that ID, a unique CKA_LABEL is
accepted instead (duplicate labels are refused). The CLI prompts for a PIN with
terminal echo disabled. Public/private objects must share a unique nonempty ID;
public objects must be visible before login. For RSA-PSS use `PSS 32` with
SHA-256; for ECDSA use `ECDSA 0`. ECDSA output is fixed-width `r || s`, not DER.

## Windows x64

Use MSVC and official Windows SDK/CPDK headers supplied by the environment.
Do not substitute locally invented KSP ABI declarations. CI obtains CPDK headers
from a pinned Microsoft win32metadata revision and PKCS#11 headers from OASIS;
no SDK/vendor files are committed.

```powershell
# In an x64 Native Tools environment; CPDK directory contains both provider headers.
.\scripts\build.ps1 -CpdkIncludeDirectory 'C:\SDK\CPDK\Include' -Pkcs11IncludeDirectory 'C:\SDK\pkcs11'
# In elevated 64-bit PowerShell:
.\scripts\install.ps1 -ModulePath 'C:\Vendor\pkcs11.dll' -TokenLabel 'Token Label'
# As a normal user:
.\build\bridge-cng-test.exe 01
```

The provider is `PKCS11 CNG Bridge`. Key names are hex CKA_ID values, or a
unique CKA_LABEL when no key has that ID. `NCRYPT_KEY_USAGE_PROPERTY` reports
the role of the public object (CKA_VERIFY: signing, CKA_ENCRYPT: decryption).
Configuration is administrator-owned HKLM registry data, with no PIN stored.
`NCRYPT_PIN_PROPERTY` performs immediate token login; nonsilent signing can
prompt interactively. Silent callers must arrange login first.

| Capability | Implementation / evidence |
|---|---|
| RSA PKCS#1 v1.5, PSS; ECDSA P-256/P-384/P-521 | Backend implemented; Linux SoftHSM tested |
| SHA-256/384/512 digest signing | Implemented; independent OpenSSL verification |
| CNG provider, key enumeration, signing, public export/verification | Implemented; Windows tested with SoftHSM (mechanism matrix) |
| Registration and certificate association | Tools implemented; Windows verification pending |
| Key generation (RSA 2048/3072/4096, P-256/384/521) and deletion | Implemented in the token (C_GenerateKeyPair, C_DestroyObject); Windows tested |
| RSA-OAEP decryption (SHA-256/384/512, no label) | In the token (CKM_RSA_PKCS_OAEP); public-key encryption via BCrypt; not yet verified (SoftHSM 2.5 supports SHA-1 OAEP only) |
| Key import (PKCS#8, BCRYPT RSA full/ECC private blobs) | Written to the token with C_CreateObject (CKA_SENSITIVE, not extractable by default); Windows tested |
| Key transport with a trusted AES KEK (wrap/unwrap) | In the token with CKM_AES_KEY_WRAP_PAD (C_WrapKey/C_UnwrapKey); only transportable keys and trusted KEKs; Windows tested |
| PKCS#1 v1.5/raw RSA decryption, agreement, plaintext private export | Explicitly unsupported |
| Always-authenticate keys, PIN pads, hotplug recovery | Unsupported |

For a small windowed sample application that lists keys, generates keys and signs
files through CNG only, see [examples/cng-demo](examples/cng-demo/README.md)
(Turkish UI and guide).

See [implementation steps](IMPLEMENTATION_PLAN.md), [architecture](docs/architecture.md),
[configuration](docs/configuration.md), [Windows acceptance](docs/windows-testing.md)
and [compatibility evidence](docs/compatibility.md).
