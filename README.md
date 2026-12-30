# PKCS11-CNG-Bridge: a Windows CNG KSP for PKCS#11 tokens

[Türkçe](README.tr.md) · [Usage guide (Turkish)](docs/usage.tr.md)

With this bridge, a Windows application that uses CNG (NCrypt, .NET `CngKey`, the
certificate store) can sign, generate keys, import keys and decrypt with RSA-OAEP
using RSA and ECDSA keys that live in a PKCS#11 token. Private-key operations always
run in the token. There is no software private-key fallback, and PINs are never
stored.

```
Application (bridge-demo, your program, .NET ...)
   │  NCrypt calls: NCryptOpenKey, NCryptSignHash, NCryptFinalizeKey ...
   ▼
PKCS11KSP.dll ── "PKCS11 CNG Bridge" provider (System32, settings in HKLM)
   │  PKCS#11 calls: C_Login, C_Sign, C_GenerateKeyPair, C_Decrypt ...
   ▼
Vendor PKCS#11 module (softhsm2-x64.dll 2.5.0 in the Windows tests)
   ▼
Token ("bridge-test" in the tests): the private key stays here
```

Windows installation and usage, step by step: [docs/usage.tr.md](docs/usage.tr.md) (Turkish)

## Contents

1. [Components](#1-components)
2. [Repository layout](#2-repository-layout)
3. [Prerequisites](#3-prerequisites)
4. [Quick start](#4-quick-start)
5. [Running](#5-running)
6. [Verification](#6-verification)
7. [Outputs](#7-outputs)
8. [Results and findings](#8-results-and-findings)
9. [Cleanup](#9-cleanup)
10. [Troubleshooting](#10-troubleshooting)
11. [Documents](#11-documents)

## 1. Components

| Component | What it does | Where |
| --- | --- | --- |
| **pkcs11_bridge** | Loads the PKCS#11 module, selects the token by label, manages sessions and PIN login, and performs signing, generation, import and wrapping | `src/pkcs11/`, `src/crypto/` (static library, Linux and Windows) |
| **PKCS11KSP.dll** | The Windows key storage provider (KSP). Translates CNG calls to `pkcs11_bridge` and opens the PIN dialog when needed | `src/windows/ksp.cpp` |
| **bridge-register.exe** | Registers and unregisters the provider with CNG | `src/windows/register.cpp` |
| **bridge-certificate.exe** | Adds a matching DER certificate to CurrentUser\My, linked to the token key | `src/windows/certificate.cpp` |
| **bridge-cli** | List, sign, generate, delete and decrypt directly through PKCS#11, without CNG | `tools/bridge_cli.cpp` |
| **bridge-pin.exe** | Lets an administrator enter the PIN when a service without a desktop, such as AD CS, is waiting for it | `tools/bridge_pin.cpp`, `src/windows/pin_channel.cpp` |
| **bridge-demo.exe** | Windowed sample application that lists keys, generates keys and signs files. It calls CNG only | `examples/cng-demo/` |
| **Scripts** | Build, install, uninstall, .NET check | `scripts/*.ps1` |
| **Test programs** | Unit tests, ABI test, CNG end-to-end test, mechanism matrix, concurrency tests, PIN channel test, signing benchmark | `tests/` |

| After installation | Value |
| --- | --- |
| Provider name | `PKCS11 CNG Bridge` |
| DLL | `%WINDIR%\System32\PKCS11KSP.dll` |
| Settings | `ModulePath` and `TokenLabel` in `HKLM\SOFTWARE\PKCS11-CNG-Bridge` |
| Key names | Lowercase hex `CKA_ID`. If no key has that ID, a unique `CKA_LABEL` also opens it |

| Versions used | |
| --- | --- |
| Project | 0.2.0 |
| C++ / CMake | C++17, CMake 3.25+, Ninja |
| Windows build | MSVC (Visual Studio 18 Build Tools), Windows SDK 10.0.28000 |
| CPDK headers | `ncrypt_provider.h`, `bcrypt_provider.h`, microsoft/win32metadata `d31cac6` |
| PKCS#11 headers | OASIS v2.40 errata 1, oasis-tcs/pkcs11 `b5ecd25` |
| Windows test module | SoftHSM2 2.5.0 x64 |
| CI | GitHub Actions, `ubuntu-24.04` and `windows-2025` |

## 2. Repository layout

```
.
├── README.md / README.tr.md     English and Turkish README
├── CMakeLists.txt               all targets; the KSP only on Windows/MSVC
├── CMakePresets.json            "default" preset (Ninja, Debug, build/)
├── AGENTS.md                    development rules
├── IMPLEMENTATION_PLAN.md       completed steps and missing evidence
├── THREAD_SAFETY_HANDOFF.md     handoff note for the thread-safety work
├── CHANGELOG.md, CONTRIBUTING.md, SECURITY.md, LICENSE
├── .github/workflows/build.yml  Linux and Windows CI
├── include/                     pkcs11/ and crypto/ headers
├── src/
│   ├── pkcs11/                  backend.cpp, module_loader.cpp, error_mapper.cpp
│   ├── crypto/                  algorithm registry (RSA, ECDSA)
│   └── windows/                 ksp.cpp, ksp.def, pin_channel.cpp, register.cpp, certificate.cpp
├── tools/                       bridge_cli.cpp (bridge-cli), bridge_pin.cpp (bridge-pin)
├── examples/cng-demo/           bridge-demo.exe and its Turkish guide
├── scripts/                     build.ps1, test.ps1, install.ps1, uninstall.ps1, dotnet-smoke.ps1
├── tests/
│   ├── unit/                    algorithm_registry_tests, backend_tests
│   ├── integration/             Linux SoftHSM test (session_tests.cpp, softhsm.py)
│   ├── strict_ecdsa_shim.cpp    test module that rejects over-long ECDSA digests
│   └── windows/                 abi_tests, cng_smoke, mechanism_tests, concurrency_tests, gate_shim,
│                                pin_channel_tests, sign_benchmark
├── research/paper/              draft paper (LaTeX, Turkish)
└── docs/                        architecture, configuration, compatibility, threat model, Windows tests, Turkish guide
```

## 3. Prerequisites

| Requirement | Why |
| --- | --- |
| Windows 10/11 **x64** | The KSP and the installer target x64 only |
| MSVC C++17 tools and the Windows SDK | To build the KSP, from an "x64 Native Tools" environment |
| CMake 3.25+ and Ninja | Build |
| Official CPDK headers (`ncrypt_provider.h`, `bcrypt_provider.h`) | The KSP interface comes from these headers; the repository has no local ABI definitions. Keep them outside the repository ([where to get them](docs/usage.tr.md#4-windows-derleme)) |
| PKCS#11 headers (`pkcs11.h`, `pkcs11t.h`, `pkcs11f.h`) | OASIS v2.40. Keep them outside the repository |
| An x64 PKCS#11 module and a token | For example SoftHSM2 2.5.0 and a token labeled `bridge-test`. In real use, the vendor's DLL |
| Administrator rights | `install.ps1` and `uninstall.ps1` write to System32 and HKLM |
| On Linux: `build-essential cmake ninja-build libsofthsm2-dev softhsm2 opensc openssl python3` | Portable build and the SoftHSM integration test |

You need the token's user PIN. The mechanism matrix also asks for the SO PIN when it
creates its test keys, so run it only on a disposable test token.

## 4. Quick start

Details for each step: [docs/usage.tr.md](docs/usage.tr.md).

**Windows**

```powershell
# 1. In an x64 Native Tools environment, from the repository root: build and run CTest
.\scripts\build.ps1 -CpdkIncludeDirectory 'C:\SDK\CPDK' -Pkcs11IncludeDirectory 'C:\SDK\pkcs11'

# 2. Elevated 64-bit PowerShell: install the provider
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -ModulePath 'C:\SoftHSM2\lib\softhsm2-x64.dll' -TokenLabel 'bridge-test'

# 3. Normal user: list the token's keys and try one signature through CNG
$env:SOFTHSM2_CONF = 'C:\SoftHSM2\etc\softhsm2.conf'   # SoftHSM only
.\build\bridge-cli.exe list C:\SoftHSM2\lib\softhsm2-x64.dll bridge-test
.\build\bridge-cng-test.exe 01
```

`bridge-cng-test` opens the Windows credentials dialog when it signs. Type the PIN in
the password field; the user name field is not used.

To create a new SoftHSM test token:
`softhsm2-util --init-token --free --label bridge-test` (asks for the SO PIN and the user PIN).

**Linux** (portable part and the SoftHSM integration test only):

```sh
cmake --preset default -DPKCS11_CNG_SOFTHSM_TESTS=ON
cmake --build --preset default
ctest --preset default
```

## 5. Running

**From your own application (CNG)**

```
NCryptOpenStorageProvider(L"PKCS11 CNG Bridge")
NCryptOpenKey(hex CKA_ID or unique CKA_LABEL, NCRYPT_MACHINE_KEY_FLAG)
NCryptSignHash / NCryptDecrypt / NCryptExportKey (public key only)
NCryptCreatePersistedKey + NCryptFinalizeKey   (new key in the token)
NCryptImportKey                                (PKCS#8, BCRYPT RSA/ECC private blobs)
```

- The first real signature can open the PIN dialog. A service that runs silently must
  log in first with `NCRYPT_PIN_PROPERTY`. With `NCRYPT_SILENT_FLAG` no dialog is shown.
- When a service without a desktop, such as AD CS, asks for a signature without the
  silent flag, the bridge opens no dialog and waits up to 10 minutes for the PIN. Enter
  it with `.\build\bridge-pin.exe` in an elevated PowerShell. The PIN is not stored, so
  it is needed again each time the service starts.
- C# example and the certificate / SignTool flow: [docs/usage.tr.md](docs/usage.tr.md) §6–7.

**Sample application**

```powershell
$env:SOFTHSM2_CONF = 'C:\SoftHSM2\etc\softhsm2.conf'
.\build\bridge-demo.exe
```

The window lists the keys, generates new keys and signs a chosen file. Every CNG call
is written to the log at the bottom. Demo steps (Turkish):
[examples/cng-demo/README.md](examples/cng-demo/README.md).

**bridge-cli (direct PKCS#11, no CNG)**

```powershell
.\build\bridge-cli.exe list     MODULE TOKEN
.\build\bridge-cli.exe sign     MODULE TOKEN ID|LABEL SHA256|SHA384|SHA512 PKCS1|PSS|ECDSA SALT digest.bin signature.bin
.\build\bridge-cli.exe generate MODULE TOKEN LABEL RSA2048|RSA3072|RSA4096|P-256|P-384|P-521 SIGN|DECRYPT
.\build\bridge-cli.exe delete   MODULE TOKEN ID|LABEL
.\build\bridge-cli.exe decrypt  MODULE TOKEN ID|LABEL SHA256|SHA384|SHA512 cipher.bin plain.bin
```

The PIN is read from the terminal with echo disabled. Use `PSS 32` for RSA-PSS with
SHA-256 and `ECDSA 0` for ECDSA. ECDSA output is fixed-width `r || s`, not DER.

## 6. Verification

| Check | How | Expected |
| --- | --- | --- |
| Build and CTest (Windows) | `cmake --preset default`, `cmake --build --preset default`, `ctest --preset default` | `100% tests passed, 0 tests failed out of 5` |
| Build and CTest (Linux) | The same commands with `-DPKCS11_CNG_SOFTHSM_TESTS=ON` | 3/3; the SoftHSM test verifies 15 signatures with OpenSSL |
| Installation | `install.ps1` | `Installed PKCS11 CNG Bridge (x64). PINs are requested at runtime and are not saved.` |
| Token keys | `bridge-cli list ...` | One line per key: ID, type, size, label |
| CNG signing | `bridge-cng-test.exe <ID>` | The signature verifies with BCrypt; a tampered signature and private export are refused |
| Mechanism matrix | `bridge-mechanism-tests.exe --provision`, then `--report report.md` | `107 GECTI, 0 KALDI, 0 HENUZ YOK, 13 ATLANDI` (passed, failed, not yet, skipped; SoftHSM2 2.5.0) |
| Concurrency | Install the bridge with `test-gate-shim.dll`, run `bridge-concurrency-tests.exe` | `Özet: 9 GECTI, 0 KALDI` ([steps](docs/windows-testing.md#concurrency-thread-safety)) |
| Sample application | Generate and sign in `bridge-demo.exe` | `BCryptVerifySignature → başarılı` in the log, a `.sig` file next to the input |
| Clean exit | `Get-Process bridge-demo` after closing the program | No output; no `softhsm2-x64.dll` crash in the event log |
| Signing time | `bridge-sign-benchmark.exe` (asks for the PIN once) | Median and 95th percentile times of direct PKCS#11, the backend and the bridge for six key types |

The mechanism and concurrency tests and the signing benchmark need an installed bridge
and a token, so they are not in CTest and are run by hand:
[docs/windows-testing.md](docs/windows-testing.md).

## 7. Outputs

The build writes to `build/`:

| File | Contents |
| --- | --- |
| `PKCS11KSP.dll` | The KSP. `install.ps1` copies it to System32 |
| `bridge-register.exe` | Registration tool (`register`, `unregister`, `--check`) |
| `bridge-certificate.exe` | Certificate association: `bridge-certificate HEX_ID certificate.der` |
| `bridge-cli.exe` | PKCS#11 command-line tool |
| `bridge-pin.exe` | Administrator tool that sends the PIN to a waiting service |
| `bridge-demo.exe` | Windowed sample application |
| `bridge-cng-test.exe` | CNG end-to-end test |
| `bridge-mechanism-tests.exe` | Mechanism matrix; writes a Markdown report |
| `bridge-concurrency-tests.exe` | Thread-safety tests |
| `bridge-sign-benchmark.exe` | Signing benchmark |
| `test-gate-shim.dll`, `strict-ecdsa-shim.dll` | PKCS#11 forwarding modules for tests only. Never configure them for real use |
| `pkcs11_bridge_tests.exe`, `backend_tests.exe`, `ksp_abi_tests.exe`, `pin_channel_tests.exe` | Tests run by CTest |

Created at run time:

| File / location | Contents |
| --- | --- |
| `<file>.sig` | Raw signature written by `bridge-demo` |
| The file given to `--report` | Mechanism matrix table (GECTI / KALDI / ATLANDI) |
| `mt-*` objects in the token | Test keys and KEK created by `--provision` |
| CurrentUser\My | Certificates added with `bridge-certificate` |

## 8. Results and findings

Windows results were recorded on Windows 11 Pro 10.0.26300 with SoftHSM2 2.5.0 x64 and
the `bridge-test` token. Linux results are listed separately.

| | Result |
| --- | --- |
| Linux, CTest + SoftHSM test (30 December, CI) | 3/3. 15 signatures with RSA-2048 and P-256/384/521 verified with OpenSSL; wrong PIN, missing token or key and tampered signatures were checked |
| Windows, CTest (30 December) | 5/5 (including `ksp_abi_tests` and `pin_channel_tests`) |
| Windows, mechanism matrix (30 December) | **107 passed, 0 failed, 0 not yet implemented, 13 skipped**. At the start it was 62 / 0 / 35 / 1 |
| Windows, concurrency (30 December) | **9 passed, 0 failed**: other work does not wait while a PIN dialog is open, threads that need the PIN at the same time see one dialog, and 40 parallel signatures verify |
| Windows, sample application (23 December) | Listing, RSA and ECDSA generation, refusal of a taken name (`0x8009000F`), signing with BCrypt verification and PIN cancellation passed |
| Windows, process exit (24 December) | Before the fix: a crash and a ~22 s wait on every exit. After: exit code 0 in 0.1–1 s |
| Windows Server 2022, AD CS | A standalone root CA generated its key in the token through the bridge (first RSA-2048, then ECDSA P-256), issued certificates and signed CRLs. SHA-384, SHA-512 and RSA-PSS, a wrong PIN, no PIN, a missing token and a server restart were also tried. Details: [#10](https://github.com/omeryildiz/PKCS11-CNG-Bridge/issues/10) |
| Windows, signing time (30 December) | On a token holding 44 other objects, the bridge added 3.1–3.2 ms to the median time of direct PKCS#11 for all six key types. On a token with no other objects the difference was 0.60–0.66 ms |
| CI (30 December) | Linux 3/3, Windows 5/5 |

Not tested: .NET, the Windows certificate store, certutil, SignTool, a domain-joined
(Enterprise) CA, a locked PIN and a physical HSM. No compatibility claim is made for
them ([docs/compatibility.md](docs/compatibility.md)).

| # | Finding | Status |
| --- | --- | --- |
| B1 | SoftHSM 2.5 accepts OAEP only with SHA-1 (2.6.1 and 2.7.0 as well), so SHA-2 OAEP decryption cannot be verified with it | 12 rows skipped. Verify on a token that supports SHA-2 OAEP |
| B2 | SoftHSM truncates long ECDSA digests itself, which hides the bridge's own truncation | The row passes with `strict-ecdsa-shim.dll`. 1 row skipped in the default run |
| B3 | At process exit Windows detached SoftHSM before the bridge; the bridge's late `C_Finalize` / `C_CloseSession` crashed the process (`0xC0000409`). This affected `bridge-cng-test`, `certutil`, PowerShell and the demo | Fixed: the module and handle tables are not destroyed at exit; Windows reclaims them ([docs/architecture.md](docs/architecture.md)) |
| B4 | CNG has no display-name property for keys. The list shows the hex `CKA_ID`; the name given at generation is stored as `CKA_LABEL` and opens the key | Showing the label in the list awaits a decision. The demo shows the names given in the current session in a separate column |
| B5 | `actions/checkout` initialized the SHA-256 repository as SHA-1, so CI could not find the commit | Fixed: CI fetches the code with `git init --object-format=sha256` |
| B6 | A thread that opened the PIN dialog and asked for the PIN again would have waited for itself | That thread now gets `NTE_UI_REQUIRED` at once. Covered by the concurrency test |
| B7 | The AD CS setup ends with warning 267. AD CS wants to write a Windows access permission on the key and the bridge does not support that | Setup completes and the CA can sign |
| B8 | Without a PIN, AD CS stops after about 20 minutes. The bridge returns `NTE_UI_REQUIRED`, but the event log shows `NTE_NOT_SUPPORTED` | Cause not found |

Out of scope (these return an explicit error): plaintext private-key export, PKCS#1 v1.5
and raw RSA decryption, labeled OAEP, key agreement, `CKA_ALWAYS_AUTHENTICATE`, PIN pads,
and reconnecting automatically after the token is removed and inserted again.

## 9. Cleanup

Close the programs that use the bridge, then in elevated 64-bit PowerShell:

```powershell
# Removes the registration, the DLL in System32 and the HKLM settings
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1
```

Token keys, the vendor module and certificates in CurrentUser\My are kept.

```powershell
# Deletes the mt-* objects created by the mechanism matrix, nothing else
.\build\bridge-mechanism-tests.exe --cleanup

# Deletes a key generated in the sample application (the demo has no delete button)
.\build\bridge-cli.exe delete C:\SoftHSM2\lib\softhsm2-x64.dll bridge-test <ID>

# Build outputs
Remove-Item -Recurse -Force .\build
```

Remove associated certificates in the Windows certificate manager (`certmgr.msc`) if
needed.

## 10. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `running scripts is disabled on this system` | PowerShell execution policy | `powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 ...` (for that run only) |
| `Provider already installed. Uninstall it and close its clients before upgrading.` | An older version is installed | Run `uninstall.ps1`, then `install.ps1` |
| `Existing configuration found; review it before reinstalling.` | Old settings left in HKLM | Check `HKLM\SOFTWARE\PKCS11-CNG-Bridge`, remove it with `uninstall.ps1` |
| `LNK1104` while building (`bridge-demo.exe` or a DLL cannot be opened) | A running program holds the file | Close it; `Get-Process bridge-demo` should return nothing |
| A program waits ~20 s on exit; the event log shows `softhsm2-x64.dll`, `0xC0000409` | A DLL from before the exit fix (B3) is installed | Uninstall and install the new build |
| Token not found / `NTE_DEVICE_NOT_READY` | Wrong label, token not present, or SoftHSM cannot find its configuration | Check `TokenLabel`; for SoftHSM set `$env:SOFTHSM2_CONF` |
| `NTE_BAD_KEYSET` | The name is not a hex ID or a unique label; two keys share the label | Check the ID with `bridge-cli list` |
| `NTE_EXISTS` (`0x8009000F`) | A key with this name already exists | Use another name |
| Signing refused with `NTE_PERM` | The key has the decryption role | Use a key with the signing role |
| `NTE_SILENT_CONTEXT` | Silent call without a prior login | Log in first with `NCRYPT_PIN_PROPERTY` |
| `NTE_UI_REQUIRED` | The same thread asked for the PIN while the PIN dialog was open, or a service got no PIN within 10 minutes | Run the work on another thread (`bridge-demo` does this). For a service, enter the PIN with `bridge-pin.exe` |
| AD CS does not respond while starting or signing | The service is waiting for the PIN | Enter it with `bridge-pin.exe` in an elevated PowerShell |
| `SCARD_W_WRONG_CHV` / `SCARD_W_CHV_BLOCKED` | Wrong or locked PIN | Do not retry automatically; unlock a locked PIN with the token's SO PIN |
| OAEP rows skipped in the matrix | SoftHSM does not support SHA-2 OAEP (B1) | Not a failure; test on a token that supports it |
| `couldn't find remote ref` in CI | `actions/checkout` does not handle SHA-256 repositories (B5) | Use the "Checkout (SHA-256 repository)" step in `.github/workflows/build.yml` |

## 11. Documents

| Document | Contents |
| --- | --- |
| [docs/usage.tr.md](docs/usage.tr.md) | Build, installation, use from applications, certificates / SignTool, removal, error codes (Turkish) |
| [examples/cng-demo/README.md](examples/cng-demo/README.md) | Sample application and demo steps (Turkish) |
| [docs/architecture.md](docs/architecture.md) | Layers, locks, module and session lifetime |
| [docs/configuration.md](docs/configuration.md) | HKLM settings, token selection, key names, PIN |
| [docs/compatibility.md](docs/compatibility.md) | What was verified where, and what is not supported |
| [docs/windows-testing.md](docs/windows-testing.md) | Windows acceptance checks, mechanism matrix, concurrency test |
| [docs/threat-model.md](docs/threat-model.md) | Threat model |
| [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) | Completed steps and evidence still required |
| [THREAD_SAFETY_HANDOFF.md](THREAD_SAFETY_HANDOFF.md) | Scope of the thread-safety work |
| [CHANGELOG.md](CHANGELOG.md) | Change list |
| [research/paper/main.tex](research/paper/main.tex) | Draft paper (Turkish, LaTeX) |
| [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md) | Security and contribution rules |
