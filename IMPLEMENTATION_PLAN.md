# Implementation steps and verification

Scope: bridge PKCS#11 RSA/ECDSA keys into Windows CNG. That covers signing,
RSA-OAEP decryption, key generation, import, deletion and transport with a trusted
AES KEK. Key agreement and plaintext private-key export are outside the scope and
return explicit unsupported errors. Private key software fallback and invented
Microsoft ABI definitions are forbidden.

## Implemented steps

- [x] Portable C++17 build, algorithm contract and error mapping.
- [x] External PKCS#11 headers; dynamic loading and function-list validation.
- [x] Shared module initialization, token selection and owned session cleanup.
- [x] PIN login without PIN persistence; object lookup by unambiguous CKA_ID.
- [x] RSA PKCS#1 DigestInfo, typed RSA-PSS hash/MGF/salt, ECDSA r||s signing.
- [x] Public RSA/EC metadata and token certificate reading.
- [x] Isolated SoftHSM/OpenSSL integration, negative and concurrent session tests.
- [x] Windows KSP using official CPDK function types, exception/handle boundaries,
      flags, buffer contracts, key properties, enumeration and public export/verify.
- [x] Windows PIN property and nonsilent PIN dialog; silent paths without UI.
- [x] Windows registration/unregistration and administrator installation scripts.
- [x] Matching-certificate validation and CurrentUser\My KSP association utility.
- [x] Windows ABI/CNG and .NET test programs; pinned official-header Windows CI.
- [x] Usage, configuration, limitations and Windows acceptance documentation.
- [x] RSA 2048–4096 limit and ECDSA digest truncation; strict ECDSA test module.
- [x] Opening keys by unique CKA_LABEL; key role from the public object.
- [x] Key generation and deletion in the token through CNG.
- [x] RSA-OAEP decryption in the token; public-key OAEP encryption.
- [x] Key import (PKCS#8, BCRYPT RSA full/ECC private blobs) with C_CreateObject.
- [x] Key transport with a trusted AES KEK (CKM_AES_KEY_WRAP_PAD).
- [x] Windows mechanism acceptance matrix (`bridge-mechanism-tests`).

## Evidence still required

- [x] Run Windows MSVC/SDK/CPDK build and ABI tests: done locally on Windows 11
      (not by CI). See docs/compatibility.md.
- [ ] Run Windows token/CNG tests, PIN/flags/buffer/error and lifecycle checks.
      Done with SoftHSM2 2.5.0: the mechanism matrix and bridge-cng-test. Still open:
      the PIN dialog, wrong/locked PIN, token removal and multi-process checks.
- [ ] Verify SHA-2 RSA-OAEP decryption on a module that supports it (SoftHSM 2.5
      accepts SHA-1 OAEP only).
- [ ] Run the Linux SoftHSM tests for label lookup, generation/deletion and OAEP.
      Import and transport have Windows tests only.
- [ ] Validate .NET, Certificate Store, certutil and SignTool on Windows.
- [ ] Validate a physical vendor HSM/token; record model, module and mechanisms.
- [ ] Record performance and vendor shutdown/token removal behavior if required
      for deployment; automatic reconnect and notifications are not implemented.

Linux verification: three CTest entries pass with SoftHSM enabled, including
15 independently verified signature combinations and shared-session tests.
Windows-only results are tracked separately in docs/windows-testing.md.
Generated artifacts, test tokens/PINs, vendor binaries and development task files
must not be committed. No publication/push or release is performed by local commits.
