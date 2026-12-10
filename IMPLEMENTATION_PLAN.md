# Implementation steps and verification

Scope: bridge existing PKCS#11 RSA/ECDSA signing keys into Windows CNG. Creating,
importing/deleting keys, decryption and agreement are outside this signing scope;
these operations return explicit unsupported errors. Private key software
fallback and invented Microsoft ABI definitions are forbidden.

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

## Evidence still required

- [ ] Run Windows MSVC/SDK/CPDK build and ABI tests (CI prepared, not run here).
- [ ] Run Windows token/CNG tests, PIN/flags/buffer/error and lifecycle checks.
- [ ] Validate .NET, Certificate Store, certutil and SignTool on Windows.
- [ ] Validate a physical vendor HSM/token; record model, module and mechanisms.
- [ ] Record performance and vendor shutdown/token removal behavior if required
      for deployment; automatic reconnect and notifications are not implemented.

Linux verification: three CTest entries pass with SoftHSM enabled, including
15 independently verified signature combinations and shared-session tests.
Windows-only results are tracked separately in docs/windows-testing.md.
Generated artifacts, test tokens/PINs, vendor binaries and development task files
must not be committed. No publication/push or release is performed by local commits.
