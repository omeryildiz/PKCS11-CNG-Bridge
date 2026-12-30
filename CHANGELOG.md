# Changelog

## Unreleased

- Added the portable C++17 build/test foundation.
- Added typed RSA/ECDSA algorithm registry and capability filtering.
- Added PKCS#11 return-value mapping and absolute-path module loading.

- Implemented shared PKCS#11 modules, sessions, token/key selection and PIN login.
- Implemented RSA PKCS#1/PSS and ECDSA token signing with public key/certificate access.
- Added CLI signing and isolated SoftHSM/OpenSSL verification with concurrent-session tests.
- Added official-header Windows KSP, registration/install tools and certificate association.
- Added Windows ABI/CNG/.NET acceptance tools and pinned official-header CI setup.
- Documented actual Linux evidence, pending Windows verification and usage in Turkish/English.
- Limited RSA keys to 2048–4096 bits; key enumeration now skips unsupported keys
  instead of failing as a whole.
- ECDSA digests longer than the curve order are truncated by the bridge before
  `C_Sign`, for modules that reject longer input; added a strict test module.
- Keys can be opened by a unique CKA_LABEL when no key has the name as its hex
  CKA_ID; duplicate labels are refused. `NCRYPT_KEY_USAGE_PROPERTY`, the legacy key
  spec and the signature algorithm list follow the public object's role, and keys
  without the signing role are refused before any PIN prompt.
- Key generation and deletion through CNG: `NCryptCreatePersistedKey`/`NCryptFinalizeKey`
  create RSA 2048/3072/4096 or P-256/384/521 pairs in the token (16-byte random CKA_ID,
  the CNG name as CKA_LABEL, CKA_SENSITIVE, a single role, optional wrap-only export),
  and `NCryptDeleteKey` destroys both objects. `bridge-cli` gained `generate` and `delete`.
- RSA-OAEP decryption in the token (`NCryptDecrypt`, SHA-256/384/512, no label) and
  public-key OAEP encryption (`NCryptEncrypt`, BCrypt) for keys with the decryption role;
  the algorithm list reports asymmetric encryption for them. `bridge-cli` gained `decrypt`.
- Key import through CNG (`NCryptImportKey`): PKCS#8, `BCRYPT_RSAFULLPRIVATE_BLOB` and
  `BCRYPT_ECCPRIVATE_BLOB` are written to the token with `C_CreateObject` (new CKA_ID,
  CKA_SENSITIVE, not extractable, signing role); `NCRYPT_DO_NOT_FINALIZE_FLAG` allows
  choosing the role and export policy before `NCryptFinalizeKey`.
- Key transport with a trusted AES KEK: KEKs can be opened by name, `NCryptExportKey` wraps
  transportable keys with `CKM_AES_KEY_WRAP_PAD` in the token, and `NCryptImportKey`
  unwraps them into a new, non-extractable pair after checking that the public key matches.
- Thread safety in the Windows KSP: the handle lock only guards the handle tables, key and
  provider objects stay alive for operations already in progress, the PIN dialog is opened
  outside every lock, threads that need the PIN at the same time share one dialog, and the
  slot list is read with a bounded retry. Added `bridge-concurrency-tests` and the
  `test-gate-shim` module.
- Clients no longer crash at process exit: the bridge does not call `C_Finalize` or
  `C_CloseSession` during exit, because Windows may have detached the PKCS#11 module first.
- Added `bridge-demo`, a windowed sample application that lists keys, generates keys and
  signs files through CNG only.
- CI checks out the SHA-256 repository with git, because `actions/checkout` cannot fetch it.
- Rewrote README.md and README.tr.md around the current state of the project.
- `NCryptOpenStorageProvider` accepts `NCRYPT_SILENT_FLAG`, and keys report
  `NCRYPT_LENGTHS_PROPERTY`. AD CS needs both to list the provider and its key lengths.
- Services without a visible desktop can get the PIN from an administrator: the bridge
  waits on a local named pipe and the new `bridge-pin` tool sends the PIN.
- The algorithm list also reports the signing key types the token can generate, not only
  those of existing keys. AD CS did not offer ECDSA on a token without an ECDSA key.
- Added `bridge-sign-benchmark`, which compares signing times through CNG, the PKCS#11
  backend and direct PKCS#11 calls.
