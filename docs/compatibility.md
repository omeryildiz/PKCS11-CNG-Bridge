# Compatibility and evidence

Linux: the default configure/build and three CTest entries pass with
`PKCS11_CNG_SOFTHSM_TESTS=ON`. The isolated SoftHSM test creates RSA-2048,
P-256, P-384 and P-521 token keys and verifies 15 SHA-256/384/512 signatures
using OpenSSL, including RSA PKCS#1 v1.5 and RSA-PSS. It also checks tampering,
wrong PIN, invalid salt/hash sizes, missing token and missing key failures.
Release mode was also built and tested using the same pinned OASIS v2.40
headers selected by Windows CI (all three CTest entries passed). Shared module
lifetime, concurrent sessions, repeated signing and zero-salt PSS are exercised.
This is software-token integration evidence, not physical-HSM evidence.

Windows x64: KSP source, registration/certificate utilities, installation scripts,
ABI tests and a CNG end-to-end test program are implemented. They require MSVC,
official Windows SDK headers and official CPDK `ncrypt_provider.h` and
`bcrypt_provider.h` supplied by the build environment. No local ABI replacement
is used. These Windows targets have NOT been compiled or executed in the current
Linux environment. Windows CI/build and runtime acceptance remain required.

Windows x64 evidence (recorded separately from Linux):
- Environment: Windows 11 Pro 10.0.26300, MSVC (Visual Studio 18 Build Tools), official
  Windows SDK and CPDK headers, OASIS PKCS#11 v2.40 headers, SoftHSM2 2.5.0 x64 as the
  module.
- The build and all five CTest entries pass, including ksp_abi_tests and
  pin_channel_tests.
- After `install.ps1`, `bridge-mechanism-tests.exe` reports 107 passed, 0 failed,
  0 not yet implemented and 13 skipped (run of 30 December 2026).
  - 12 of the skipped rows are OAEP rows: SoftHSM 2.5 accepts OAEP only with SHA-1.
  - The other skipped row is the ECDSA truncation row; it passes when the run uses
    `strict-ecdsa-shim.dll`.
- With the bridge installed on `test-gate-shim.dll`, `bridge-concurrency-tests.exe` reports
  9 passed and 0 failed (30 December 2026).
- Process exit: before the fix described in architecture.md, every client that loaded the
  bridge crashed in `softhsm2-x64.dll` at exit (0xC0000409) after a ~22 s wait. After the
  fix, a test client that frees its handles and one that leaves them open both exit with
  code 0 in about 1 s, and the event log shows no new crash.
- AD CS on Windows Server 2022 Standard Evaluation (10.0.20348, no domain, SoftHSM2
  2.5.0): a standalone root CA generated its RSA-2048 and later its ECDSA P-256 key in the
  token through the bridge, issued certificates and signed CRLs, also with SHA-384,
  SHA-512 and RSA-PSS. The certificates and CRLs were verified with OpenSSL. Setup ended
  with warning 267 because the bridge does not support the key's security descriptor.
  Results: https://github.com/omeryildiz/PKCS11-CNG-Bridge/issues/10
- This is software-token evidence. An Enterprise CA, a locked PIN, .NET, Certificate
  Store, certutil, SignTool and physical HSMs were not tested.

Implemented scope: existing RSA (2048–4096 bits) and ECDSA (P-256/P-384/P-521)
keys, SHA-256/384/512 digest signing, public export, public signature verification,
key enumeration and certificate association. Matching public and private objects
must have a unique, nonempty CKA_ID. Public objects must be visible before login.
Keys can also be opened by a unique CKA_LABEL. The public object's CKA_VERIFY and
CKA_ENCRYPT define the reported key usage.
One module and one uniquely labeled token are configured per process.

Key generation through CNG (NCryptCreatePersistedKey/NCryptFinalizeKey) creates
the pair in the token with C_GenerateKeyPair: RSA 2048/3072/4096 or P-256/384/521,
a 16-byte random CKA_ID from C_GenerateRandom, the CNG name as CKA_LABEL,
CKA_SENSITIVE=TRUE and a single role (signing, or decryption for RSA). Export policy
0 gives CKA_EXTRACTABLE=FALSE; NCRYPT_ALLOW_EXPORT_FLAG gives CKA_EXTRACTABLE=TRUE
with CKA_WRAP_WITH_TRUSTED=TRUE; plaintext export flags are refused. NCryptDeleteKey
destroys the private and public objects. Both need a read/write session and login.

RSA-OAEP decryption (NCryptDecrypt) runs in the token with CKM_RSA_PKCS_OAEP:
SHA-256/384/512 with MGF1 of the same digest and no label, only for keys with the
decryption role (public CKA_ENCRYPT, private CKA_DECRYPT). NCryptEncrypt uses only the
public key (BCrypt) and is limited to the same keys. A size query reports the largest
possible plaintext without contacting the token. SoftHSM 2.5 (the current Windows
build) accepts CKM_RSA_PKCS_OAEP only with SHA-1, so OAEP decryption cannot be verified
with it: the mechanism matrix and the SoftHSM test probe the token first and report the
OAEP rows as skipped instead of failed. Verify OAEP on a module that supports SHA-2 OAEP.

Key import (NCryptImportKey) accepts unencrypted PKCS#8 (`NCRYPT_PKCS8_PRIVATE_KEY_BLOB`,
the form a PFX key arrives in), `BCRYPT_RSAFULLPRIVATE_BLOB` and `BCRYPT_ECCPRIVATE_BLOB`
(ECDSA P-256/384/521); RSA must be 2048–4096 bits. The CNG name comes from
`NCRYPTBUFFER_PKCS_KEY_NAME` and is required; a taken name gives NTE_EXISTS. The blob is
only parsed (with the Windows ASN.1 decoder for PKCS#8) and written to the token with
C_CreateObject: a new 16-byte CKA_ID, CKA_SENSITIVE=TRUE, CKA_EXTRACTABLE=FALSE and the
signing role. With `NCRYPT_DO_NOT_FINALIZE_FLAG` the role and export policy can be set
before NCryptFinalizeKey, with the same rules as generation. Parsed key material is wiped
from memory. Not supported: encrypted PKCS#8, RSA blobs without CRT values
(`BCRYPT_RSAPRIVATE_BLOB`), ECDH keys, PKCS#8 EC keys without the public point, and legacy
CAPI blobs.

Key transport (wrap/unwrap): an AES secret key with CKA_WRAP or CKA_UNWRAP (a KEK) can be
opened by its hex CKA_ID or unique CKA_LABEL; key pairs take precedence over secret keys with
the same name. A KEK is only usable for wrapping: signing, encryption, public export and
deletion through CNG are refused. NCryptExportKey with a KEK handle and
`NCRYPT_PKCS8_PRIVATE_KEY_BLOB` wraps the private key in the token with
CKM_AES_KEY_WRAP_PAD (RFC 5649, the PKCS#11 v2.40 equivalent of KWP). The key must have
CKA_EXTRACTABLE=TRUE and CKA_WRAP_WITH_TRUSTED=TRUE, and the bridge itself also requires the
KEK to have CKA_TRUSTED=TRUE. NCryptImportKey with a KEK handle unwraps it with C_UnwrapKey into
a new pair: a new 16-byte CKA_ID, the given name, the source key's role, and
CKA_EXTRACTABLE=FALSE (a transported key cannot be transported again). The transport blob is
bridge-specific: "P11W", version 1, the role, the BCRYPT public key blob and the C_WrapKey
output. C_UnwrapKey creates only the private object, and an EC point cannot be read from it,
so the public key travels with the wrapped key. The unwrapped private key is checked
against it: by modulus for RSA, and for EC by a test signature verified with the public key.
A mismatch removes the unwrapped key.

Not supported: plaintext private-key export, PKCS#1 v1.5 and raw RSA
decryption, labeled OAEP, key agreement, context-specific authentication (CKA_ALWAYS_AUTHENTICATE),
protected authentication paths, automatic token insertion/reconnect or provider
change notifications. Unsupported operations fail explicitly; there is no private
key software fallback. A module's advertised capability is still subject to the
actual key attributes and C_SignInit result.

No physical HSM, Windows Certificate Store, .NET CNG, certutil or SignTool
interoperability claim is made until the Windows acceptance checks pass.
