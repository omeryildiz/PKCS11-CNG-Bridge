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

Implemented scope: existing RSA (2048–4096 bits) and ECDSA (P-256/P-384/P-521)
keys, SHA-256/384/512 digest signing, public export, public signature verification,
key enumeration and certificate association. Matching public and private objects
must have a unique, nonempty CKA_ID. Public objects must be visible before login.
Keys can also be opened by a unique CKA_LABEL. The public object's CKA_VERIFY and
CKA_ENCRYPT define the reported key usage.
One module and one uniquely labeled token are configured per process.

Not supported: key generation/import/deletion, private-key export, encryption,
decryption, key agreement, context-specific authentication (CKA_ALWAYS_AUTHENTICATE),
protected authentication paths, automatic token insertion/reconnect or provider
change notifications. Unsupported operations fail explicitly; there is no private
key software fallback. A module's advertised capability is still subject to the
actual key attributes and C_SignInit result.

No physical HSM, Windows Certificate Store, .NET CNG, certutil or SignTool
interoperability claim is made until the Windows acceptance checks pass.
