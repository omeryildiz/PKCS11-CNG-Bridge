# Architecture

```text
Windows app -> NCrypt -> PKCS11KSP.dll -> PKCS#11 Backend -> vendor module -> token
Linux CLI ----------------------------^
```

The portable backend loads C_GetFunctionList, validates required entry points,
initializes the module, selects one uniquely labeled token and opens a read-only
serial session. A shared module cache avoids racing initialization/finalization
between provider handles. Calls on a shared module are serialized. A backend
closes only its own session and never explicitly logs out another caller.
Modules remain loaded and initialized until process exit. The bridge never calls
C_Finalize: at process exit Windows may already have detached the module before
the bridge, and a late C_Finalize or C_CloseSession crashed the process
(0xC0000409 in SoftHSM2). The module and handle tables are therefore never
destroyed, and the operating system reclaims them. External code must not
independently finalize a module while it is in use by the bridge.

The Windows KSP uses four kinds of locks, and none of them is held while a PIN
dialog is open:

| Lock | Scope | Held for |
|---|---|---|
| Handle-table lock | Provider, key, enumeration and buffer tables | Short lookups, inserts and removals only. No PKCS#11 call, PIN dialog, BCrypt or registry access runs under it. |
| Per-key lock | A key handle's mutable state (pending settings and the finalized value) | Copying or updating that state only. |
| Naming lock | The name check and the key creation that follows it | The duration of a generation, import or unwrap in the token. Two threads cannot create keys with the same name. |
| Module lock | All calls to one PKCS#11 module | Each multi-step PKCS#11 operation, so that operations sharing a session cannot interleave. |

Every call takes a strong reference to its provider and key and then releases the
table lock:

- Freeing a handle removes it from the table. A call that has already started
  finishes with its own reference.
- The last reference is dropped outside the table lock, so closing the session
  does not happen under it.
- A key handle can be freed after its provider handle has been freed.
- If a call creates a handle after token I/O and the provider was closed in the
  meantime, it fails with NTE_INVALID_HANDLE. A persistent key created in the
  token stays there.
- While FinalizeKey or DeleteKey is running on a handle, SetKeyProperty,
  FinalizeKey and DeleteKey on the same handle fail with NTE_BAD_KEY_STATE.

The slot list is read as a snapshot. A token can be inserted or removed between
the size query and the fill query, so the backend tracks the allocated capacity
separately from the reported count. It retries from the size query when the list
grew (CKR_BUFFER_TOO_SMALL), up to 5 attempts, and then fails with
CKR_GENERAL_ERROR. It walks only the slots the module actually filled. No slot
fails with CKR_TOKEN_NOT_PRESENT. A list above 4096 slots, or a success that
reports more slots than the buffer holds, is refused. A token removed after the
snapshot surfaces as an error from C_GetTokenInfo or C_OpenSession. There is no
reconnect service.

Keys are addressed by CKA_ID, or by a unique CKA_LABEL when no key has the
requested name as its hex ID. The key role comes from the public object (CKA_VERIFY,
CKA_ENCRYPT); a key without the signing role is refused before login. Public objects provide RSA modulus/exponent or DER
EC parameters/point. Private handles are resolved in the signing session, with
type and CKA_SIGN checked before C_SignInit/C_Sign. RSA PKCS#1 v1.5 signing builds
DigestInfo for CKM_RSA_PKCS; PSS passes typed CK_RSA_PKCS_PSS_PARAMS with matching
hash/MGF and validates the salt bound; ECDSA returns fixed-width r||s unchanged.
No private key is read, exported or used by software in the bridge. Public
verification in Windows uses BCrypt with the exported public key only.

Key management uses a read/write session that is opened only when it is needed.
- Generation uses C_GenerateKeyPair; deletion uses C_DestroyObject.
- RSA-OAEP decryption runs in the token.
- Import parses the caller's PKCS#8 or BCRYPT blob and writes it with C_CreateObject.
  The parsed material is wiped, and the key is never used in software.
- Transport wraps and unwraps in the token with a trusted AES KEK
  (CKM_AES_KEY_WRAP_PAD). Only the wrapped form leaves the token.

New keys get a 16-byte CKA_ID from C_GenerateRandom, the CNG name as CKA_LABEL,
CKA_SENSITIVE=TRUE and a single role.

The portable algorithm registry remains a separately tested request/mechanism
helper. The backend performs its own input and token capability checks at the
I/O boundary. A registry capability is not evidence of token support.

The Windows adapter includes official ncrypt.h/ncrypt_provider.h declarations.
It fills the official function table, catches C++ exceptions at each callback
boundary and checks handles using owned maps. Buffer allocations and enumeration
states are tracked and released through the KSP FreeBuffer callback. Length-only
and short-buffer signing calls do not authenticate or consume a token operation.
Unsupported callbacks use their SDK-declared function pointer types and return
NTE_NOT_SUPPORTED. No hand-written KSP ABI structure is included.

The registry configuration holds no secrets. PIN property setters perform login
immediately; nonsilent signing can prompt once. There is no retry loop for a
wrong PIN. Always-authenticate keys and PIN-pad authentication are explicitly
unsupported. See compatibility.md for implementation limits and Windows evidence.
