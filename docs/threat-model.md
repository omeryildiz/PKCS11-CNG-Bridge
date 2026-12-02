# Threat model

The bridge loads a vendor PKCS#11 DLL in the same process as the Windows KSP.
That DLL is therefore trusted native code and can affect availability or
process memory. The design goals are no private-key extraction, no plaintext
PIN persistence, no software private-key fallback, strict path validation and
sanitized diagnostics. Windows isolation, authentication state management and
token removal recovery remain unverified implementation work.

