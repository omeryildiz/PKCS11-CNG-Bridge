# Threat model

The vendor PKCS#11 module is trusted native code loaded into the caller process.
It can crash, block, read memory or misrepresent capabilities. The bridge does
not sandbox it. Administrators control the Windows provider registry settings
and must protect the vendor DLL and its dependencies against replacement.

Private-key operations execute exclusively through PKCS#11. Only public-key
metadata and certificates leave the backend. BCrypt is used for public signature
verification, never as a private-key fallback. Unsupported algorithms and private
exports are rejected. Signer applications remain responsible for what they sign.

PINs are not persisted or cached by the bridge. Temporary Windows conversion/UI
buffers and CLI PIN storage are wiped after use; caller-owned property buffers
remain the caller's responsibility. C++/OS memory behavior is not a guarantee
against process-memory access by privileged code. PKCS#11 login is token-wide
within a process; this is not per-handle isolation. Bridge sessions never issue
C_Logout that would disrupt other callers. Wrong PINs are not automatically retried.
Concurrent PIN requests in one process share a single dialog. Threads that ask
while it is open wait for its result and get the same outcome, so one wrong PIN
costs one attempt. A thread that asks again while its own dialog is open gets
NTE_UI_REQUIRED instead of waiting on itself.

In a process without a visible desktop the PIN arrives over a local named pipe that
only SYSTEM and administrators may open. Remote clients are rejected, and the bridge
refuses a pipe name that another process has already created. `bridge-pin` checks that
the pipe belongs to the process it displays before it sends the PIN. The PIN buffers
on both sides are wiped after use. An administrator of the machine is trusted: this
channel does not protect the PIN from one.

Calls to one module are serialized. KSP handle tables are locked only for short
lookups and updates, and each operation keeps its provider and key alive until it
returns. Buffers, attributes, handle ownership and signature parameters are
checked; C++ exceptions do not cross the KSP boundary. A stalled vendor call
blocks other calls to the same module. It also blocks key creation in the same
process, because a name check and the key creation that follows it run under one
process-wide lock. It does not block handle lookups, property reads or calls to
other modules. Loaded modules
remain cached until process exit; external users of the same module must coordinate
C_Finalize. No automatic token reconnect, PIN-pad or context-specific login is
implemented.

Windows registration, runtime isolation, UI behavior, shutdown and consumer
interoperability require the Windows acceptance checks. Linux SoftHSM evidence
alone does not establish production security or physical-HSM compatibility.
