# Configuration

The Windows provider reads two REG_SZ values from the 64-bit registry view:

```text
HKEY_LOCAL_MACHINE\SOFTWARE\PKCS11-CNG-Bridge
    ModulePath = C:\Vendor\pkcs11.dll
    TokenLabel = Exact token label
```

`scripts/install.ps1` creates these values as Administrator. There is no JSON
configuration reader. Do not store PINs, passwords or private material here.
The vendor module and its dependencies must be installed in trusted,
administrator-controlled locations; the module must be a 64-bit DLL for this
x64 provider. Restricted LoadLibraryEx search flags are used. UTF-8 module paths
are converted to UTF-16 for Windows loading.

One uniquely labeled token is selected from the present slots. Token-label
padding is removed; names are otherwise case-sensitive. Configuration is read
when a provider handle is opened. Restart client processes after changing module
configuration: loaded modules are shared and retained until process exit.

Key names are lowercase hex CKA_ID values (uppercase input is also accepted).
A name is looked up as a hex CKA_ID first; only if no key has that ID is it
matched against CKA_LABEL, which must then identify exactly one public key
(duplicate labels are refused). A key opened by label reports its label as its
name; a key opened by ID reports the lowercase hex ID. Slot indexes are never
key names. Each ID must identify one public and one
private key object of the same type. Public objects must be visible before login.
A readable certificate object with the same ID is optional.

Authentication: set NCRYPT_PIN_PROPERTY on a provider/key handle with a
null-terminated UTF-16 PIN. The provider converts it to UTF-8, calls C_Login
immediately and wipes its temporary PIN buffers. The caller owns and must wipe
its original buffer. No PIN is cached by the bridge. Nonsilent signing may show
a Windows credentials dialog (password field = PIN); silent signing never opens
UI. Token login state is shared across sessions in the process per PKCS#11.
Closing a bridge session does not explicitly C_Logout other callers.

Services such as AD CS run on a desktop that nobody can see. When a nonsilent call
needs the PIN there, the bridge waits up to 10 minutes on a local named pipe instead
of opening the dialog. An administrator runs `bridge-pin.exe` from an elevated
console, checks the process, file and account it shows, and types the PIN. A wrong PIN
leaves the bridge waiting for another try. If no PIN arrives, the call fails with
NTE_UI_REQUIRED. The PIN is not stored, so it must be entered again each time the
service starts.

On Linux the CLI accepts module path and token label as arguments; it does not
read the Windows registry. SoftHSM configuration belongs to SoftHSM itself.
Tests set SOFTHSM2_CONF only in their child processes to an isolated temporary
configuration. They generate disposable PINs at runtime and delete test tokens.
