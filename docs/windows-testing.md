# Windows acceptance checklist

These checks have not been run in the Linux development environment. Building
Windows-only targets is also pending. CI is prepared, but workflow configuration
is not a successful workflow run. Record actual OS, SDK/CPDK revision, vendor
module version, token model and results separately from Linux results.

## Build and ABI (no token needed)

- Build x64 with MSVC, official Windows SDK and CPDK headers. Missing CPDK must
  cause configuration failure rather than selecting an invented ABI.
- Run CTest: portable unit tests and ksp_abi_tests must pass.
- Inspect the DLL export table: GetKeyStorageInterface must be exported by name.
- The ABI test checks the official function table, invalid handles/buffers and
  explicit unsupported operations. It does not establish CNG/token interoperability.

## Registration and token operations

1. Use a disposable VM or designated test machine and an initialized SoftHSM or
   vendor token. Create RSA and EC signing key pairs with unique matching IDs and
   public objects visible before login. Install the vendor's x64 module.
2. Run scripts/install.ps1 as Administrator. Check the provider registration,
   HKLM configuration and DLL permissions. Nonadministrators must not be able to
   replace configuration, provider DLL or vendor module/dependencies.
3. Run bridge-cng-test.exe with RSA and EC IDs as a normal user. This tests NCrypt
   routing, pre-login length/short-buffer handling, PIN UI, token signing,
   independent BCrypt verification, invalid signatures, forbidden private export
   and enumeration cleanup. RSA additionally exercises PSS.
4. Exercise SHA-384/512, all advertised curves, repeated handles and multiple
   application processes on the actual vendor implementation. The Linux suite
   covers these digests/curves in the backend; Windows format/ABI behavior is a
   separate acceptance requirement.
5. Explicitly set NCRYPT_PIN_PROPERTY then sign with NCRYPT_SILENT_FLAG. Without
   login, silent signing must fail without UI. Cancel the nonsilent PIN dialog;
   ensure cancellation is returned. Test wrong/locked PIN only on a disposable
   token, not a production token. Do not automate PIN retries.
6. Unplug/remove the token, request a missing/duplicate ID, use a wrong token label,
   unsupported curve or malformed padding. Check that errors return and no private
   key software fallback occurs. Automatic reconnect is not implemented.

## Consumers and certificates

- Run scripts/dotnet-smoke.ps1 with RSA and EC IDs.
- Bind a matching DER certificate using bridge-certificate.exe; reject a
  mismatched certificate. Confirm CurrentUser\My and CERT_KEY_PROV_INFO association.
- With a suitable code-signing certificate and test executable, perform SignTool
  sign/verify as documented in usage.tr.md. Record certificate chain/EKU and PIN
  behavior; do not infer SignTool support solely from NCrypt success.
- Check enumeration with certutil for the registered provider. Interpret
  unsupported properties as compatibility findings, not Linux test failures.

## Mechanism acceptance matrix

`bridge-mechanism-tests.exe` checks the requested PKCS#11 mechanism list through
NCrypt, as an application would: RSA PKCS#1/PSS and ECDSA signing, OAEP
decryption, key generation, import, deletion, AES-KWP wrap/unwrap, public export
and refusal of out-of-scope algorithms. Results are checked independently with
BCrypt (public keys only) and by reading token attributes through PKCS#11.
Features the bridge does not implement yet are reported as `HENUZ YOK`, not as
failures. A recorded run (Windows 11, SoftHSM2 2.5.0) gave 107 passed, 0 failed,
0 not yet implemented and 13 skipped. The skipped rows are SHA-2 OAEP, which SoftHSM 2.5
does not accept, and ECDSA truncation, which passes with the strict shim; see
compatibility.md. Interface choices for those features are collected in the `contract`
section at the top of `tests/windows/mechanism_tests.cpp`.

Use a disposable test token only: the tool creates and destroys objects and needs
the SO PIN to create a trusted KEK. Run as a normal user after `install.ps1`:

```powershell
.\build\bridge-mechanism-tests.exe --provision      # user PIN + SO PIN; mt-* objects
.\build\bridge-mechanism-tests.exe --report mechanism-report.md
.\build\bridge-mechanism-tests.exe --cleanup        # removes mt-* objects only
```

`--provision --skip-8192` omits the slow RSA-8192 key used to check the
2048–4096 size limit. `--strict` also fails on `HENUZ YOK`. PINs are read from
the console only, passed with `NCRYPT_PIN_PROPERTY`, and every call is silent;
a PIN dialog during the run is a defect.

The ECDSA truncation row needs a module that rejects digests longer than the
curve; SoftHSM truncates them itself. The build produces such a test module,
`strict-ecdsa-shim.dll`, which forwards to the module named by
`STRICT_ECDSA_SHIM_TARGET`. Reinstall with the shim as the module, run the
matrix with the variable set, then reinstall with the real module:

```powershell
# elevated, after uninstall.ps1:
.\scripts\install.ps1 -ModulePath C:\path\build\strict-ecdsa-shim.dll -TokenLabel 'Token Label' -BuildDirectory C:\path\build
# normal user:
$env:STRICT_ECDSA_SHIM_TARGET = 'C:\SoftHSM2\lib\softhsm2-x64.dll'
.\build\bridge-mechanism-tests.exe --report mechanism-report-strict.md
```

The shim is a test tool only; never configure it for production use.

## Concurrency (thread safety)

`bridge-concurrency-tests.exe` calls the KSP function table in
`build\PKCS11KSP.dll` directly. It does not go through the NCrypt router, so it
exercises the bridge's own locking.

It needs a token prepared with `--provision`, which provides the P-256 signing key
`b1`. It also needs the test module `test-gate-shim.dll`, which forwards to the
module named by `GATE_SHIM_TARGET`. The test can make one PKCS#11 function
(`C_Sign`, `C_GenerateKeyPair` or `C_FindObjectsInit`) wait inside the module until
the test releases it. This way the test knows that a token call is in progress
without relying on timing.

While a call waits, unrelated work must finish within 5 seconds. Otherwise the
test releases the waiting call and reports `KALDI`. The checks are:

- Opening a PIN dialog does not hold any lock. The test opens the dialog and
  closes it itself. Do not type a PIN into it.
- Two threads that need the PIN at the same time see one dialog. When it is
  closed, both get NTE_USER_CANCELLED.
- The thread that opened the dialog asks for the PIN again, through a message to
  a hidden window on that thread. It gets NTE_UI_REQUIRED at once instead of
  waiting on its own dialog. If it hangs, the test prints `KALDI` and exits,
  because the hung thread cannot be released from outside.
- A key handle can be freed after its provider handle. A second free, or a free
  with another provider handle, gets NTE_INVALID_HANDLE.
- A provider or key can be freed while a signature is in progress. The
  signature still completes and verifies.
- Two concurrent generations with the same name reach the token once. The other
  generation gets `NTE_EXISTS`.
- Freeing the provider while a key is being opened leaves no key handle.
- Freed or orphaned enumeration state is rejected.
- 40 parallel signatures verify.

Like the mechanism tests, it reads the PIN from the console.

```powershell
# elevated, after uninstall.ps1:
.\scripts\install.ps1 -ModulePath C:\path\build\test-gate-shim.dll -TokenLabel 'Token Label' -BuildDirectory C:\path\build
# normal user:
$env:SOFTHSM2_CONF = 'C:\SoftHSM2\etc\softhsm2.conf'
$env:GATE_SHIM_TARGET = 'C:\SoftHSM2\lib\softhsm2-x64.dll'
.\build\bridge-concurrency-tests.exe
```

Reinstall with the real module afterwards. Same-module PKCS#11 calls still wait
for each other by design, and the test does not treat that as a failure.

## Uninstall and lifecycle

- Close clients and run scripts/uninstall.ps1 as Administrator. Confirm only the
  bridge registration, configuration and DLL were removed; token keys, vendor
  installation and user certificates remain.
- Verify reinstall and process restart after configuration changes. Test vendor
  shutdown behavior: the module is retained until process exit and calls must
  not race an external C_Finalize.

## Signing benchmark

`bridge-sign-benchmark.exe [rounds]` (default 1000) signs with the same token key in
three ways and prints median and 95th percentile times: PKCS#11 called directly with a
cached key handle, the bridge's PKCS#11 backend, and `NCryptSignHash`. It needs an
installed provider. The bridge shows its PIN dialog once. The tool generates RSA
2048/3072/4096 and P-256/384/521 keys named `hiz-olcumu-...` and deletes each one after
measuring it; if the process is killed, the current key stays in the token. The last
signature of each path is verified. Times depend on the module and on the number of
objects in the token, so SoftHSM2 results do not describe a physical HSM.
