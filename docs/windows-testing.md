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

## Uninstall and lifecycle

- Close clients and run scripts/uninstall.ps1 as Administrator. Confirm only the
  bridge registration, configuration and DLL were removed; token keys, vendor
  installation and user certificates remain.
- Verify reinstall and process restart after configuration changes. Test vendor
  shutdown behavior: the module is retained until process exit and calls must
  not race an external C_Finalize.
