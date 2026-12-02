# Security

This project is security-sensitive infrastructure. Do not commit PINs,
private keys, tokens, vendor binaries or machine-local configuration. Private
key operations must execute through PKCS#11; software fallback is forbidden.
Vendor modules run in-process and can crash or block the host. Production use
requires an independent review, Windows integration tests and a deployment
policy for the selected vendor module.

