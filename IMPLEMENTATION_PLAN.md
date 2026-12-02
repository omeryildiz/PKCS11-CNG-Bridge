# Implementation plan

## Scope

This repository is being built in small, reviewable milestones. Windows-only
KSP ABI work is compiled only on Windows with the Microsoft CPDK headers; the
portable backend and algorithm contract are testable on Linux.

## Checklist

- [x] Repository/build foundation and CMake presets
- [x] Typed algorithm registry and capability filtering
- [x] PKCS#11 error mapping and dynamic module symbol loading
- [x] Portable unit tests and CI configuration
- [ ] Official CPDK KSP function table and registration utility (Windows)
- [ ] PKCS#11 session/object implementation
- [ ] RSA/ECDSA signing through a real token
- [ ] Certificate import and application examples
- [ ] Windows integration, SoftHSM and performance evidence
- [ ] GitHub metadata and wiki publication

## Verification policy

Linux verification covers portable code only. Windows build, provider
registration, CNG interoperability, SoftHSM integration and SignTool tests
must run on a Windows runner before calling the provider production-ready.

