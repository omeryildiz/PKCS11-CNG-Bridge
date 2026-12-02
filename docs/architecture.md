# Architecture

The portable core separates the KSP adapter, algorithm registry and PKCS#11
transport. The registry owns immutable, compile-time-selected handlers for RSA
and ECDSA. Handlers validate typed requests and produce owned mechanism data;
they do not perform token I/O.

The future Windows adapter must use official `ncrypt.h`/CPDK definitions and
translate CNG buffer contracts and statuses at the ABI boundary. No C++
exception may cross that boundary.

The module loader accepts only absolute paths and uses restricted search flags
on Windows. It is intentionally small; initialization ownership, function-list
validation and session pooling belong to the next backend milestone.

