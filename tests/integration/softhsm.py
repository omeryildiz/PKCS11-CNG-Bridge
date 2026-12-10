#!/usr/bin/env python3
"""Disposable SoftHSM token; never uses the system token directory or real PINs."""
import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

cli, module, softhsm, p11, openssl, session_test = sys.argv[1:]
with tempfile.TemporaryDirectory(prefix="bridge-test-") as directory:
    root = Path(directory)
    (root / "tokens").mkdir(mode=0o700)
    config = root / "softhsm.conf"
    config.write_text(f"directories.tokendir = {root / 'tokens'}\nobjectstore.backend = file\nlog.level = ERROR\n")
    env = dict(os.environ, SOFTHSM2_CONF=str(config))
    pin, so_pin = secrets.token_hex(12), secrets.token_hex(12)

    def run(args, *, input=None, success=True):
        p = subprocess.run([str(x) for x in args], input=input, text=True,
                           capture_output=True, env=env, timeout=60)
        if (p.returncode == 0) != success:
            # Do not echo arguments: provisioning utilities receive disposable PINs.
            raise RuntimeError(f"{Path(str(args[0])).name}: unexpected exit {p.returncode}\n{p.stdout}\n{p.stderr}")
        return p.stdout

    run([softhsm, "--init-token", "--free", "--label", "bridge-test", "--so-pin", so_pin, "--pin", pin])
    common = [p11, "--module", module, "--token-label", "bridge-test", "--login", "--pin", pin]
    for key_id, key_type in [("01", "RSA:2048"), ("02", "EC:prime256v1"),
                             ("03", "EC:secp384r1"), ("04", "EC:secp521r1")]:
        run(common + ["--keypairgen", "--key-type", key_type, "--id", key_id, "--label", "test-" + key_id, "--usage-sign"])
        run(common + ["--read-object", "--type", "pubkey", "--id", key_id, "--output-file", root / (key_id + ".der")])
    print(run([session_test, module, "bridge-test"], input=pin + "\n"), end="")
    listing = run([cli, "list", module, "bridge-test"])
    assert all(key_id in listing for key_id in ("01", "02", "03", "04")), listing
    message = b"PKCS11-CNG-Bridge independent verification\n"

    def der_integer(b):
        b = b.lstrip(b"\0") or b"\0"
        if b[0] & 128:
            b = b"\0" + b
        return b"\x02" + bytes([len(b)]) + b

    tested = 0
    for key_id in ("01", "02", "03", "04"):
        for digest in ("sha256", "sha384", "sha512"):
            for padding in (("PKCS1", "PSS") if key_id == "01" else ("ECDSA",)):
                hash_bytes = hashlib.new(digest, message).digest()
                (root / "hash").write_bytes(hash_bytes)
                salt = len(hash_bytes) if padding == "PSS" else 0
                command = [cli, "sign", module, "bridge-test", key_id, digest.upper(), padding, salt, root / "hash", root / "signature"]
                run(command, input=pin + "\n")
                signature = root / "signature"
                if padding == "ECDSA":
                    raw = signature.read_bytes()
                    body = der_integer(raw[:len(raw)//2]) + der_integer(raw[len(raw)//2:])
                    size = bytes([len(body)]) if len(body) < 128 else b"\x81" + bytes([len(body)])
                    signature.write_bytes(b"\x30" + size + body)
                verify = [openssl, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", root / (key_id + ".der"),
                          "-in", root / "hash", "-sigfile", signature, "-pkeyopt", "digest:" + digest]
                if key_id == "01":
                    verify += ["-pkeyopt", "rsa_padding_mode:" + ("pss" if padding == "PSS" else "pkcs1")]
                    if padding == "PSS":
                        verify += ["-pkeyopt", "rsa_pss_saltlen:" + str(salt)]
                run(verify)
                (root / "hash").write_bytes(bytes([hash_bytes[0] ^ 1]) + hash_bytes[1:])
                run(verify, success=False)
                tested += 1
    (root / "hash").write_bytes(hashlib.sha256(message).digest())
    base = [cli, "sign", module, "bridge-test", "01", "SHA256", "PKCS1", "0", root / "hash", root / "sig"]
    run(base, input=secrets.token_hex(12) + "\n", success=False)
    bad = list(base); bad[6] = "PSS"; bad[7] = "1000"
    run(bad, input=pin + "\n", success=False)
    (root / "hash").write_bytes(b"short")
    run(base, input=pin + "\n", success=False)
    run([cli, "list", module, "nonexistent-token"], success=False)
    missing = list(base); missing[4] = "ffff"
    run(missing, input=pin + "\n", success=False)
    print(f"{tested} RSA/ECDSA signatures verified independently; tampering, wrong PIN, salt, hash, token and key failures checked")
