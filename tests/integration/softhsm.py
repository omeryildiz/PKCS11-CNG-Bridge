#!/usr/bin/env python3
"""Disposable SoftHSM token; never uses the system token directory or real PINs."""
import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

cli, module, softhsm, p11, openssl, session_test, strict_shim = sys.argv[1:]
with tempfile.TemporaryDirectory(prefix="bridge-test-") as directory:
    root = Path(directory)
    (root / "tokens").mkdir(mode=0o700)
    config = root / "softhsm.conf"
    config.write_text(f"directories.tokendir = {root / 'tokens'}\nobjectstore.backend = file\nlog.level = ERROR\n")
    env = dict(os.environ, SOFTHSM2_CONF=str(config))
    pin, so_pin = secrets.token_hex(12), secrets.token_hex(12)

    def run(args, *, input=None, success=True, environment=None):
        p = subprocess.run([str(x) for x in args], input=input, text=True,
                           capture_output=True, env=environment or env, timeout=60)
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
    # An out-of-range key (RSA-1024; the bridge accepts RSA 2048-4096) must be
    # skipped by enumeration without hiding the usable keys.
    run(common + ["--keypairgen", "--key-type", "RSA:1024", "--id", "05", "--label", "test-05", "--usage-sign"])
    # Adım 2 (ad ve rol) için ek anahtarlar:
    # 06: yalnızca şifre çözme için üretilen RSA anahtarı.
    run(common + ["--keypairgen", "--key-type", "RSA:2048", "--id", "06", "--label", "test-06", "--usage-decrypt"])
    # 07 ve 08 aynı etiketi taşır: bu etiketle açmak belirsiz olduğu için reddedilmeli.
    for key_id in ("07", "08"):
        run(common + ["--keypairgen", "--key-type", "EC:prime256v1", "--id", key_id, "--label", "duplicate", "--usage-sign"])
    # 09'un etiketi başka bir anahtarın hex ID'si ("02"): ad önce ID olarak aranmalı.
    run(common + ["--keypairgen", "--key-type", "EC:prime256v1", "--id", "09", "--label", "02", "--usage-sign"])
    print(run([session_test, module, "bridge-test"], input=pin + "\n"), end="")
    listing = run([cli, "list", module, "bridge-test"])
    listed = {line.split("\t")[0] for line in listing.splitlines() if line}
    assert listed == {"01", "02", "03", "04", "06", "07", "08", "09"}, listing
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

    # Some HSMs reject CKM_ECDSA input longer than the curve order; SoftHSM truncates
    # it itself, which hides whether the bridge does. The strict shim forwards to
    # SoftHSM but rejects such input, so these signatures only succeed if the bridge
    # truncates the digest (FIPS 186-4 6.4).
    shim_env = dict(env, STRICT_ECDSA_SHIM_TARGET=str(module))
    long_input = root / "long-input"
    long_input.write_bytes(hashlib.sha512(message).digest())
    raw_sign = ["--token-label", "bridge-test", "--login", "--pin", pin, "--sign", "--mechanism", "ECDSA",
                "--id", "02", "--input-file", long_input, "--output-file", root / "raw-signature"]
    run([p11, "--module", module] + raw_sign)  # SoftHSM alone accepts 64 bytes on P-256
    run([p11, "--module", strict_shim] + raw_sign, environment=shim_env, success=False)  # the shim is active
    truncated = 0
    for key_id, digest in (("02", "sha384"), ("02", "sha512"), ("03", "sha512")):
        hash_bytes = hashlib.new(digest, message).digest()
        (root / "hash").write_bytes(hash_bytes)
        run([cli, "sign", strict_shim, "bridge-test", key_id, digest.upper(), "ECDSA", 0, root / "hash", root / "signature"],
            input=pin + "\n", environment=shim_env)
        raw = (root / "signature").read_bytes()
        body = der_integer(raw[:len(raw)//2]) + der_integer(raw[len(raw)//2:])
        size = bytes([len(body)]) if len(body) < 128 else b"\x81" + bytes([len(body)])
        (root / "signature").write_bytes(b"\x30" + size + body)
        verify = [openssl, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", root / (key_id + ".der"),
                  "-in", root / "hash", "-sigfile", root / "signature", "-pkeyopt", "digest:" + digest]
        run(verify)
        truncated += 1

    # Adım 2: anahtarı adıyla açma ve rol kontrolü.
    def sign_by_name(name, key_id):
        """`name` ile ECDSA imzası atar ve imzayı `key_id` anahtarının açık anahtarıyla doğrular."""
        hash_bytes = hashlib.sha256(message).digest()
        (root / "hash").write_bytes(hash_bytes)
        run([cli, "sign", module, "bridge-test", name, "SHA256", "ECDSA", 0, root / "hash", root / "signature"], input=pin + "\n")
        raw = (root / "signature").read_bytes()
        body = der_integer(raw[:len(raw)//2]) + der_integer(raw[len(raw)//2:])
        (root / "signature").write_bytes(b"\x30" + bytes([len(body)]) + body)
        run([openssl, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", root / (key_id + ".der"),
             "-in", root / "hash", "-sigfile", root / "signature", "-pkeyopt", "digest:sha256"])

    sign_by_name("test-03", "03")  # benzersiz etiket → 03 numaralı anahtar
    sign_by_name("02", "02")       # "02" hem 02'nin ID'si hem 09'un etiketi: ID önce gelir
    (root / "hash").write_bytes(hashlib.sha256(message).digest())
    for name in ("duplicate", "no-such-key"):  # belirsiz ve bulunmayan ad reddedilmeli
        run([cli, "sign", module, "bridge-test", name, "SHA256", "ECDSA", 0, root / "hash", root / "signature"],
            input=pin + "\n", success=False)
    # 06'nın açık anahtarı imza rolü taşımıyorsa (CKA_VERIFY yok) köprü imzayı reddetmeli.
    # pkcs11-tool sürümüne göre --usage-decrypt imza rolünü kapatmayabilir; o zaman bu kontrol atlanır.
    usage = run(common + ["--list-objects", "--type", "pubkey", "--id", "06"])
    role_checked = "verify" not in usage
    if role_checked:
        run([cli, "sign", module, "bridge-test", "06", "SHA256", "PKCS1", 0, root / "hash", root / "signature"],
            input=pin + "\n", success=False)

    # Adım 3: köprü üzerinden token'da anahtar üretme ve silme.
    generated = 0
    for label, kind, role in (("generated-rsa", "RSA2048", "SIGN"), ("generated-ec", "P-256", "SIGN"),
                              ("generated-decrypt", "RSA2048", "DECRYPT")):
        new_id = run([cli, "generate", module, "bridge-test", label, kind, role], input=pin + "\n").strip()
        assert len(new_id) == 32, new_id  # 16 baytlık rastgele CKA_ID
        # Aynı adla ikinci anahtar üretilememeli.
        run([cli, "generate", module, "bridge-test", label, kind, role], input=pin + "\n", success=False)
        hash_bytes = hashlib.sha256(message).digest()
        (root / "hash").write_bytes(hash_bytes)
        padding = "ECDSA" if kind.startswith("P-") else "PKCS1"
        sign = [cli, "sign", module, "bridge-test", label, "SHA256", padding, 0, root / "hash", root / "signature"]
        if role == "SIGN":
            # Üretilen anahtar adıyla açılıp imza atmalı; imza açık anahtarla OpenSSL'de doğrulanmalı.
            run(common + ["--read-object", "--type", "pubkey", "--id", new_id, "--output-file", root / "generated.der"])
            run(sign, input=pin + "\n")
            if padding == "ECDSA":
                raw = (root / "signature").read_bytes()
                body = der_integer(raw[:len(raw)//2]) + der_integer(raw[len(raw)//2:])
                (root / "signature").write_bytes(b"\x30" + bytes([len(body)]) + body)
            verify = [openssl, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", root / "generated.der",
                      "-in", root / "hash", "-sigfile", root / "signature", "-pkeyopt", "digest:sha256"]
            if padding == "PKCS1":
                verify += ["-pkeyopt", "rsa_padding_mode:pkcs1"]
            run(verify)
        else:
            run(sign, input=pin + "\n", success=False)  # şifre çözme anahtarı imza atamaz
        run([cli, "delete", module, "bridge-test", label], input=pin + "\n")
        run(sign, input=pin + "\n", success=False)  # silinen anahtar artık bulunamaz
        assert new_id not in run(common + ["--list-objects"]), new_id  # özel ve açık nesne token'da kalmamalı
        generated += 1
    # EC anahtarı şifre çözme rolüyle üretilemez; tek rol kuralı.
    run([cli, "generate", module, "bridge-test", "generated-bad", "P-256", "DECRYPT"], input=pin + "\n", success=False)

    # Adım 4: RSA-OAEP. OpenSSL açık anahtarla şifreler, köprü token'da çözer.
    decrypt_id = run([cli, "generate", module, "bridge-test", "oaep-decrypt", "RSA2048", "DECRYPT"], input=pin + "\n").strip()
    run([cli, "generate", module, "bridge-test", "oaep-sign", "RSA2048", "SIGN"], input=pin + "\n")
    run(common + ["--read-object", "--type", "pubkey", "--id", decrypt_id, "--output-file", root / "oaep.der"])
    def oaep_encrypt(digest, plain):
        (root / "plain").write_bytes(plain)
        run([openssl, "pkeyutl", "-encrypt", "-pubin", "-keyform", "DER", "-inkey", root / "oaep.der",
             "-in", root / "plain", "-out", root / "cipher", "-pkeyopt", "rsa_padding_mode:oaep",
             "-pkeyopt", "rsa_oaep_md:" + digest, "-pkeyopt", "rsa_mgf1_md:" + digest])

    # SoftHSM'in bazı sürümleri (ör. 2.5) OAEP'te yalnızca SHA-1 kabul eder. Önce köprüyü
    # aradan çıkarıp token'ın kendisine SHA-256'lı OAEP soruluyor; desteklemiyorsa köprünün
    # OAEP şifre çözmesi bu ortamda doğrulanamaz ve bu kısım atlanır.
    oaep_encrypt("sha256", secrets.token_bytes(32))
    probe = subprocess.run([str(x) for x in common + ["--decrypt", "--mechanism", "RSA-PKCS-OAEP", "--hash-algorithm", "SHA256",
                                                      "--mgf", "MGF1-SHA256", "--id", decrypt_id, "--input-file", root / "cipher",
                                                      "--output-file", root / "probe"]],
                           capture_output=True, text=True, env=env, timeout=60)
    oaep_supported = probe.returncode == 0
    decrypted = 0
    if oaep_supported:
        for digest in ("sha256", "sha384", "sha512"):
            plain = secrets.token_bytes(32)
            oaep_encrypt(digest, plain)
            decrypt = [cli, "decrypt", module, "bridge-test", "oaep-decrypt", digest.upper(), root / "cipher", root / "decrypted"]
            run(decrypt, input=pin + "\n")
            assert (root / "decrypted").read_bytes() == plain, digest
            decrypted += 1
        # Yanlış özet ve bozulmuş şifreli metin reddedilmeli.
        run(decrypt[:5] + ["SHA256"] + decrypt[6:], input=pin + "\n", success=False)
        cipher = bytearray((root / "cipher").read_bytes()); cipher[-1] ^= 1
        (root / "cipher").write_bytes(bytes(cipher))
        run(decrypt, input=pin + "\n", success=False)
    # İmza anahtarıyla çözme her durumda reddedilmeli (köprünün kendi rol kontrolü, token'a gitmez).
    run([cli, "decrypt", module, "bridge-test", "oaep-sign", "SHA256", root / "cipher", root / "decrypted"],
        input=pin + "\n", success=False)
    for label in ("oaep-decrypt", "oaep-sign"):
        run([cli, "delete", module, "bridge-test", label], input=pin + "\n")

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
    print(f"{truncated} long-digest ECDSA signatures verified through a module that rejects untruncated input; "
          "out-of-range RSA-1024 key skipped by enumeration")
    print("keys opened by unique label and by hex ID ahead of a matching label; duplicate and unknown names refused; "
          + ("decrypt-only key refused for signing" if role_checked else "decrypt-only role check skipped (pkcs11-tool left CKA_VERIFY set)"))
    print(f"{generated} keys generated in the token by the bridge, used by name and deleted; duplicate names and EC decryption refused")
    if oaep_supported:
        print(f"{decrypted} RSA-OAEP ciphertexts from OpenSSL decrypted in the token; wrong digest, tampering and signing-only key refused")
    else:
        print("RSA-OAEP decryption SKIPPED: this token rejects OAEP with SHA-256 (e.g. SoftHSM 2.5 accepts SHA-1 only); "
              "signing-only key refused")
