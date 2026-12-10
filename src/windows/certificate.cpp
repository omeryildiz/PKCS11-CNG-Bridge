#include "common.h"
#include <wincrypt.h>
#include <filesystem>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <vector>
int wmain(int argc, wchar_t** argv) {
  if (argc != 3) { std::wcerr << L"usage: bridge-certificate HEX_KEY_ID CERTIFICATE.der\n"; return 2; }
  struct Handles {
    NCRYPT_PROV_HANDLE provider = 0; NCRYPT_KEY_HANDLE key = 0;
    PCCERT_CONTEXT cert = nullptr; HCERTSTORE store = nullptr; BCRYPT_KEY_HANDLE public_key = nullptr;
    ~Handles() { if (public_key) BCryptDestroyKey(public_key); if (store) CertCloseStore(store, 0); if (cert) CertFreeCertificateContext(cert); if (key) NCryptFreeObject(key); if (provider) NCryptFreeObject(provider); }
  } h;
  try {
    auto check = [](bool ok) { if (!ok) throw std::runtime_error("certificate binding failed; check provider, key, DER certificate and store access"); };
    std::ifstream file(std::filesystem::path(argv[2]), std::ios::binary); check(static_cast<bool>(file));
    std::vector<BYTE> der{std::istreambuf_iterator<char>(file), {}}; check(!der.empty() && der.size() <= 1024 * 1024);
    h.cert = CertCreateCertificateContext(X509_ASN_ENCODING, der.data(), static_cast<DWORD>(der.size())); check(h.cert != nullptr);
    check(NCryptOpenStorageProvider(&h.provider, bridge::provider_name, 0) == ERROR_SUCCESS);
    check(NCryptOpenKey(h.provider, &h.key, argv[1], 0, NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG) == ERROR_SUCCESS);
    DWORD length = 0;
    check(NCryptExportKey(h.key, 0, BCRYPT_PUBLIC_KEY_BLOB, nullptr, nullptr, 0, &length, 0) == ERROR_SUCCESS);
    std::vector<BYTE> key_blob(length);
    check(NCryptExportKey(h.key, 0, BCRYPT_PUBLIC_KEY_BLOB, nullptr, key_blob.data(), length, &length, 0) == ERROR_SUCCESS);
    check(CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &h.cert->pCertInfo->SubjectPublicKeyInfo, 0, nullptr, &h.public_key) != FALSE);
    check(BCryptExportKey(h.public_key, nullptr, BCRYPT_PUBLIC_KEY_BLOB, nullptr, 0, &length, 0) >= 0);
    std::vector<BYTE> cert_blob(length);
    check(BCryptExportKey(h.public_key, nullptr, BCRYPT_PUBLIC_KEY_BLOB, cert_blob.data(), length, &length, 0) >= 0);
    // EC certificates can import as ECDH keys; coordinates and size must match,
    // while their public-blob magic is normalized to the signing algorithm.
    if (cert_blob.size() >= sizeof(BCRYPT_ECCKEY_BLOB) && key_blob.size() == cert_blob.size()) {
      ULONG key_magic = 0, cert_magic = 0; std::memcpy(&key_magic, key_blob.data(), sizeof key_magic); std::memcpy(&cert_magic, cert_blob.data(), sizeof cert_magic);
      if ((key_magic == BCRYPT_ECDSA_PUBLIC_P256_MAGIC && cert_magic == BCRYPT_ECDH_PUBLIC_P256_MAGIC) ||
          (key_magic == BCRYPT_ECDSA_PUBLIC_P384_MAGIC && cert_magic == BCRYPT_ECDH_PUBLIC_P384_MAGIC) ||
          (key_magic == BCRYPT_ECDSA_PUBLIC_P521_MAGIC && cert_magic == BCRYPT_ECDH_PUBLIC_P521_MAGIC)) std::memcpy(cert_blob.data(), &key_magic, sizeof key_magic);
    }
    check(key_blob == cert_blob);
    CRYPT_KEY_PROV_INFO info{}; info.pwszContainerName = argv[1]; info.pwszProvName = const_cast<LPWSTR>(bridge::provider_name);
    info.dwFlags = CRYPT_MACHINE_KEYSET; info.dwKeySpec = CERT_NCRYPT_KEY_SPEC;
    check(CertSetCertificateContextProperty(h.cert, CERT_KEY_PROV_INFO_PROP_ID, 0, &info) != FALSE);
    h.store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG, L"MY"); check(h.store != nullptr);
    check(CertAddCertificateContextToStore(h.store, h.cert, CERT_STORE_ADD_NEW, nullptr) != FALSE);
    std::wcout << L"Certificate added to CurrentUser\\My and linked to token key.\n"; return 0;
  } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
