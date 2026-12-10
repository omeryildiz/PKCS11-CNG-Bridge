#include "common.h"
#include <array>
#include <iostream>
#include <vector>
#include <cstring>
namespace {
void check(SECURITY_STATUS status, const char* operation) {
  if (status != ERROR_SUCCESS) { std::cerr << operation << ": 0x" << std::hex << status << '\n'; throw std::runtime_error(operation); }
}
void require(bool condition, const char* operation) { if (!condition) throw std::runtime_error(operation); }
}
int wmain(int argc, wchar_t** argv) {
  if (argc != 2) { std::wcerr << L"usage: bridge-cng-test HEX_KEY_ID\n"; return 2; }
  struct Handles {
    NCRYPT_PROV_HANDLE provider = 0; NCRYPT_KEY_HANDLE key = 0;
    BCRYPT_ALG_HANDLE algorithm = nullptr; BCRYPT_KEY_HANDLE public_key = nullptr;
    ~Handles() { if (public_key) BCryptDestroyKey(public_key); if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0); if (key) NCryptFreeObject(key); if (provider) NCryptFreeObject(provider); }
  } h;
  try {
    check(NCryptOpenStorageProvider(&h.provider, bridge::provider_name, 0), "NCryptOpenStorageProvider");
    check(NCryptOpenKey(h.provider, &h.key, argv[1], 0, NCRYPT_MACHINE_KEY_FLAG), "NCryptOpenKey");
    wchar_t algorithm[64]{}; DWORD size = 0;
    check(NCryptGetProperty(h.key, NCRYPT_ALGORITHM_PROPERTY, reinterpret_cast<PBYTE>(algorithm), sizeof algorithm, &size, 0), "algorithm");
    const bool rsa = wcscmp(algorithm, BCRYPT_RSA_ALGORITHM) == 0;
    std::array<BYTE, 32> digest{}; digest.fill(0x42);
    BCRYPT_PKCS1_PADDING_INFO pkcs1{BCRYPT_SHA256_ALGORITHM}; BCRYPT_PSS_PADDING_INFO pss{BCRYPT_SHA256_ALGORITHM, 32};
    void* padding = rsa ? &pkcs1 : nullptr; DWORD flags = rsa ? NCRYPT_PAD_PKCS1_FLAG : 0;
    check(NCryptSignHash(h.key, padding, digest.data(), static_cast<DWORD>(digest.size()), nullptr, 0, &size, flags | NCRYPT_SILENT_FLAG), "size query before PIN");
    std::vector<BYTE> signature(size);
    require(NCryptSignHash(h.key, padding, digest.data(), static_cast<DWORD>(digest.size()), signature.data(), size - 1, &size, flags | NCRYPT_SILENT_FLAG) == NTE_BUFFER_TOO_SMALL, "short buffer");
    // The provider displays one PIN dialog for the first actual signature.
    check(NCryptSignHash(h.key, padding, digest.data(), static_cast<DWORD>(digest.size()), signature.data(), static_cast<DWORD>(signature.size()), &size, flags), "token sign");
    check(NCryptVerifySignature(h.key, padding, digest.data(), static_cast<DWORD>(digest.size()), signature.data(), size, flags), "NCryptVerifySignature");
    DWORD blob_size = 0;
    check(NCryptExportKey(h.key, 0, BCRYPT_PUBLIC_KEY_BLOB, nullptr, nullptr, 0, &blob_size, 0), "export size");
    std::vector<BYTE> blob(blob_size);
    check(NCryptExportKey(h.key, 0, BCRYPT_PUBLIC_KEY_BLOB, nullptr, blob.data(), blob_size, &blob_size, 0), "public export");
    require(BCryptOpenAlgorithmProvider(&h.algorithm, algorithm, nullptr, 0) >= 0, "BCryptOpenAlgorithmProvider");
    require(BCryptImportKeyPair(h.algorithm, nullptr, rsa ? BCRYPT_RSAPUBLIC_BLOB : BCRYPT_ECCPUBLIC_BLOB, &h.public_key, blob.data(), blob_size, 0) >= 0, "BCryptImportKeyPair");
    require(BCryptVerifySignature(h.public_key, padding, digest.data(), static_cast<DWORD>(digest.size()), signature.data(), size, rsa ? BCRYPT_PAD_PKCS1 : 0) >= 0, "independent BCrypt verification");
    signature[0] ^= 1;
    require(NCryptVerifySignature(h.key, padding, digest.data(), static_cast<DWORD>(digest.size()), signature.data(), size, flags) == NTE_BAD_SIGNATURE, "tampered signature");
    require(NCryptExportKey(h.key, 0, BCRYPT_PRIVATE_KEY_BLOB, nullptr, nullptr, 0, &blob_size, 0) == NTE_NOT_SUPPORTED, "private export rejected");
    if (rsa) {
      check(NCryptSignHash(h.key, &pss, digest.data(), static_cast<DWORD>(digest.size()), signature.data(), static_cast<DWORD>(signature.size()), &size, NCRYPT_PAD_PSS_FLAG | NCRYPT_SILENT_FLAG), "RSA PSS sign");
      require(BCryptVerifySignature(h.public_key, &pss, digest.data(), static_cast<DWORD>(digest.size()), signature.data(), size, BCRYPT_PAD_PSS) >= 0, "RSA PSS verify");
    }
    void* state = nullptr; NCryptKeyName* name = nullptr; SECURITY_STATUS status;
    while ((status = NCryptEnumKeys(h.provider, nullptr, &name, &state, NCRYPT_MACHINE_KEY_FLAG)) == ERROR_SUCCESS) {
      std::wcout << name->pszName << L" " << name->pszAlgid << L'\n'; check(NCryptFreeBuffer(name), "free key name");
    }
    if (state) check(NCryptFreeBuffer(state), "free enumeration");
    require(status == NTE_NO_MORE_ITEMS, "enumeration completion");
    std::cout << "CNG token signing, independent public verification, buffers and enumeration passed\n"; return 0;
  } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
