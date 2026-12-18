#include "common.h"
// Supplied by the build environment. Never replace with local ABI declarations.
#include <ncrypt_provider.h>
#include <wincred.h>
#include "pkcs11/backend.h"
#include <algorithm>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <vector>

namespace {
using pkcs11::Bytes;
struct Provider { std::shared_ptr<pkcs11::Backend> backend; };
// NCryptCreatePersistedKey ile istenip NCryptFinalizeKey ile token'da üretilecek
// anahtarın ayarları. FinalizeKey'e kadar token'da hiçbir nesne oluşmaz.
struct Pending {
  CK_KEY_TYPE type = CKK_RSA;
  std::wstring algorithm;
  unsigned bits = 2048;
  DWORD usage = NCRYPT_ALLOW_SIGNING_FLAG;  // varsayılan rol: imza
  DWORD export_policy = 0;                  // varsayılan: dışarı taşınamaz
};
struct Key { std::shared_ptr<Provider> provider; pkcs11::Key value; std::wstring name; std::optional<Pending> pending; };
struct Enumeration { NCRYPT_PROV_HANDLE provider; std::vector<pkcs11::Key> keys; std::size_t next = 0; };
std::mutex handles_mutex;
std::map<NCRYPT_PROV_HANDLE, std::shared_ptr<Provider>> providers;
std::map<NCRYPT_KEY_HANDLE, Key> keys;
std::map<void*, std::unique_ptr<Enumeration>> enumerations;
std::set<void*> buffers;
ULONG_PTR next_handle = 1;
SECURITY_STATUS status(CK_RV rv) {
  switch (rv) {
    case CKR_ARGUMENTS_BAD: case CKR_MECHANISM_PARAM_INVALID: return NTE_INVALID_PARAMETER;
    case CKR_BUFFER_TOO_SMALL: return NTE_BUFFER_TOO_SMALL;
    case CKR_PIN_INCORRECT: return SCARD_W_WRONG_CHV;
    case CKR_PIN_LOCKED: return SCARD_W_CHV_BLOCKED;
    case CKR_USER_NOT_LOGGED_IN: return NTE_SILENT_CONTEXT;
    case CKR_TOKEN_NOT_PRESENT: case CKR_DEVICE_REMOVED: case CKR_DEVICE_ERROR: return NTE_DEVICE_NOT_READY;
    case CKR_KEY_HANDLE_INVALID: case CKR_OBJECT_HANDLE_INVALID: return NTE_BAD_KEYSET;
    case CKR_KEY_FUNCTION_NOT_PERMITTED: return NTE_PERM;
    case CKR_MECHANISM_INVALID: case CKR_FUNCTION_NOT_SUPPORTED: case CKR_KEY_TYPE_INCONSISTENT: case CKR_DOMAIN_PARAMS_INVALID: return NTE_NOT_SUPPORTED;
    case CKR_DATA_LEN_RANGE: case CKR_KEY_SIZE_RANGE: return NTE_BAD_LEN;
    case CKR_TEMPLATE_INCONSISTENT: return NTE_INVALID_PARAMETER;
    case CKR_ENCRYPTED_DATA_INVALID: case CKR_ENCRYPTED_DATA_LEN_RANGE: return NTE_BAD_DATA;
    case CKR_SESSION_READ_ONLY: case CKR_TOKEN_WRITE_PROTECTED: return NTE_PERM;
    default: return NTE_INTERNAL_ERROR;
  }
}
// Serialize handle lifetime and catch every C++ exception at the ABI boundary.
template<class F> SECURITY_STATUS boundary(F&& f) noexcept {
  try { std::lock_guard<std::mutex> lock(handles_mutex); return f(); }
  catch (const pkcs11::Error& e) { return status(e.value); }
  catch (const std::bad_alloc&) { return NTE_NO_MEMORY; }
  catch (const std::invalid_argument&) { return NTE_INVALID_PARAMETER; }
  catch (...) { return NTE_INTERNAL_ERROR; }
}
std::shared_ptr<Provider> provider(NCRYPT_PROV_HANDLE h) {
  const auto it = providers.find(h); if (it == providers.end()) throw NTE_INVALID_HANDLE;
  return it->second;
}
Key& key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h) {
  const auto it = keys.find(h);
  if (it == keys.end() || it->second.provider != provider(p)) throw NTE_INVALID_HANDLE;
  return it->second;
}
// FinalizeKey çağrılmamış (henüz token'da olmayan) anahtarla imza/dışa aktarma yapılamaz.
Key& ready(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h) {
  auto& k = key(p, h);
  if (k.pending) throw static_cast<SECURITY_STATUS>(NTE_BAD_KEY_STATE);
  return k;
}
// Throwing Windows error codes is confined to these helpers and translated below.
template<class F> SECURITY_STATUS call(F&& f) noexcept {
  return boundary([&]() -> SECURITY_STATUS { try { return f(); } catch (SECURITY_STATUS s) { return s; } });
}
void flags(DWORD actual, DWORD allowed = NCRYPT_SILENT_FLAG) { if (actual & ~allowed) throw static_cast<SECURITY_STATUS>(NTE_BAD_FLAGS); }
bool equal(LPCWSTR a, LPCWSTR b) { return a && wcscmp(a, b) == 0; }
std::wstring setting(LPCWSTR name) {
  wchar_t text[32768]{}; DWORD bytes = sizeof text;
  auto rc = RegGetValueW(HKEY_LOCAL_MACHINE, bridge::registry_path, name,
      RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, text, &bytes);
  if (rc != ERROR_SUCCESS || bytes < sizeof(wchar_t) || !text[0]) throw static_cast<SECURITY_STATUS>(NTE_PROV_DLL_NOT_FOUND);
  return text;
}
ULONG_PTR handle() {
  if (!next_handle || next_handle == std::numeric_limits<ULONG_PTR>::max()) throw std::bad_alloc();
  return next_handle++;
}
SECURITY_STATUS output(const void* data, std::size_t size, PBYTE out, DWORD capacity, DWORD* result) {
  if (!result || size > MAXDWORD) return NTE_INVALID_PARAMETER;
  *result = static_cast<DWORD>(size);
  if (!out) return ERROR_SUCCESS;
  if (capacity < size) return NTE_BUFFER_TOO_SMALL;
  if (size) std::memcpy(out, data, size);
  return ERROR_SUCCESS;
}
SECURITY_STATUS text_output(const std::wstring& s, PBYTE out, DWORD cap, DWORD* result) {
  return output(s.c_str(), (s.size() + 1) * sizeof(wchar_t), out, cap, result);
}
PBYTE allocate(std::size_t size) {
  auto p = static_cast<PBYTE>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size));
  if (!p) throw std::bad_alloc();
  try { buffers.insert(p); } catch (...) { HeapFree(GetProcessHeap(), 0, p); throw; }
  return p;
}
LPCWSTR algorithm(const pkcs11::Key& k) {
  if (k.type == CKK_RSA) return BCRYPT_RSA_ALGORITHM;
  if (k.bits == 256) return BCRYPT_ECDSA_P256_ALGORITHM;
  if (k.bits == 384) return BCRYPT_ECDSA_P384_ALGORITHM;
  return BCRYPT_ECDSA_P521_ALGORITHM;
}
Bytes public_blob(const pkcs11::Key& k) {
  Bytes out;
  if (k.type == CKK_RSA) {
    BCRYPT_RSAKEY_BLOB header{BCRYPT_RSAPUBLIC_MAGIC, k.bits, static_cast<ULONG>(k.exponent.size()), static_cast<ULONG>(k.modulus.size()), 0, 0};
    out.resize(sizeof header); std::memcpy(out.data(), &header, sizeof header);
    out.insert(out.end(), k.exponent.begin(), k.exponent.end()); out.insert(out.end(), k.modulus.begin(), k.modulus.end());
  } else {
    BCRYPT_ECCKEY_BLOB header{k.bits == 256 ? BCRYPT_ECDSA_PUBLIC_P256_MAGIC : k.bits == 384 ? BCRYPT_ECDSA_PUBLIC_P384_MAGIC : BCRYPT_ECDSA_PUBLIC_P521_MAGIC, (k.bits + 7) / 8};
    out.resize(sizeof header); std::memcpy(out.data(), &header, sizeof header);
    out.insert(out.end(), k.ec_point.begin() + 1, k.ec_point.end());
  }
  return out;
}
SECURITY_STATUS WINAPI open_provider(NCRYPT_PROV_HANDLE* out, LPCWSTR name, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f, 0); if (!out || !equal(name, bridge::provider_name)) return NTE_INVALID_PARAMETER; *out = 0;
    auto p = std::make_shared<Provider>();
    p->backend = std::make_shared<pkcs11::Backend>(bridge::utf8(setting(L"ModulePath")), bridge::utf8(setting(L"TokenLabel")));
    const auto h = handle(); providers.emplace(h, p); *out = h; return ERROR_SUCCESS;
  });
}
SECURITY_STATUS WINAPI open_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE* out, LPCWSTR name, DWORD spec, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f, NCRYPT_SILENT_FLAG | NCRYPT_MACHINE_KEY_FLAG);
    if (!out || !name || (spec && spec != AT_SIGNATURE && spec != AT_KEYEXCHANGE)) return NTE_INVALID_PARAMETER; *out = 0;
    auto owner = provider(p); const auto requested = bridge::utf8(name); const auto value = owner->backend->open(requested);
    // Eski tür anahtar tipi istenmişse anahtarın rolüyle uyuşmalı.
    if ((spec == AT_SIGNATURE && !value.can_sign) || (spec == AT_KEYEXCHANGE && !value.can_decrypt)) return NTE_BAD_KEYSET;
    // Anahtarın adı, onu yeniden açacak ad olmalı: etiketle bulunduysa etiket,
    // ID ile bulunduysa küçük harfli hex CKA_ID (eski davranış).
    const auto stored = value.label == requested ? std::wstring(name) : bridge::wide(pkcs11::hex(value.id));
    const auto h = handle(); keys.emplace(h, Key{owner, value, stored}); *out = h; return ERROR_SUCCESS;
  });
}
SECURITY_STATUS WINAPI free_provider(NCRYPT_PROV_HANDLE p) {
  return call([&]() -> SECURITY_STATUS { return providers.erase(p) ? ERROR_SUCCESS : NTE_INVALID_HANDLE; });
}
SECURITY_STATUS WINAPI free_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE k) {
  return call([&]() -> SECURITY_STATUS { key(p, k); keys.erase(k); return ERROR_SUCCESS; });
}
SECURITY_STATUS WINAPI free_buffer(PVOID p) {
  return call([&]() -> SECURITY_STATUS {
    if (enumerations.erase(p)) return ERROR_SUCCESS;
    if (!buffers.erase(p)) return NTE_INVALID_PARAMETER;
    HeapFree(GetProcessHeap(), 0, p); return ERROR_SUCCESS;
  });
}
SECURITY_STATUS WINAPI get_provider(NCRYPT_PROV_HANDLE p, LPCWSTR property, PBYTE out, DWORD cap, DWORD* result, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f); provider(p); if (!property) return NTE_INVALID_PARAMETER;
    if (equal(property, NCRYPT_NAME_PROPERTY)) return text_output(bridge::provider_name, out, cap, result);
    DWORD value;
    if (equal(property, NCRYPT_VERSION_PROPERTY)) value = 0x00010000;
    else if (equal(property, NCRYPT_IMPL_TYPE_PROPERTY)) value = 0; // The configured module may be hardware or software.
    else if (equal(property, NCRYPT_MAX_NAME_LENGTH_PROPERTY)) value = 2048;
    else return NTE_NOT_SUPPORTED;
    return output(&value, sizeof value, out, cap, result);
  });
}
SECURITY_STATUS WINAPI get_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, LPCWSTR property, PBYTE out, DWORD cap, DWORD* result, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f); auto& k = key(p, h); if (!property) return NTE_INVALID_PARAMETER;
    if (equal(property, NCRYPT_NAME_PROPERTY) || equal(property, NCRYPT_UNIQUE_NAME_PROPERTY)) return text_output(k.name, out, cap, result);
    // Bekleyen anahtar: yalnızca istenen ayarlar okunabilir.
    if (k.pending) {
      const auto& pending = *k.pending;
      if (equal(property, NCRYPT_ALGORITHM_PROPERTY)) return text_output(pending.algorithm, out, cap, result);
      if (equal(property, NCRYPT_ALGORITHM_GROUP_PROPERTY)) return text_output(pending.type == CKK_RSA ? NCRYPT_RSA_ALGORITHM_GROUP : NCRYPT_ECDSA_ALGORITHM_GROUP, out, cap, result);
      DWORD number;
      if (equal(property, NCRYPT_LENGTH_PROPERTY)) number = pending.bits;
      else if (equal(property, NCRYPT_KEY_USAGE_PROPERTY)) number = pending.usage;
      else if (equal(property, NCRYPT_EXPORT_POLICY_PROPERTY)) number = pending.export_policy;
      else return NTE_BAD_KEY_STATE;
      return output(&number, sizeof number, out, cap, result);
    }
    if (equal(property, NCRYPT_ALGORITHM_PROPERTY)) return text_output(algorithm(k.value), out, cap, result);
    if (equal(property, NCRYPT_ALGORITHM_GROUP_PROPERTY)) return text_output(k.value.type == CKK_RSA ? NCRYPT_RSA_ALGORITHM_GROUP : NCRYPT_ECDSA_ALGORITHM_GROUP, out, cap, result);
    if (equal(property, NCRYPT_CERTIFICATE_PROPERTY)) { const auto der = k.provider->backend->certificate(k.value.id); return output(der.data(), der.size(), out, cap, result); }
    DWORD value;
    if (equal(property, NCRYPT_LENGTH_PROPERTY)) value = k.value.bits;
    else if (equal(property, NCRYPT_BLOCK_LENGTH_PROPERTY)) value = static_cast<DWORD>((k.value.bits + 7) / 8);
    else if (equal(property, NCRYPT_SIGNATURE_LENGTH_PROPERTY)) value = static_cast<DWORD>(k.value.signature_size());
    // Sabit "imza" yerine anahtarın gerçek rolü bildirilir.
    else if (equal(property, NCRYPT_KEY_USAGE_PROPERTY))
      value = (k.value.can_sign ? NCRYPT_ALLOW_SIGNING_FLAG : 0u) | (k.value.can_decrypt ? NCRYPT_ALLOW_DECRYPT_FLAG : 0u);
    else if (equal(property, NCRYPT_EXPORT_POLICY_PROPERTY)) value = 0;
    else if (equal(property, NCRYPT_KEY_TYPE_PROPERTY)) value = NCRYPT_MACHINE_KEY_FLAG;
    else return NTE_NOT_SUPPORTED;
    return output(&value, sizeof value, out, cap, result);
  });
}
SECURITY_STATUS login(Provider& p, LPCWSTR property, PBYTE input, DWORD size, DWORD f) {
  flags(f); if (!equal(property, NCRYPT_PIN_PROPERTY)) return NTE_NOT_SUPPORTED;
  if (!input || size < sizeof(wchar_t) || size % sizeof(wchar_t) || size > 8192) return NTE_INVALID_PARAMETER;
  struct Secret {
    std::wstring wide; std::string narrow;
    ~Secret() { SecureZeroMemory(wide.data(), wide.size() * sizeof(wchar_t)); SecureZeroMemory(narrow.data(), narrow.size()); }
  } secret;
  secret.wide.resize(size / sizeof(wchar_t)); std::memcpy(secret.wide.data(), input, size);
  if (secret.wide.back() != 0 || secret.wide.find(L'\0') != secret.wide.size() - 1) return NTE_INVALID_PARAMETER;
  secret.wide.pop_back(); secret.narrow = bridge::utf8(secret.wide); p.backend->login(secret.narrow); return ERROR_SUCCESS;
}
SECURITY_STATUS WINAPI set_provider(NCRYPT_PROV_HANDLE p, LPCWSTR property, PBYTE input, DWORD size, DWORD f) {
  return call([&] { return login(*provider(p), property, input, size, f); });
}
// Bekleyen anahtarın ayarları (NCryptFinalizeKey'den önce).
SECURITY_STATUS configure(Pending& pending, LPCWSTR property, PBYTE input, DWORD size, DWORD f) {
  flags(f);
  const bool length = equal(property, NCRYPT_LENGTH_PROPERTY), usage = equal(property, NCRYPT_KEY_USAGE_PROPERTY);
  const bool policy = equal(property, NCRYPT_EXPORT_POLICY_PROPERTY);
  if (!length && !usage && !policy) return NTE_NOT_SUPPORTED;
  if (!input || size != sizeof(DWORD)) return NTE_INVALID_PARAMETER;
  DWORD value; std::memcpy(&value, input, sizeof value);
  if (length) {
    // RSA: 2048/3072/4096. EC'de boyut eğriden gelir; yalnızca aynı değer kabul edilir.
    const bool valid = pending.type == CKK_RSA ? value == 2048 || value == 3072 || value == 4096 : value == pending.bits;
    if (!valid) return NTE_INVALID_PARAMETER;
    pending.bits = value;
  } else if (usage) {
    // Tek rol: imza ya da (yalnızca RSA'da) şifre çözme. İkisi birden reddedilir.
    if (value != NCRYPT_ALLOW_SIGNING_FLAG && !(value == NCRYPT_ALLOW_DECRYPT_FLAG && pending.type == CKK_RSA)) return NTE_INVALID_PARAMETER;
    pending.usage = value;
  } else {
    // 0: dışarı taşınamaz. NCRYPT_ALLOW_EXPORT_FLAG: yalnızca güvenilir KEK ile sarılarak
    // taşınabilir. Düz metin dışa aktarma bayrakları reddedilir.
    if (value != 0 && value != NCRYPT_ALLOW_EXPORT_FLAG) return NTE_INVALID_PARAMETER;
    pending.export_policy = value;
  }
  return ERROR_SUCCESS;
}
SECURITY_STATUS WINAPI set_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE k, LPCWSTR property, PBYTE input, DWORD size, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    auto& target = key(p, k);
    if (target.pending && !equal(property, NCRYPT_PIN_PROPERTY)) return configure(*target.pending, property, input, size, f);
    return login(*target.provider, property, input, size, f);
  });
}
SECURITY_STATUS WINAPI enum_keys(NCRYPT_PROV_HANDLE p, LPCWSTR scope, NCryptKeyName** out, PVOID* state, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f, NCRYPT_SILENT_FLAG | NCRYPT_MACHINE_KEY_FLAG); auto owner = provider(p);
    if (!out || !state || (scope && *scope)) return NTE_INVALID_PARAMETER; *out = nullptr;
    if (!*state) {
      auto e = std::make_unique<Enumeration>(); e->provider = p; e->keys = owner->backend->keys();
      auto ptr = e.get(); enumerations.emplace(ptr, std::move(e)); *state = ptr;
    }
    auto it = enumerations.find(*state); if (it == enumerations.end() || it->second->provider != p) return NTE_INVALID_PARAMETER;
    auto& e = *it->second; if (e.next == e.keys.size()) return NTE_NO_MORE_ITEMS;
    const auto& k = e.keys[e.next]; const auto name = bridge::wide(pkcs11::hex(k.id)); const std::wstring alg = algorithm(k);
    auto bytes = allocate(sizeof(NCryptKeyName) + (name.size() + alg.size() + 2) * sizeof(wchar_t));
    auto result = reinterpret_cast<NCryptKeyName*>(bytes); auto text = reinterpret_cast<wchar_t*>(bytes + sizeof(NCryptKeyName));
    result->pszName = text; std::memcpy(text, name.c_str(), (name.size() + 1) * sizeof(wchar_t)); text += name.size() + 1;
    result->pszAlgid = text; std::memcpy(text, alg.c_str(), (alg.size() + 1) * sizeof(wchar_t));
    result->dwLegacyKeySpec = k.can_sign ? AT_SIGNATURE : AT_KEYEXCHANGE; result->dwFlags = NCRYPT_MACHINE_KEY_FLAG; ++e.next; *out = result; return ERROR_SUCCESS;
  });
}
SECURITY_STATUS WINAPI enum_algorithms(NCRYPT_PROV_HANDLE p, DWORD operations, DWORD* count, NCryptAlgorithmName** out, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f); provider(p); if (!count || !out) return NTE_INVALID_PARAMETER; *count = 0; *out = nullptr;
    // Her algoritma için token'daki anahtarların rollerinden gelen işlemler:
    // imza rolü → imza, şifre çözme rolü (RSA) → asimetrik şifreleme.
    std::map<std::wstring, DWORD> names;
    for (const auto& k : provider(p)->backend->keys()) {
      DWORD ops = (k.can_sign ? NCRYPT_SIGNATURE_OPERATION : 0u) | (k.can_decrypt ? NCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION : 0u);
      if (operations) ops &= operations;
      if (ops) names[algorithm(k)] |= ops;
    }
    if (names.empty()) return ERROR_SUCCESS;
    std::size_t size = names.size() * sizeof(NCryptAlgorithmName);
    for (const auto& entry : names) size += (entry.first.size() + 1) * sizeof(wchar_t);
    auto bytes = allocate(size); auto list = reinterpret_cast<NCryptAlgorithmName*>(bytes);
    auto text = reinterpret_cast<wchar_t*>(bytes + names.size() * sizeof(NCryptAlgorithmName)); std::size_t i = 0;
    for (const auto& [name, ops] : names) {
      list[i].pszName = text; std::memcpy(text, name.c_str(), (name.size() + 1) * sizeof(wchar_t)); text += name.size() + 1;
      list[i].dwClass = (ops & NCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION) ? NCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE : NCRYPT_SIGNATURE_INTERFACE;
      list[i].dwAlgOperations = ops; ++i;
    }
    *count = static_cast<DWORD>(names.size()); *out = list; return ERROR_SUCCESS;
  });
}
SECURITY_STATUS WINAPI is_supported(NCRYPT_PROV_HANDLE p, LPCWSTR name, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f); if (!name) return NTE_INVALID_PARAMETER;
    for (const auto& k : provider(p)->backend->keys()) if ((k.can_sign || k.can_decrypt) && equal(name, algorithm(k))) return ERROR_SUCCESS;
    return NTE_NOT_SUPPORTED;
  });
}
SECURITY_STATUS WINAPI export_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, NCRYPT_KEY_HANDLE wrapping, LPCWSTR type,
    NCryptBufferDesc* parameters, PBYTE out, DWORD cap, DWORD* result, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f); const auto& k = ready(p, h).value;
    if (wrapping || parameters || !type) return NTE_INVALID_PARAMETER;
    if (!equal(type, BCRYPT_PUBLIC_KEY_BLOB) && !equal(type, k.type == CKK_RSA ? BCRYPT_RSAPUBLIC_BLOB : BCRYPT_ECCPUBLIC_BLOB)) return NTE_NOT_SUPPORTED;
    const auto blob = public_blob(k); return output(blob.data(), blob.size(), out, cap, result);
  });
}
struct SignParameters { std::string digest, padding; unsigned salt = 0; DWORD bcrypt_flags = 0; };
SignParameters parameters(const pkcs11::Key& k, void* info, DWORD size, DWORD f) {
  flags(f, NCRYPT_SILENT_FLAG | NCRYPT_PAD_PKCS1_FLAG | NCRYPT_PAD_PSS_FLAG);
  SignParameters result; LPCWSTR digest = nullptr;
  const auto padding = f & (NCRYPT_PAD_PKCS1_FLAG | NCRYPT_PAD_PSS_FLAG);
  if (k.type == CKK_RSA) {
    if (!info) throw static_cast<SECURITY_STATUS>(NTE_INVALID_PARAMETER);
    if (padding == NCRYPT_PAD_PKCS1_FLAG) { digest = static_cast<BCRYPT_PKCS1_PADDING_INFO*>(info)->pszAlgId; result.padding = "PKCS1"; result.bcrypt_flags = BCRYPT_PAD_PKCS1; }
    else if (padding == NCRYPT_PAD_PSS_FLAG) { auto pss = static_cast<BCRYPT_PSS_PADDING_INFO*>(info); digest = pss->pszAlgId; result.salt = pss->cbSalt; result.padding = "PSS"; result.bcrypt_flags = BCRYPT_PAD_PSS; }
    else throw static_cast<SECURITY_STATUS>(NTE_BAD_FLAGS);
  } else {
    if (padding || info) throw static_cast<SECURITY_STATUS>(NTE_INVALID_PARAMETER);
    digest = size == 32 ? BCRYPT_SHA256_ALGORITHM : size == 48 ? BCRYPT_SHA384_ALGORITHM : size == 64 ? BCRYPT_SHA512_ALGORITHM : nullptr;
  }
  if (equal(digest, BCRYPT_SHA256_ALGORITHM) && size == 32) result.digest = "SHA256";
  else if (equal(digest, BCRYPT_SHA384_ALGORITHM) && size == 48) result.digest = "SHA384";
  else if (equal(digest, BCRYPT_SHA512_ALGORITHM) && size == 64) result.digest = "SHA512";
  else throw static_cast<SECURITY_STATUS>(NTE_INVALID_PARAMETER);
  if (result.padding == "PSS" && result.salt > (k.bits - 1 + 7) / 8 - size - 2) throw static_cast<SECURITY_STATUS>(NTE_INVALID_PARAMETER);
  return result;
}
void prompt_login(Provider& p) {
  struct Secret {
    wchar_t username[CREDUI_MAX_USERNAME_LENGTH + 1] = L"Token PIN";
    wchar_t password[CREDUI_MAX_PASSWORD_LENGTH + 1]{};
    std::string pin;
    ~Secret() { SecureZeroMemory(password, sizeof password); SecureZeroMemory(pin.data(), pin.size()); }
  } secret;
  CREDUI_INFOW ui{}; ui.cbSize = sizeof ui; ui.pszCaptionText = bridge::provider_name;
  ui.pszMessageText = L"Enter the PKCS#11 token PIN in the password field. The username is ignored.";
  BOOL save = FALSE;
  const auto rc = CredUIPromptForCredentialsW(&ui, bridge::provider_name, nullptr, 0,
      secret.username, CREDUI_MAX_USERNAME_LENGTH + 1, secret.password, CREDUI_MAX_PASSWORD_LENGTH + 1,
      &save, CREDUI_FLAGS_GENERIC_CREDENTIALS | CREDUI_FLAGS_ALWAYS_SHOW_UI | CREDUI_FLAGS_DO_NOT_PERSIST);
  if (rc == ERROR_CANCELLED) throw static_cast<SECURITY_STATUS>(NTE_USER_CANCELLED);
  if (rc != ERROR_SUCCESS) throw static_cast<SECURITY_STATUS>(NTE_INTERNAL_ERROR);
  secret.pin = bridge::utf8(secret.password); p.backend->login(secret.pin);
}
SECURITY_STATUS WINAPI sign_hash(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, void* info, PBYTE hash, DWORD size,
    PBYTE signature, DWORD capacity, DWORD* result, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    auto& k = ready(p, h); if (!hash || !result) return NTE_INVALID_PARAMETER;
    // İmza rolü olmayan anahtar, boyut sorgusunda bile PIN istenmeden reddedilir.
    if (!k.value.can_sign) return NTE_PERM;
    const auto options = parameters(k.value, info, size, f); *result = static_cast<DWORD>(k.value.signature_size());
    // Size and insufficient-buffer queries never log in or consume a token operation.
    if (!signature) return ERROR_SUCCESS; if (capacity < *result) return NTE_BUFFER_TOO_SMALL;
    Bytes bytes;
    try { bytes = k.provider->backend->sign(k.value, options.digest, options.padding, options.salt, Bytes(hash, hash + size)); }
    catch (const pkcs11::Error& e) {
      // Private objects may be hidden until login; retry once after an explicit PIN prompt.
      if (e.value != CKR_USER_NOT_LOGGED_IN || (f & NCRYPT_SILENT_FLAG)) throw;
      prompt_login(*k.provider);
      bytes = k.provider->backend->sign(k.value, options.digest, options.padding, options.salt, Bytes(hash, hash + size));
    }
    return output(bytes.data(), bytes.size(), signature, capacity, result);
  });
}
SECURITY_STATUS WINAPI verify_signature(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, void* info, PBYTE hash, DWORD size, PBYTE signature, DWORD signature_size, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    const auto& k = ready(p, h).value; if (!hash || !signature) return NTE_INVALID_PARAMETER;
    const auto options = parameters(k, info, size, f); const auto blob = public_blob(k);
    struct PublicKey { BCRYPT_ALG_HANDLE alg = nullptr; BCRYPT_KEY_HANDLE key = nullptr;
      ~PublicKey() { if (key) BCryptDestroyKey(key); if (alg) BCryptCloseAlgorithmProvider(alg, 0); } } public_key;
    if (BCryptOpenAlgorithmProvider(&public_key.alg, algorithm(k), nullptr, 0) < 0) return NTE_INTERNAL_ERROR;
    if (BCryptImportKeyPair(public_key.alg, nullptr, k.type == CKK_RSA ? BCRYPT_RSAPUBLIC_BLOB : BCRYPT_ECCPUBLIC_BLOB,
        &public_key.key, const_cast<PUCHAR>(blob.data()), static_cast<ULONG>(blob.size()), 0) < 0) return NTE_BAD_DATA;
    return BCryptVerifySignature(public_key.key, info, hash, size, signature, signature_size, options.bcrypt_flags) < 0 ? NTE_BAD_SIGNATURE : ERROR_SUCCESS;
  });
}
// Adım 4: RSA-OAEP. Dolgu bilgisinden özet adını alır; yalnızca SHA-256/384/512 ve
// etiketsiz OAEP kabul edilir. PKCS#1 v1.5 ve dolgusuz RSA kapsam dışıdır.
std::string oaep_digest(void* info, DWORD f) {
  flags(f, NCRYPT_SILENT_FLAG | NCRYPT_PAD_OAEP_FLAG | NCRYPT_PAD_PKCS1_FLAG | NCRYPT_NO_PADDING_FLAG);
  if ((f & ~NCRYPT_SILENT_FLAG) != NCRYPT_PAD_OAEP_FLAG) throw static_cast<SECURITY_STATUS>(NTE_NOT_SUPPORTED);
  if (!info) throw static_cast<SECURITY_STATUS>(NTE_INVALID_PARAMETER);
  const auto oaep = static_cast<BCRYPT_OAEP_PADDING_INFO*>(info);
  if (oaep->cbLabel) throw static_cast<SECURITY_STATUS>(NTE_NOT_SUPPORTED);
  if (equal(oaep->pszAlgId, BCRYPT_SHA256_ALGORITHM)) return "SHA256";
  if (equal(oaep->pszAlgId, BCRYPT_SHA384_ALGORITHM)) return "SHA384";
  if (equal(oaep->pszAlgId, BCRYPT_SHA512_ALGORITHM)) return "SHA512";
  throw static_cast<SECURITY_STATUS>(NTE_NOT_SUPPORTED);  // SHA-1 ve diğerleri
}
std::size_t oaep_hash_size(const std::string& digest) { return digest == "SHA256" ? 32 : digest == "SHA384" ? 48 : 64; }
// Şifre çözme token'da yapılır; özel anahtar hiçbir zaman yazılıma gelmez.
SECURITY_STATUS WINAPI decrypt(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, PBYTE input, DWORD input_size, void* info,
    PBYTE out, DWORD capacity, DWORD* result, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    auto& k = ready(p, h); if (!input || !result) return NTE_INVALID_PARAMETER;
    // Şifre çözme rolü olmayan anahtar, PIN istenmeden reddedilir.
    if (k.value.type != CKK_RSA || !k.value.can_decrypt) return NTE_PERM;
    const auto digest = oaep_digest(info, f);
    const std::size_t modulus_size = (k.value.bits + 7) / 8;
    // Boyut sorgusu token'a gitmez: en uzun olası düz metin boyu bildirilir.
    if (!out) { *result = static_cast<DWORD>(modulus_size - 2 * oaep_hash_size(digest) - 2); return ERROR_SUCCESS; }
    struct Plain { Bytes bytes; ~Plain() { if (!bytes.empty()) SecureZeroMemory(bytes.data(), bytes.size()); } } plain;
    const Bytes cipher(input, input + input_size);
    try { plain.bytes = k.provider->backend->decrypt(k.value, digest, cipher); }
    catch (const pkcs11::Error& e) {
      if (e.value != CKR_USER_NOT_LOGGED_IN || (f & NCRYPT_SILENT_FLAG)) throw;
      prompt_login(*k.provider);
      plain.bytes = k.provider->backend->decrypt(k.value, digest, cipher);
    }
    return output(plain.bytes.data(), plain.bytes.size(), out, capacity, result);
  });
}
// Şifreleme yalnızca açık anahtarla yapılır (BCrypt), özel anahtar gerekmez. Yine de
// yalnızca şifre çözme rolündeki anahtarlar için izin verilir.
SECURITY_STATUS WINAPI encrypt(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, PBYTE input, DWORD input_size, void* info,
    PBYTE out, DWORD capacity, DWORD* result, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    const auto& k = ready(p, h).value; if (!result || (!input && input_size)) return NTE_INVALID_PARAMETER;
    if (k.type != CKK_RSA || !k.can_decrypt) return NTE_PERM;
    const auto digest = oaep_digest(info, f);
    const std::size_t modulus_size = (k.bits + 7) / 8;
    if (input_size > modulus_size - 2 * oaep_hash_size(digest) - 2) return NTE_INVALID_PARAMETER;
    if (!out) { *result = static_cast<DWORD>(modulus_size); return ERROR_SUCCESS; }
    if (capacity < modulus_size) { *result = static_cast<DWORD>(modulus_size); return NTE_BUFFER_TOO_SMALL; }
    const auto blob = public_blob(k);
    struct PublicKey { BCRYPT_ALG_HANDLE alg = nullptr; BCRYPT_KEY_HANDLE key = nullptr;
      ~PublicKey() { if (key) BCryptDestroyKey(key); if (alg) BCryptCloseAlgorithmProvider(alg, 0); } } public_key;
    if (BCryptOpenAlgorithmProvider(&public_key.alg, BCRYPT_RSA_ALGORITHM, nullptr, 0) < 0) return NTE_INTERNAL_ERROR;
    if (BCryptImportKeyPair(public_key.alg, nullptr, BCRYPT_RSAPUBLIC_BLOB, &public_key.key,
        const_cast<PUCHAR>(blob.data()), static_cast<ULONG>(blob.size()), 0) < 0) return NTE_BAD_DATA;
    ULONG written = 0;
    if (BCryptEncrypt(public_key.key, input, input_size, info, nullptr, 0, out, capacity, &written, BCRYPT_PAD_OAEP) < 0) return NTE_INTERNAL_ERROR;
    *result = written; return ERROR_SUCCESS;
  });
}
// Adım 3: anahtar üretme. Bu çağrı token'a dokunmaz; yalnızca bekleyen bir anahtar
// tanıtıcısı açar. Asıl üretim NCryptFinalizeKey'de yapılır.
SECURITY_STATUS WINAPI create_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE* out, LPCWSTR alg, LPCWSTR name, DWORD spec, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f, NCRYPT_SILENT_FLAG | NCRYPT_MACHINE_KEY_FLAG);
    if (!out || !alg) return NTE_INVALID_PARAMETER; *out = 0;
    // Anahtar token'da kalıcı saklanır ve adıyla geri açılır: adsız (geçici) anahtar yok.
    if (!name || !*name) return NTE_NOT_SUPPORTED;
    Pending pending; pending.algorithm = alg;
    if (equal(alg, BCRYPT_RSA_ALGORITHM)) { pending.type = CKK_RSA; pending.bits = 2048; }
    else if (equal(alg, BCRYPT_ECDSA_P256_ALGORITHM)) { pending.type = CKK_EC; pending.bits = 256; }
    else if (equal(alg, BCRYPT_ECDSA_P384_ALGORITHM)) { pending.type = CKK_EC; pending.bits = 384; }
    else if (equal(alg, BCRYPT_ECDSA_P521_ALGORITHM)) { pending.type = CKK_EC; pending.bits = 521; }
    else return NTE_NOT_SUPPORTED;  // DSA, DH, ECDH, AES, 3DES ve diğerleri kapsam dışı
    // Eski tür anahtar tipi: AT_KEYEXCHANGE şifre çözme rolü demektir (yalnızca RSA).
    if (spec == AT_KEYEXCHANGE) {
      if (pending.type != CKK_RSA) return NTE_INVALID_PARAMETER;
      pending.usage = NCRYPT_ALLOW_DECRYPT_FLAG;
    } else if (spec && spec != AT_SIGNATURE) return NTE_INVALID_PARAMETER;
    auto owner = provider(p);
    if (owner->backend->name_taken(bridge::utf8(name))) return NTE_EXISTS;
    const auto h = handle(); keys.emplace(h, Key{owner, {}, name, pending}); *out = h; return ERROR_SUCCESS;
  });
}
// Bekleyen anahtarı token'da üretir (C_GenerateKeyPair). Giriş yoksa ve sessiz
// değilse PIN bir kez sorulur.
SECURITY_STATUS WINAPI finalize_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f, NCRYPT_SILENT_FLAG | NCRYPT_NO_KEY_VALIDATION);
    auto& k = key(p, h); if (!k.pending) return NTE_BAD_KEY_STATE;
    pkcs11::KeySpec spec;
    spec.type = k.pending->type; spec.bits = k.pending->bits; spec.label = bridge::utf8(k.name);
    spec.sign = k.pending->usage == NCRYPT_ALLOW_SIGNING_FLAG; spec.decrypt = !spec.sign;
    spec.extractable = k.pending->export_policy == NCRYPT_ALLOW_EXPORT_FLAG;
    auto& backend = *k.provider->backend;
    // CreatePersistedKey'den bu yana aynı adla başka bir anahtar oluşmuş olabilir.
    if (backend.name_taken(spec.label)) return NTE_EXISTS;
    pkcs11::Key value;
    try { value = backend.generate(spec); }
    catch (const pkcs11::Error& e) {
      if (e.value != CKR_USER_NOT_LOGGED_IN || (f & NCRYPT_SILENT_FLAG)) throw;
      prompt_login(*k.provider);
      value = backend.generate(spec);
    }
    k.value = std::move(value); k.pending.reset(); return ERROR_SUCCESS;
  });
}
// Anahtarı token'dan siler. Başarılı olursa tanıtıcı da serbest bırakılır
// (NCryptDeleteKey sözleşmesi); bekleyen anahtarda token'da silinecek bir şey yoktur.
SECURITY_STATUS WINAPI delete_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f); auto& k = key(p, h);
    if (!k.pending) {
      auto& backend = *k.provider->backend;
      try { backend.destroy(k.value); }
      catch (const pkcs11::Error& e) {
        if (e.value != CKR_USER_NOT_LOGGED_IN || (f & NCRYPT_SILENT_FLAG)) throw;
        prompt_login(*k.provider);
        backend.destroy(k.value);
      }
    }
    keys.erase(h); return ERROR_SUCCESS;
  });
}
// Use the SDK's exact function pointer types for unsupported operations as well.
template<class T> struct Unsupported;
template<class R, class... Args> struct Unsupported<R (WINAPI *)(Args...)> {
  static R WINAPI invoke(Args...) { return static_cast<R>(NTE_NOT_SUPPORTED); }
};
NCRYPT_KEY_STORAGE_FUNCTION_TABLE make_table() {
  NCRYPT_KEY_STORAGE_FUNCTION_TABLE t{}; t.Version = NCRYPT_KEY_STORAGE_INTERFACE_VERSION;
  t.OpenProvider = open_provider; t.OpenKey = open_key; t.FreeProvider = free_provider; t.FreeKey = free_key; t.FreeBuffer = free_buffer;
  t.GetProviderProperty = get_provider; t.GetKeyProperty = get_key; t.SetProviderProperty = set_provider; t.SetKeyProperty = set_key;
  t.EnumKeys = enum_keys; t.EnumAlgorithms = enum_algorithms; t.IsAlgSupported = is_supported;
  t.ExportKey = export_key; t.SignHash = sign_hash; t.VerifySignature = verify_signature;
  t.CreatePersistedKey = create_key; t.FinalizeKey = finalize_key; t.DeleteKey = delete_key;
  t.Encrypt = encrypt; t.Decrypt = decrypt;
#define UNSUPPORTED(field) t.field = &Unsupported<decltype(t.field)>::invoke
  UNSUPPORTED(ImportKey); UNSUPPORTED(PromptUser); UNSUPPORTED(NotifyChangeKey); UNSUPPORTED(SecretAgreement); UNSUPPORTED(DeriveKey); UNSUPPORTED(FreeSecret);
#undef UNSUPPORTED
  return t;
}
}
extern "C" NTSTATUS WINAPI GetKeyStorageInterface(LPCWSTR name, NCRYPT_KEY_STORAGE_FUNCTION_TABLE** out, DWORD flags) {
  if (!out) return NTE_INVALID_PARAMETER; *out = nullptr;
  if (flags || !equal(name, bridge::provider_name)) return NTE_INVALID_PARAMETER;
  static auto table = make_table(); *out = &table; return ERROR_SUCCESS;
}
