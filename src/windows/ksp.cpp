#include "common.h"
#include "pin_channel.h"
// Supplied by the build environment. Never replace with local ABI declarations.
#include <ncrypt_provider.h>
#include <wincred.h>
#include "pkcs11/backend.h"
#include <algorithm>
#include <condition_variable>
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
  // Adım 5: NCRYPT_DO_NOT_FINALIZE_FLAG ile içe aktarılan anahtarın ayrıştırılmış
  // içeriği. Boşsa FinalizeKey yeni anahtar üretir, doluysa bunu token'a yazar.
  std::shared_ptr<pkcs11::ImportedKey> material;
};
// Thread güvenliği: anahtarın değişebilen kısmı. FinalizeKey bekleyen anahtarı gerçek
// anahtara çevirir; busy, bu dönüşüm (ya da silme) sürerken ayar değişikliğini engeller.
struct KeyState { pkcs11::Key value; std::optional<Pending> pending; bool busy = false; };
// Anahtar tanıtıcısı. Tabloda shared_ptr ile tutulur: tanıtıcı serbest bırakılsa bile
// başlamış bir işlem kendi referansıyla güvenle biter. owner, sahibi olan sağlayıcı tanıtıcısı.
struct Key {
  std::shared_ptr<Provider> provider; NCRYPT_PROV_HANDLE owner = 0; std::wstring name;
  std::mutex mutex;  // yalnızca state için; altında token işlemi ya da PIN penceresi olmaz
  KeyState state;
  KeyState snapshot() { std::lock_guard<std::mutex> lock(mutex); return state; }
};
struct Enumeration { NCRYPT_PROV_HANDLE provider; std::vector<pkcs11::Key> keys; std::size_t next = 0; };
// Thread güvenliği: handles_mutex yalnızca aşağıdaki kayıt tablolarını korur ve kısa süre
// tutulur. Altında token (PKCS#11) çağrısı, PIN penceresi, BCrypt ya da registry işi yapılmaz.
std::mutex handles_mutex;
// Bu iki tablo token oturumu tutan Backend'lere sahip ve bilerek hiç silinmez. Uygulama
// tanıtıcılarını kapatmadan çıkarsa, süreç kapanırken silinen tablo zaten kapanmış PKCS#11
// modülüne C_CloseSession çağırıp süreci çökertirdi. Belleği işletim sistemi temizler.
auto& providers = *new std::map<NCRYPT_PROV_HANDLE, std::shared_ptr<Provider>>;
auto& keys = *new std::map<NCRYPT_KEY_HANDLE, std::shared_ptr<Key>>;
std::map<void*, std::shared_ptr<Enumeration>> enumerations;
std::set<void*> buffers;
ULONG_PTR next_handle = 1;
// Ad kontrolü ile anahtarın token'da oluşturulmasını birlikte korur; böylece iki thread aynı
// adla anahtar oluşturamaz. PIN penceresi bu kilit tutulurken açılmaz (bkz. create_named).
std::mutex naming_mutex;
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
    case CKR_KEY_UNEXTRACTABLE: case CKR_KEY_NOT_WRAPPABLE: return NTE_PERM;
    case CKR_WRAPPED_KEY_INVALID: case CKR_WRAPPED_KEY_LEN_RANGE: return NTE_BAD_DATA;
    case CKR_WRAPPING_KEY_TYPE_INCONSISTENT: case CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT:
    case CKR_WRAPPING_KEY_HANDLE_INVALID: case CKR_UNWRAPPING_KEY_HANDLE_INVALID: return NTE_BAD_KEY;
    default: return NTE_INTERNAL_ERROR;
  }
}
// Catch every C++ exception at the ABI boundary.
// Thread güvenliği: burada artık kilit alınmaz; her yardımcı kayıt tablosuna dokunduğu
// kısa bölümde handles_mutex'i kendisi alır.
template<class F> SECURITY_STATUS boundary(F&& f) noexcept {
  try { return f(); }
  catch (const pkcs11::Error& e) { return status(e.value); }
  catch (const std::bad_alloc&) { return NTE_NO_MEMORY; }
  catch (const std::invalid_argument&) { return NTE_INVALID_PARAMETER; }
  catch (...) { return NTE_INTERNAL_ERROR; }
}
// Kilidi çağıran tutar.
std::shared_ptr<Provider> provider_locked(NCRYPT_PROV_HANDLE h) {
  const auto it = providers.find(h); if (it == providers.end()) throw NTE_INVALID_HANDLE;
  return it->second;
}
// Sağlayıcının güçlü referansı: tanıtıcı bu arada serbest bırakılsa da nesne yaşar.
std::shared_ptr<Provider> provider(NCRYPT_PROV_HANDLE h) {
  std::lock_guard<std::mutex> lock(handles_mutex); return provider_locked(h);
}
// Anahtarın güçlü referansı. Anahtar bu sağlayıcı tanıtıcısına ait olmalı ve sağlayıcı
// hâlâ açık olmalı.
std::shared_ptr<Key> key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h) {
  std::lock_guard<std::mutex> lock(handles_mutex);
  const auto it = keys.find(h);
  if (it == keys.end() || it->second->owner != p || provider_locked(p) != it->second->provider) throw NTE_INVALID_HANDLE;
  return it->second;
}
// Kullanıma hazır anahtar: tanıtıcının referansı ve anahtar değerinin o anki kopyası.
struct Ready { std::shared_ptr<Key> key; pkcs11::Key value; Provider& provider() const { return *key->provider; } };
// FinalizeKey çağrılmamış (henüz token'da olmayan) anahtarla imza/dışa aktarma yapılamaz.
Ready ready(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h) {
  auto k = key(p, h); auto state = k->snapshot();
  if (state.pending) throw static_cast<SECURITY_STATUS>(NTE_BAD_KEY_STATE);
  return {std::move(k), std::move(state.value)};
}
// İki aşamalı işlemlerin (önce token, sonra kayıt) sonunda yeni anahtar tanıtıcısını yayınlar.
// Sağlayıcı bu arada kapatıldıysa tanıtıcı açılmaz (token'daki kalıcı anahtar yerinde kalır).
ULONG_PTR handle();
SECURITY_STATUS publish(NCRYPT_PROV_HANDLE p, const std::shared_ptr<Provider>& owner, const std::wstring& name,
                        KeyState state, NCRYPT_KEY_HANDLE* out) {
  auto k = std::make_shared<Key>(); k->provider = owner; k->owner = p; k->name = name; k->state = std::move(state);
  std::lock_guard<std::mutex> lock(handles_mutex);
  const auto it = providers.find(p);
  if (it == providers.end() || it->second != owner) return NTE_INVALID_HANDLE;
  const auto h = handle(); keys.emplace(h, std::move(k)); *out = h; return ERROR_SUCCESS;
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
// handles_mutex'i çağıran tutar.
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
// handles_mutex'i çağıran tutar (buffers tablosu).
PBYTE allocate(std::size_t size) {
  auto p = static_cast<PBYTE>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size));
  if (!p) throw std::bad_alloc();
  try { buffers.insert(p); } catch (...) { HeapFree(GetProcessHeap(), 0, p); throw; }
  return p;
}
// Adım 6: imza/şifreleme için kullanılabilen anahtar çifti mi (KEK değil mi)?
bool asymmetric(const pkcs11::Key& k) { return k.type == CKK_RSA || k.type == CKK_EC; }
LPCWSTR algorithm(const pkcs11::Key& k) {
  if (k.type == CKK_RSA) return BCRYPT_RSA_ALGORITHM;
  if (k.type == CKK_AES) return BCRYPT_AES_ALGORITHM;  // Adım 6: KEK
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
    // Sessiz bayrak (NCRYPT_SILENT_FLAG) ncrypt.h'ye göre burada geçerlidir; açılışta PIN
    // sorulmadığı için ek bir işlem gerekmez.
    flags(f); if (!out || !equal(name, bridge::provider_name)) return NTE_INVALID_PARAMETER; *out = 0;
    auto p = std::make_shared<Provider>();
    p->backend = std::make_shared<pkcs11::Backend>(bridge::utf8(setting(L"ModulePath")), bridge::utf8(setting(L"TokenLabel")));
    // Registry okuması ve modül/oturum açılışı kilit dışında; yalnızca kayıt kilit altında.
    std::lock_guard<std::mutex> lock(handles_mutex);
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
    return publish(p, owner, stored, KeyState{value}, out);
  });
}
// Serbest bırakma: kayıt kısa kilit altında tablodan çıkarılır; son referans (Backend
// kapanışı, C_CloseSession) kilit bırakıldıktan sonra `removed` yok olurken çalışır.
SECURITY_STATUS WINAPI free_provider(NCRYPT_PROV_HANDLE p) {
  return call([&]() -> SECURITY_STATUS {
    std::shared_ptr<Provider> removed;
    std::lock_guard<std::mutex> lock(handles_mutex);
    const auto it = providers.find(p); if (it == providers.end()) return NTE_INVALID_HANDLE;
    removed = std::move(it->second); providers.erase(it); return ERROR_SUCCESS;
  });
}
// Sağlayıcı önce kapatılmış olsa da anahtar tanıtıcısı (doğru sahiple) serbest bırakılabilir;
// aksi hâlde tabloda sonsuza dek kalırdı.
SECURITY_STATUS WINAPI free_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE k) {
  return call([&]() -> SECURITY_STATUS {
    std::shared_ptr<Key> removed;
    std::lock_guard<std::mutex> lock(handles_mutex);
    const auto it = keys.find(k); if (it == keys.end() || it->second->owner != p) return NTE_INVALID_HANDLE;
    removed = std::move(it->second); keys.erase(it); return ERROR_SUCCESS;
  });
}
SECURITY_STATUS WINAPI free_buffer(PVOID p) {
  return call([&]() -> SECURITY_STATUS {
    std::shared_ptr<Enumeration> removed;
    {
      std::lock_guard<std::mutex> lock(handles_mutex);
      if (const auto it = enumerations.find(p); it != enumerations.end()) { removed = std::move(it->second); enumerations.erase(it); return ERROR_SUCCESS; }
      if (!buffers.erase(p)) return NTE_INVALID_PARAMETER;
    }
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
// Desteklenen anahtar uzunlukları (NCRYPT_LENGTHS_PROPERTY); AD CS uzunluk listesini buradan alır.
// RSA'da 2048/3072/4096. EC'de ve içe aktarılan anahtarda boy sabittir.
NCRYPT_SUPPORTED_LENGTHS supported_lengths(bool selectable, DWORD bits) {
  if (selectable) return {2048, 4096, 1024, 2048};
  return {bits, bits, 0, bits};
}
SECURITY_STATUS WINAPI get_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, LPCWSTR property, PBYTE out, DWORD cap, DWORD* result, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f); const auto handle_ref = key(p, h); if (!property) return NTE_INVALID_PARAMETER;
    // Thread güvenliği: anahtarın o anki durumunun kopyasıyla çalışılır.
    struct View { std::wstring name; std::shared_ptr<Provider> provider; pkcs11::Key value; std::optional<Pending> pending; };
    auto state = handle_ref->snapshot();
    const View k{handle_ref->name, handle_ref->provider, std::move(state.value), std::move(state.pending)};
    if (equal(property, NCRYPT_NAME_PROPERTY) || equal(property, NCRYPT_UNIQUE_NAME_PROPERTY)) return text_output(k.name, out, cap, result);
    // Bekleyen anahtar: yalnızca istenen ayarlar okunabilir.
    if (k.pending) {
      const auto& pending = *k.pending;
      if (equal(property, NCRYPT_ALGORITHM_PROPERTY)) return text_output(pending.algorithm, out, cap, result);
      if (equal(property, NCRYPT_ALGORITHM_GROUP_PROPERTY)) return text_output(pending.type == CKK_RSA ? NCRYPT_RSA_ALGORITHM_GROUP : NCRYPT_ECDSA_ALGORITHM_GROUP, out, cap, result);
      if (equal(property, NCRYPT_LENGTHS_PROPERTY)) {
        const auto lengths = supported_lengths(pending.type == CKK_RSA && !pending.material, pending.bits);
        return output(&lengths, sizeof lengths, out, cap, result);
      }
      DWORD number;
      if (equal(property, NCRYPT_LENGTH_PROPERTY)) number = pending.bits;
      else if (equal(property, NCRYPT_KEY_USAGE_PROPERTY)) number = pending.usage;
      else if (equal(property, NCRYPT_EXPORT_POLICY_PROPERTY)) number = pending.export_policy;
      else return NTE_BAD_KEY_STATE;
      return output(&number, sizeof number, out, cap, result);
    }
    if (equal(property, NCRYPT_ALGORITHM_PROPERTY)) return text_output(algorithm(k.value), out, cap, result);
    // Adım 6: KEK yalnızca adını, algoritmasını ve boyunu bildirir.
    if (!asymmetric(k.value)) {
      if (equal(property, NCRYPT_ALGORITHM_GROUP_PROPERTY)) return text_output(NCRYPT_AES_ALGORITHM_GROUP, out, cap, result);
      if (!equal(property, NCRYPT_LENGTH_PROPERTY)) return NTE_NOT_SUPPORTED;
      const DWORD bits = k.value.bits; return output(&bits, sizeof bits, out, cap, result);
    }
    if (equal(property, NCRYPT_ALGORITHM_GROUP_PROPERTY)) return text_output(k.value.type == CKK_RSA ? NCRYPT_RSA_ALGORITHM_GROUP : NCRYPT_ECDSA_ALGORITHM_GROUP, out, cap, result);
    if (equal(property, NCRYPT_CERTIFICATE_PROPERTY)) { const auto der = k.provider->backend->certificate(k.value.id); return output(der.data(), der.size(), out, cap, result); }
    if (equal(property, NCRYPT_LENGTHS_PROPERTY)) {
      const auto lengths = supported_lengths(k.value.type == CKK_RSA, k.value.bits);
      return output(&lengths, sizeof lengths, out, cap, result);
    }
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
    // İçe aktarılan anahtarın boyu blob'dan gelir; değiştirilemez.
    const bool valid = pending.type == CKK_RSA && !pending.material ? value == 2048 || value == 3072 || value == 4096 : value == pending.bits;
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
    const auto target = key(p, k);
    if (!equal(property, NCRYPT_PIN_PROPERTY)) {
      // Ayar değişikliği yalnızca bellekte; anahtarın kendi kilidi altında yapılır.
      std::lock_guard<std::mutex> lock(target->mutex);
      if (target->state.pending) {
        if (target->state.busy) return NTE_BAD_KEY_STATE;  // FinalizeKey ya da silme sürüyor
        return configure(*target->state.pending, property, input, size, f);
      }
    }
    return login(*target->provider, property, input, size, f);
  });
}
SECURITY_STATUS WINAPI enum_keys(NCRYPT_PROV_HANDLE p, LPCWSTR scope, NCryptKeyName** out, PVOID* state, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f, NCRYPT_SILENT_FLAG | NCRYPT_MACHINE_KEY_FLAG); auto owner = provider(p);
    if (!out || !state || (scope && *scope)) return NTE_INVALID_PARAMETER; *out = nullptr;
    if (!*state) {
      // Anahtar listesi token'dan kilit dışında alınır; sonra kısa kilit altında kaydedilir.
      auto e = std::make_shared<Enumeration>(); e->provider = p; e->keys = owner->backend->keys();
      std::lock_guard<std::mutex> lock(handles_mutex);
      if (const auto it = providers.find(p); it == providers.end() || it->second != owner) return NTE_INVALID_HANDLE;
      auto ptr = e.get(); enumerations.emplace(ptr, std::move(e)); *state = ptr;
    }
    // Bir sonraki öğe: yalnızca bellek işi, kısa kilit altında (FreeBuffer ile yarışmaz).
    std::lock_guard<std::mutex> lock(handles_mutex);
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
// Sağlayıcının algoritmaları ve işlemleri: token'daki anahtarların rolleri ile token'ın
// üretebildiği imza anahtarı türleri. İkincisi olmadan, içinde henüz o türden anahtar olmayan
// bir token'da uygulamalar (ör. AD CS kurulumu) algoritmayı seçenek olarak göremez.
std::map<std::wstring, DWORD> algorithm_operations(Provider& p) {
  std::map<std::wstring, DWORD> names;
  for (const auto& k : p.backend->keys())
    names[algorithm(k)] |= (k.can_sign ? NCRYPT_SIGNATURE_OPERATION : 0u) | (k.can_decrypt ? NCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION : 0u);
  for (const unsigned bits : {2048u, 3072u, 4096u})
    if (p.backend->can_generate(CKK_RSA, bits)) names[BCRYPT_RSA_ALGORITHM] |= NCRYPT_SIGNATURE_OPERATION;
  const std::pair<unsigned, const wchar_t*> curves[] = {
      {256u, BCRYPT_ECDSA_P256_ALGORITHM}, {384u, BCRYPT_ECDSA_P384_ALGORITHM}, {521u, BCRYPT_ECDSA_P521_ALGORITHM}};
  for (const auto& [bits, name] : curves)
    if (p.backend->can_generate(CKK_EC, bits)) names[name] |= NCRYPT_SIGNATURE_OPERATION;
  return names;
}
SECURITY_STATUS WINAPI enum_algorithms(NCRYPT_PROV_HANDLE p, DWORD operations, DWORD* count, NCryptAlgorithmName** out, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f); provider(p); if (!count || !out) return NTE_INVALID_PARAMETER; *count = 0; *out = nullptr;
    // İmza rolü → imza, şifre çözme rolü (RSA) → asimetrik şifreleme.
    std::map<std::wstring, DWORD> names;
    const auto owner = provider(p);
    for (auto [name, ops] : algorithm_operations(*owner)) {
      if (operations) ops &= operations;
      if (ops) names[name] = ops;
    }
    if (names.empty()) return ERROR_SUCCESS;
    std::size_t size = names.size() * sizeof(NCryptAlgorithmName);
    for (const auto& entry : names) size += (entry.first.size() + 1) * sizeof(wchar_t);
    std::lock_guard<std::mutex> lock(handles_mutex);  // allocate: buffers tablosu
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
    const auto owner = provider(p);
    for (const auto& [supported, ops] : algorithm_operations(*owner)) if (ops && supported == name) return ERROR_SUCCESS;
    return NTE_NOT_SUPPORTED;
  });
}
void prompt_login(Provider& p);
// Giriş gerektiren bir token işlemi: giriş yoksa ve çağrı sessiz değilse PIN bir kez
// sorulur ve işlem yeniden denenir.
template<class F> auto with_login(Provider& p, DWORD f, F&& op) {
  try { return op(); }
  catch (const pkcs11::Error& e) {
    if (e.value != CKR_USER_NOT_LOGGED_IN || (f & NCRYPT_SILENT_FLAG)) throw;
    prompt_login(p);
    return op();
  }
}
// Adım 6: köprünün taşıma biçimi (KEK ile NCRYPT_PKCS8_PRIVATE_KEY_BLOB). C_UnwrapKey yalnızca
// özel nesneyi oluşturur ve EC noktası özel nesneden okunamaz; bu yüzden açık anahtar da taşınır.
// Düzen: "P11W", sürüm 1, rol (1 imza / 2 şifre çözme), 2 boş bayt,
//        ULONG boy + BCRYPT açık anahtar blob'u, ULONG boy + C_WrapKey çıktısı (RFC 5649 ile sarılmış PKCS#8).
constexpr BYTE transport_magic[4] = {'P', '1', '1', 'W'};
Bytes transport_blob(const pkcs11::Key& k, const Bytes& wrapped) {
  Bytes out(transport_magic, transport_magic + sizeof transport_magic);
  out.push_back(1); out.push_back(k.can_sign ? 1 : 2); out.push_back(0); out.push_back(0);
  auto append = [&](const Bytes& part) {
    const auto n = static_cast<ULONG>(part.size()); const auto bytes = reinterpret_cast<const BYTE*>(&n);
    out.insert(out.end(), bytes, bytes + sizeof n); out.insert(out.end(), part.begin(), part.end());
  };
  append(public_blob(k)); append(wrapped);
  return out;
}
SECURITY_STATUS WINAPI export_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, NCRYPT_KEY_HANDLE wrapping, LPCWSTR type,
    NCryptBufferDesc* parameters, PBYTE out, DWORD cap, DWORD* result, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f); const auto source = ready(p, h); const auto& k = source.value;
    // Adım 6: KEK verilmişse özel anahtar token'da sarılarak (wrap) dışa aktarılır.
    if (wrapping) {
      if (parameters || !result) return NTE_INVALID_PARAMETER;
      if (!equal(type, NCRYPT_PKCS8_PRIVATE_KEY_BLOB) || !asymmetric(k)) return NTE_NOT_SUPPORTED;
      if (!k.can_sign && !k.can_decrypt) return NTE_PERM;
      const auto kek_ref = ready(p, wrapping); const auto& kek = kek_ref.value;
      if (asymmetric(kek)) return NTE_INVALID_PARAMETER;
      const auto wrapped = with_login(source.provider(), f, [&] { return source.provider().backend->wrap(k, kek); });
      const auto blob = transport_blob(k, wrapped);
      return output(blob.data(), blob.size(), out, cap, result);
    }
    if (parameters || !type) return NTE_INVALID_PARAMETER;
    if (!asymmetric(k)) return NTE_NOT_SUPPORTED;  // Adım 6: KEK'in dışa aktarılacak açık kısmı yok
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
void show_pin_dialog(Provider& p) {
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
// Thread güvenliği: aynı anda PIN isteyen thread'ler için tek pencere. Köprü prosesteki
// tek yapılandırılmış token'a bağlanır ve giriş token geneli için geçerlidir; bu yüzden
// koordinasyon proses geneli yapılır.
// - Pencere açıkken PIN isteyen diğer thread'ler kendi pencerelerini açmaz; bu pencerenin
//   sonucunu bekler. Başarılıysa işlemlerini yeniden dener; iptal ya da yanlış PIN ise aynı
//   hatayı alır (yanlış PIN deneme hakları fazladan harcanmaz).
// - Bekleme sırasında hiçbir kilit tutulmaz; ilgisiz işler etkilenmez.
// - Pencereyi açan thread pencere açıkken (mesaj döngüsü üzerinden) yeniden PIN isterse
//   kendini bekleyip kilitlenmemesi için hemen NTE_UI_REQUIRED alır.
struct LoginGate {
  std::mutex mutex;
  std::condition_variable finished;
  bool open = false;             // bir PIN penceresi şu an açık mı
  DWORD owner = 0;               // pencereyi açan thread
  unsigned long long round = 0;  // biten pencere sayısı
  SECURITY_STATUS result = ERROR_SUCCESS;  // son pencerenin sonucu
} login_gate;
SECURITY_STATUS failure_status() {
  try { throw; }
  catch (SECURITY_STATUS s) { return s; }
  catch (const pkcs11::Error& e) { return status(e.value); }
  catch (const std::bad_alloc&) { return NTE_NO_MEMORY; }
  catch (...) { return NTE_INTERNAL_ERROR; }
}
// Pencere gösterilebiliyorsa PIN penceresi açılır. Servislerde pencereyi kimse göremez; orada
// yöneticinin PIN'i bridge-pin.exe ile göndermesi beklenir (bkz. pin_channel.h).
constexpr DWORD service_pin_timeout_ms = 10 * 60 * 1000;
void request_pin(Provider& p) {
  if (bridge::can_show_window()) return show_pin_dialog(p);
  const auto result = bridge::receive_pin([&](std::string_view pin) -> SECURITY_STATUS {
    try { p.backend->login(pin); return ERROR_SUCCESS; } catch (...) { return failure_status(); }
  }, service_pin_timeout_ms);
  if (result != ERROR_SUCCESS) throw result;
}
void prompt_login(Provider& p) {
  std::unique_lock<std::mutex> lock(login_gate.mutex);
  if (login_gate.open) {
    if (login_gate.owner == GetCurrentThreadId()) throw static_cast<SECURITY_STATUS>(NTE_UI_REQUIRED);
    const auto round = login_gate.round;
    login_gate.finished.wait(lock, [round] { return login_gate.round != round; });
    if (login_gate.result != ERROR_SUCCESS) throw login_gate.result;
    return;  // diğer thread'in penceresiyle giriş yapıldı; çağıran işlemi yeniden dener
  }
  login_gate.open = true; login_gate.owner = GetCurrentThreadId();
  lock.unlock();
  SECURITY_STATUS result = ERROR_SUCCESS;
  try { request_pin(p); }
  catch (...) {
    result = failure_status();
    lock.lock();
    login_gate.open = false; login_gate.owner = 0; ++login_gate.round; login_gate.result = result;
    login_gate.finished.notify_all();
    throw;
  }
  lock.lock();
  login_gate.open = false; login_gate.owner = 0; ++login_gate.round; login_gate.result = result;
  login_gate.finished.notify_all();
}
SECURITY_STATUS WINAPI sign_hash(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, void* info, PBYTE hash, DWORD size,
    PBYTE signature, DWORD capacity, DWORD* result, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    const auto k = ready(p, h); if (!hash || !result) return NTE_INVALID_PARAMETER;
    // İmza rolü olmayan anahtar, boyut sorgusunda bile PIN istenmeden reddedilir.
    if (!k.value.can_sign) return NTE_PERM;
    const auto options = parameters(k.value, info, size, f); *result = static_cast<DWORD>(k.value.signature_size());
    // Size and insufficient-buffer queries never log in or consume a token operation.
    if (!signature) return ERROR_SUCCESS; if (capacity < *result) return NTE_BUFFER_TOO_SMALL;
    Bytes bytes;
    try { bytes = k.provider().backend->sign(k.value, options.digest, options.padding, options.salt, Bytes(hash, hash + size)); }
    catch (const pkcs11::Error& e) {
      // Private objects may be hidden until login; retry once after an explicit PIN prompt.
      if (e.value != CKR_USER_NOT_LOGGED_IN || (f & NCRYPT_SILENT_FLAG)) throw;
      prompt_login(k.provider());
      bytes = k.provider().backend->sign(k.value, options.digest, options.padding, options.salt, Bytes(hash, hash + size));
    }
    return output(bytes.data(), bytes.size(), signature, capacity, result);
  });
}
SECURITY_STATUS WINAPI verify_signature(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, void* info, PBYTE hash, DWORD size, PBYTE signature, DWORD signature_size, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    const auto k = ready(p, h).value; if (!hash || !signature) return NTE_INVALID_PARAMETER;
    if (!asymmetric(k)) return NTE_NOT_SUPPORTED;  // Adım 6: KEK ile imza doğrulama yok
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
    const auto k = ready(p, h); if (!input || !result) return NTE_INVALID_PARAMETER;
    // Şifre çözme rolü olmayan anahtar, PIN istenmeden reddedilir.
    if (k.value.type != CKK_RSA || !k.value.can_decrypt) return NTE_PERM;
    const auto digest = oaep_digest(info, f);
    const std::size_t modulus_size = (k.value.bits + 7) / 8;
    // Boyut sorgusu token'a gitmez: en uzun olası düz metin boyu bildirilir.
    if (!out) { *result = static_cast<DWORD>(modulus_size - 2 * oaep_hash_size(digest) - 2); return ERROR_SUCCESS; }
    struct Plain { Bytes bytes; ~Plain() { if (!bytes.empty()) SecureZeroMemory(bytes.data(), bytes.size()); } } plain;
    const Bytes cipher(input, input + input_size);
    try { plain.bytes = k.provider().backend->decrypt(k.value, digest, cipher); }
    catch (const pkcs11::Error& e) {
      if (e.value != CKR_USER_NOT_LOGGED_IN || (f & NCRYPT_SILENT_FLAG)) throw;
      prompt_login(k.provider());
      plain.bytes = k.provider().backend->decrypt(k.value, digest, cipher);
    }
    return output(plain.bytes.data(), plain.bytes.size(), out, capacity, result);
  });
}
// Şifreleme yalnızca açık anahtarla yapılır (BCrypt), özel anahtar gerekmez. Yine de
// yalnızca şifre çözme rolündeki anahtarlar için izin verilir.
SECURITY_STATUS WINAPI encrypt(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, PBYTE input, DWORD input_size, void* info,
    PBYTE out, DWORD capacity, DWORD* result, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    const auto k = ready(p, h).value; if (!result || (!input && input_size)) return NTE_INVALID_PARAMETER;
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
// Adım 5: içe aktarma. Blob yalnızca ayrıştırılır ve token'a yazılır; anahtarla
// yazılımda hiçbir işlem (imza, şifre çözme) yapılmaz.
[[noreturn]] void bad_data() { throw static_cast<SECURITY_STATUS>(NTE_BAD_DATA); }
// Blob'u sırayla okur; blob'un dışına taşan okuma bozuk veri sayılır.
struct Reader {
  const BYTE* p; std::size_t left;
  Bytes take(std::size_t n) { if (n > left) bad_data(); Bytes b(p, p + n); p += n; left -= n; return b; }
};
// BCRYPT_RSAFULLPRIVATE_BLOB ya da BCRYPT_ECCPRIVATE_BLOB (ECDSA P-256/384/521).
void read_bcrypt(const BYTE* data, std::size_t size, pkcs11::ImportedKey& out) {
  Reader reader{data, size};
  ULONG magic = 0;
  if (size < sizeof magic) bad_data();
  std::memcpy(&magic, data, sizeof magic);
  if (magic == BCRYPT_RSAFULLPRIVATE_MAGIC) {
    BCRYPT_RSAKEY_BLOB header{};
    if (size < sizeof header) bad_data();
    std::memcpy(&header, data, sizeof header); reader.take(sizeof header);
    out.type = CKK_RSA;
    // Sıra Windows belgesindeki gibidir: e, n, p, q, dP, dQ, qInv, d.
    out.public_exponent = reader.take(header.cbPublicExp); out.modulus = reader.take(header.cbModulus);
    out.prime1 = reader.take(header.cbPrime1); out.prime2 = reader.take(header.cbPrime2);
    out.exponent1 = reader.take(header.cbPrime1); out.exponent2 = reader.take(header.cbPrime2);
    out.coefficient = reader.take(header.cbPrime1); out.private_exponent = reader.take(header.cbModulus);
  } else if (magic == BCRYPT_ECDSA_PRIVATE_P256_MAGIC || magic == BCRYPT_ECDSA_PRIVATE_P384_MAGIC || magic == BCRYPT_ECDSA_PRIVATE_P521_MAGIC) {
    BCRYPT_ECCKEY_BLOB header{};
    if (size < sizeof header) bad_data();
    std::memcpy(&header, data, sizeof header); reader.take(sizeof header);
    out.type = CKK_EC;
    out.bits = magic == BCRYPT_ECDSA_PRIVATE_P256_MAGIC ? 256 : magic == BCRYPT_ECDSA_PRIVATE_P384_MAGIC ? 384 : 521;
    if (header.cbKey != (out.bits + 7) / 8) bad_data();
    const auto x = reader.take(header.cbKey), y = reader.take(header.cbKey);
    out.ec_point = {4}; out.ec_point.insert(out.ec_point.end(), x.begin(), x.end()); out.ec_point.insert(out.ec_point.end(), y.begin(), y.end());
    out.value = reader.take(header.cbKey);
  } else if (magic == BCRYPT_RSAPRIVATE_MAGIC || magic == BCRYPT_ECDH_PRIVATE_P256_MAGIC ||
             magic == BCRYPT_ECDH_PRIVATE_P384_MAGIC || magic == BCRYPT_ECDH_PRIVATE_P521_MAGIC) {
    // CRT değerleri olmayan RSA ve ECDH anahtarları kapsam dışı.
    throw static_cast<SECURITY_STATUS>(NTE_NOT_SUPPORTED);
  } else bad_data();
  if (reader.left) bad_data();  // blob'dan sonra fazladan bayt olmamalı
}
// CryptDecodeObjectEx çıktısı: özel anahtar içerdiği için serbest bırakılmadan önce silinir.
struct Decoded {
  void* p = nullptr; DWORD size = 0;
  Decoded() = default; Decoded(const Decoded&) = delete; Decoded& operator=(const Decoded&) = delete;
  ~Decoded() { if (p) { SecureZeroMemory(p, size); LocalFree(p); } }
};
void decode(LPCSTR type, const BYTE* data, DWORD size, Decoded& out) {
  if (!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, type, data, size, CRYPT_DECODE_ALLOC_FLAG, nullptr, &out.p, &out.size))
    bad_data();
}
// NCRYPT_PKCS8_PRIVATE_KEY_BLOB: şifrelenmemiş PKCS#8 (PFX içindeki anahtar bu biçimde gelir).
void read_pkcs8(const BYTE* data, DWORD size, pkcs11::ImportedKey& out) {
  Decoded outer; decode(PKCS_PRIVATE_KEY_INFO, data, size, outer);
  const auto info = static_cast<const CRYPT_PRIVATE_KEY_INFO*>(outer.p);
  const char* oid = info->Algorithm.pszObjId ? info->Algorithm.pszObjId : "";
  if (std::strcmp(oid, szOID_RSA_RSA) == 0) {
    // RSAPrivateKey, Windows'un çözücüsüyle CAPI PRIVATEKEYBLOB'a çevrilir. (CNG_RSA_PRIVATE_KEY_BLOB
    // kullanılmaz: d ve CRT değerleri olmayan BCRYPT_RSAPRIVATE_BLOB veriyor.)
    // Düzen: BLOBHEADER, RSAPUBKEY, n[bit/8], p, q, dP, dQ, qInv [her biri bit/16], d[bit/8];
    // sayılar küçük uçludur (little-endian) ve büyük uçluya çevrilir.
    Decoded inner; decode(PKCS_RSA_PRIVATE_KEY, info->PrivateKey.pbData, info->PrivateKey.cbData, inner);
    const auto base = static_cast<const BYTE*>(inner.p);
    const std::size_t header = sizeof(BLOBHEADER) + sizeof(RSAPUBKEY);
    if (inner.size < header) bad_data();
    RSAPUBKEY rsa{}; std::memcpy(&rsa, base + sizeof(BLOBHEADER), sizeof rsa);
    if (rsa.magic != 0x32415352 /* "RSA2" */ || !rsa.bitlen || rsa.bitlen % 16) bad_data();
    const std::size_t full = rsa.bitlen / 8, half = rsa.bitlen / 16;
    Reader reader{base + header, inner.size - header};
    auto field = [&](std::size_t n) { auto b = reader.take(n); std::reverse(b.begin(), b.end()); return b; };
    out.type = CKK_RSA;
    out.modulus = field(full); out.prime1 = field(half); out.prime2 = field(half);
    out.exponent1 = field(half); out.exponent2 = field(half); out.coefficient = field(half);
    out.private_exponent = field(full);
    for (int shift = 24; shift >= 0; shift -= 8)
      if (const auto byte = static_cast<unsigned char>(rsa.pubexp >> shift); byte || !out.public_exponent.empty()) out.public_exponent.push_back(byte);
    if (out.public_exponent.empty()) bad_data();
  } else if (std::strcmp(oid, szOID_ECC_PUBLIC_KEY) == 0) {
    // Eğri, AlgorithmIdentifier parametresindeki OID'den (DER) okunur.
    const Bytes params(info->Algorithm.Parameters.pbData, info->Algorithm.Parameters.pbData + info->Algorithm.Parameters.cbData);
    const char* curve = nullptr;
    if (params == pkcs11::unhex("06082a8648ce3d030107")) { out.bits = 256; curve = szOID_ECC_CURVE_P256; }
    else if (params == pkcs11::unhex("06052b81040022")) { out.bits = 384; curve = szOID_ECC_CURVE_P384; }
    else if (params == pkcs11::unhex("06052b81040023")) { out.bits = 521; curve = szOID_ECC_CURVE_P521; }
    else throw static_cast<SECURITY_STATUS>(NTE_NOT_SUPPORTED);
    Decoded inner; decode(X509_ECC_PRIVATE_KEY, info->PrivateKey.pbData, info->PrivateKey.cbData, inner);
    const auto ecc = static_cast<const CRYPT_ECC_PRIVATE_KEY_INFO*>(inner.p);
    // İç yapıda eğri de yazıyorsa dıştakiyle aynı olmalı.
    if (ecc->szCurveOid && *ecc->szCurveOid && std::strcmp(ecc->szCurveOid, curve) != 0) bad_data();
    // Açık nokta zorunlu: köprü açık anahtarı özel anahtardan hesaplamaz.
    const std::size_t n = (out.bits + 7) / 8;
    const auto& point = ecc->PublicKey;
    if (point.cUnusedBits || point.cbData != 1 + 2 * n || point.pbData[0] != 4) bad_data();
    if (!ecc->PrivateKey.cbData || ecc->PrivateKey.cbData > n) bad_data();
    out.type = CKK_EC;
    out.ec_point.assign(point.pbData, point.pbData + point.cbData);
    out.value.assign(ecc->PrivateKey.pbData, ecc->PrivateKey.pbData + ecc->PrivateKey.cbData);
  } else throw static_cast<SECURITY_STATUS>(NTE_NOT_SUPPORTED);
}
// NCRYPTBUFFER_PKCS_KEY_NAME: anahtarın CNG adı (L'\0' ile biten metin). Yoksa boş döner.
std::wstring import_name(const NCryptBufferDesc* list) {
  if (!list) return {};
  if (list->ulVersion != NCRYPTBUFFER_VERSION || (list->cBuffers && !list->pBuffers)) throw static_cast<SECURITY_STATUS>(NTE_INVALID_PARAMETER);
  for (ULONG i = 0; i < list->cBuffers; ++i) {
    const auto& buffer = list->pBuffers[i];
    if (buffer.BufferType != NCRYPTBUFFER_PKCS_KEY_NAME) continue;
    if (!buffer.pvBuffer || buffer.cbBuffer < sizeof(wchar_t) || buffer.cbBuffer % sizeof(wchar_t))
      throw static_cast<SECURITY_STATUS>(NTE_INVALID_PARAMETER);
    const auto text = static_cast<const wchar_t*>(buffer.pvBuffer);
    const auto end = std::find(text, text + buffer.cbBuffer / sizeof(wchar_t), L'\0');
    if (end == text + buffer.cbBuffer / sizeof(wchar_t)) throw static_cast<SECURITY_STATUS>(NTE_INVALID_PARAMETER);
    return std::wstring(text, end);
  }
  return {};
}
// Thread güvenliği: ad kontrolü ile anahtarın token'da oluşturulması naming_mutex altında
// birlikte yapılır, böylece iki thread aynı adla anahtar oluşturamaz. Giriş gerekirse kilit
// istisnayla bırakılır, PIN ondan sonra sorulur ve yeniden denemede ad tekrar kontrol edilir.
template<class F> pkcs11::Key create_named(Provider& p, const std::string& label, DWORD f, F&& create) {
  return with_login(p, f, [&] {
    std::lock_guard<std::mutex> lock(naming_mutex);
    if (p.backend->name_taken(label)) throw static_cast<SECURITY_STATUS>(NTE_EXISTS);
    return create();
  });
}
// Ayrıştırılmış anahtarı token'a yazar; giriş yoksa ve sessiz değilse PIN bir kez sorulur.
pkcs11::Key store(Provider& p, const pkcs11::ImportedKey& material, DWORD f) {
  return create_named(p, material.label, f, [&] { return p.backend->import(material); });
}
// Adım 6: taşıma biçimindeki açık anahtar (BCRYPT_RSAPUBLIC_BLOB / ECDSA BCRYPT_ECCPUBLIC_BLOB).
void read_public(const Bytes& blob, pkcs11::ImportedKey& out) {
  Reader reader{blob.data(), blob.size()};
  ULONG magic = 0;
  if (blob.size() < sizeof magic) bad_data();
  std::memcpy(&magic, blob.data(), sizeof magic);
  if (magic == BCRYPT_RSAPUBLIC_MAGIC) {
    BCRYPT_RSAKEY_BLOB header{};
    if (blob.size() < sizeof header) bad_data();
    std::memcpy(&header, blob.data(), sizeof header); reader.take(sizeof header);
    if (header.cbPrime1 || header.cbPrime2) bad_data();
    out.type = CKK_RSA;
    out.public_exponent = reader.take(header.cbPublicExp); out.modulus = reader.take(header.cbModulus);
  } else if (magic == BCRYPT_ECDSA_PUBLIC_P256_MAGIC || magic == BCRYPT_ECDSA_PUBLIC_P384_MAGIC || magic == BCRYPT_ECDSA_PUBLIC_P521_MAGIC) {
    BCRYPT_ECCKEY_BLOB header{};
    if (blob.size() < sizeof header) bad_data();
    std::memcpy(&header, blob.data(), sizeof header); reader.take(sizeof header);
    out.type = CKK_EC;
    out.bits = magic == BCRYPT_ECDSA_PUBLIC_P256_MAGIC ? 256 : magic == BCRYPT_ECDSA_PUBLIC_P384_MAGIC ? 384 : 521;
    if (header.cbKey != (out.bits + 7) / 8) bad_data();
    const auto x = reader.take(header.cbKey), y = reader.take(header.cbKey);
    out.ec_point = {4}; out.ec_point.insert(out.ec_point.end(), x.begin(), x.end()); out.ec_point.insert(out.ec_point.end(), y.begin(), y.end());
  } else bad_data();
  if (reader.left) bad_data();
}
// Adım 6: taşıma biçimini çözer (bkz. transport_blob). Rol ve açık kısım `shape`'e yazılır;
// sarılmış veri döndürülür.
Bytes read_transport(const BYTE* data, std::size_t size, pkcs11::ImportedKey& shape) {
  Reader reader{data, size};
  const auto head = reader.take(8);
  if (!std::equal(transport_magic, transport_magic + sizeof transport_magic, head.begin()) || head[4] != 1 || head[6] || head[7]) bad_data();
  if (head[5] == 1) { shape.sign = true; shape.decrypt = false; }
  else if (head[5] == 2) { shape.sign = false; shape.decrypt = true; }
  else bad_data();
  auto part = [&] {
    ULONG n = 0; const auto length = reader.take(sizeof n); std::memcpy(&n, length.data(), sizeof n);
    return reader.take(n);
  };
  const auto pub = part(); auto wrapped = part();
  if (reader.left) bad_data();
  read_public(pub, shape);
  return wrapped;
}
// Adım 6: açılan EC anahtarının taşınan açık noktaya ait olduğunu, token'da bir deneme imzası
// atıp açık anahtarla doğrulayarak denetler (RSA'da modülüs zaten token'da karşılaştırılır).
// Eşleşmezse açılan anahtar token'dan silinir.
void confirm_pair(Provider& p, const pkcs11::Key& k) {
  bool valid = false;
  try {
    Bytes hash(32);
    if (BCryptGenRandom(nullptr, hash.data(), static_cast<ULONG>(hash.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
      throw static_cast<SECURITY_STATUS>(NTE_INTERNAL_ERROR);
    auto signature = p.backend->sign(k, "SHA256", "", 0, hash);
    const auto blob = public_blob(k);
    struct PublicKey { BCRYPT_ALG_HANDLE alg = nullptr; BCRYPT_KEY_HANDLE key = nullptr;
      ~PublicKey() { if (key) BCryptDestroyKey(key); if (alg) BCryptCloseAlgorithmProvider(alg, 0); } } public_key;
    valid = BCryptOpenAlgorithmProvider(&public_key.alg, algorithm(k), nullptr, 0) >= 0 &&
            BCryptImportKeyPair(public_key.alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &public_key.key,
                                const_cast<PUCHAR>(blob.data()), static_cast<ULONG>(blob.size()), 0) >= 0 &&
            BCryptVerifySignature(public_key.key, nullptr, hash.data(), static_cast<ULONG>(hash.size()),
                                  signature.data(), static_cast<ULONG>(signature.size()), 0) >= 0;
  } catch (...) {
    try { p.backend->destroy(k); } catch (...) {}
    throw;
  }
  if (!valid) {
    try { p.backend->destroy(k); } catch (...) {}
    bad_data();
  }
}
SECURITY_STATUS WINAPI import_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE wrapping, LPCWSTR type, NCryptBufferDesc* parameters,
    NCRYPT_KEY_HANDLE* out, PBYTE data, DWORD size, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f, NCRYPT_SILENT_FLAG | NCRYPT_MACHINE_KEY_FLAG | NCRYPT_DO_NOT_FINALIZE_FLAG);
    if (!out) return NTE_INVALID_PARAMETER; *out = 0;
    auto owner = provider(p);
    if (!type || !data || !size) return NTE_INVALID_PARAMETER;
    // Anahtar token'da kalıcı saklanır ve adıyla geri açılır: adsız (geçici) anahtar yok.
    const auto name = import_name(parameters);
    if (name.empty()) return NTE_NOT_SUPPORTED;
    // Adım 6: sarılmış anahtar KEK ile token'da açılır (unwrap); rolü kaynak anahtardan gelir,
    // açılan anahtar yeniden dışarı taşınamaz.
    if (wrapping) {
      if (!equal(type, NCRYPT_PKCS8_PRIVATE_KEY_BLOB) || (f & NCRYPT_DO_NOT_FINALIZE_FLAG)) return NTE_NOT_SUPPORTED;
      const auto kek = ready(p, wrapping).value;
      if (asymmetric(kek)) return NTE_INVALID_PARAMETER;
      pkcs11::ImportedKey shape; const auto wrapped = read_transport(data, size, shape);
      shape.label = bridge::utf8(name);
      if (owner->backend->name_taken(shape.label)) return NTE_EXISTS;
      const auto value = create_named(*owner, shape.label, f, [&] { return owner->backend->unwrap(kek, wrapped, shape); });
      if (value.type == CKK_EC) confirm_pair(*owner, value);
      return publish(p, owner, name, KeyState{value}, out);
    }
    auto material = std::make_shared<pkcs11::ImportedKey>();
    if (equal(type, NCRYPT_PKCS8_PRIVATE_KEY_BLOB)) read_pkcs8(data, size, *material);
    else if (equal(type, BCRYPT_RSAFULLPRIVATE_BLOB) || equal(type, BCRYPT_ECCPRIVATE_BLOB) || equal(type, BCRYPT_PRIVATE_KEY_BLOB)) {
      read_bcrypt(data, size, *material);
      if ((equal(type, BCRYPT_RSAFULLPRIVATE_BLOB) && material->type != CKK_RSA) ||
          (equal(type, BCRYPT_ECCPRIVATE_BLOB) && material->type != CKK_EC)) bad_data();
    } else return NTE_NOT_SUPPORTED;  // açık anahtar, CRT'siz RSA, eski (CAPI) blob'lar
    material->label = bridge::utf8(name);
    if (owner->backend->name_taken(material->label)) return NTE_EXISTS;
    Pending pending; pending.type = material->type; pending.material = material;
    pkcs11::Key shape; shape.type = material->type;
    if (material->type == CKK_RSA) {
      shape.bits = static_cast<unsigned>(material->modulus.size() * 8);
      for (std::size_t i = 0; i < material->modulus.size() && material->modulus[i] == 0; ++i) shape.bits -= 8;
    } else shape.bits = material->bits;
    pending.bits = shape.bits; pending.algorithm = algorithm(shape);
    // NCRYPT_DO_NOT_FINALIZE_FLAG: rol ve dışa aktarma politikası NCryptFinalizeKey'den
    // önce ayarlanabilir (PFX içe aktarma bu yolu kullanır). Varsayılan: imza, taşınamaz.
    if (f & NCRYPT_DO_NOT_FINALIZE_FLAG) return publish(p, owner, name, KeyState{{}, pending}, out);
    auto value = store(*owner, *material, f);
    return publish(p, owner, name, KeyState{value}, out);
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
    return publish(p, owner, name, KeyState{{}, pending}, out);
  });
}
// Bekleyen anahtarı token'da üretir (C_GenerateKeyPair). Giriş yoksa ve sessiz
// değilse PIN bir kez sorulur.
SECURITY_STATUS WINAPI finalize_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f, NCRYPT_SILENT_FLAG | NCRYPT_NO_KEY_VALIDATION);
    const auto k = key(p, h);
    // Thread güvenliği: ayarlar anahtarın kilidi altında kopyalanır ve busy işaretlenir;
    // token işi kilit dışında yapılır. Bu sırada SetKeyProperty ve ikinci bir FinalizeKey
    // NTE_BAD_KEY_STATE alır. Hata olursa busy geri alınır, anahtar bekleyen olarak kalır.
    Pending pending;
    {
      std::lock_guard<std::mutex> lock(k->mutex);
      if (!k->state.pending || k->state.busy) return NTE_BAD_KEY_STATE;
      pending = *k->state.pending; k->state.busy = true;
    }
    struct Busy { Key& k; ~Busy() { std::lock_guard<std::mutex> lock(k.mutex); k.state.busy = false; } } busy{*k};
    auto& backend = *k->provider->backend;
    pkcs11::Key value;
    // Bekleyen içe aktarma: ayarlanan rol ve politika ile token'a yazılır.
    if (pending.material) {
      auto& material = *pending.material;
      material.sign = pending.usage == NCRYPT_ALLOW_SIGNING_FLAG; material.decrypt = !material.sign;
      material.extractable = pending.export_policy == NCRYPT_ALLOW_EXPORT_FLAG;
      value = store(*k->provider, material, f);
    } else {
      pkcs11::KeySpec spec;
      spec.type = pending.type; spec.bits = pending.bits; spec.label = bridge::utf8(k->name);
      spec.sign = pending.usage == NCRYPT_ALLOW_SIGNING_FLAG; spec.decrypt = !spec.sign;
      spec.extractable = pending.export_policy == NCRYPT_ALLOW_EXPORT_FLAG;
      // CreatePersistedKey'den bu yana aynı adla başka bir anahtar oluşmuş olabilir: ad,
      // üretimle birlikte create_named içinde kontrol edilir.
      value = create_named(*k->provider, spec.label, f, [&] { return backend.generate(spec); });
    }
    std::lock_guard<std::mutex> lock(k->mutex);
    k->state.value = std::move(value); k->state.pending.reset(); return ERROR_SUCCESS;
  });
}
// Anahtarı token'dan siler. Başarılı olursa tanıtıcı da serbest bırakılır
// (NCryptDeleteKey sözleşmesi); bekleyen anahtarda token'da silinecek bir şey yoktur.
SECURITY_STATUS WINAPI delete_key(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE h, DWORD f) {
  return call([&]() -> SECURITY_STATUS {
    flags(f); const auto k = key(p, h);
    // Thread güvenliği: silme sürerken bekleyen anahtar FinalizeKey ile üretilemez (busy).
    KeyState state;
    {
      std::lock_guard<std::mutex> lock(k->mutex);
      if (k->state.busy) return NTE_BAD_KEY_STATE;
      state = k->state; k->state.busy = true;
    }
    struct Busy { Key& k; ~Busy() { std::lock_guard<std::mutex> lock(k.mutex); k.state.busy = false; } } busy{*k};
    if (!state.pending && !asymmetric(state.value)) return NTE_NOT_SUPPORTED;  // Adım 6: KEK CNG'den silinmez
    if (!state.pending) {
      auto& backend = *k->provider->backend;
      try { backend.destroy(state.value); }
      catch (const pkcs11::Error& e) {
        if (e.value != CKR_USER_NOT_LOGGED_IN || (f & NCRYPT_SILENT_FLAG)) throw;
        prompt_login(*k->provider);
        backend.destroy(state.value);
      }
    }
    // Tanıtıcı yalnızca hâlâ bu anahtarı gösteriyorsa kaldırılır (bu arada serbest bırakılmış olabilir);
    // son referans kilit bırakıldıktan sonra yok olur.
    std::shared_ptr<Key> removed;
    std::lock_guard<std::mutex> lock(handles_mutex);
    if (const auto it = keys.find(h); it != keys.end() && it->second == k) { removed = std::move(it->second); keys.erase(it); }
    return ERROR_SUCCESS;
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
  t.Encrypt = encrypt; t.Decrypt = decrypt; t.ImportKey = import_key;
#define UNSUPPORTED(field) t.field = &Unsupported<decltype(t.field)>::invoke
  UNSUPPORTED(PromptUser); UNSUPPORTED(NotifyChangeKey); UNSUPPORTED(SecretAgreement); UNSUPPORTED(DeriveKey); UNSUPPORTED(FreeSecret);
#undef UNSUPPORTED
  return t;
}
}
extern "C" NTSTATUS WINAPI GetKeyStorageInterface(LPCWSTR name, NCRYPT_KEY_STORAGE_FUNCTION_TABLE** out, DWORD flags) {
  if (!out) return NTE_INVALID_PARAMETER; *out = nullptr;
  if (flags || !equal(name, bridge::provider_name)) return NTE_INVALID_PARAMETER;
  static auto table = make_table(); *out = &table; return ERROR_SUCCESS;
}
