#include "pkcs11/backend.h"
#include "pkcs11/module_loader.h"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <limits>
#include <map>
#include <mutex>
#include <sstream>

namespace pkcs11 {
namespace {
void check(CK_RV rv, const char* call) { if (rv != CKR_OK) throw Error(rv, call); }
CK_ULONG length(std::size_t n) {
  if (n > std::numeric_limits<CK_ULONG>::max()) throw Error(CKR_ARGUMENTS_BAD, "length");
  return static_cast<CK_ULONG>(n);
}
std::string trim(const CK_UTF8CHAR* p, std::size_t n) {
  while (n && p[n - 1] == ' ') --n;
  return std::string(reinterpret_cast<const char*>(p), n);
}
template<class T> T scalar(const Bytes& b) {
  if (b.size() != sizeof(T)) throw Error(CKR_ATTRIBUTE_VALUE_INVALID, "attribute size");
  T result; std::memcpy(&result, b.data(), sizeof result); return result;
}
// Özel anahtar baytlarını siler; volatile, derleyicinin silmeyi atlamasını önler.
void wipe(Bytes& b) {
  volatile unsigned char* p = b.data();
  for (std::size_t i = 0; i < b.size(); ++i) p[i] = 0;
  b.clear();
}
// İşaretsiz büyük tamsayının bit sayısı (baştaki sıfır baytlar sayılmaz).
unsigned bit_length(const Bytes& b) {
  std::size_t i = 0; while (i < b.size() && b[i] == 0) ++i;
  if (i == b.size()) return 0;
  unsigned bits = static_cast<unsigned>((b.size() - i) * 8);
  for (unsigned char top = b[i]; !(top & 0x80); top <<= 1) --bits;
  return bits;
}
}
ImportedKey::~ImportedKey() {
  for (Bytes* b : {&private_exponent, &prime1, &prime2, &exponent1, &exponent2, &coefficient, &value}) wipe(*b);
}
Error::Error(CK_RV rv, const char* call) : std::runtime_error([&] {
  std::ostringstream s; s << call << " failed (CK_RV=0x" << std::hex << rv << ')'; return s.str();
}()), value(rv) {}

struct Module {
  ModuleLoader loader;
  CK_FUNCTION_LIST_PTR f = nullptr;
  std::mutex mutex;
  bool initialized = false;
  explicit Module(const std::string& path) {
    std::string error;
    if (!loader.open(path, error)) throw std::runtime_error(error);
    auto get = reinterpret_cast<CK_C_GetFunctionList>(loader.symbol("C_GetFunctionList"));
    if (!get) throw std::runtime_error("C_GetFunctionList missing");
    check(get(&f), "C_GetFunctionList");
    if (!f || !f->C_Initialize || !f->C_Finalize || !f->C_GetSlotList || !f->C_GetTokenInfo ||
        !f->C_GetSessionInfo || !f->C_OpenSession || !f->C_CloseSession || !f->C_Login || !f->C_FindObjectsInit ||
        !f->C_FindObjects || !f->C_FindObjectsFinal || !f->C_GetAttributeValue ||
        !f->C_GetMechanismInfo || !f->C_SignInit || !f->C_Sign)
      throw std::runtime_error("incomplete PKCS#11 function list");
    CK_C_INITIALIZE_ARGS args{}; args.flags = CKF_OS_LOCKING_OK;
    const auto rv = f->C_Initialize(&args);
    if (rv != CKR_CRYPTOKI_ALREADY_INITIALIZED) { check(rv, "C_Initialize"); initialized = true; }
  }
  ~Module() { if (initialized) f->C_Finalize(nullptr); }
};
std::vector<CK_SLOT_ID> present_slots(CK_FUNCTION_LIST_PTR f) {
  constexpr int attempts = 5;          // liste her denemede değişirse vazgeçilir; sonsuz döngü yok
  constexpr CK_ULONG max_slots = 4096; // ayrılacak belleğin üst sınırı
  for (int attempt = 0; attempt < attempts; ++attempt) {
    CK_ULONG needed = 0;
    check(f->C_GetSlotList(CK_TRUE, nullptr, &needed), "C_GetSlotList(size)");
    if (needed == 0) throw Error(CKR_TOKEN_NOT_PRESENT, "no token present");
    if (needed > max_slots) throw Error(CKR_GENERAL_ERROR, "slot count");
    std::vector<CK_SLOT_ID> slots(needed);
    // Kapasite ayrı tutulur: modül count'u değiştirse de ayrılan alan bellidir.
    CK_ULONG count = needed;
    const CK_RV rv = f->C_GetSlotList(CK_TRUE, slots.data(), &count);
    if (rv == CKR_BUFFER_TOO_SMALL) continue;  // iki sorgu arasında token takıldı: baştan sor
    check(rv, "C_GetSlotList");
    // Başarılı dönüşte kapasiteden büyük sayı tutarsızdır; ona göre indeksleme yapılmaz.
    if (count > needed) throw Error(CKR_GENERAL_ERROR, "slot count exceeds buffer");
    if (count == 0) throw Error(CKR_TOKEN_NOT_PRESENT, "no token present");
    slots.resize(count);  // token çıkarıldıysa liste kısalmış olabilir
    return slots;
  }
  throw Error(CKR_GENERAL_ERROR, "slot list kept changing");
}
namespace {
// Retain modules until process exit: repeated provider opens cannot race C_Finalize.
std::shared_ptr<Module> acquire(const std::string& path) {
  if (path.find('\0') != std::string::npos || !std::filesystem::u8path(path).is_absolute()) throw std::invalid_argument("module path must be absolute");
  const auto canonical = std::filesystem::canonical(std::filesystem::u8path(path)).u8string();
  static std::mutex mutex;
  // Tablo bilerek hiç silinmez, böylece süreç kapanırken C_Finalize çağrılmaz. Windows'ta
  // kapanışta PKCS#11 DLL'i (ör. SoftHSM) köprüden önce kapanabiliyor; ardından gelen
  // C_Finalize kapanmış modülü çağırıp süreci çökertiyordu (0xC0000409). Belleği ve modülü
  // işletim sistemi temizler.
  static auto& modules = *new std::map<std::string, std::shared_ptr<Module>>;
  std::lock_guard<std::mutex> lock(mutex);
  auto& module = modules[canonical];
  if (!module) module = std::make_shared<Module>(canonical);
  return module;
}
}
Backend::Backend(const std::string& path, const std::string& label) : module_(acquire(path)) {
  if (label.empty()) throw std::invalid_argument("token label required");
  std::lock_guard<std::mutex> lock(module_->mutex);
  auto f = module_->f;
  // Yalnızca modülün gerçekten doldurduğu slotlar dolaşılır (bkz. present_slots).
  bool found = false;
  for (const CK_SLOT_ID slot : present_slots(f)) {
    CK_TOKEN_INFO info{}; check(f->C_GetTokenInfo(slot, &info), "C_GetTokenInfo");
    if (trim(info.label, sizeof info.label) == label) {
      if (found) throw std::runtime_error("ambiguous token label");
      found = true; slot_ = slot;
    }
  }
  if (!found) throw Error(CKR_TOKEN_NOT_PRESENT, "token selection");
  check(f->C_OpenSession(slot_, CKF_SERIAL_SESSION, nullptr, nullptr, &session_), "C_OpenSession");
}
Backend::~Backend() {
  std::lock_guard<std::mutex> lock(module_->mutex);
  if (session_ != CK_INVALID_HANDLE) module_->f->C_CloseSession(session_);
  if (rw_session_ != CK_INVALID_HANDLE) module_->f->C_CloseSession(rw_session_);
  // Login is shared by all sessions on a token; never log out another caller.
}
void Backend::login(std::string_view pin) {
  std::lock_guard<std::mutex> lock(module_->mutex);
  auto rv = module_->f->C_Login(session_, CKU_USER,
      reinterpret_cast<CK_UTF8CHAR_PTR>(const_cast<char*>(pin.data())), length(pin.size()));
  if (rv != CKR_USER_ALREADY_LOGGED_IN) check(rv, "C_Login");
}
std::vector<CK_OBJECT_HANDLE> Backend::find(CK_OBJECT_CLASS cls, const Bytes* id, const std::string* label) {
  CK_ATTRIBUTE attrs[3] = {{CKA_CLASS, &cls, sizeof cls}};
  CK_ULONG count = 1;
  if (id) attrs[count++] = {CKA_ID, const_cast<unsigned char*>(id->data()), length(id->size())};
  // Etiketle arama: CKA_LABEL birebir (bayt bayt) eşleşmeli.
  if (label) attrs[count++] = {CKA_LABEL, const_cast<char*>(label->data()), length(label->size())};
  check(module_->f->C_FindObjectsInit(session_, attrs, count), "C_FindObjectsInit");
  std::vector<CK_OBJECT_HANDLE> out;
  try {
    CK_OBJECT_HANDLE batch[32]; CK_ULONG n = 0;
    do {
      check(module_->f->C_FindObjects(session_, batch, 32, &n), "C_FindObjects");
      if (n > 32 || out.size() + n > 100000) throw Error(CKR_GENERAL_ERROR, "object count");
      out.insert(out.end(), batch, batch + n);
    } while (n);
  } catch (...) { module_->f->C_FindObjectsFinal(session_); throw; }
  check(module_->f->C_FindObjectsFinal(session_), "C_FindObjectsFinal");
  return out;
}
Bytes Backend::attribute(CK_OBJECT_HANDLE object, CK_ATTRIBUTE_TYPE type) {
  CK_ATTRIBUTE a{type, nullptr, 0};
  check(module_->f->C_GetAttributeValue(session_, object, &a, 1), "C_GetAttributeValue(size)");
  if (a.ulValueLen == CK_UNAVAILABLE_INFORMATION || a.ulValueLen > 1024 * 1024)
    throw Error(CKR_ATTRIBUTE_VALUE_INVALID, "attribute length");
  Bytes b(a.ulValueLen); a.pValue = b.data();
  check(module_->f->C_GetAttributeValue(session_, object, &a, 1), "C_GetAttributeValue");
  if (a.ulValueLen > b.size()) throw Error(CKR_ATTRIBUTE_VALUE_INVALID, "attribute grew");
  b.resize(a.ulValueLen); return b;
}
// CK_BBOOL özniteliği okur. Modül özniteliği hiç tanımıyorsa `missing` döner.
bool Backend::flag(CK_OBJECT_HANDLE object, CK_ATTRIBUTE_TYPE type, bool missing) {
  CK_BBOOL value = CK_FALSE; CK_ATTRIBUTE a{type, &value, sizeof value};
  const auto rv = module_->f->C_GetAttributeValue(session_, object, &a, 1);
  if (rv == CKR_ATTRIBUTE_TYPE_INVALID) return missing;
  check(rv, "C_GetAttributeValue(flag)");
  if (a.ulValueLen != sizeof value) throw Error(CKR_ATTRIBUTE_VALUE_INVALID, "boolean attribute");
  return value == CK_TRUE;
}
Key Backend::describe(CK_OBJECT_HANDLE object) {
  Key k; k.id = attribute(object, CKA_ID);
  if (k.id.empty()) throw Error(CKR_KEY_HANDLE_INVALID, "empty CKA_ID");
  auto label = attribute(object, CKA_LABEL); k.label.assign(label.begin(), label.end());
  k.type = scalar<CK_KEY_TYPE>(attribute(object, CKA_KEY_TYPE));
  if (k.type == CKK_RSA) {
    k.modulus = attribute(object, CKA_MODULUS); k.exponent = attribute(object, CKA_PUBLIC_EXPONENT);
    while (!k.modulus.empty() && k.modulus.front() == 0) k.modulus.erase(k.modulus.begin());
    if (k.modulus.empty() || k.exponent.empty()) throw Error(CKR_KEY_SIZE_RANGE, "RSA public key");
    k.bits = static_cast<unsigned>(k.modulus.size() * 8);
    for (unsigned char b = k.modulus.front(); !(b & 0x80); b <<= 1) --k.bits;
    if (k.bits < 2048 || k.bits > 4096) throw Error(CKR_KEY_SIZE_RANGE, "RSA key bits");
  } else if (k.type == CKK_EC) {
    const auto params = attribute(object, CKA_EC_PARAMS);
    if (params == unhex("06082a8648ce3d030107")) { k.bits = 256; k.curve = "P-256"; }
    else if (params == unhex("06052b81040022")) { k.bits = 384; k.curve = "P-384"; }
    else if (params == unhex("06052b81040023")) { k.bits = 521; k.curve = "P-521"; }
    else throw Error(CKR_DOMAIN_PARAMS_INVALID, "EC curve");
    const auto der = attribute(object, CKA_EC_POINT);
    const std::size_t expected = 1 + 2 * ((k.bits + 7) / 8);
    const std::size_t prefix = expected < 128 ? 2 : 3;
    if (der.size() != expected + prefix || der[0] != 4 ||
        (prefix == 2 ? der[1] != expected : (der[1] != 0x81 || der[2] != expected)) || der[prefix] != 4)
      throw Error(CKR_ATTRIBUTE_VALUE_INVALID, "DER EC point");
    k.ec_point.assign(der.begin() + static_cast<std::ptrdiff_t>(prefix), der.end());
  } else throw Error(CKR_KEY_TYPE_INCONSISTENT, "key type");
  // CKA_VERIFY tanımlı değilse imza varsayılır: eski davranış böyleydi ve
  // asıl karar zaten özel nesnedeki CKA_SIGN ile verilir. Şifre çözme ise
  // yalnızca açıkça CKA_ENCRYPT=TRUE olan RSA anahtarlarında kabul edilir.
  k.can_sign = flag(object, CKA_VERIFY, true);
  k.can_decrypt = k.type == CKK_RSA && flag(object, CKA_ENCRYPT, false);
  return k;
}
std::vector<Key> Backend::keys() {
  std::lock_guard<std::mutex> lock(module_->mutex);
  std::vector<Key> out;
  for (auto object : find(CKO_PUBLIC_KEY, nullptr)) {
    const auto type = scalar<CK_KEY_TYPE>(attribute(object, CKA_KEY_TYPE));
    if (type != CKK_RSA && type != CKK_EC) continue;
    CK_MECHANISM_INFO info{};
    auto rv = module_->f->C_GetMechanismInfo(slot_, type == CKK_RSA ? CKM_RSA_PKCS : CKM_ECDSA, &info);
    if (type == CKK_RSA && (rv != CKR_OK || !(info.flags & CKF_SIGN)))
      rv = module_->f->C_GetMechanismInfo(slot_, CKM_RSA_PKCS_PSS, &info);
    if (rv != CKR_OK || !(info.flags & CKF_SIGN)) continue;
    // One unsupported key (size, curve, missing CKA_ID) must not hide the others;
    // key(id) still reports why that particular key cannot be used.
    try { out.push_back(describe(object)); } catch (const Error&) {}
  }
  return out;
}
Key Backend::key(const Bytes& id) {
  if (id.empty()) throw Error(CKR_ARGUMENTS_BAD, "empty key id");
  std::lock_guard<std::mutex> lock(module_->mutex);
  const auto objects = find(CKO_PUBLIC_KEY, &id);
  if (objects.size() != 1) throw Error(CKR_KEY_HANDLE_INVALID, "public key id missing or ambiguous");
  return describe(objects.front());
}
Key Backend::open(const std::string& name) {
  if (name.empty() || name.find('\0') != std::string::npos) throw Error(CKR_ARGUMENTS_BAD, "key name");
  // Ad geçerli bir hex ise önce CKA_ID olarak denenir; böylece "01" gibi
  // mevcut adlar, aynı yazılışta bir etiket olsa bile eskisi gibi çalışır.
  Bytes id;
  try { id = unhex(name); } catch (const std::invalid_argument&) {}
  std::lock_guard<std::mutex> lock(module_->mutex);
  if (!id.empty()) {
    const auto objects = find(CKO_PUBLIC_KEY, &id);
    if (objects.size() > 1) throw Error(CKR_KEY_HANDLE_INVALID, "public key id ambiguous");
    if (objects.size() == 1) return describe(objects.front());
    // Adım 6: açık nesnesi olmayan gizli anahtar (KEK). Anahtar çiftleri önceliklidir.
    const auto secrets = find(CKO_SECRET_KEY, &id);
    if (secrets.size() > 1) throw Error(CKR_KEY_HANDLE_INVALID, "secret key id ambiguous");
    if (secrets.size() == 1) return describe_secret(secrets.front());
  }
  const auto objects = find(CKO_PUBLIC_KEY, nullptr, &name);
  if (objects.empty()) {
    const auto secrets = find(CKO_SECRET_KEY, nullptr, &name);
    if (secrets.size() != 1) throw Error(CKR_KEY_HANDLE_INVALID, "key name missing or ambiguous");
    return describe_secret(secrets.front());
  }
  if (objects.size() != 1) throw Error(CKR_KEY_HANDLE_INVALID, "public key name missing or ambiguous");
  return describe(objects.front());
}
// Adım 6: anahtar sarma anahtarı (KEK). Yalnızca CKA_WRAP ya da CKA_UNWRAP taşıyan
// AES gizli anahtarları kabul edilir; anahtarın değeri hiçbir zaman okunmaz.
Key Backend::describe_secret(CK_OBJECT_HANDLE object) {
  Key k; k.id = attribute(object, CKA_ID);
  if (k.id.empty()) throw Error(CKR_KEY_HANDLE_INVALID, "empty CKA_ID");
  auto label = attribute(object, CKA_LABEL); k.label.assign(label.begin(), label.end());
  k.type = scalar<CK_KEY_TYPE>(attribute(object, CKA_KEY_TYPE));
  if (k.type != CKK_AES) throw Error(CKR_KEY_TYPE_INCONSISTENT, "secret key type");
  k.bits = static_cast<unsigned>(scalar<CK_ULONG>(attribute(object, CKA_VALUE_LEN)) * 8);
  k.can_wrap = flag(object, CKA_WRAP, false);
  k.can_unwrap = flag(object, CKA_UNWRAP, false);
  k.trusted = flag(object, CKA_TRUSTED, false);
  if (!k.can_wrap && !k.can_unwrap) throw Error(CKR_KEY_FUNCTION_NOT_PERMITTED, "secret key is not a KEK");
  return k;
}
bool Backend::name_taken(const std::string& name) {
  Bytes id;
  try { id = unhex(name); } catch (const std::invalid_argument&) {}
  std::lock_guard<std::mutex> lock(module_->mutex);
  // Gizli anahtarlar (KEK) da adıyla açılabildiği için onların adları da dolu sayılır.
  for (CK_OBJECT_CLASS cls : {CKO_PUBLIC_KEY, CKO_SECRET_KEY}) {
    if (!id.empty() && !find(cls, &id).empty()) return true;
    if (!find(cls, nullptr, &name).empty()) return true;
  }
  return false;
}
// Modül kilidi tutulurken çağrılır. Giriş durumu token'daki tüm oturumlarda
// ortak olduğu için yeni oturum ayrıca giriş istemez.
CK_SESSION_HANDLE Backend::writer() {
  if (rw_session_ == CK_INVALID_HANDLE)
    check(module_->f->C_OpenSession(slot_, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &rw_session_), "C_OpenSession(RW)");
  return rw_session_;
}
// Token'da hiçbir nesnenin kullanmadığı 16 baytlık rastgele CKA_ID (modül kilidi altında).
Bytes Backend::new_id(CK_SESSION_HANDLE session) {
  for (int attempt = 0; attempt < 8; ++attempt) {
    Bytes id(16);
    check(module_->f->C_GenerateRandom(session, id.data(), length(id.size())), "C_GenerateRandom");
    bool used = false;
    for (CK_OBJECT_CLASS cls : {CKO_PUBLIC_KEY, CKO_PRIVATE_KEY, CKO_SECRET_KEY, CKO_CERTIFICATE})
      used = used || !find(cls, &id).empty();
    if (!used) return id;
  }
  throw Error(CKR_GENERAL_ERROR, "unique CKA_ID");
}
bool Backend::can_generate(CK_KEY_TYPE type, unsigned bits) {
  if (type != CKK_RSA && type != CKK_EC) return false;
  std::lock_guard<std::mutex> lock(module_->mutex);
  auto f = module_->f;
  if (!f->C_GenerateKeyPair || !f->C_DestroyObject || !f->C_GenerateRandom) return false;
  auto usable = [&](CK_MECHANISM_TYPE mechanism, CK_FLAGS needed) {
    CK_MECHANISM_INFO info{};
    if (f->C_GetMechanismInfo(slot_, mechanism, &info) != CKR_OK || !(info.flags & needed)) return false;
    // Bazı modüller sınır bildirmez (0); o zaman boy elenmez.
    return bits >= info.ulMinKeySize && (!info.ulMaxKeySize || bits <= info.ulMaxKeySize);
  };
  if (type == CKK_EC) return usable(CKM_EC_KEY_PAIR_GEN, CKF_GENERATE_KEY_PAIR) && usable(CKM_ECDSA, CKF_SIGN);
  return usable(CKM_RSA_PKCS_KEY_PAIR_GEN, CKF_GENERATE_KEY_PAIR) &&
         (usable(CKM_RSA_PKCS, CKF_SIGN) || usable(CKM_RSA_PKCS_PSS, CKF_SIGN));
}
Key Backend::generate(const KeySpec& spec) {
  if (spec.label.empty() || spec.label.find('\0') != std::string::npos) throw Error(CKR_ARGUMENTS_BAD, "key label");
  // Tek rol: imza ya da şifre çözme; şifre çözme yalnızca RSA'da.
  if (spec.sign == spec.decrypt || (spec.decrypt && spec.type != CKK_RSA)) throw Error(CKR_TEMPLATE_INCONSISTENT, "key role");
  CK_MECHANISM mechanism{}; Bytes params;
  if (spec.type == CKK_RSA) {
    if (spec.bits != 2048 && spec.bits != 3072 && spec.bits != 4096) throw Error(CKR_KEY_SIZE_RANGE, "RSA key bits");
    mechanism.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;
  } else if (spec.type == CKK_EC) {
    if (spec.bits == 256) params = unhex("06082a8648ce3d030107");
    else if (spec.bits == 384) params = unhex("06052b81040022");
    else if (spec.bits == 521) params = unhex("06052b81040023");
    else throw Error(CKR_DOMAIN_PARAMS_INVALID, "EC curve");
    mechanism.mechanism = CKM_EC_KEY_PAIR_GEN;
  } else throw Error(CKR_KEY_TYPE_INCONSISTENT, "key type");
  std::lock_guard<std::mutex> lock(module_->mutex);
  auto f = module_->f;
  if (!f->C_GenerateKeyPair || !f->C_DestroyObject || !f->C_GenerateRandom) throw Error(CKR_FUNCTION_NOT_SUPPORTED, "key generation");
  const auto session = writer();
  const auto id = new_id(session);
  CK_OBJECT_CLASS pub_class = CKO_PUBLIC_KEY, priv_class = CKO_PRIVATE_KEY; CK_KEY_TYPE type = spec.type;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_BBOOL sign = spec.sign ? CK_TRUE : CK_FALSE, decrypt = spec.decrypt ? CK_TRUE : CK_FALSE;
  CK_BBOOL extractable = spec.extractable ? CK_TRUE : CK_FALSE;
  CK_ULONG modulus_bits = spec.bits; CK_BYTE exponent[] = {1, 0, 1};
  auto* id_data = const_cast<unsigned char*>(id.data());
  auto* label_data = const_cast<char*>(spec.label.data());
  std::vector<CK_ATTRIBUTE> pub = {
      {CKA_CLASS, &pub_class, sizeof pub_class}, {CKA_KEY_TYPE, &type, sizeof type}, {CKA_TOKEN, &yes, sizeof yes},
      {CKA_PRIVATE, &no, sizeof no}, {CKA_ID, id_data, length(id.size())}, {CKA_LABEL, label_data, length(spec.label.size())},
      {CKA_VERIFY, &sign, sizeof sign}, {CKA_ENCRYPT, &decrypt, sizeof decrypt}, {CKA_WRAP, &no, sizeof no}};
  std::vector<CK_ATTRIBUTE> priv = {
      {CKA_CLASS, &priv_class, sizeof priv_class}, {CKA_KEY_TYPE, &type, sizeof type}, {CKA_TOKEN, &yes, sizeof yes},
      {CKA_PRIVATE, &yes, sizeof yes}, {CKA_SENSITIVE, &yes, sizeof yes}, {CKA_EXTRACTABLE, &extractable, sizeof extractable},
      {CKA_ID, id_data, length(id.size())}, {CKA_LABEL, label_data, length(spec.label.size())},
      {CKA_SIGN, &sign, sizeof sign}, {CKA_DECRYPT, &decrypt, sizeof decrypt}, {CKA_UNWRAP, &no, sizeof no}};
  // Taşınabilir anahtar yalnızca güvenilir bir KEK ile sarılabilir.
  if (spec.extractable) priv.push_back({CKA_WRAP_WITH_TRUSTED, &yes, sizeof yes});
  if (spec.type == CKK_RSA) {
    pub.push_back({CKA_MODULUS_BITS, &modulus_bits, sizeof modulus_bits});
    pub.push_back({CKA_PUBLIC_EXPONENT, exponent, sizeof exponent});
  } else {
    pub.push_back({CKA_EC_PARAMS, params.data(), length(params.size())});
  }
  CK_OBJECT_HANDLE pub_handle = CK_INVALID_HANDLE, priv_handle = CK_INVALID_HANDLE;
  check(f->C_GenerateKeyPair(session, &mechanism, pub.data(), length(pub.size()), priv.data(), length(priv.size()),
                             &pub_handle, &priv_handle), "C_GenerateKeyPair");
  // Üretilen anahtar köprünün kullanamayacağı bir durumdaysa token'da bırakılmaz.
  try { return describe(pub_handle); }
  catch (...) { f->C_DestroyObject(session, priv_handle); f->C_DestroyObject(session, pub_handle); throw; }
}
namespace {
// İçe aktarılan ya da sarılmış gelen anahtarın adını, rolünü ve açık kısmını denetler.
// EC için eğri parametresini ve DER OCTET STRING içindeki noktayı hazırlar.
void check_public(const ImportedKey& in, Bytes& params, Bytes& point) {
  if (in.label.empty() || in.label.find('\0') != std::string::npos) throw Error(CKR_ARGUMENTS_BAD, "key label");
  // Üretmedeki kurallar: tek rol; şifre çözme yalnızca RSA'da.
  if (in.sign == in.decrypt || (in.decrypt && in.type != CKK_RSA)) throw Error(CKR_TEMPLATE_INCONSISTENT, "key role");
  if (in.type == CKK_RSA) {
    const auto bits = bit_length(in.modulus);
    if (bits != 2048 && bits != 3072 && bits != 4096) throw Error(CKR_KEY_SIZE_RANGE, "RSA key bits");
    if (in.public_exponent.empty()) throw Error(CKR_TEMPLATE_INCOMPLETE, "RSA public exponent");
  } else if (in.type == CKK_EC) {
    if (in.bits == 256) params = unhex("06082a8648ce3d030107");
    else if (in.bits == 384) params = unhex("06052b81040022");
    else if (in.bits == 521) params = unhex("06052b81040023");
    else throw Error(CKR_DOMAIN_PARAMS_INVALID, "EC curve");
    const std::size_t n = (in.bits + 7) / 8;
    if (in.ec_point.size() != 1 + 2 * n || in.ec_point[0] != 4) throw Error(CKR_ATTRIBUTE_VALUE_INVALID, "EC point");
    // CKA_EC_POINT, DER OCTET STRING içinde saklanır (describe ile aynı biçim).
    point = {0x04};
    if (in.ec_point.size() >= 128) point.push_back(0x81);
    point.push_back(static_cast<unsigned char>(in.ec_point.size()));
    point.insert(point.end(), in.ec_point.begin(), in.ec_point.end());
  } else throw Error(CKR_KEY_TYPE_INCONSISTENT, "key type");
}
// Baştaki sıfır baytlar olmadan büyük tamsayı (karşılaştırma için).
Bytes stripped(const Bytes& b) {
  auto first = std::find_if(b.begin(), b.end(), [](unsigned char c) { return c != 0; });
  return Bytes(first, b.end());
}
}
// İçe aktarılan ya da açılan (unwrap) anahtarın açık nesnesini oluşturur (modül kilidi altında).
CK_OBJECT_HANDLE Backend::create_public(CK_SESSION_HANDLE session, const Bytes& id, const ImportedKey& in,
                                        const Bytes& params, const Bytes& point) {
  CK_OBJECT_CLASS cls = CKO_PUBLIC_KEY; CK_KEY_TYPE type = in.type;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_BBOOL sign = in.sign ? CK_TRUE : CK_FALSE, decrypt = in.decrypt ? CK_TRUE : CK_FALSE;
  auto ptr = [](const Bytes& b) { return const_cast<unsigned char*>(b.data()); };
  std::vector<CK_ATTRIBUTE> pub = {
      {CKA_CLASS, &cls, sizeof cls}, {CKA_KEY_TYPE, &type, sizeof type}, {CKA_TOKEN, &yes, sizeof yes},
      {CKA_PRIVATE, &no, sizeof no}, {CKA_ID, ptr(id), length(id.size())},
      {CKA_LABEL, const_cast<char*>(in.label.data()), length(in.label.size())},
      {CKA_VERIFY, &sign, sizeof sign}, {CKA_ENCRYPT, &decrypt, sizeof decrypt}, {CKA_WRAP, &no, sizeof no}};
  if (in.type == CKK_RSA) {
    pub.push_back({CKA_MODULUS, ptr(in.modulus), length(in.modulus.size())});
    pub.push_back({CKA_PUBLIC_EXPONENT, ptr(in.public_exponent), length(in.public_exponent.size())});
  } else {
    pub.push_back({CKA_EC_PARAMS, ptr(params), length(params.size())});
    pub.push_back({CKA_EC_POINT, ptr(point), length(point.size())});
  }
  CK_OBJECT_HANDLE handle = CK_INVALID_HANDLE;
  check(module_->f->C_CreateObject(session, pub.data(), length(pub.size()), &handle), "C_CreateObject(public)");
  return handle;
}
Key Backend::import(const ImportedKey& in) {
  Bytes params, point; check_public(in, params, point);
  if (in.type == CKK_RSA) {
    for (const Bytes* b : {&in.private_exponent, &in.prime1, &in.prime2, &in.exponent1, &in.exponent2, &in.coefficient})
      if (b->empty()) throw Error(CKR_TEMPLATE_INCOMPLETE, "RSA private key");
  } else if (in.value.empty() || in.value.size() > (in.bits + 7) / 8) {
    throw Error(CKR_ATTRIBUTE_VALUE_INVALID, "EC private value");
  }
  std::lock_guard<std::mutex> lock(module_->mutex);
  auto f = module_->f;
  if (!f->C_CreateObject || !f->C_DestroyObject || !f->C_GenerateRandom) throw Error(CKR_FUNCTION_NOT_SUPPORTED, "key import");
  const auto session = writer();
  const auto id = new_id(session);
  CK_OBJECT_CLASS priv_class = CKO_PRIVATE_KEY; CK_KEY_TYPE type = in.type;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_BBOOL sign = in.sign ? CK_TRUE : CK_FALSE, decrypt = in.decrypt ? CK_TRUE : CK_FALSE;
  CK_BBOOL extractable = in.extractable ? CK_TRUE : CK_FALSE;
  auto ptr = [](const Bytes& b) { return const_cast<unsigned char*>(b.data()); };
  std::vector<CK_ATTRIBUTE> priv = {
      {CKA_CLASS, &priv_class, sizeof priv_class}, {CKA_KEY_TYPE, &type, sizeof type}, {CKA_TOKEN, &yes, sizeof yes},
      {CKA_PRIVATE, &yes, sizeof yes}, {CKA_SENSITIVE, &yes, sizeof yes}, {CKA_EXTRACTABLE, &extractable, sizeof extractable},
      {CKA_ID, ptr(id), length(id.size())}, {CKA_LABEL, const_cast<char*>(in.label.data()), length(in.label.size())},
      {CKA_SIGN, &sign, sizeof sign}, {CKA_DECRYPT, &decrypt, sizeof decrypt}, {CKA_UNWRAP, &no, sizeof no}};
  if (in.extractable) priv.push_back({CKA_WRAP_WITH_TRUSTED, &yes, sizeof yes});
  if (in.type == CKK_RSA) {
    priv.push_back({CKA_MODULUS, ptr(in.modulus), length(in.modulus.size())});
    priv.push_back({CKA_PUBLIC_EXPONENT, ptr(in.public_exponent), length(in.public_exponent.size())});
    priv.push_back({CKA_PRIVATE_EXPONENT, ptr(in.private_exponent), length(in.private_exponent.size())});
    priv.push_back({CKA_PRIME_1, ptr(in.prime1), length(in.prime1.size())});
    priv.push_back({CKA_PRIME_2, ptr(in.prime2), length(in.prime2.size())});
    priv.push_back({CKA_EXPONENT_1, ptr(in.exponent1), length(in.exponent1.size())});
    priv.push_back({CKA_EXPONENT_2, ptr(in.exponent2), length(in.exponent2.size())});
    priv.push_back({CKA_COEFFICIENT, ptr(in.coefficient), length(in.coefficient.size())});
  } else {
    priv.push_back({CKA_EC_PARAMS, params.data(), length(params.size())});
    priv.push_back({CKA_VALUE, ptr(in.value), length(in.value.size())});
  }
  // Önce özel nesne: giriş yoksa token'da hiçbir şey oluşmadan hata döner.
  CK_OBJECT_HANDLE priv_handle = CK_INVALID_HANDLE, pub_handle = CK_INVALID_HANDLE;
  check(f->C_CreateObject(session, priv.data(), length(priv.size()), &priv_handle), "C_CreateObject(private)");
  // Köprünün kullanamayacağı bir anahtar token'da yarım bırakılmaz.
  try { pub_handle = create_public(session, id, in, params, point); return describe(pub_handle); }
  catch (...) {
    f->C_DestroyObject(session, priv_handle);
    if (pub_handle != CK_INVALID_HANDLE) f->C_DestroyObject(session, pub_handle);
    throw;
  }
}
// Adım 6: özel anahtarı güvenilir KEK ile sarar (CKM_AES_KEY_WRAP_PAD, RFC 5649).
// Sarılmış veri token'dan çıkar; özel anahtarın düz hali hiçbir zaman çıkmaz.
Bytes Backend::wrap(const Key& key, const Key& kek) {
  if (key.type != CKK_RSA && key.type != CKK_EC) throw Error(CKR_KEY_TYPE_INCONSISTENT, "wrapped key type");
  if (kek.type != CKK_AES || !kek.can_wrap) throw Error(CKR_WRAPPING_KEY_TYPE_INCONSISTENT, "KEK cannot wrap");
  // Modülün kendi CKA_WRAP_WITH_TRUSTED kontrolüne ek olarak köprü de güvenilmeyen KEK'i reddeder.
  if (!kek.trusted) throw Error(CKR_KEY_NOT_WRAPPABLE, "KEK is not trusted");
  std::lock_guard<std::mutex> lock(module_->mutex);
  auto f = module_->f;
  if (!f->C_WrapKey) throw Error(CKR_FUNCTION_NOT_SUPPORTED, "key wrapping");
  const auto priv = private_key(key);
  // Yalnızca taşınabilir olarak üretilmiş anahtarlar: CKA_EXTRACTABLE ve CKA_WRAP_WITH_TRUSTED.
  if (!flag(priv, CKA_EXTRACTABLE, false) || !flag(priv, CKA_WRAP_WITH_TRUSTED, false))
    throw Error(CKR_KEY_UNEXTRACTABLE, "key is not transportable");
  const auto keks = find(CKO_SECRET_KEY, &kek.id);
  if (keks.size() != 1) throw Error(CKR_WRAPPING_KEY_HANDLE_INVALID, "KEK missing or ambiguous");
  CK_MECHANISM mechanism{CKM_AES_KEY_WRAP_PAD, nullptr, 0};
  CK_ULONG size = 0;
  check(f->C_WrapKey(session_, &mechanism, keks[0], priv, nullptr, &size), "C_WrapKey(size)");
  if (!size || size > 1024 * 1024) throw Error(CKR_GENERAL_ERROR, "wrapped key length");
  Bytes out(size);
  check(f->C_WrapKey(session_, &mechanism, keks[0], priv, out.data(), &size), "C_WrapKey");
  out.resize(size); return out;
}
// Adım 6: sarılmış özel anahtarı KEK ile token'da açar (C_UnwrapKey). Açık kısım
// sarılmış veriyle birlikte gelir ve açılan özel anahtarla eşleştiği denetlenir:
// RSA'da modülüs, EC'de eğri (EC noktası özel nesneden okunamaz; KSP imzayla denetler).
Key Backend::unwrap(const Key& kek, const Bytes& wrapped, const ImportedKey& in) {
  Bytes params, point; check_public(in, params, point);
  if (kek.type != CKK_AES || !kek.can_unwrap) throw Error(CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT, "KEK cannot unwrap");
  if (!kek.trusted) throw Error(CKR_KEY_FUNCTION_NOT_PERMITTED, "KEK is not trusted");
  if (wrapped.empty()) throw Error(CKR_WRAPPED_KEY_LEN_RANGE, "wrapped key");
  std::lock_guard<std::mutex> lock(module_->mutex);
  auto f = module_->f;
  if (!f->C_UnwrapKey || !f->C_CreateObject || !f->C_DestroyObject || !f->C_GenerateRandom)
    throw Error(CKR_FUNCTION_NOT_SUPPORTED, "key unwrapping");
  const auto keks = find(CKO_SECRET_KEY, &kek.id);
  if (keks.size() != 1) throw Error(CKR_UNWRAPPING_KEY_HANDLE_INVALID, "KEK missing or ambiguous");
  const auto session = writer();
  const auto id = new_id(session);
  CK_OBJECT_CLASS priv_class = CKO_PRIVATE_KEY; CK_KEY_TYPE type = in.type;
  CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  CK_BBOOL sign = in.sign ? CK_TRUE : CK_FALSE, decrypt = in.decrypt ? CK_TRUE : CK_FALSE;
  CK_BBOOL extractable = in.extractable ? CK_TRUE : CK_FALSE;
  std::vector<CK_ATTRIBUTE> priv = {
      {CKA_CLASS, &priv_class, sizeof priv_class}, {CKA_KEY_TYPE, &type, sizeof type}, {CKA_TOKEN, &yes, sizeof yes},
      {CKA_PRIVATE, &yes, sizeof yes}, {CKA_SENSITIVE, &yes, sizeof yes}, {CKA_EXTRACTABLE, &extractable, sizeof extractable},
      {CKA_ID, const_cast<unsigned char*>(id.data()), length(id.size())},
      {CKA_LABEL, const_cast<char*>(in.label.data()), length(in.label.size())},
      {CKA_SIGN, &sign, sizeof sign}, {CKA_DECRYPT, &decrypt, sizeof decrypt}, {CKA_UNWRAP, &no, sizeof no}};
  if (in.extractable) priv.push_back({CKA_WRAP_WITH_TRUSTED, &yes, sizeof yes});
  CK_MECHANISM mechanism{CKM_AES_KEY_WRAP_PAD, nullptr, 0};
  CK_OBJECT_HANDLE priv_handle = CK_INVALID_HANDLE, pub_handle = CK_INVALID_HANDLE;
  check(f->C_UnwrapKey(session, &mechanism, keks[0], const_cast<unsigned char*>(wrapped.data()), length(wrapped.size()),
                       priv.data(), length(priv.size()), &priv_handle), "C_UnwrapKey");
  try {
    // Gelen açık kısım, açılan özel anahtarla aynı anahtara ait olmalı.
    if (scalar<CK_KEY_TYPE>(attribute(priv_handle, CKA_KEY_TYPE)) != in.type) throw Error(CKR_WRAPPED_KEY_INVALID, "key type");
    if (in.type == CKK_RSA) {
      if (stripped(attribute(priv_handle, CKA_MODULUS)) != stripped(in.modulus)) throw Error(CKR_WRAPPED_KEY_INVALID, "RSA modulus");
    } else if (attribute(priv_handle, CKA_EC_PARAMS) != params) {
      throw Error(CKR_WRAPPED_KEY_INVALID, "EC curve");
    }
    pub_handle = create_public(session, id, in, params, point);
    return describe(pub_handle);
  } catch (...) {
    f->C_DestroyObject(session, priv_handle);
    if (pub_handle != CK_INVALID_HANDLE) f->C_DestroyObject(session, pub_handle);
    throw;
  }
}
// Anahtarın tek özel nesnesi (modül kilidi altında). Özel nesneler girişten önce
// görünmeyebilir: bu durumda "yok" yerine "giriş gerekli" denir.
CK_OBJECT_HANDLE Backend::private_key(const Key& key) {
  const auto priv = find(CKO_PRIVATE_KEY, &key.id);
  if (priv.empty()) {
    CK_SESSION_INFO state{}; check(module_->f->C_GetSessionInfo(session_, &state), "C_GetSessionInfo");
    if (state.state == CKS_RO_PUBLIC_SESSION || state.state == CKS_RW_PUBLIC_SESSION)
      throw Error(CKR_USER_NOT_LOGGED_IN, "private key requires login");
  }
  if (priv.size() != 1) throw Error(CKR_KEY_HANDLE_INVALID, "private key id missing or ambiguous");
  return priv.front();
}
void Backend::destroy(const Key& key) {
  std::lock_guard<std::mutex> lock(module_->mutex);
  if (!module_->f->C_DestroyObject) throw Error(CKR_FUNCTION_NOT_SUPPORTED, "key deletion");
  const auto pub = find(CKO_PUBLIC_KEY, &key.id);
  if (pub.size() != 1) throw Error(CKR_KEY_HANDLE_INVALID, "public key missing or ambiguous");
  // Önceki bir silme iki adımın arasında yarıda kaldıysa özel nesne yoktur ve açık nesne
  // sahipsiz kalmıştır. Bu durumda yalnızca açık nesne silinir; böylece silme yeniden
  // denenerek tamamlanabilir. Giriş yoksa private_key yine "giriş gerekli" der; birden
  // fazla özel nesne varsa yine reddedilir.
  CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
  try { priv = private_key(key); }
  catch (const Error& e) {
    if (e.value != CKR_KEY_HANDLE_INVALID || !find(CKO_PRIVATE_KEY, &key.id).empty()) throw;
  }
  const auto session = writer();
  // Önce özel nesne: açık nesne silinemezse bile özel anahtar kalmamış olur.
  if (priv != CK_INVALID_HANDLE) check(module_->f->C_DestroyObject(session, priv), "C_DestroyObject(private)");
  check(module_->f->C_DestroyObject(session, pub.front()), "C_DestroyObject(public)");
}
Bytes Backend::decrypt(const Key& key, std::string_view digest, const Bytes& cipher) {
  // Şifre çözme rolü olmayan anahtar, token'a gitmeden ve PIN istenmeden reddedilir.
  if (key.type != CKK_RSA || !key.can_decrypt) throw Error(CKR_KEY_FUNCTION_NOT_PERMITTED, "key role does not allow decryption");
  CK_RSA_PKCS_OAEP_PARAMS oaep{};
  if (digest == "SHA256") oaep = {CKM_SHA256, CKG_MGF1_SHA256, CKZ_DATA_SPECIFIED, nullptr, 0};
  else if (digest == "SHA384") oaep = {CKM_SHA384, CKG_MGF1_SHA384, CKZ_DATA_SPECIFIED, nullptr, 0};
  else if (digest == "SHA512") oaep = {CKM_SHA512, CKG_MGF1_SHA512, CKZ_DATA_SPECIFIED, nullptr, 0};
  else throw Error(CKR_MECHANISM_PARAM_INVALID, "OAEP digest");
  // RSA şifreli metni tam olarak modülüs uzunluğundadır.
  const std::size_t modulus_size = (key.bits + 7) / 8;
  if (cipher.size() != modulus_size) throw Error(CKR_ENCRYPTED_DATA_LEN_RANGE, "RSA ciphertext length");
  std::lock_guard<std::mutex> lock(module_->mutex);
  auto f = module_->f;
  if (!f->C_DecryptInit || !f->C_Decrypt) throw Error(CKR_FUNCTION_NOT_SUPPORTED, "decryption");
  CK_MECHANISM mechanism{CKM_RSA_PKCS_OAEP, &oaep, sizeof oaep};
  CK_MECHANISM_INFO info{};
  check(f->C_GetMechanismInfo(slot_, CKM_RSA_PKCS_OAEP, &info), "C_GetMechanismInfo");
  if (!(info.flags & CKF_DECRYPT)) throw Error(CKR_MECHANISM_INVALID, "mechanism cannot decrypt");
  const auto object = private_key(key);
  if (scalar<CK_KEY_TYPE>(attribute(object, CKA_KEY_TYPE)) != CKK_RSA || !flag(object, CKA_DECRYPT, false))
    throw Error(CKR_KEY_FUNCTION_NOT_PERMITTED, "key cannot decrypt");
  // İmzadaki gibi: her işlemde PIN isteyen anahtarlar desteklenmez.
  if (flag(object, CKA_ALWAYS_AUTHENTICATE, false)) throw Error(CKR_FUNCTION_NOT_SUPPORTED, "CKA_ALWAYS_AUTHENTICATE");
  Bytes plain(modulus_size); CK_ULONG size = length(plain.size());
  check(f->C_DecryptInit(session_, &mechanism, object), "C_DecryptInit");
  check(f->C_Decrypt(session_, const_cast<unsigned char*>(cipher.data()), length(cipher.size()), plain.data(), &size), "C_Decrypt");
  if (size > plain.size()) throw Error(CKR_GENERAL_ERROR, "plaintext length");
  plain.resize(size); return plain;
}
Bytes Backend::certificate(const Bytes& id) {
  std::lock_guard<std::mutex> lock(module_->mutex);
  const auto objects = find(CKO_CERTIFICATE, &id);
  if (objects.size() != 1) throw Error(CKR_OBJECT_HANDLE_INVALID, "certificate id missing or ambiguous");
  return attribute(objects.front(), CKA_VALUE);
}
std::size_t Key::signature_size() const { return type == CKK_RSA ? (bits + 7) / 8 : 2 * ((bits + 7) / 8); }
Bytes Backend::sign(const Key& key, std::string_view digest, std::string_view padding,
                    unsigned salt, const Bytes& hash) {
  // İmza rolü olmayan anahtar, token'a gitmeden ve PIN istenmeden reddedilir.
  if (!key.can_sign) throw Error(CKR_KEY_FUNCTION_NOT_PERMITTED, "key role does not allow signing");
  std::lock_guard<std::mutex> lock(module_->mutex);
  CK_MECHANISM_TYPE hash_alg; CK_RSA_PKCS_MGF_TYPE mgf; Bytes prefix; std::size_t hash_size;
  if (digest == "SHA256") { hash_alg = CKM_SHA256; mgf = CKG_MGF1_SHA256; hash_size = 32; prefix = unhex("3031300d060960864801650304020105000420"); }
  else if (digest == "SHA384") { hash_alg = CKM_SHA384; mgf = CKG_MGF1_SHA384; hash_size = 48; prefix = unhex("3041300d060960864801650304020205000430"); }
  else if (digest == "SHA512") { hash_alg = CKM_SHA512; mgf = CKG_MGF1_SHA512; hash_size = 64; prefix = unhex("3051300d060960864801650304020305000440"); }
  else throw Error(CKR_MECHANISM_PARAM_INVALID, "digest");
  if (hash.size() != hash_size) throw Error(CKR_DATA_LEN_RANGE, "digest length");
  CK_RSA_PKCS_PSS_PARAMS pss{hash_alg, mgf, salt};
  CK_MECHANISM mechanism{}; Bytes input = hash;
  if (key.type == CKK_RSA && padding == "PKCS1") {
    mechanism.mechanism = CKM_RSA_PKCS; prefix.insert(prefix.end(), hash.begin(), hash.end()); input = std::move(prefix);
  } else if (key.type == CKK_RSA && padding == "PSS") {
    if (key.bits < 2048 || salt > (key.bits - 1 + 7) / 8 - hash_size - 2)
      throw Error(CKR_MECHANISM_PARAM_INVALID, "PSS salt length");
    mechanism = {CKM_RSA_PKCS_PSS, &pss, sizeof pss};
  } else if (key.type == CKK_EC && padding.empty()) {
    mechanism.mechanism = CKM_ECDSA; input = ecdsa_input(hash, key.bits);
  } else throw Error(CKR_MECHANISM_INVALID, "padding/key type");
  CK_MECHANISM_INFO info{};
  check(module_->f->C_GetMechanismInfo(slot_, mechanism.mechanism, &info), "C_GetMechanismInfo");
  if (!(info.flags & CKF_SIGN)) throw Error(CKR_MECHANISM_INVALID, "mechanism cannot sign");
  const auto objects = find(CKO_PRIVATE_KEY, &key.id);
  if (objects.empty()) {
    CK_SESSION_INFO state{}; check(module_->f->C_GetSessionInfo(session_, &state), "C_GetSessionInfo");
    if (state.state == CKS_RO_PUBLIC_SESSION || state.state == CKS_RW_PUBLIC_SESSION)
      throw Error(CKR_USER_NOT_LOGGED_IN, "private key requires login");
  }
  if (objects.size() != 1) throw Error(CKR_KEY_HANDLE_INVALID, "private key id missing or ambiguous");
  if (scalar<CK_KEY_TYPE>(attribute(objects[0], CKA_KEY_TYPE)) != key.type ||
      scalar<CK_BBOOL>(attribute(objects[0], CKA_SIGN)) != CK_TRUE)
    throw Error(CKR_KEY_FUNCTION_NOT_PERMITTED, "key cannot sign");
  // Always-authenticate keys require a context-specific login/UI protocol, not a cached PIN.
  try {
    if (scalar<CK_BBOOL>(attribute(objects[0], CKA_ALWAYS_AUTHENTICATE)) == CK_TRUE)
      throw Error(CKR_FUNCTION_NOT_SUPPORTED, "CKA_ALWAYS_AUTHENTICATE");
  } catch (const Error& e) { if (e.value != CKR_ATTRIBUTE_TYPE_INVALID) throw; }
  Bytes signature(key.signature_size()); CK_ULONG size = length(signature.size());
  check(module_->f->C_SignInit(session_, &mechanism, objects[0]), "C_SignInit");
  check(module_->f->C_Sign(session_, input.data(), length(input.size()), signature.data(), &size), "C_Sign");
  if (size != signature.size()) throw Error(CKR_SIGNATURE_LEN_RANGE, "signature length");
  return signature;
}
Bytes ecdsa_input(const Bytes& hash, unsigned curve_bits) {
  const std::size_t limit = (curve_bits + 7) / 8;
  if (hash.size() <= limit) return hash;
  // Leftmost bytes suffice: P-256/P-384 orders are whole bytes; P-521 (66 bytes)
  // exceeds every supported digest, so no bit shift is ever needed.
  return Bytes(hash.begin(), hash.begin() + static_cast<std::ptrdiff_t>(limit));
}
std::string hex(const Bytes& bytes) {
  constexpr char digits[] = "0123456789abcdef";
  std::string out; out.reserve(bytes.size() * 2);
  for (auto b : bytes) { out += digits[b >> 4]; out += digits[b & 15]; } return out;
}
Bytes unhex(std::string_view text) {
  if (text.empty() || text.size() % 2) throw std::invalid_argument("nonempty even-length hex required");
  auto digit = [](char c) -> unsigned { if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<unsigned>(c - 'A' + 10);
    throw std::invalid_argument("invalid hex digit"); };
  Bytes out; out.reserve(text.size() / 2);
  for (std::size_t i = 0; i < text.size(); i += 2) out.push_back(static_cast<unsigned char>(digit(text[i]) * 16 + digit(text[i + 1])));
  return out;
}
} // namespace pkcs11
