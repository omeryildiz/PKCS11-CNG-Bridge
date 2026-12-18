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
namespace {
// Retain modules until process exit: repeated provider opens cannot race C_Finalize.
std::shared_ptr<Module> acquire(const std::string& path) {
  if (path.find('\0') != std::string::npos || !std::filesystem::u8path(path).is_absolute()) throw std::invalid_argument("module path must be absolute");
  const auto canonical = std::filesystem::canonical(std::filesystem::u8path(path)).u8string();
  static std::mutex mutex;
  static std::map<std::string, std::shared_ptr<Module>> modules;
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
  CK_ULONG count = 0;
  check(f->C_GetSlotList(CK_TRUE, nullptr, &count), "C_GetSlotList");
  if (count > 4096) throw Error(CKR_GENERAL_ERROR, "slot count");
  std::vector<CK_SLOT_ID> slots(count);
  check(f->C_GetSlotList(CK_TRUE, slots.data(), &count), "C_GetSlotList");
  bool found = false;
  for (CK_ULONG i = 0; i < count; ++i) {
    CK_TOKEN_INFO info{}; check(f->C_GetTokenInfo(slots[i], &info), "C_GetTokenInfo");
    if (trim(info.label, sizeof info.label) == label) {
      if (found) throw std::runtime_error("ambiguous token label");
      found = true; slot_ = slots[i];
    }
  }
  if (!found) throw Error(CKR_TOKEN_NOT_PRESENT, "token selection");
  check(f->C_OpenSession(slot_, CKF_SERIAL_SESSION, nullptr, nullptr, &session_), "C_OpenSession");
}
Backend::~Backend() {
  std::lock_guard<std::mutex> lock(module_->mutex);
  if (session_ != CK_INVALID_HANDLE) module_->f->C_CloseSession(session_);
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
  }
  const auto objects = find(CKO_PUBLIC_KEY, nullptr, &name);
  if (objects.size() != 1) throw Error(CKR_KEY_HANDLE_INVALID, "public key name missing or ambiguous");
  return describe(objects.front());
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
