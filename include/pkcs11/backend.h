#pragma once
#include "pkcs11/cryptoki.h"
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace pkcs11 {
using Bytes = std::vector<unsigned char>;
class Error : public std::runtime_error {
 public:
  Error(CK_RV value, const char* operation);
  CK_RV value;
};
struct Key {
  Bytes id;
  std::string label;
  CK_KEY_TYPE type = CKK_RSA;
  unsigned bits = 0;
  Bytes modulus, exponent, ec_point;
  std::string curve;
  // Anahtarın rolü, açık nesneden okunur (girişten önce de görünür):
  // CKA_VERIFY → imza, CKA_ENCRYPT → şifre çözme. Asıl izin yine özel
  // nesnedeki CKA_SIGN/CKA_DECRYPT ile işlem sırasında kontrol edilir.
  bool can_sign = false, can_decrypt = false;
  // Adım 6: anahtar sarma anahtarı (KEK, type == CKK_AES). Açık nesnesi yoktur;
  // yalnızca sarma/açma için kullanılır. trusted: CKA_TRUSTED.
  bool can_wrap = false, can_unwrap = false, trusted = false;
  std::size_t signature_size() const;
};
// Token'da üretilecek anahtar çifti (Adım 3). Anahtarın tek bir rolü olur:
// ya imza ya şifre çözme (şifre çözme yalnızca RSA).
struct KeySpec {
  CK_KEY_TYPE type = CKK_RSA;
  unsigned bits = 2048;        // RSA: 2048/3072/4096, EC: 256/384/521
  std::string label;           // CNG anahtar adı; CKA_LABEL olarak yazılır
  bool sign = true, decrypt = false;
  // TRUE ise özel anahtar yalnızca güvenilir (CKA_TRUSTED) bir anahtarla
  // sarılarak dışarı taşınabilir; düz metin dışa aktarma hiçbir zaman yoktur.
  bool extractable = false;
};
// Dışarıdan getirilen anahtar çifti (Adım 5): blob'dan ayrıştırılmış alanlar.
// Token'a C_CreateObject ile CKA_SENSITIVE=TRUE olarak yazılır; özel alanlar
// nesne yok olurken bellekten silinir. Rol ve taşınabilirlik kuralları KeySpec
// ile aynıdır.
struct ImportedKey {
  CK_KEY_TYPE type = CKK_RSA;
  std::string label;
  bool sign = true, decrypt = false, extractable = false;
  // RSA: açık kısım ve özel kısım (CRT değerleri dahil), büyük uçlu (big-endian).
  Bytes modulus, public_exponent;
  Bytes private_exponent, prime1, prime2, exponent1, exponent2, coefficient;
  // EC: eğri boyu (256/384/521), açık nokta (04 || X || Y) ve özel skaler.
  unsigned bits = 0;
  Bytes ec_point, value;
  ImportedKey() = default;
  ImportedKey(const ImportedKey&) = delete;
  ImportedKey& operator=(const ImportedKey&) = delete;
  ~ImportedKey();
};
struct Module;
// A session owns no private-key material. Calls sharing a module are serialized.
class Backend {
 public:
  Backend(const std::string& module_path, const std::string& token_label);
  ~Backend();
  Backend(const Backend&) = delete;
  Backend& operator=(const Backend&) = delete;
  void login(std::string_view pin);
  std::vector<Key> keys();
  Key key(const Bytes& id);
  // Anahtarı adıyla açar: ad önce hex CKA_ID olarak aranır (eski davranış),
  // bulunamazsa CKA_LABEL olarak aranır. Aynı etiketi taşıyan birden fazla
  // anahtar varsa hangisinin kastedildiği bilinemeyeceği için reddedilir.
  Key open(const std::string& name);
  // Ad, hex CKA_ID ya da etiket olarak başka bir anahtar tarafından kullanılıyor mu?
  bool name_taken(const std::string& name);
  // Anahtar çiftini token'da üretir: 16 baytlık rastgele CKA_ID (C_GenerateRandom),
  // CKA_SENSITIVE=TRUE ve istenen rol. Giriş yapılmış olmalıdır.
  Key generate(const KeySpec& spec);
  // Token bu türde imza anahtarı üretebilir ve onunla imza atabilir mi? Mekanizma
  // bilgisinden okunur; giriş gerektirmez, token'da nesne oluşturmaz.
  bool can_generate(CK_KEY_TYPE type, unsigned bits);
  // Dışarıdan getirilen anahtar çiftini token'a yazar (Adım 5): yeni 16 baytlık
  // CKA_ID, CKA_SENSITIVE=TRUE, istenen rol. Giriş yapılmış olmalıdır.
  Key import(const ImportedKey& key);
  // Adım 6: taşınabilir (EXTRACTABLE + WRAP_WITH_TRUSTED) özel anahtarı güvenilir
  // KEK ile CKM_AES_KEY_WRAP_PAD kullanarak sarar. Giriş yapılmış olmalıdır.
  Bytes wrap(const Key& key, const Key& kek);
  // Sarılmış özel anahtarı KEK ile token'da açar ve `shape` içindeki açık kısımla
  // açık nesnesini oluşturur (özel alanlar kullanılmaz). Giriş yapılmış olmalıdır.
  Key unwrap(const Key& kek, const Bytes& wrapped, const ImportedKey& shape);
  // Anahtarın özel ve açık nesnesini token'dan siler. Giriş yapılmış olmalıdır.
  void destroy(const Key& key);
  Bytes certificate(const Bytes& id);
  Bytes sign(const Key&, std::string_view digest, std::string_view padding,
             unsigned salt_length, const Bytes& hash);
  // RSA-OAEP şifre çözme (Adım 4): SHA256/SHA384/SHA512, MGF1 aynı özetle,
  // etiket (label) yok. Şifre çözme token'da yapılır; giriş yapılmış olmalıdır.
  Bytes decrypt(const Key&, std::string_view digest, const Bytes& cipher);
 private:
  std::shared_ptr<Module> module_;
  CK_SLOT_ID slot_ = 0;
  CK_SESSION_HANDLE session_ = CK_INVALID_HANDLE;
  // Yazma (R/W) oturumu: yalnızca üretme/silme gerektiğinde açılır.
  CK_SESSION_HANDLE rw_session_ = CK_INVALID_HANDLE;
  CK_SESSION_HANDLE writer();
  Bytes new_id(CK_SESSION_HANDLE session);
  CK_OBJECT_HANDLE private_key(const Key& key);
  std::vector<CK_OBJECT_HANDLE> find(CK_OBJECT_CLASS, const Bytes* id, const std::string* label = nullptr);
  Bytes attribute(CK_OBJECT_HANDLE, CK_ATTRIBUTE_TYPE);
  bool flag(CK_OBJECT_HANDLE, CK_ATTRIBUTE_TYPE, bool missing);
  Key describe(CK_OBJECT_HANDLE);
  Key describe_secret(CK_OBJECT_HANDLE);
  CK_OBJECT_HANDLE create_public(CK_SESSION_HANDLE, const Bytes& id, const ImportedKey&, const Bytes& params, const Bytes& point);
};
std::string hex(const Bytes&);
Bytes unhex(std::string_view);
// CKM_ECDSA input: the leftmost ceil(bits/8) bytes of a digest longer than the
// curve order (FIPS 186-4 6.4). Some modules reject longer input instead of
// truncating it themselves.
Bytes ecdsa_input(const Bytes& hash, unsigned curve_bits);
// Token takılı slotların listesi. İki C_GetSlotList çağrısı arasında token takılıp
// çıkarılabilir: liste büyürse en fazla 5 kez baştan sorgulanır. Hiç slot yoksa
// CKR_TOKEN_NOT_PRESENT; liste durulmazsa ya da modül tutarsız sayı bildirirse
// CKR_GENERAL_ERROR fırlatılır. Yalnızca modülün gerçekten doldurduğu slotlar döner.
std::vector<CK_SLOT_ID> present_slots(CK_FUNCTION_LIST_PTR functions);
} // namespace pkcs11
