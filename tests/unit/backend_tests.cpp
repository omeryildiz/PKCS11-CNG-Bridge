#include "pkcs11/backend.h"
#include "pkcs11/module_loader.h"
#include <iostream>
#include <stdexcept>
#include <vector>

// Slot listesi testleri için sahte C_GetSlotList. Her çağrıda token takılı slot sayısı
// senaryodaki bir sonraki değer olur (senaryo biterse son değer kalır); böylece iki sorgu
// arasında token takılıp çıkarılması zamanlamaya bağlı olmadan tekrarlanabilir.
namespace fake {
std::vector<CK_ULONG> script;
std::size_t calls = 0;
bool lie = false;  // TRUE: doldururken kapasiteden büyük sayı bildirip CKR_OK döner
CK_RV get_slot_list(CK_BBOOL, CK_SLOT_ID_PTR list, CK_ULONG_PTR count) {
  const CK_ULONG present = script[calls < script.size() ? calls : script.size() - 1];
  ++calls;
  if (!list) { *count = present; return CKR_OK; }
  if (lie) { *count += 5; return CKR_OK; }
  if (*count < present) { *count = present; return CKR_BUFFER_TOO_SMALL; }
  for (CK_ULONG i = 0; i < present; ++i) list[i] = 100 + i;
  *count = present; return CKR_OK;
}
// Senaryoyu çalıştırır: başarılıysa slot sayısını, hata verirse -(CK_RV) döndürür.
long run(std::vector<CK_ULONG> steps, bool liar = false) {
  script = std::move(steps); calls = 0; lie = liar;
  CK_FUNCTION_LIST functions{}; functions.C_GetSlotList = &get_slot_list;
  try {
    const auto slots = pkcs11::present_slots(&functions);
    for (std::size_t i = 0; i < slots.size(); ++i) if (slots[i] != 100 + i) throw std::runtime_error("wrong slot id");
    return static_cast<long>(slots.size());
  } catch (const pkcs11::Error& e) { return -static_cast<long>(e.value); }
}
}  // namespace fake

int main() {
  auto require = [](bool ok) { if (!ok) throw std::runtime_error("check failed"); };
  require(pkcs11::hex(pkcs11::unhex("00aBff")) == "00abff");
  for (const char* text : {"", "a", "gg", "01/2"}) {
    bool rejected = false; try { pkcs11::unhex(text); } catch (const std::invalid_argument&) { rejected = true; }
    require(rejected);
  }
  pkcs11::ModuleLoader module; std::string error;
  require(!module.open("relative.so", error)); require(!error.empty());
  require(!module.is_open()); require(module.symbol("C_GetFunctionList") == nullptr);
  std::string nul_path = "/tmp/module"; nul_path.push_back('\0'); nul_path += "ignored";
  bool invalid_path = false;
  try { pkcs11::Backend backend(nul_path, "token"); }
  catch (const std::invalid_argument&) { invalid_path = true; }
  require(invalid_path);
  pkcs11::Key rsa; rsa.bits = 2048; require(rsa.signature_size() == 256);
  pkcs11::Key ec; ec.type = CKK_EC; ec.bits = 521; require(ec.signature_size() == 132);
  pkcs11::Bytes sha512(64), sha256(32);
  for (std::size_t i = 0; i < sha512.size(); ++i) sha512[i] = static_cast<unsigned char>(i + 1);
  for (std::size_t i = 0; i < sha256.size(); ++i) sha256[i] = static_cast<unsigned char>(0xff - i);
  auto leftmost = [](const pkcs11::Bytes& b, std::size_t n) { return pkcs11::Bytes(b.begin(), b.begin() + static_cast<std::ptrdiff_t>(n)); };
  require(pkcs11::ecdsa_input(sha512, 256) == leftmost(sha512, 32));
  require(pkcs11::ecdsa_input(sha512, 384) == leftmost(sha512, 48));
  require(pkcs11::ecdsa_input(sha512, 521) == sha512);
  require(pkcs11::ecdsa_input(sha256, 256) == sha256);
  require(pkcs11::ecdsa_input(sha256, 384) == sha256);
  // Slot listesi: değişmeyen, büyüyen, küçülen, hiç durulmayan ve tutarsız listeler.
  const long not_present = -static_cast<long>(CKR_TOKEN_NOT_PRESENT), general = -static_cast<long>(CKR_GENERAL_ERROR);
  require(fake::run({2}) == 2 && fake::calls == 2);                   // değişmeyen liste
  require(fake::run({0, 1}) == not_present && fake::calls == 1);      // token yok: boş liste dolaşılmaz
  require(fake::run({1, 3, 3}) == 3 && fake::calls == 4);             // arada token takıldı: yeniden sorgu
  require(fake::run({3, 1}) == 1 && fake::calls == 2);                // arada token çıkarıldı: liste kısalır
  require(fake::run({2, 0}) == not_present && fake::calls == 2);      // son token da çıkarıldı
  require(fake::run({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}) == general && fake::calls == 10);  // 5 denemede durulmadı
  require(fake::run({5000}) == general && fake::calls == 1);          // 4096 sınırı: bellek ayrılmaz
  require(fake::run({2}, true) == general && fake::calls == 2);       // kapasiteden büyük sayı reddedilir
  std::cout << "backend utility, ECDSA truncation and slot list checks passed\n";
}
