// Windows eşzamanlılık (thread güvenliği) testleri. KSP'nin fonksiyon tablosu NCrypt
// yönlendiricisi olmadan doğrudan çağrılır; böylece ölçülen, köprünün kendi kilit davranışıdır.
//
// Gerekenler:
//   - Köprü ModulePath olarak test-gate-shim.dll ile kurulmuş olmalı.
//   - GATE_SHIM_TARGET ortam değişkeni gerçek modülü (ör. SoftHSM) göstermeli.
//   - Token, bridge-mechanism-tests --provision ile hazırlanmış olmalı (P-256 imza anahtarı b1).
//
// Kapı modülü, bir token çağrısını test kapıyı açana kadar bekletir. Test "token çağrısı
// sürüyor" anını böylece kesin bilir. Beklenen davranış: bu sırada ilgisiz tanıtıcı işleri
// (özellik okuma, kapatma) beklemeden tamamlanır. Her böyle çağrı 5 saniyelik süre sınırıyla
// yapılır; dönmezse bekleyenler serbest bırakılır ve satır KALDI olur (test asılı kalmaz).
//
// PIN etkileşimli konsoldan, ekrana yazılmadan okunur; hiçbir yere yazılmaz. İlk üç
// senaryo bilerek PIN penceresi açar ve pencereyi kendisi kapatır (iptal); PIN girmeyin.
#include "common.h"
#include <ncrypt_provider.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cwctype>
#include <filesystem>
#include <functional>
#include <future>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {
using Bytes = std::vector<unsigned char>;
NCRYPT_KEY_STORAGE_FUNCTION_TABLE* ksp = nullptr;
// Kapı modülünün denetim fonksiyonları (bkz. tests/windows/gate_shim.cpp).
struct Gate {
  void (*arm)(const char*) = nullptr;
  int (*wait)(long, unsigned long) = nullptr;
  void (*release)() = nullptr;
  long (*entries)() = nullptr;
} gate;
const wchar_t* const sign_key = L"b1";  // P-256, yalnızca imza (--provision)
int passed = 0, failed = 0;

struct Failure : std::runtime_error { using std::runtime_error::runtime_error; };
std::string code(long status) {
  std::ostringstream s;
  s << "0x" << std::hex << std::setw(8) << std::setfill('0') << static_cast<unsigned long>(status);
  return s.str();
}
void require(bool condition, const std::string& what) { if (!condition) throw Failure(what); }
// PIN penceresi açılmazsa en olası sebep: önceki bir test penceresine PIN girildi ve token'a giriş yapıldı.
const char* const no_dialog_message = "PIN penceresi 10 saniyede açılmadı: token'a zaten giriş yapılmış. Önceki bir PIN "
                                      "penceresine PIN girilmiş olabilir; pencerelere dokunmadan testi tekrar çalıştırın";
void expect(SECURITY_STATUS actual, SECURITY_STATUS expected, const std::string& what) {
  if (actual != expected) throw Failure(what + ": beklenen " + code(expected) + ", gelen " + code(actual));
}
void run(const char* name, const std::function<std::string()>& body) {
  try { const auto detail = body(); ++passed; std::cout << "[GECTI] " << name << " - " << detail << std::endl; }
  catch (const std::exception& e) { ++failed; std::cout << "[KALDI] " << name << " - " << e.what() << std::endl; }
}

// Süre sınırı dolunca bekleyen işlemleri serbest bırakan senaryo işlevi (kapıyı açar ya da
// PIN penceresini kapatır).
std::function<void()> unblock;
void release_all() { if (unblock) unblock(); }

// Çağrı 5 saniye içinde dönmeli. Dönmezse bekleyenler serbest bırakılır, çağrının bitmesi
// beklenir ve satır KALDI olur.
SECURITY_STATUS within(const std::string& what, std::function<SECURITY_STATUS()> call) {
  std::packaged_task<SECURITY_STATUS()> task(std::move(call));
  auto result = task.get_future();
  std::thread worker(std::move(task));
  const bool done = result.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
  if (!done) release_all();
  worker.join();
  if (!done) throw Failure(what + ": 5 saniyede dönmedi; başka bir işlemin kilidini bekliyor");
  return result.get();
}
// Arka planda süren işlem (ör. kapıda bekleyen imza). Senaryo hatayla biterse bekleyenleri
// serbest bırakıp thread'i toplar.
struct Background {
  std::future<SECURITY_STATUS> result;
  std::thread worker;
  explicit Background(std::function<SECURITY_STATUS()> call) {
    std::packaged_task<SECURITY_STATUS()> task(std::move(call));
    result = task.get_future(); worker = std::thread(std::move(task));
  }
  SECURITY_STATUS finish() { worker.join(); return result.get(); }
  ~Background() { if (worker.joinable()) { release_all(); worker.join(); } }
  Background(const Background&) = delete;
  Background& operator=(const Background&) = delete;
};

Bytes random_bytes(std::size_t n) {
  Bytes b(n);
  if (BCryptGenRandom(nullptr, b.data(), static_cast<ULONG>(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) throw std::runtime_error("BCryptGenRandom");
  return b;
}
std::wstring unique_name(const wchar_t* prefix) {
  std::wostringstream s; s << prefix;
  for (const auto b : random_bytes(6)) s << std::hex << std::setw(2) << std::setfill(L'0') << static_cast<int>(b);
  return s.str();
}
NCRYPT_PROV_HANDLE open_provider() {
  NCRYPT_PROV_HANDLE p = 0;
  expect(ksp->OpenProvider(&p, bridge::provider_name, 0), ERROR_SUCCESS, "OpenProvider");
  return p;
}
NCRYPT_KEY_HANDLE open_key(NCRYPT_PROV_HANDLE p, const wchar_t* name) {
  NCRYPT_KEY_HANDLE k = 0;
  expect(ksp->OpenKey(p, &k, name, 0, NCRYPT_SILENT_FLAG), ERROR_SUCCESS, "OpenKey " + bridge::utf8(name));
  return k;
}
SECURITY_STATUS key_length(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE k) {
  DWORD bits = 0, n = 0;
  return ksp->GetKeyProperty(p, k, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&bits), sizeof bits, &n, 0);
}
SECURITY_STATUS provider_name(NCRYPT_PROV_HANDLE p) {
  wchar_t name[128]{}; DWORD n = 0;
  return ksp->GetProviderProperty(p, NCRYPT_NAME_PROPERTY, reinterpret_cast<PBYTE>(name), sizeof name, &n, 0);
}
SECURITY_STATUS sign(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE k, Bytes& hash, Bytes& signature, DWORD flags) {
  signature.assign(132, 0); DWORD n = 0;
  const auto status = ksp->SignHash(p, k, nullptr, hash.data(), static_cast<DWORD>(hash.size()), signature.data(),
                                    static_cast<DWORD>(signature.size()), &n, flags);
  signature.resize(status == ERROR_SUCCESS ? n : 0);
  return status;
}
Bytes export_public(NCRYPT_PROV_HANDLE p, NCRYPT_KEY_HANDLE k) {
  Bytes blob(256); DWORD n = 0;
  expect(ksp->ExportKey(p, k, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, blob.data(), static_cast<DWORD>(blob.size()), &n, 0),
         ERROR_SUCCESS, "açık anahtarı dışa aktarma");
  blob.resize(n); return blob;
}
// İmza, açık anahtarla BCrypt'te (yazılımda, yalnızca açık anahtar) doğrulanır.
bool verify_p256(Bytes& blob, Bytes& hash, Bytes& signature) {
  BCRYPT_ALG_HANDLE alg = nullptr; BCRYPT_KEY_HANDLE key = nullptr; bool ok = false;
  if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) >= 0) {
    if (BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, blob.data(), static_cast<ULONG>(blob.size()), 0) >= 0) {
      ok = BCryptVerifySignature(key, nullptr, hash.data(), static_cast<ULONG>(hash.size()), signature.data(),
                                 static_cast<ULONG>(signature.size()), 0) >= 0;
      BCryptDestroyKey(key);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
  }
  return ok;
}
struct Secret {
  std::string text;
  ~Secret() { if (!text.empty()) SecureZeroMemory(&text[0], text.size()); }
};
// Yalnızca etkileşimli konsol: yönlendirilmiş girdi PIN denemesine dönüşmesin (her yanlış
// deneme token'ın kilitlenme sayacını artırır).
void read_secret(const char* prompt, Secret& out) {
  HANDLE input = GetStdHandle(STD_INPUT_HANDLE); DWORD mode = 0;
  if (!GetConsoleMode(input, &mode)) throw std::runtime_error("PIN etkileşimli konsoldan girilmeli");
  if (!SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT)) throw std::runtime_error("PIN yankısı kapatılamadı");
  std::cerr << prompt;
  std::getline(std::cin, out.text);
  SetConsoleMode(input, mode);
  std::cerr << '\n';
  while (!out.text.empty() && (out.text.back() == '\r' || out.text.back() == '\n')) out.text.pop_back();
  if (!std::cin || out.text.empty()) throw std::runtime_error("PIN gerekli");
}
std::wstring setting(LPCWSTR name) {
  wchar_t text[32768]{}; DWORD bytes = sizeof text;
  if (RegGetValueW(HKEY_LOCAL_MACHINE, bridge::registry_path, name, RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                   nullptr, text, &bytes) != ERROR_SUCCESS)
    return {};
  return text;
}

// ---------------------------------------------------------------------------------------
// Senaryolar

// Giriş yapılmamışken sessiz olmayan imza PIN penceresi açar. Pencere açıkken başka bir
// thread'in işleri beklememeli. Pencere test tarafından kapatılır (iptal).
void pin_dialog_test() {
  run("PIN penceresi açıkken başka işler beklemez", [] {
    const auto p = open_provider(); const auto k = open_key(p, sign_key); const auto other = open_key(p, sign_key);
    auto dialog = [] { return FindWindowW(nullptr, bridge::provider_name); };
    unblock = [] { if (HWND w = FindWindowW(nullptr, bridge::provider_name)) PostMessageW(w, WM_CLOSE, 0, 0); };
    auto hash = random_bytes(32); Bytes signature;
    Background signer([&] { return sign(p, k, hash, signature, 0); });
    // Pencerenin açılması, imzanın PIN beklediğinin kesin işaretidir.
    HWND window = nullptr;
    for (int i = 0; i < 100 && !(window = dialog()); ++i) Sleep(100);
    require(window != nullptr, no_dialog_message);
    expect(within("anahtar özelliği okuma", [&] { return key_length(p, other); }), ERROR_SUCCESS, "anahtar özelliği okuma");
    expect(within("yeni sağlayıcı açma", [] {
      NCRYPT_PROV_HANDLE q = 0; const auto s = ksp->OpenProvider(&q, bridge::provider_name, 0);
      if (s == ERROR_SUCCESS) ksp->FreeProvider(q);
      return s;
    }), ERROR_SUCCESS, "yeni sağlayıcı açma");
    expect(within("ilgisiz tanıtıcıyı kapatma", [&] { return ksp->FreeKey(p, other); }), ERROR_SUCCESS, "ilgisiz tanıtıcıyı kapatma");
    PostMessageW(window, WM_CLOSE, 0, 0);
    expect(signer.finish(), NTE_USER_CANCELLED, "pencere kapatılınca imza");
    ksp->FreeKey(p, k); ksp->FreeProvider(p);
    return std::string("pencere açıkken özellik okuma, yeni sağlayıcı açma ve tanıtıcı kapatma beklemeden bitti; "
                       "pencere kapatılınca imza NTE_USER_CANCELLED");
  });
}

// Ekrandaki köprü PIN pencerelerinin sayısı.
int count_dialogs() {
  int count = 0;
  EnumWindows([](HWND w, LPARAM data) -> BOOL {
    wchar_t title[128]{};
    if (IsWindowVisible(w) && GetWindowTextW(w, title, 128) && std::wstring(title) == bridge::provider_name) ++*reinterpret_cast<int*>(data);
    return TRUE;
  }, reinterpret_cast<LPARAM>(&count));
  return count;
}

// İki thread aynı anda PIN isterse tek pencere açılır; ikinci thread kendi penceresini
// açmadan onun sonucunu bekler. Pencere kapatılınca (iptal) ikisi de NTE_USER_CANCELLED alır.
void shared_pin_dialog_test() {
  run("Aynı anda PIN isteyen iki thread tek pencere görür", [] {
    const auto p = open_provider(); const auto k1 = open_key(p, sign_key); const auto k2 = open_key(p, sign_key);
    auto dialog = [] { return FindWindowW(nullptr, bridge::provider_name); };
    unblock = [] { if (HWND w = FindWindowW(nullptr, bridge::provider_name)) PostMessageW(w, WM_CLOSE, 0, 0); };
    auto hash1 = random_bytes(32), hash2 = random_bytes(32); Bytes signature1, signature2;
    Background first([&] { return sign(p, k1, hash1, signature1, 0); });
    HWND window = nullptr;
    for (int i = 0; i < 100 && !(window = dialog()); ++i) Sleep(100);
    require(window != nullptr, no_dialog_message);
    Background second([&] { return sign(p, k2, hash2, signature2, 0); });
    // İkinci thread kendi penceresini açmamalı: 2 saniye boyunca en çok 1 pencere görünmeli.
    int most = count_dialogs();
    for (int i = 0; i < 20; ++i) { Sleep(100); most = std::max(most, count_dialogs()); }
    PostMessageW(window, WM_CLOSE, 0, 0);
    const auto first_status = first.finish();
    // İlk pencere kapandıktan sonra ikinci thread yeni pencere açarsa o da sayılır ve kapatılır.
    int extra = 0;
    for (int i = 0; i < 100 && second.result.wait_for(std::chrono::milliseconds(100)) != std::future_status::ready; ++i)
      if (HWND w = dialog()) { ++extra; PostMessageW(w, WM_CLOSE, 0, 0); }
    const auto second_status = second.finish();
    ksp->FreeKey(p, k1); ksp->FreeKey(p, k2); ksp->FreeProvider(p);
    require(most == 1 && extra == 0, "ikinci thread kendi PIN penceresini açtı (aynı anda en çok " + std::to_string(most) +
                                     " pencere, sonradan " + std::to_string(extra) + " pencere)");
    // Pencereye doğru PIN girilirse ikisi de aynı girişle devam etmeli; pencere kapatılırsa
    // ikisi de iptal almalı. Her iki durumda da sonuç ortaktır.
    if (first_status == ERROR_SUCCESS) {
      expect(second_status, ERROR_SUCCESS, "bekleyen thread (pencereye PIN girildi)");
      return std::string("tek pencere açıldı; pencereye PIN girildi ve iki thread de aynı girişle imzaladı");
    }
    expect(first_status, NTE_USER_CANCELLED, "pencereyi açan thread");
    expect(second_status, NTE_USER_CANCELLED, "bekleyen thread");
    return std::string("tek pencere açıldı; pencere kapatılınca iki thread de NTE_USER_CANCELLED aldı");
  });
}

// Kendini bekleme testi için: PIN penceresini açan thread'in "telefonu". Ekranda görünmeyen bu
// pencere, PIN penceresi açıkken de aynı thread'de mesaj alır. Mesaj gelince aynı thread
// köprüden ikinci kez (sessiz olmayan) imza ister; bu da PIN gerektirir.
constexpr UINT reenter_message = WM_APP + 1;
struct Reentry {
  NCRYPT_PROV_HANDLE provider = 0; NCRYPT_KEY_HANDLE key = 0;
  std::atomic<bool> entered{false};         // mesaj aynı thread'de işlenmeye başladı mı
  std::promise<SECURITY_STATUS> result;     // ikinci isteğin sonucu
};
Reentry* reentry = nullptr;
std::atomic<HWND> phone{nullptr};
LRESULT CALLBACK phone_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
  if (message == reenter_message && reentry) {
    reentry->entered = true;
    try { auto hash = random_bytes(32); Bytes signature; reentry->result.set_value(sign(reentry->provider, reentry->key, hash, signature, 0)); }
    catch (...) { reentry->result.set_value(NTE_INTERNAL_ERROR); }  // istisna pencere işlevinden dışarı çıkmamalı
    return 0;
  }
  return DefWindowProcW(window, message, wparam, lparam);
}

// PIN penceresini açan thread, pencere açıkken tekrar PIN isterse kendi penceresini beklemeden
// NTE_UI_REQUIRED almalı; ilk imza ve pencere normal devam etmeli. Önlem bozulursa thread
// kendini bekleyip takılır: bu durumda test satırı yazıp programı kendisi kapatır.
void reentrant_pin_test() {
  run("PIN penceresini açan thread tekrar PIN isterse kendini beklemez", [] {
    const auto p = open_provider(); const auto k1 = open_key(p, sign_key); const auto k2 = open_key(p, sign_key);
    unblock = [] { if (HWND w = FindWindowW(nullptr, bridge::provider_name)) PostMessageW(w, WM_CLOSE, 0, 0); };
    Reentry state; state.provider = p; state.key = k2; reentry = &state;
    struct Clear { ~Clear() { reentry = nullptr; } } clear;  // hata yolunda da eski işaretçi kalmasın
    auto second = state.result.get_future();
    auto hash = random_bytes(32); Bytes signature;
    Background signer([&] {
      WNDCLASSW type{}; type.lpfnWndProc = phone_proc; type.hInstance = GetModuleHandleW(nullptr); type.lpszClassName = L"bridge-ct-phone";
      RegisterClassW(&type);
      HWND window = CreateWindowExW(0, type.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, type.hInstance, nullptr);
      phone = window;
      const auto status = sign(p, k1, hash, signature, 0);  // sessiz değil: PIN penceresi açılır
      phone = nullptr; if (window) DestroyWindow(window);
      return status;
    });
    HWND dialog = nullptr;
    for (int i = 0; i < 100 && !(dialog = FindWindowW(nullptr, bridge::provider_name)); ++i) Sleep(100);
    require(dialog != nullptr, no_dialog_message);
    require(phone.load() != nullptr, "görünmez pencere oluşturulamadı");
    PostMessageW(phone.load(), reenter_message, 0, 0);
    if (second.wait_for(std::chrono::seconds(10)) != std::future_status::ready) {
      if (state.entered) {
        // Thread kendi penceresini bekliyor; dışarıdan kurtarılamaz.
        std::cout << "[KALDI] PIN penceresini açan thread tekrar PIN isterse kendini beklemez - "
                     "thread kendi PIN penceresini bekleyip takıldı; program kapatılıyor" << std::endl;
        ExitProcess(1);
      }
      throw Failure("ikinci istek PIN penceresi açıkken aynı thread'de işlenmedi (test kurulamadı)");
    }
    const auto second_status = second.get();
    const int dialogs = count_dialogs();
    PostMessageW(dialog, WM_CLOSE, 0, 0);
    const auto first_status = signer.finish();
    reentry = nullptr;
    ksp->FreeKey(p, k1); ksp->FreeKey(p, k2); ksp->FreeProvider(p);
    expect(second_status, NTE_UI_REQUIRED, "aynı thread'den ikinci PIN isteği");
    require(dialogs == 1, "ikinci istek yeni bir PIN penceresi açtı (" + std::to_string(dialogs) + " pencere)");
    expect(first_status, NTE_USER_CANCELLED, "ilk imza (pencere kapatıldı)");
    return std::string("ikinci istek beklemeden NTE_UI_REQUIRED aldı, yeni pencere açılmadı; "
                       "ilk imza pencere kapatılınca NTE_USER_CANCELLED");
  });
}

// Sağlayıcı önce kapatılsa da anahtar tanıtıcısı (doğru sahiple) serbest bırakılabilmeli;
// eskiden tabloda sonsuza dek kalıyordu. Yanlış sahiple serbest bırakma reddedilmeli.
void free_after_provider_test() {
  run("Sağlayıcı önce kapatılsa da anahtar serbest bırakılabilir", [] {
    const auto p = open_provider(); const auto k = open_key(p, sign_key);
    expect(ksp->FreeProvider(p), ERROR_SUCCESS, "sağlayıcıyı kapatma");
    expect(key_length(p, k), NTE_INVALID_HANDLE, "sağlayıcısı kapanmış anahtarı kullanma");
    expect(ksp->FreeKey(p, k), ERROR_SUCCESS, "sağlayıcı kapandıktan sonra anahtarı serbest bırakma");
    expect(ksp->FreeKey(p, k), NTE_INVALID_HANDLE, "aynı anahtarı ikinci kez serbest bırakma");
    const auto q = open_provider(); const auto other = open_key(q, sign_key);
    expect(ksp->FreeKey(p, other), NTE_INVALID_HANDLE, "başka sağlayıcının anahtarını serbest bırakma");
    expect(ksp->FreeKey(q, other), ERROR_SUCCESS, "anahtarı kendi sağlayıcısıyla serbest bırakma");
    expect(ksp->FreeProvider(q), ERROR_SUCCESS, "ikinci sağlayıcıyı kapatma");
    return std::string("sağlayıcı kapandıktan sonra anahtar serbest bırakıldı; ikinci kez ve yanlış sahiple NTE_INVALID_HANDLE");
  });
}

// İmza token'da kapıda beklerken: tanıtıcılar okunabilir ve kapatılabilir; başlamış imza
// kendi referansıyla doğru biter (erken C_CloseSession ya da serbest bırakılmış bellek yok).
void slow_sign_test() {
  run("Yavaş imza sürerken tanıtıcılar kullanılabilir ve kapatılabilir", [] {
    const auto p = open_provider(); const auto k = open_key(p, sign_key); const auto other = open_key(p, sign_key);
    auto pub = export_public(p, k); auto hash = random_bytes(32); Bytes signature;
    unblock = [] { gate.release(); };
    gate.arm("C_Sign");
    Background signer([&] { return sign(p, k, hash, signature, NCRYPT_SILENT_FLAG); });
    require(gate.wait(1, 10000) != 0, "imza 10 saniyede token'a ulaşmadı");
    expect(within("aynı anahtarın özelliğini okuma", [&] { return key_length(p, k); }), ERROR_SUCCESS, "özellik okuma");
    expect(within("sağlayıcı özelliği okuma", [&] { return provider_name(p); }), ERROR_SUCCESS, "sağlayıcı özelliği");
    expect(within("ilgisiz tanıtıcıyı kapatma", [&] { return ksp->FreeKey(p, other); }), ERROR_SUCCESS, "ilgisiz tanıtıcı");
    expect(within("kullanımdaki anahtarı kapatma", [&] { return ksp->FreeKey(p, k); }), ERROR_SUCCESS, "kullanımdaki anahtar");
    expect(within("sağlayıcıyı kapatma", [&] { return ksp->FreeProvider(p); }), ERROR_SUCCESS, "sağlayıcıyı kapatma");
    expect(ksp->FreeKey(p, k), NTE_INVALID_HANDLE, "aynı anahtarı ikinci kez kapatma");
    expect(key_length(p, k), NTE_INVALID_HANDLE, "kapatılmış anahtarı kullanma");
    gate.release();
    expect(signer.finish(), ERROR_SUCCESS, "kapıda bekleyen imza");
    require(verify_p256(pub, hash, signature), "kapıdan dönen imza açık anahtarla doğrulanmadı");
    return std::string("imza sürerken okuma ve kapatmalar beklemeden bitti; imza sonra doğru tamamlandı; "
                       "ikinci kapatma ve eski tanıtıcı NTE_INVALID_HANDLE");
  });
}

// Aynı adla iki bekleyen anahtar aynı anda üretilirse yalnızca biri token'a ulaşır; diğeri
// NTE_EXISTS alır. Üretim sürerken o anahtarın ayarı değiştirilemez, ikinci kez üretilemez.
void same_name_test() {
  run("Aynı adla eşzamanlı üretimde yalnızca bir anahtar oluşur", [] {
    const auto p = open_provider(); const auto name = unique_name(L"ct-gen-");
    NCRYPT_KEY_HANDLE a = 0, b = 0;
    expect(ksp->CreatePersistedKey(p, &a, BCRYPT_ECDSA_P256_ALGORITHM, name.c_str(), 0, 0), ERROR_SUCCESS, "1. CreatePersistedKey");
    expect(ksp->CreatePersistedKey(p, &b, BCRYPT_ECDSA_P256_ALGORITHM, name.c_str(), 0, 0), ERROR_SUCCESS, "2. CreatePersistedKey");
    unblock = [] { gate.release(); };
    gate.arm("C_GenerateKeyPair");
    SECURITY_STATUS first_status = 0, second_status = 0; bool reached = false; long entries = 0;
    {
      Background first([&] { return ksp->FinalizeKey(p, a, NCRYPT_SILENT_FLAG); });
      require(gate.wait(1, 10000) != 0, "1. üretim 10 saniyede token'a ulaşmadı");
      DWORD length = 256;
      expect(within("üretim sürerken ayar", [&] {
        return ksp->SetKeyProperty(p, a, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&length), sizeof length, 0);
      }), NTE_BAD_KEY_STATE, "üretim sürerken ayar değiştirme");
      expect(within("üretim sürerken ikinci FinalizeKey", [&] { return ksp->FinalizeKey(p, a, NCRYPT_SILENT_FLAG); }),
             NTE_BAD_KEY_STATE, "üretim sürerken ikinci FinalizeKey");
      expect(within("sağlayıcı özelliği okuma", [&] { return provider_name(p); }), ERROR_SUCCESS, "sağlayıcı özelliği");
      Background second([&] { return ksp->FinalizeKey(p, b, NCRYPT_SILENT_FLAG); });
      // İkinci üretim ad kilidinde beklemeli; token'a ulaşırsa ad kontrolü korunmuyor demektir.
      reached = gate.wait(2, 1000) != 0;
      entries = gate.entries();
      gate.release();
      second_status = second.finish();
      first_status = first.finish();
    }
    // Temizlik: üretilen anahtar silinir, kalan tanıtıcılar kapatılır.
    if (first_status == ERROR_SUCCESS) ksp->DeleteKey(p, a, NCRYPT_SILENT_FLAG); else ksp->FreeKey(p, a);
    if (second_status == ERROR_SUCCESS) ksp->DeleteKey(p, b, NCRYPT_SILENT_FLAG); else ksp->FreeKey(p, b);
    ksp->FreeProvider(p);
    require(!reached && entries == 1, "ikinci üretim de token'a ulaştı (" + std::to_string(entries) + " üretim)");
    expect(first_status, ERROR_SUCCESS, "1. üretim");
    expect(second_status, NTE_EXISTS, "aynı adla 2. üretim");
    return std::string("token'a tek üretim ulaştı; ikincisi NTE_EXISTS; üretim sürerken ayar ve ikinci FinalizeKey "
                       "NTE_BAD_KEY_STATE");
  });
}

// Anahtar açılırken (token'da arama sürerken) sağlayıcı kapatılırsa: kapatma beklemez,
// açma NTE_INVALID_HANDLE ile biter ve erişilemeyen bir tanıtıcı oluşmaz.
void close_during_open_test() {
  run("Anahtar açılırken sağlayıcı kapatılırsa tanıtıcı oluşmaz", [] {
    const auto p = open_provider();
    NCRYPT_KEY_HANDLE k = 0;
    unblock = [] { gate.release(); };
    gate.arm("C_FindObjectsInit");
    Background opener([&] { return ksp->OpenKey(p, &k, sign_key, 0, NCRYPT_SILENT_FLAG); });
    require(gate.wait(1, 10000) != 0, "anahtar arama 10 saniyede token'a ulaşmadı");
    expect(within("sağlayıcıyı kapatma", [&] { return ksp->FreeProvider(p); }), ERROR_SUCCESS, "sağlayıcıyı kapatma");
    gate.release();
    expect(opener.finish(), NTE_INVALID_HANDLE, "kapatılan sağlayıcıda anahtar açma");
    require(k == 0, "kapatılan sağlayıcı için anahtar tanıtıcısı döndü");
    return std::string("kapatma beklemedi; açma NTE_INVALID_HANDLE ile bitti, tanıtıcı oluşmadı");
  });
}

// Serbest bırakılmış ya da sağlayıcısı kapatılmış numaralandırma durumu kullanılamaz;
// durum yine de serbest bırakılabilir (sızıntı yok).
void enumeration_test() {
  run("Serbest bırakılan numaralandırma durumu kullanılamaz", [] {
    const auto p = open_provider();
    NCryptKeyName* item = nullptr; PVOID state = nullptr;
    expect(ksp->EnumKeys(p, nullptr, &item, &state, NCRYPT_SILENT_FLAG), ERROR_SUCCESS, "ilk anahtar");
    ksp->FreeBuffer(item); item = nullptr;
    expect(ksp->FreeBuffer(state), ERROR_SUCCESS, "durumu serbest bırakma");
    expect(ksp->EnumKeys(p, nullptr, &item, &state, NCRYPT_SILENT_FLAG), NTE_INVALID_PARAMETER, "serbest bırakılmış durumla devam");
    PVOID other = nullptr;
    expect(ksp->EnumKeys(p, nullptr, &item, &other, NCRYPT_SILENT_FLAG), ERROR_SUCCESS, "yeni numaralandırma");
    ksp->FreeBuffer(item); item = nullptr;
    expect(ksp->FreeProvider(p), ERROR_SUCCESS, "sağlayıcıyı kapatma");
    expect(ksp->EnumKeys(p, nullptr, &item, &other, NCRYPT_SILENT_FLAG), NTE_INVALID_HANDLE, "kapatılan sağlayıcıyla devam");
    expect(ksp->FreeBuffer(other), ERROR_SUCCESS, "sağlayıcı kapandıktan sonra durumu serbest bırakma");
    return std::string("serbest bırakılmış durum NTE_INVALID_PARAMETER, kapatılmış sağlayıcı NTE_INVALID_HANDLE; durum serbest bırakılabildi");
  });
}

// Kapı olmadan: birden çok thread kendi sağlayıcısıyla aynı anda imzalar, tanıtıcı açıp kapatır.
// Bütün imzalar doğrulanmalı.
void parallel_sign_test() {
  run("Paralel imza: 4 thread x 10 imza", [] {
    std::vector<std::string> errors(4);
    std::vector<std::thread> threads;
    for (std::size_t t = 0; t < errors.size(); ++t)
      threads.emplace_back([t, &errors] {
        try {
          const auto p = open_provider();
          for (int i = 0; i < 10; ++i) {
            const auto k = open_key(p, sign_key);
            auto pub = export_public(p, k); auto hash = random_bytes(32); Bytes signature;
            expect(sign(p, k, hash, signature, NCRYPT_SILENT_FLAG), ERROR_SUCCESS, "imza");
            require(verify_p256(pub, hash, signature), "imza doğrulanmadı");
            expect(ksp->FreeKey(p, k), ERROR_SUCCESS, "FreeKey");
          }
          expect(ksp->FreeProvider(p), ERROR_SUCCESS, "FreeProvider");
        } catch (const std::exception& e) { errors[t] = e.what(); }
      });
    for (auto& t : threads) t.join();
    for (std::size_t t = 0; t < errors.size(); ++t) require(errors[t].empty(), "thread " + std::to_string(t) + ": " + errors[t]);
    return std::string("40 imza doğrulandı");
  });
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
  SetConsoleOutputCP(CP_UTF8);  // Türkçe çıktı konsolda bozulmasın
  try {
    // Köprü DLL'i: verilmezse bu programın yanındaki PKCS11KSP.dll (build klasörü).
    std::filesystem::path dll;
    if (argc > 1) dll = std::filesystem::absolute(argv[1]);
    else {
      wchar_t self[MAX_PATH]{}; GetModuleFileNameW(nullptr, self, MAX_PATH);
      dll = std::filesystem::path(self).parent_path() / L"PKCS11KSP.dll";
    }
    auto module_path = setting(L"ModulePath");
    std::wstring lower = module_path;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    if (lower.find(L"test-gate-shim") == std::wstring::npos) {
      std::cerr << "Köprü test-gate-shim.dll ile kurulu değil (ModulePath). docs/windows-testing.md'deki adımlara bakın.\n";
      return 2;
    }
    wchar_t target[MAX_PATH]{};
    if (!GetEnvironmentVariableW(L"GATE_SHIM_TARGET", target, MAX_PATH)) {
      std::cerr << "GATE_SHIM_TARGET ortam değişkeni gerçek PKCS#11 modülünü göstermeli.\n";
      return 2;
    }
    HMODULE bridge_dll = LoadLibraryExW(dll.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (!bridge_dll) { std::cerr << "PKCS11KSP.dll yüklenemedi: " << GetLastError() << '\n'; return 1; }
    auto get = reinterpret_cast<GetKeyStorageInterfaceFn>(GetProcAddress(bridge_dll, "GetKeyStorageInterface"));
    if (!get || get(bridge::provider_name, &ksp, 0) != ERROR_SUCCESS || !ksp) { std::cerr << "KSP fonksiyon tablosu alınamadı\n"; return 1; }

    Secret pin; read_secret("Kullanıcı PIN'i: ", pin);
    // Bu sağlayıcı test boyunca açık kalır: oturumlardan biri açık kaldıkça giriş durumu korunur.
    const auto anchor = open_provider();
    HMODULE shim = GetModuleHandleW(L"test-gate-shim.dll");
    if (!shim) { std::cerr << "test-gate-shim.dll yüklenmedi\n"; return 1; }
    gate.arm = reinterpret_cast<void (*)(const char*)>(GetProcAddress(shim, "gate_arm"));
    gate.wait = reinterpret_cast<int (*)(long, unsigned long)>(GetProcAddress(shim, "gate_wait"));
    gate.release = reinterpret_cast<void (*)()>(GetProcAddress(shim, "gate_release"));
    gate.entries = reinterpret_cast<long (*)()>(GetProcAddress(shim, "gate_entries"));
    if (!gate.arm || !gate.wait || !gate.release || !gate.entries) { std::cerr << "kapı fonksiyonları bulunamadı\n"; return 1; }

    // Pencereye PIN girilirse token'a giriş yapılır ve sonraki pencere senaryoları kurulamaz.
    std::cout << "\n*** Şimdi 3 kez PIN penceresi açılıp KENDİLİĞİNDEN kapanacak. PENCERELERE PIN YAZMAYIN. ***\n" << std::endl;
    pin_dialog_test();         // bu üçü giriş yapılmadan önce çalışmalı
    shared_pin_dialog_test();
    reentrant_pin_test();
    {
      std::wstring wide = bridge::wide(pin.text);
      const auto status = ksp->SetProviderProperty(anchor, NCRYPT_PIN_PROPERTY, reinterpret_cast<PBYTE>(wide.data()),
                                                   static_cast<DWORD>((wide.size() + 1) * sizeof(wchar_t)), 0);
      SecureZeroMemory(wide.data(), wide.size() * sizeof(wchar_t));
      if (status != ERROR_SUCCESS) { std::cerr << "Giriş başarısız: " << code(status) << '\n'; return 1; }
    }
    slow_sign_test();
    same_name_test();
    close_during_open_test();
    enumeration_test();
    free_after_provider_test();
    parallel_sign_test();
    unblock = nullptr;
    ksp->FreeProvider(anchor);
    std::cout << "\nÖzet: " << passed << " GECTI, " << failed << " KALDI" << std::endl;
    return failed ? 1 : 0;
  } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
