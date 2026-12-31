// İmza hızı ölçümü: aynı token anahtarıyla üç yoldan imza atar ve süreleri karşılaştırır.
//   1. doğrudan : C_SignInit + C_Sign (anahtar bir kez aranır, sonra hep aynı tanıtıcı kullanılır)
//   2. arka uç  : köprünün PKCS#11 arka ucu (CNG katmanı olmadan)
//   3. köprü    : NCryptSignHash (bir Windows uygulamasının izlediği yol)
// PIN'i köprünün kendi penceresi sorar; giriş süreç genelinde geçerli olduğu için üç yola da yeter.
// Anahtarları kendisi üretir ve sonunda siler. Kurulu köprü ve token gerektirir, elle çalıştırılır.
#include "common.h"
#include "pkcs11/backend.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
namespace {
using pkcs11::Bytes;
constexpr int paths = 3;
constexpr int warmup = 20;
constexpr int default_rounds = 1000;
struct Case { const char* title; const wchar_t* algorithm; DWORD bits; const char* digest; const wchar_t* cng_digest; std::size_t hash_size; };
constexpr Case cases[] = {
    {"RSA-2048", BCRYPT_RSA_ALGORITHM, 2048, "SHA256", BCRYPT_SHA256_ALGORITHM, 32},
    {"RSA-3072", BCRYPT_RSA_ALGORITHM, 3072, "SHA256", BCRYPT_SHA256_ALGORITHM, 32},
    {"RSA-4096", BCRYPT_RSA_ALGORITHM, 4096, "SHA256", BCRYPT_SHA256_ALGORITHM, 32},
    {"P-256", BCRYPT_ECDSA_P256_ALGORITHM, 256, "SHA256", BCRYPT_SHA256_ALGORITHM, 32},
    {"P-384", BCRYPT_ECDSA_P384_ALGORITHM, 384, "SHA384", BCRYPT_SHA384_ALGORITHM, 48},
    {"P-521", BCRYPT_ECDSA_P521_ALGORITHM, 521, "SHA512", BCRYPT_SHA512_ALGORITHM, 64},
};
void cng(SECURITY_STATUS s, const char* what) {
  if (s == ERROR_SUCCESS) return;
  char text[160]; std::snprintf(text, sizeof text, "%s: 0x%08lx", what, static_cast<unsigned long>(s));
  throw std::runtime_error(text);
}
void p11(CK_RV rv, const char* what) { if (rv != CKR_OK) throw pkcs11::Error(rv, what); }
std::wstring setting(const wchar_t* name) {
  wchar_t text[1024]{}; DWORD bytes = sizeof text;
  if (RegGetValueW(HKEY_LOCAL_MACHINE, bridge::registry_path, name, RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, text, &bytes) != ERROR_SUCCESS)
    throw std::runtime_error("köprü kurulu değil (install.ps1)");
  return text;
}
struct Provider {
  NCRYPT_PROV_HANDLE h = 0;
  Provider() { cng(NCryptOpenStorageProvider(&h, bridge::provider_name, 0), "NCryptOpenStorageProvider"); }
  ~Provider() { if (h) NCryptFreeObject(h); }
};
// Ölçüm için üretilen anahtar; ölçüm bitince ya da hata olunca token'dan silinir.
struct TemporaryKey {
  NCRYPT_KEY_HANDLE h = 0; std::wstring name; bool finalized = false;
  TemporaryKey(NCRYPT_PROV_HANDLE provider, const Case& c)
      : name(L"hiz-olcumu-" + std::to_wstring(GetCurrentProcessId()) + L"-" + bridge::wide(c.title)) {
    cng(NCryptCreatePersistedKey(provider, &h, c.algorithm, name.c_str(), 0, NCRYPT_MACHINE_KEY_FLAG), "NCryptCreatePersistedKey");
    try {
      DWORD bits = c.bits, usage = NCRYPT_ALLOW_SIGNING_FLAG;
      cng(NCryptSetProperty(h, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&bits), sizeof bits, 0), "uzunluk");
      cng(NCryptSetProperty(h, NCRYPT_KEY_USAGE_PROPERTY, reinterpret_cast<PBYTE>(&usage), sizeof usage, 0), "kullanım");
      cng(NCryptFinalizeKey(h, 0), "NCryptFinalizeKey");
      finalized = true;
    } catch (...) { NCryptFreeObject(h); throw; }
  }
  TemporaryKey(const TemporaryKey&) = delete; TemporaryKey& operator=(const TemporaryKey&) = delete;
  ~TemporaryKey() {
    if (finalized && NCryptDeleteKey(h, 0) != ERROR_SUCCESS)
      std::printf("UYARI: anahtar silinemedi: %s\n", bridge::utf8(name).c_str());
  }
};
// Modüle köprüden bağımsız erişim. Modül köprü tarafından zaten başlatılmıştır; burada
// kapatılmaz (C_Finalize yok), çünkü köprü onu kullanmaya devam eder.
struct Direct {
  CK_FUNCTION_LIST_PTR f = nullptr; CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
  Direct(const std::wstring& path, const std::string& label) {
    const auto module = LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (!module) throw std::runtime_error("PKCS#11 modülü yüklenemedi");
    const auto get = reinterpret_cast<CK_C_GetFunctionList>(reinterpret_cast<void*>(GetProcAddress(module, "C_GetFunctionList")));
    if (!get) throw std::runtime_error("C_GetFunctionList yok");
    p11(get(&f), "C_GetFunctionList");
    CK_ULONG count = 0; p11(f->C_GetSlotList(CK_TRUE, nullptr, &count), "C_GetSlotList");
    std::vector<CK_SLOT_ID> slots(count); p11(f->C_GetSlotList(CK_TRUE, slots.data(), &count), "C_GetSlotList");
    for (CK_ULONG i = 0; i < count && i < slots.size(); ++i) {
      CK_TOKEN_INFO info{}; p11(f->C_GetTokenInfo(slots[i], &info), "C_GetTokenInfo");
      std::string text(reinterpret_cast<const char*>(info.label), sizeof info.label);
      text.erase(text.find_last_not_of(' ') + 1);
      if (text == label) { p11(f->C_OpenSession(slots[i], CKF_SERIAL_SESSION, nullptr, nullptr, &session), "C_OpenSession"); return; }
    }
    throw std::runtime_error("token bulunamadı");
  }
  Direct(const Direct&) = delete; Direct& operator=(const Direct&) = delete;
  ~Direct() { if (session != CK_INVALID_HANDLE) f->C_CloseSession(session); }
  std::vector<CK_OBJECT_HANDLE> find(CK_ATTRIBUTE* attributes, CK_ULONG count) {
    p11(f->C_FindObjectsInit(session, attributes, count), "C_FindObjectsInit");
    std::vector<CK_OBJECT_HANDLE> out; CK_OBJECT_HANDLE batch[64]; CK_ULONG n = 0; CK_RV rv;
    while ((rv = f->C_FindObjects(session, batch, 64, &n)) == CKR_OK && n) out.insert(out.end(), batch, batch + n);
    f->C_FindObjectsFinal(session); p11(rv, "C_FindObjects"); return out;
  }
  CK_OBJECT_HANDLE private_key(const Bytes& id) {
    CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE a[] = {{CKA_CLASS, &cls, sizeof cls}, {CKA_ID, const_cast<unsigned char*>(id.data()), static_cast<CK_ULONG>(id.size())}};
    const auto found = find(a, 2);
    if (found.size() != 1) throw std::runtime_error("özel anahtar bulunamadı");
    return found.front();
  }
};
double percentile(std::vector<double> v, double p) {
  std::sort(v.begin(), v.end());
  return v[static_cast<std::size_t>(p * static_cast<double>(v.size() - 1) + 0.5)];
}
void measure(const Case& c, int rounds, Provider& provider, pkcs11::Backend& backend, Direct& direct) {
  const TemporaryKey key(provider.h, c);
  const auto info = backend.open(bridge::utf8(key.name));
  const bool rsa = info.type == CKK_RSA;
  const auto object = direct.private_key(info.id);
  const DWORD signature_size = static_cast<DWORD>(info.signature_size());
  // RSA PKCS#1 v1.5'te doğrudan yol da köprü gibi DigestInfo önekini kendisi ekler.
  const Bytes prefix = rsa ? pkcs11::unhex("3031300d060960864801650304020105000420") : Bytes{};
  CK_MECHANISM mechanism{rsa ? CKM_RSA_PKCS : CKM_ECDSA, nullptr, 0};
  BCRYPT_PKCS1_PADDING_INFO pkcs1{c.cng_digest};
  void* padding = rsa ? &pkcs1 : nullptr; const DWORD flags = rsa ? NCRYPT_PAD_PKCS1_FLAG : 0;
  Bytes hash(c.hash_size, 0x42);
  std::array<Bytes, paths> signature; signature.fill(Bytes(signature_size));
  LARGE_INTEGER frequency; QueryPerformanceFrequency(&frequency);
  auto timed = [&](int path) {
    LARGE_INTEGER start, end; QueryPerformanceCounter(&start);
    if (path == 0) {
      Bytes input = prefix; input.insert(input.end(), hash.begin(), hash.end());
      CK_ULONG size = signature_size;
      p11(direct.f->C_SignInit(direct.session, &mechanism, object), "C_SignInit");
      p11(direct.f->C_Sign(direct.session, input.data(), static_cast<CK_ULONG>(input.size()), signature[0].data(), &size), "C_Sign");
    } else if (path == 1) {
      signature[1] = backend.sign(info, c.digest, rsa ? "PKCS1" : "", 0, hash);
    } else {
      DWORD size = 0;
      cng(NCryptSignHash(key.h, padding, hash.data(), static_cast<DWORD>(hash.size()), signature[2].data(), signature_size, &size, flags | NCRYPT_SILENT_FLAG), "NCryptSignHash");
    }
    QueryPerformanceCounter(&end);
    return static_cast<double>(end.QuadPart - start.QuadPart) * 1000.0 / static_cast<double>(frequency.QuadPart);
  };
  std::array<std::vector<double>, paths> times;
  for (int round = -warmup; round < rounds; ++round) {
    hash[0] = static_cast<unsigned char>(round); hash[1] = static_cast<unsigned char>(round >> 8);
    // Sıra her turda döner; böylece hiçbir yol hep aynı konumda ölçülmez.
    for (int i = 0; i < paths; ++i) {
      const int path = (i + round + warmup) % paths;
      const double ms = timed(path);
      if (round >= 0) times[static_cast<std::size_t>(path)].push_back(ms);
    }
  }
  // Hızlı ama yanlış bir imza ölçülmüş olmasın: her yolun son imzası açık anahtarla doğrulanır.
  for (auto& s : signature)
    cng(NCryptVerifySignature(key.h, padding, hash.data(), static_cast<DWORD>(hash.size()), s.data(), static_cast<DWORD>(s.size()), flags), "imza doğrulama");
  double mid[paths], high[paths];
  for (int i = 0; i < paths; ++i) { mid[i] = percentile(times[static_cast<std::size_t>(i)], 0.5); high[i] = percentile(times[static_cast<std::size_t>(i)], 0.95); }
  std::printf("| %-8s | %8.3f | %8.3f | %8.3f | %8.3f | %8.3f | %8.3f | %8.3f |\n", c.title, mid[0], mid[1], mid[2], mid[2] - mid[0], high[0], high[1], high[2]);
  std::fflush(stdout);
}
}
int main(int argc, char** argv) {
  SetConsoleOutputCP(CP_UTF8);
  const int rounds = argc > 1 ? std::atoi(argv[1]) : default_rounds;
  if (argc > 2 || rounds < 10 || rounds > 100000) { std::printf("kullanım: bridge-sign-benchmark [tur sayısı, 10-100000]\n"); return 2; }
  try {
    const auto path = setting(L"ModulePath"); const auto label = bridge::utf8(setting(L"TokenLabel"));
    Provider provider;
    pkcs11::Backend backend(bridge::utf8(path), label);
    Direct direct(path, label);
    std::printf("Modül: %s\nToken: %s\nHer yol için imza sayısı: %d (ısınma: %d)\n", bridge::utf8(path).c_str(), label.c_str(), rounds, warmup);
    std::printf("PIN penceresi açılırsa PIN'i girin. Ölçüm birkaç dakika sürebilir, bitene kadar kapatmayın.\n\n");
    std::printf("Süreler milisaniye. Ortanca: imzaların yarısı bundan kısa sürdü. %%95: imzaların %%95'i bundan kısa sürdü.\n\n");
    std::printf("| Anahtar  | Doğrudan | Arka uç  | Köprü    | Fark     | Doğ. %%95 | Arka %%95 | Köprü %%95 |\n");
    std::printf("|----------|----------|----------|----------|----------|----------|----------|----------|\n");
    for (const auto& c : cases) measure(c, rounds, provider, backend, direct);
    // Köprü her imzada anahtarı yeniden aradığı için token'daki nesne sayısı süreyi etkileyebilir.
    std::printf("\nToken'daki nesne sayısı (ölçüm anahtarları hariç): %zu\nÖlçüm bitti, ölçüm anahtarları silindi.\n", direct.find(nullptr, 0).size());
    return 0;
  } catch (const std::exception& e) { std::printf("HATA: %s\n", e.what()); return 1; }
}
