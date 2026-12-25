// PKCS11 CNG Bridge örnek uygulaması.
//
// Bu program PKCS#11'i hiç bilmez: PKCS#11 başlığı ya da köprünün kütüphanesi kullanılmaz.
// Sıradan bir Windows uygulaması gibi yalnızca CNG'yi (NCrypt/BCrypt) çağırır. Anahtar
// üretme ve imza istekleri, kurulu "PKCS11 CNG Bridge" sağlayıcısı üzerinden token'a gider;
// özel anahtar token'dan hiç çıkmaz.
#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <commctrl.h>
#include <commdlg.h>
#include <cwchar>
#include <fstream>
#include <algorithm>
#include <iterator>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

// Düğmelerin ve listenin modern Windows görünümünde çizilmesi için common controls v6.
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

namespace {

// Uygulamanın bildiği tek şey sağlayıcının adı.
constexpr wchar_t kProvider[] = L"PKCS11 CNG Bridge";
constexpr wchar_t kTitle[] = L"PKCS11 CNG Bridge – Örnek Uygulama";

// Arka plan thread'inden pencereye gönderilen mesajlar.
constexpr UINT kLogMessage = WM_APP + 1;   // lParam: std::wstring* (kayıt satırı)
constexpr UINT kKeysMessage = WM_APP + 2;  // lParam: std::vector<KeyInfo>* (yeni liste)
constexpr UINT kDoneMessage = WM_APP + 3;  // işlem bitti, düğmeler açılır

enum Control : int {
  kRefresh = 100, kList, kKeysGroup, kGenerateGroup, kNameLabel, kName, kTypeLabel, kType,
  kGenerate, kSignGroup, kBrowse, kFile, kHashLabel, kHash, kSign, kLogGroup, kLog, kProviderLabel
};

// Köprü anahtarları listelerken kalıcı bir ad verir (token'daki anahtar kimliği, hex).
// Üretirken yazılan ad ise token'a etiket olarak kaydedilir ve CNG listesinde görünmez;
// bu yüzden bu oturumda üretilen anahtarların verilen adlarını uygulama kendisi hatırlar.
struct KeyInfo {
  std::wstring name, algorithm, given;
  DWORD bits = 0, usage = 0;
};

struct KeyType { const wchar_t* label; const wchar_t* algorithm; DWORD bits; };
constexpr KeyType kKeyTypes[] = {
    {L"RSA 2048", BCRYPT_RSA_ALGORITHM, 2048},           {L"RSA 3072", BCRYPT_RSA_ALGORITHM, 3072},
    {L"RSA 4096", BCRYPT_RSA_ALGORITHM, 4096},           {L"ECDSA P-256", BCRYPT_ECDSA_P256_ALGORITHM, 256},
    {L"ECDSA P-384", BCRYPT_ECDSA_P384_ALGORITHM, 384}, {L"ECDSA P-521", BCRYPT_ECDSA_P521_ALGORITHM, 521}};

struct HashType { const wchar_t* label; const wchar_t* algorithm; DWORD size; };
constexpr HashType kHashTypes[] = {
    {L"SHA-256", BCRYPT_SHA256_ALGORITHM, 32}, {L"SHA-384", BCRYPT_SHA384_ALGORITHM, 48},
    {L"SHA-512", BCRYPT_SHA512_ALGORITHM, 64}};

std::wstring hex(DWORD value) {
  wchar_t text[16];
  swprintf_s(text, L"0x%08X", value);
  return text;
}

std::wstring hex_bytes(const BYTE* data, size_t count) {
  std::wstring text;
  wchar_t pair[3];
  for (size_t i = 0; i < count; ++i) { swprintf_s(pair, L"%02x", data[i]); text += pair; }
  return text;
}

// CNG hata kodunu kullanıcının anlayacağı Türkçe metne çevirir.
std::wstring describe(SECURITY_STATUS status) {
  switch (status) {
    case NTE_USER_CANCELLED: return L"PIN girişi iptal edildi";
    case NTE_EXISTS: return L"Bu adla bir anahtar zaten var";
    case NTE_BAD_KEYSET: return L"Anahtar bulunamadı";
    case NTE_INVALID_PARAMETER: return L"Geçersiz parametre";
    case NTE_NOT_SUPPORTED: return L"Desteklenmiyor";
    case NTE_BAD_PROVIDER:
    case NTE_PROV_DLL_NOT_FOUND: return L"Köprü kurulu değil (scripts\\install.ps1 ile kurun)";
    case SCARD_W_WRONG_CHV: return L"PIN yanlış";
    case SCARD_W_CHV_BLOCKED: return L"PIN kilitlendi";
    case NTE_DEVICE_NOT_READY: return L"Token takılı değil ya da hazır değil";
    default: break;
  }
  wchar_t* text = nullptr;
  FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                 nullptr, static_cast<DWORD>(status), 0, reinterpret_cast<LPWSTR>(&text), 0, nullptr);
  std::wstring result = text ? text : L"Bilinmeyen hata";
  if (text) LocalFree(text);
  while (!result.empty() && (result.back() == L'\n' || result.back() == L'\r' || result.back() == L' ')) result.pop_back();
  return result;
}

// İşlem kaydına yazıldıktan sonra fırlatılır; işlemi durdurmak için kullanılır.
struct Stop {};

// NCrypt handle'larını kapsam bitince serbest bırakır.
struct NCryptObject {
  NCRYPT_HANDLE handle = 0;
  NCryptObject() = default;
  NCryptObject(const NCryptObject&) = delete;
  NCryptObject& operator=(const NCryptObject&) = delete;
  ~NCryptObject() { if (handle) NCryptFreeObject(handle); }
};

// BCrypt algoritma ve anahtar handle'ları için aynı iş.
struct BCryptAlgorithm {
  BCRYPT_ALG_HANDLE handle = nullptr;
  BCryptAlgorithm() = default;
  BCryptAlgorithm(const BCryptAlgorithm&) = delete;
  BCryptAlgorithm& operator=(const BCryptAlgorithm&) = delete;
  ~BCryptAlgorithm() { if (handle) BCryptCloseAlgorithmProvider(handle, 0); }
};
struct BCryptKey {
  BCRYPT_KEY_HANDLE handle = nullptr;
  BCryptKey() = default;
  BCryptKey(const BCryptKey&) = delete;
  BCryptKey& operator=(const BCryptKey&) = delete;
  ~BCryptKey() { if (handle) BCryptDestroyKey(handle); }
};

// Arka plan işinin pencereyle konuştuğu yer: kayıt satırlarını ve sonuçları pencereye yollar.
class Worker {
 public:
  explicit Worker(HWND window) : window_(window) {}

  void log(std::wstring line) const { post(kLogMessage, new std::wstring(std::move(line))); }

  void keys(std::vector<KeyInfo> list) const { post(kKeysMessage, new std::vector<KeyInfo>(std::move(list))); }

  // Bir CNG çağrısının sonucunu kayda yazar; başarısızsa işlemi durdurur.
  void check(const std::wstring& call, SECURITY_STATUS status, const std::wstring& detail = {}) const {
    if (status != ERROR_SUCCESS) {
      log(call + L" → HATA " + hex(static_cast<DWORD>(status)) + L": " + describe(status));
      throw Stop{};
    }
    log(call + L" → başarılı" + (detail.empty() ? L"" : L" (" + detail + L")"));
  }

  // BCrypt NTSTATUS döndürür; negatif değerler hatadır.
  void check_nt(const std::wstring& call, NTSTATUS status, const std::wstring& detail = {}) const {
    if (!BCRYPT_SUCCESS(status)) {
      log(call + L" → HATA " + hex(static_cast<DWORD>(status)));
      throw Stop{};
    }
    log(call + L" → başarılı" + (detail.empty() ? L"" : L" (" + detail + L")"));
  }

  [[noreturn]] void fail(const std::wstring& message) const {
    log(L"HATA: " + message);
    throw Stop{};
  }

 private:
  template <class T> void post(UINT message, T* payload) const {
    // Pencere kapanmışsa mesaj gitmez; o durumda veriyi burada siliyoruz.
    if (!PostMessageW(window_, message, 0, reinterpret_cast<LPARAM>(payload))) delete payload;
  }
  HWND window_;
};

void open_provider(const Worker& w, NCryptObject& provider) {
  w.check(L"NCryptOpenStorageProvider(\"" + std::wstring(kProvider) + L"\")",
          NCryptOpenStorageProvider(&provider.handle, kProvider, 0));
}

std::wstring string_property(NCRYPT_HANDLE object, LPCWSTR property) {
  wchar_t value[128]{};
  DWORD size = 0;
  if (NCryptGetProperty(object, property, reinterpret_cast<PBYTE>(value), sizeof value - sizeof(wchar_t), &size, 0) != ERROR_SUCCESS) return {};
  return value;
}

DWORD number_property(NCRYPT_HANDLE object, LPCWSTR property) {
  DWORD value = 0, size = 0;
  if (NCryptGetProperty(object, property, reinterpret_cast<PBYTE>(&value), sizeof value, &size, 0) != ERROR_SUCCESS) return 0;
  return value;
}

// Token'daki anahtarları CNG üzerinden listeler.
std::vector<KeyInfo> list_keys(const Worker& w) {
  NCryptObject provider;
  open_provider(w, provider);
  std::vector<KeyInfo> keys;
  NCryptKeyName* name = nullptr;
  PVOID state = nullptr;
  SECURITY_STATUS status;
  while ((status = NCryptEnumKeys(provider.handle, nullptr, &name, &state, NCRYPT_MACHINE_KEY_FLAG)) == ERROR_SUCCESS) {
    KeyInfo info;
    info.name = name->pszName;
    info.algorithm = name->pszAlgid ? name->pszAlgid : L"";
    NCryptFreeBuffer(name);
    name = nullptr;
    // Her anahtarı açıp özelliklerini okuyoruz.
    NCryptObject key;
    if (NCryptOpenKey(provider.handle, &key.handle, info.name.c_str(), 0, NCRYPT_MACHINE_KEY_FLAG) == ERROR_SUCCESS) {
      const auto algorithm = string_property(key.handle, NCRYPT_ALGORITHM_PROPERTY);
      if (!algorithm.empty()) info.algorithm = algorithm;
      info.bits = number_property(key.handle, NCRYPT_LENGTH_PROPERTY);
      info.usage = number_property(key.handle, NCRYPT_KEY_USAGE_PROPERTY);
    }
    keys.push_back(std::move(info));
  }
  if (state) NCryptFreeBuffer(state);
  if (status != NTE_NO_MORE_ITEMS) w.check(L"NCryptEnumKeys", status);
  w.log(L"NCryptEnumKeys + NCryptOpenKey + NCryptGetProperty → " + std::to_wstring(keys.size()) + L" anahtar bulundu");
  return keys;
}

// Token'da yeni bir imza anahtarı üretir.
void generate_key(const Worker& w, const std::wstring& name, const KeyType& type) {
  NCryptObject provider;
  open_provider(w, provider);
  NCryptObject key;
  w.check(L"NCryptCreatePersistedKey(" + std::wstring(type.algorithm) + L", \"" + name + L"\")",
          NCryptCreatePersistedKey(provider.handle, &key.handle, type.algorithm, name.c_str(), 0, NCRYPT_MACHINE_KEY_FLAG));
  if (wcscmp(type.algorithm, BCRYPT_RSA_ALGORITHM) == 0) {
    DWORD bits = type.bits;
    w.check(L"NCryptSetProperty(Length)",
            NCryptSetProperty(key.handle, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&bits), sizeof bits, 0),
            std::to_wstring(bits) + L" bit");
  }
  DWORD usage = NCRYPT_ALLOW_SIGNING_FLAG;
  w.check(L"NCryptSetProperty(Key Usage)",
          NCryptSetProperty(key.handle, NCRYPT_KEY_USAGE_PROPERTY, reinterpret_cast<PBYTE>(&usage), sizeof usage, 0), L"imza");
  w.log(L"NCryptFinalizeKey çağrılıyor… (token PIN isteyebilir)");
  w.check(L"NCryptFinalizeKey", NCryptFinalizeKey(key.handle, 0), L"anahtar token'da üretildi");
}

std::vector<BYTE> read_file(const Worker& w, const std::wstring& path) {
  std::ifstream file(path, std::ios::binary);
  if (!file) w.fail(L"Dosya açılamadı: " + path);
  std::vector<BYTE> data((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
  if (file.bad()) w.fail(L"Dosya okunamadı: " + path);
  return data;
}

// Dosyayı seçilen anahtarla imzalar, imzayı <dosya>.sig olarak kaydeder ve açık anahtarla kontrol eder.
void sign_file(const Worker& w, const std::wstring& key_name, const std::wstring& path, const HashType& hash) {
  const auto data = read_file(w, path);
  w.log(L"Dosya okundu: " + path + L" (" + std::to_wstring(data.size()) + L" bayt)");

  // 1. Özet bilgisayarda hesaplanır; token'a yalnızca özet gider.
  std::vector<BYTE> digest(hash.size);
  {
    BCryptAlgorithm algorithm;
    w.check_nt(L"BCryptOpenAlgorithmProvider(" + std::wstring(hash.label) + L")",
               BCryptOpenAlgorithmProvider(&algorithm.handle, hash.algorithm, nullptr, 0));
    const auto status = BCryptHash(algorithm.handle, nullptr, 0, const_cast<PUCHAR>(data.data()),
                                   static_cast<ULONG>(data.size()), digest.data(), hash.size);
    w.check_nt(L"BCryptHash", status, L"özet: " + hex_bytes(digest.data(), 8) + L"…");
  }

  // 2. İmza köprü üzerinden token'da atılır.
  NCryptObject provider;
  open_provider(w, provider);
  NCryptObject key;
  w.check(L"NCryptOpenKey(\"" + key_name + L"\")",
          NCryptOpenKey(provider.handle, &key.handle, key_name.c_str(), 0, NCRYPT_MACHINE_KEY_FLAG));
  const auto algorithm = string_property(key.handle, NCRYPT_ALGORITHM_PROPERTY);
  const bool rsa = algorithm == BCRYPT_RSA_ALGORITHM;
  BCRYPT_PKCS1_PADDING_INFO pkcs1{hash.algorithm};
  void* padding = rsa ? &pkcs1 : nullptr;
  const DWORD flags = rsa ? NCRYPT_PAD_PKCS1_FLAG : 0;
  DWORD size = 0;
  // Önce çağrı yapılır, sonra boyut kayda yazılır; aynı satırda olursa boyut çağrıdan önce okunabiliyor.
  SECURITY_STATUS status = NCryptSignHash(key.handle, padding, digest.data(), hash.size, nullptr, 0, &size, flags);
  w.check(L"NCryptSignHash (boyut sorgusu)", status, std::to_wstring(size) + L" bayt");
  std::vector<BYTE> signature(size);
  w.log(L"NCryptSignHash çağrılıyor… (token PIN isteyebilir)");
  status = NCryptSignHash(key.handle, padding, digest.data(), hash.size, signature.data(), size, &size, flags);
  w.check(L"NCryptSignHash", status,
          std::wstring(rsa ? L"RSA PKCS#1" : L"ECDSA") + L" imzası token'da üretildi, " + std::to_wstring(size) + L" bayt");
  signature.resize(size);

  const auto output = path + L".sig";
  {
    std::ofstream file(output, std::ios::binary | std::ios::trunc);
    file.write(reinterpret_cast<const char*>(signature.data()), static_cast<std::streamsize>(signature.size()));
    if (!file) w.fail(L"İmza dosyası yazılamadı: " + output);
  }
  w.log(L"İmza kaydedildi: " + output);

  // 3. Kontrol: açık anahtar dışa aktarılır, imza token kullanılmadan BCrypt ile doğrulanır.
  DWORD blob_size = 0;
  w.check(L"NCryptExportKey(BCRYPT_PUBLIC_KEY_BLOB) (boyut sorgusu)",
          NCryptExportKey(key.handle, 0, BCRYPT_PUBLIC_KEY_BLOB, nullptr, nullptr, 0, &blob_size, 0));
  std::vector<BYTE> blob(blob_size);
  w.check(L"NCryptExportKey(BCRYPT_PUBLIC_KEY_BLOB)",
          NCryptExportKey(key.handle, 0, BCRYPT_PUBLIC_KEY_BLOB, nullptr, blob.data(), blob_size, &blob_size, 0),
          L"yalnızca açık anahtar");
  BCryptAlgorithm public_algorithm;
  w.check_nt(L"BCryptOpenAlgorithmProvider(" + algorithm + L")",
             BCryptOpenAlgorithmProvider(&public_algorithm.handle, algorithm.c_str(), nullptr, 0));
  BCryptKey public_key;
  w.check_nt(L"BCryptImportKeyPair",
             BCryptImportKeyPair(public_algorithm.handle, nullptr, rsa ? BCRYPT_RSAPUBLIC_BLOB : BCRYPT_ECCPUBLIC_BLOB,
                                 &public_key.handle, blob.data(), blob_size, 0));
  const auto verified = BCryptVerifySignature(public_key.handle, padding, digest.data(), hash.size, signature.data(),
                                              static_cast<ULONG>(signature.size()), rsa ? BCRYPT_PAD_PKCS1 : 0);
  if (!BCRYPT_SUCCESS(verified)) w.fail(L"İmza açık anahtarla doğrulanamadı (" + hex(static_cast<DWORD>(verified)) + L")");
  w.log(L"BCryptVerifySignature → başarılı: imza açık anahtarla doğrulandı (token kullanılmadan)");
}

// Arka plan işini başlatır; iş bitince pencereye kDoneMessage gider.
template <class Job> void run(HWND window, Job job) {
  std::thread([window, job = std::move(job)] {
    const Worker w(window);
    try {
      job(w);
    } catch (const Stop&) {
      w.log(L"İşlem durdu.");
    } catch (...) {
      w.log(L"HATA: beklenmeyen bir sorun oluştu. İşlem durdu.");
    }
    PostMessageW(window, kDoneMessage, 0, 0);
  }).detach();
}

// ---- Pencere ----

struct App {
  HWND window = nullptr;
  HFONT font = nullptr;
  UINT dpi = 96;
  bool busy = false;
  std::wstring file;
  std::vector<KeyInfo> keys;
  std::map<std::wstring, std::wstring> given;  // CNG adı → bu oturumda verilen ad
};
App app;

int scale(int value) { return MulDiv(value, static_cast<int>(app.dpi), 96); }
HWND item(int id) { return GetDlgItem(app.window, id); }

HWND add(const wchar_t* type, const wchar_t* text, DWORD style, int id, DWORD ex_style = 0) {
  HWND control = CreateWindowExW(ex_style, type, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, app.window,
                                 reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
  SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(app.font), TRUE);
  return control;
}

void append_log(const std::wstring& line) {
  SYSTEMTIME now;
  GetLocalTime(&now);
  wchar_t stamp[16];
  swprintf_s(stamp, L"[%02u:%02u:%02u] ", now.wHour, now.wMinute, now.wSecond);
  HWND log = item(kLog);
  const auto end = GetWindowTextLengthW(log);
  SendMessageW(log, EM_SETSEL, static_cast<WPARAM>(end), static_cast<LPARAM>(end));
  const auto text = stamp + line + L"\r\n";
  SendMessageW(log, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text.c_str()));
}

void set_busy(bool busy) {
  app.busy = busy;
  for (const int id : {kRefresh, kGenerate, kBrowse, kSign}) EnableWindow(item(id), !busy);
  SetWindowTextW(app.window, busy ? (std::wstring(kTitle) + L" (çalışıyor…)").c_str() : kTitle);
}

std::wstring usage_text(DWORD usage) {
  std::wstring text;
  if (usage & NCRYPT_ALLOW_SIGNING_FLAG) text = L"İmza";
  if (usage & NCRYPT_ALLOW_DECRYPT_FLAG) text += text.empty() ? L"Şifre çözme" : L", Şifre çözme";
  return text.empty() ? L"-" : text;
}

void show_keys() {
  HWND list = item(kList);
  ListView_DeleteAllItems(list);
  for (size_t i = 0; i < app.keys.size(); ++i) {
    const auto& k = app.keys[i];
    LVITEMW row{};
    row.mask = LVIF_TEXT;
    row.iItem = static_cast<int>(i);
    row.pszText = const_cast<LPWSTR>(k.name.c_str());
    ListView_InsertItem(list, &row);
    auto given = k.given.empty() ? std::wstring(L"-") : k.given;
    auto bits = k.bits ? std::to_wstring(k.bits) : std::wstring(L"-");
    auto usage = usage_text(k.usage);
    ListView_SetItemText(list, static_cast<int>(i), 1, given.data());
    ListView_SetItemText(list, static_cast<int>(i), 2, const_cast<LPWSTR>(k.algorithm.c_str()));
    ListView_SetItemText(list, static_cast<int>(i), 3, bits.data());
    ListView_SetItemText(list, static_cast<int>(i), 4, usage.data());
  }
}

void refresh() {
  set_busy(true);
  append_log(L"— Anahtarlar listeleniyor —");
  run(app.window, [](const Worker& w) { w.keys(list_keys(w)); });
}

void generate() {
  wchar_t buffer[256]{};
  GetWindowTextW(item(kName), buffer, 256);
  std::wstring name = buffer;
  while (!name.empty() && name.back() == L' ') name.pop_back();
  while (!name.empty() && name.front() == L' ') name.erase(name.begin());
  if (name.empty()) {
    MessageBoxW(app.window, L"Yeni anahtar için bir ad yazın (örn. demo-rsa).", kTitle, MB_ICONINFORMATION);
    return;
  }
  const auto index = static_cast<int>(SendMessageW(item(kType), CB_GETCURSEL, 0, 0));
  const KeyType& type = kKeyTypes[index < 0 ? 0 : index];
  // Üretimden önceki adlar: üretimden sonra listede yeni çıkan anahtar, bizim ürettiğimizdir.
  std::vector<std::wstring> before;
  for (const auto& k : app.keys) before.push_back(k.name);
  set_busy(true);
  append_log(L"— Anahtar üretiliyor: " + name + L", " + type.label + L" —");
  run(app.window, [name, &type, before = std::move(before)](const Worker& w) {
    generate_key(w, name, type);
    auto keys = list_keys(w);
    KeyInfo* added = nullptr;
    int count = 0;
    for (auto& k : keys)
      if (std::find(before.begin(), before.end(), k.name) == before.end()) { added = &k; ++count; }
    if (count == 1) {
      added->given = name;
      w.log(L"\"" + name + L"\" adıyla üretilen anahtarın CNG'deki kalıcı adı: " + added->name +
            L" (verilen ad token'a etiket olarak kaydedildi)");
    }
    w.keys(std::move(keys));
  });
}

void browse() {
  wchar_t path[MAX_PATH]{};
  OPENFILENAMEW dialog{};
  dialog.lStructSize = sizeof dialog;
  dialog.hwndOwner = app.window;
  dialog.lpstrFilter = L"Tüm dosyalar\0*.*\0";
  dialog.lpstrFile = path;
  dialog.nMaxFile = MAX_PATH;
  dialog.lpstrTitle = L"İmzalanacak dosyayı seçin";
  dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER;
  if (!GetOpenFileNameW(&dialog)) return;
  app.file = path;
  SetWindowTextW(item(kFile), path);
}

void sign() {
  const int selected = ListView_GetNextItem(item(kList), -1, LVNI_SELECTED);
  if (selected < 0 || selected >= static_cast<int>(app.keys.size())) {
    MessageBoxW(app.window, L"Önce listeden imza için bir anahtar seçin.", kTitle, MB_ICONINFORMATION);
    return;
  }
  if (app.file.empty()) {
    MessageBoxW(app.window, L"Önce \"Dosya seç…\" ile imzalanacak dosyayı seçin.", kTitle, MB_ICONINFORMATION);
    return;
  }
  const auto& key = app.keys[static_cast<size_t>(selected)];
  if (key.usage && !(key.usage & NCRYPT_ALLOW_SIGNING_FLAG)) {
    MessageBoxW(app.window, L"Seçilen anahtar imza için değil, şifre çözme için üretilmiş.", kTitle, MB_ICONINFORMATION);
    return;
  }
  const auto index = static_cast<int>(SendMessageW(item(kHash), CB_GETCURSEL, 0, 0));
  const HashType& hash = kHashTypes[index < 0 ? 0 : index];
  set_busy(true);
  append_log(L"— İmzalanıyor: " + key.name + L", " + hash.label + L" —");
  run(app.window, [name = key.name, file = app.file, &hash](const Worker& w) { sign_file(w, name, file, hash); });
}

void create_controls() {
  add(WC_STATICW, (L"Sağlayıcı: " + std::wstring(kProvider)).c_str(), SS_CENTERIMAGE, kProviderLabel);
  add(WC_BUTTONW, L"Yenile", BS_PUSHBUTTON | WS_TABSTOP, kRefresh);

  add(WC_BUTTONW, L"Token'daki anahtarlar", BS_GROUPBOX, kKeysGroup);
  HWND list = add(WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP, kList, WS_EX_CLIENTEDGE);
  ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
  const struct { const wchar_t* title; int width; } columns[] = {
      {L"Anahtar adı (CNG)", 250}, {L"Verilen ad", 120}, {L"Algoritma", 110}, {L"Uzunluk (bit)", 90}, {L"Kullanım", 110}};
  for (int i = 0; i < 5; ++i) {
    LVCOLUMNW column{};
    column.mask = LVCF_TEXT | LVCF_WIDTH;
    column.pszText = const_cast<LPWSTR>(columns[i].title);
    column.cx = scale(columns[i].width);
    ListView_InsertColumn(list, i, &column);
  }

  add(WC_BUTTONW, L"Yeni anahtar (token'da üretilir)", BS_GROUPBOX, kGenerateGroup);
  add(WC_STATICW, L"Ad:", SS_CENTERIMAGE, kNameLabel);
  HWND name = add(WC_EDITW, L"", ES_AUTOHSCROLL | WS_TABSTOP, kName, WS_EX_CLIENTEDGE);
  SendMessageW(name, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"örn. demo-rsa"));
  add(WC_STATICW, L"Tür:", SS_CENTERIMAGE, kTypeLabel);
  HWND type = add(WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, kType);
  for (const auto& t : kKeyTypes) SendMessageW(type, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(t.label));
  SendMessageW(type, CB_SETCURSEL, 0, 0);
  add(WC_BUTTONW, L"Üret", BS_PUSHBUTTON | WS_TABSTOP, kGenerate);

  add(WC_BUTTONW, L"Dosya imzala (listeden bir anahtar seçin)", BS_GROUPBOX, kSignGroup);
  add(WC_BUTTONW, L"Dosya seç…", BS_PUSHBUTTON | WS_TABSTOP, kBrowse);
  add(WC_STATICW, L"(dosya seçilmedi)", SS_CENTERIMAGE | SS_PATHELLIPSIS, kFile);
  add(WC_STATICW, L"Özet:", SS_CENTERIMAGE, kHashLabel);
  HWND hash = add(WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, kHash);
  for (const auto& h : kHashTypes) SendMessageW(hash, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(h.label));
  SendMessageW(hash, CB_SETCURSEL, 0, 0);
  add(WC_BUTTONW, L"İmzala", BS_PUSHBUTTON | WS_TABSTOP, kSign);

  add(WC_BUTTONW, L"İşlem kaydı (uygulamanın yaptığı CNG çağrıları)", BS_GROUPBOX, kLogGroup);
  HWND log = add(WC_EDITW, L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, kLog, WS_EX_CLIENTEDGE);
  // Varsayılan 32K karakter sınırını kaldırıyoruz; uzun bir gösterimde kayıt kesilmesin.
  SendMessageW(log, EM_SETLIMITTEXT, 0, 0);
}

void place(int id, int x, int y, int width, int height) {
  SetWindowPos(item(id), nullptr, x, y, width < 0 ? 0 : width, height < 0 ? 0 : height, SWP_NOZORDER | SWP_NOACTIVATE);
}

// Pencere boyutu değişince kontrolleri yeniden yerleştirir.
void layout(int width, int height) {
  const int m = scale(12), row = scale(26), gap = scale(8), caption = scale(22), pad = scale(10), button = scale(100);
  int y = m;
  place(kProviderLabel, m, y, width - 2 * m - button - gap, row);
  place(kRefresh, width - m - button, y, button, row);
  y += row + gap;

  const int small_group = caption + row + pad;
  const int rest = height - y - m - 2 * (small_group + gap) - gap;
  const int keys_height = rest * 55 / 100, log_height = rest - keys_height;
  const int inner_x = m + pad, inner_width = width - 2 * m - 2 * pad;

  place(kKeysGroup, m, y, width - 2 * m, keys_height);
  place(kList, inner_x, y + caption, inner_width, keys_height - caption - pad);
  y += keys_height + gap;

  place(kGenerateGroup, m, y, width - 2 * m, small_group);
  int x = inner_x;
  const int line = y + caption;
  place(kNameLabel, x, line, scale(30), row); x += scale(30);
  place(kName, x, line, scale(200), row); x += scale(200) + scale(16);
  place(kTypeLabel, x, line, scale(36), row); x += scale(36);
  place(kType, x, line, scale(140), scale(200));
  place(kGenerate, inner_x + inner_width - button, line, button, row);
  y += small_group + gap;

  place(kSignGroup, m, y, width - 2 * m, small_group);
  const int sign_line = y + caption, right = inner_x + inner_width;
  place(kBrowse, inner_x, sign_line, scale(110), row);
  place(kSign, right - button, sign_line, button, row);
  place(kHash, right - button - gap - scale(100), sign_line, scale(100), scale(200));
  place(kHashLabel, right - button - gap - scale(100) - scale(44), sign_line, scale(44), row);
  const int file_x = inner_x + scale(110) + gap;
  place(kFile, file_x, sign_line, right - button - gap - scale(144) - gap - file_x, row);
  y += small_group + gap;

  place(kLogGroup, m, y, width - 2 * m, log_height);
  place(kLog, inner_x, y + caption, inner_width, log_height - caption - pad);
}

LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
  switch (message) {
    case WM_CREATE: {
      app.window = window;
      create_controls();
      append_log(L"Bu uygulama PKCS#11 bilmez; yalnızca Windows CNG'yi çağırır. İşlemler \"" +
                 std::wstring(kProvider) + L"\" üzerinden token'da yapılır.");
      refresh();
      return 0;
    }
    case WM_SIZE:
      layout(LOWORD(lparam), HIWORD(lparam));
      return 0;
    case WM_GETMINMAXINFO: {
      auto* info = reinterpret_cast<MINMAXINFO*>(lparam);
      info->ptMinTrackSize = {scale(720), scale(560)};
      return 0;
    }
    case WM_COMMAND:
      if (HIWORD(wparam) == BN_CLICKED && !app.busy) {
        switch (LOWORD(wparam)) {
          case kRefresh: refresh(); break;
          case kGenerate: generate(); break;
          case kBrowse: browse(); break;
          case kSign: sign(); break;
          default: break;
        }
      }
      return 0;
    case kLogMessage: {
      std::unique_ptr<std::wstring> line(reinterpret_cast<std::wstring*>(lparam));
      append_log(*line);
      return 0;
    }
    case kKeysMessage: {
      std::unique_ptr<std::vector<KeyInfo>> keys(reinterpret_cast<std::vector<KeyInfo>*>(lparam));
      // Yeni verilen adları hatırla, daha önce verilenleri yenilenen listeye geri yaz.
      for (auto& k : *keys) {
        if (!k.given.empty()) app.given[k.name] = k.given;
        else if (const auto found = app.given.find(k.name); found != app.given.end()) k.given = found->second;
      }
      app.keys = std::move(*keys);
      show_keys();
      return 0;
    }
    case kDoneMessage:
      set_busy(false);
      return 0;
    case WM_DESTROY:
      PostQuitMessage(0);
      return 0;
    default:
      return DefWindowProcW(window, message, wparam, lparam);
  }
}

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, LPWSTR, int show) {
  // Yüksek çözünürlüklü ekranlarda bulanık görünmemesi için.
  SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
  app.dpi = GetDpiForSystem();

  INITCOMMONCONTROLSEX controls{static_cast<DWORD>(sizeof(INITCOMMONCONTROLSEX)), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES};
  InitCommonControlsEx(&controls);

  NONCLIENTMETRICSW metrics{};
  metrics.cbSize = sizeof metrics;
  SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof metrics, &metrics, 0, app.dpi);
  app.font = CreateFontIndirectW(&metrics.lfMessageFont);

  WNDCLASSEXW type{};
  type.cbSize = sizeof type;
  type.lpfnWndProc = window_proc;
  type.hInstance = instance;
  type.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  type.hIcon = LoadIconW(nullptr, IDI_SHIELD);
  type.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
  type.lpszClassName = L"PKCS11CngBridgeDemo";
  RegisterClassExW(&type);

  HWND window = CreateWindowExW(0, type.lpszClassName, kTitle, WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                                scale(860), scale(680), nullptr, nullptr, instance, nullptr);
  if (!window) return 1;
  ShowWindow(window, show);
  UpdateWindow(window);

  MSG message;
  while (GetMessageW(&message, nullptr, 0, 0) > 0) {
    if (IsDialogMessageW(window, &message)) continue;
    TranslateMessage(&message);
    DispatchMessageW(&message);
  }
  DeleteObject(app.font);
  return static_cast<int>(message.wParam);
}
