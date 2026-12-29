// Yalnızca test için PKCS#11 modülü (Windows eşzamanlılık testleri). Her çağrıyı
// GATE_SHIM_TARGET ortam değişkenindeki gerçek modüle iletir. Test, C_Sign,
// C_GenerateKeyPair ya da C_FindObjectsInit üzerine bir "kapı" kurabilir: kapı kuruluyken
// o fonksiyona gelen çağrılar modülün içinde, test kapıyı açana kadar bekler. Böylece test,
// bir token çağrısının sürdüğü anı zamanlamaya bağlı olmadan kesin olarak bilir.
//
// Testin kullandığı denetim fonksiyonları (GetProcAddress ile alınır):
//   gate_arm(ad)            kapıyı bu fonksiyona kurar; sayaçları sıfırlar
//   gate_wait(n, ms)        en az n çağrı kapıda bekleyene kadar (en çok ms) bekler
//   gate_release()          kapıyı açar ve kaldırır; bekleyenler devam eder
//   gate_entries()          kapı kurulduktan sonra kapıya gelen çağrı sayısı
#include "pkcs11/cryptoki.h"
#include <windows.h>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <string>

// pkcs11.h C_GetFunctionList'i zaten bildiriyor; bağlamayı yeniden bildirmeden dışa aç.
#pragma comment(linker, "/EXPORT:C_GetFunctionList")

namespace {
CK_FUNCTION_LIST_PTR real = nullptr;
CK_FUNCTION_LIST shim{};
std::mutex mutex;
std::condition_variable changed;
std::string armed;     // kapının kurulu olduğu fonksiyon; boşsa kapı yok
long waiting = 0;      // şu an kapıda bekleyen çağrı sayısı
long entries = 0;      // kapı kurulduktan sonra gelen çağrı sayısı

// Kapı bu fonksiyona kuruluysa, kapı açılana kadar bekler.
void pass(const char* function) {
  std::unique_lock<std::mutex> lock(mutex);
  if (armed != function) return;
  ++entries; ++waiting; changed.notify_all();
  changed.wait(lock, [function] { return armed != function; });
  --waiting;
}

CK_C_GetFunctionList load_target() {
  wchar_t path[32768];
  const DWORD n = GetEnvironmentVariableW(L"GATE_SHIM_TARGET", path, 32768);
  if (n == 0 || n >= 32768) return nullptr;
  HMODULE module = LoadLibraryExW(path, nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
  if (!module) return nullptr;
  return reinterpret_cast<CK_C_GetFunctionList>(reinterpret_cast<void*>(GetProcAddress(module, "C_GetFunctionList")));
}

CK_RV sign(CK_SESSION_HANDLE session, CK_BYTE_PTR data, CK_ULONG length, CK_BYTE_PTR signature, CK_ULONG_PTR size) {
  pass("C_Sign");
  return real->C_Sign(session, data, length, signature, size);
}
CK_RV generate_key_pair(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mechanism, CK_ATTRIBUTE_PTR pub, CK_ULONG pub_count,
                        CK_ATTRIBUTE_PTR priv, CK_ULONG priv_count, CK_OBJECT_HANDLE_PTR pub_key, CK_OBJECT_HANDLE_PTR priv_key) {
  pass("C_GenerateKeyPair");
  return real->C_GenerateKeyPair(session, mechanism, pub, pub_count, priv, priv_count, pub_key, priv_key);
}
CK_RV find_objects_init(CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR attributes, CK_ULONG count) {
  pass("C_FindObjectsInit");
  return real->C_FindObjectsInit(session, attributes, count);
}
}  // namespace

extern "C" CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR list) {
  if (!list) return CKR_ARGUMENTS_BAD;
  static std::once_flag once;
  static CK_RV status = CKR_GENERAL_ERROR;
  std::call_once(once, [] {
    const auto get = load_target();
    if (!get || get(&real) != CKR_OK || !real || !real->C_Sign || !real->C_GenerateKeyPair || !real->C_FindObjectsInit) return;
    shim = *real;
    shim.C_GetFunctionList = &C_GetFunctionList;
    shim.C_Sign = &sign;
    shim.C_GenerateKeyPair = &generate_key_pair;
    shim.C_FindObjectsInit = &find_objects_init;
    status = CKR_OK;
  });
  if (status != CKR_OK) return status;
  *list = &shim;
  return CKR_OK;
}

extern "C" __declspec(dllexport) void gate_arm(const char* function) {
  std::lock_guard<std::mutex> lock(mutex);
  armed = function ? function : ""; entries = 0;
}
extern "C" __declspec(dllexport) int gate_wait(long count, unsigned long milliseconds) {
  std::unique_lock<std::mutex> lock(mutex);
  return changed.wait_for(lock, std::chrono::milliseconds(milliseconds), [count] { return waiting >= count; }) ? 1 : 0;
}
extern "C" __declspec(dllexport) void gate_release() {
  std::lock_guard<std::mutex> lock(mutex);
  armed.clear(); changed.notify_all();
}
extern "C" __declspec(dllexport) long gate_entries() {
  std::lock_guard<std::mutex> lock(mutex);
  return entries;
}
