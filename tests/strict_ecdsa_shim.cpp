// Test-only PKCS#11 module. It forwards every call to the module named by the
// STRICT_ECDSA_SHIM_TARGET environment variable, except that CKM_ECDSA input
// longer than the key's curve order is rejected with CKR_DATA_LEN_RANGE, as some
// HSMs do. SoftHSM truncates such input itself, which hides whether the bridge
// truncates; signing through this shim makes that observable.
//
// The real C_SignInit for CKM_ECDSA is deferred to C_Sign, so a rejected input
// never leaves an active operation behind on the real module.
#include "pkcs11/cryptoki.h"
#include <map>
#include <mutex>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
// pkcs11.h already declares C_GetFunctionList; export it without redeclaring linkage.
#pragma comment(linker, "/EXPORT:C_GetFunctionList")
#define SHIM_EXPORT extern "C"
#else
#include <cstdlib>
#include <dlfcn.h>
#define SHIM_EXPORT extern "C"
#endif

namespace {
CK_FUNCTION_LIST_PTR real = nullptr;
CK_FUNCTION_LIST shim{};
std::mutex mutex;

struct Pending {
  CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
  CK_ULONG limit = 0;
  bool started = false;
};
std::map<CK_SESSION_HANDLE, Pending> pending;

CK_C_GetFunctionList load_target() {
#ifdef _WIN32
  wchar_t path[32768];
  const DWORD n = GetEnvironmentVariableW(L"STRICT_ECDSA_SHIM_TARGET", path, 32768);
  if (n == 0 || n >= 32768) return nullptr;
  HMODULE module = LoadLibraryExW(path, nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
  if (!module) return nullptr;
  return reinterpret_cast<CK_C_GetFunctionList>(reinterpret_cast<void*>(GetProcAddress(module, "C_GetFunctionList")));
#else
  const char* path = std::getenv("STRICT_ECDSA_SHIM_TARGET");
  if (!path || !*path) return nullptr;
  void* module = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (!module) return nullptr;
  return reinterpret_cast<CK_C_GetFunctionList>(dlsym(module, "C_GetFunctionList"));
#endif
}

// Largest CKM_ECDSA input the curve order accepts, or 0 for an unknown curve.
CK_ULONG curve_limit(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key) {
  CK_ATTRIBUTE a{CKA_EC_PARAMS, nullptr, 0};
  if (real->C_GetAttributeValue(session, key, &a, 1) != CKR_OK || a.ulValueLen == 0 || a.ulValueLen > 64) return 0;
  std::vector<unsigned char> params(a.ulValueLen); a.pValue = params.data();
  if (real->C_GetAttributeValue(session, key, &a, 1) != CKR_OK) return 0;
  params.resize(a.ulValueLen);
  static const std::vector<unsigned char> p256{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07},
      p384{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22}, p521{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23};
  if (params == p256) return 32;
  if (params == p384) return 48;
  if (params == p521) return 66;
  return 0;
}

CK_RV sign_init(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key) {
  std::lock_guard<std::mutex> lock(mutex);
  if (pending.count(session)) return CKR_OPERATION_ACTIVE;
  if (mechanism && mechanism->mechanism == CKM_ECDSA && !mechanism->pParameter) {
    const CK_ULONG limit = curve_limit(session, key);
    if (limit) { pending[session] = Pending{key, limit, false}; return CKR_OK; }
  }
  return real->C_SignInit(session, mechanism, key);
}

CK_RV sign(CK_SESSION_HANDLE session, CK_BYTE_PTR data, CK_ULONG length, CK_BYTE_PTR signature, CK_ULONG_PTR size) {
  std::lock_guard<std::mutex> lock(mutex);
  auto it = pending.find(session);
  if (it == pending.end()) return real->C_Sign(session, data, length, signature, size);
  if (!it->second.started) {
    if (length > it->second.limit) { pending.erase(it); return CKR_DATA_LEN_RANGE; }
    CK_MECHANISM ecdsa{CKM_ECDSA, nullptr, 0};
    const CK_RV rv = real->C_SignInit(session, &ecdsa, it->second.key);
    if (rv != CKR_OK) { pending.erase(it); return rv; }
    it->second.started = true;
  }
  const CK_RV rv = real->C_Sign(session, data, length, signature, size);
  // A size query or a too-small buffer keeps the operation active (PKCS#11 5.2).
  if (!(rv == CKR_BUFFER_TOO_SMALL || (rv == CKR_OK && !signature))) pending.erase(session);
  return rv;
}

CK_RV close_session(CK_SESSION_HANDLE session) {
  std::lock_guard<std::mutex> lock(mutex);
  pending.erase(session);
  return real->C_CloseSession(session);
}

CK_RV close_all_sessions(CK_SLOT_ID slot) {
  std::lock_guard<std::mutex> lock(mutex);
  pending.clear();
  return real->C_CloseAllSessions(slot);
}
}  // namespace

SHIM_EXPORT CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR list) {
  if (!list) return CKR_ARGUMENTS_BAD;
  static std::once_flag once;
  static CK_RV status = CKR_GENERAL_ERROR;
  std::call_once(once, [] {
    const auto get = load_target();
    if (!get || get(&real) != CKR_OK || !real || !real->C_SignInit || !real->C_Sign || !real->C_GetAttributeValue) return;
    shim = *real;
    shim.C_GetFunctionList = &C_GetFunctionList;
    shim.C_SignInit = &sign_init;
    shim.C_Sign = &sign;
    shim.C_CloseSession = &close_session;
    shim.C_CloseAllSessions = &close_all_sessions;
    status = CKR_OK;
  });
  if (status != CKR_OK) return status;
  *list = &shim;
  return CKR_OK;
}
