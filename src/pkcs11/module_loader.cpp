#include "pkcs11/module_loader.h"

#include <filesystem>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace pkcs11 {

ModuleLoader::~ModuleLoader() { close(); }

bool ModuleLoader::open(const std::string& absolute_path, std::string& error) noexcept {
  close();
  error.clear();
  try {
    if (absolute_path.find('\0') != std::string::npos || !std::filesystem::u8path(absolute_path).is_absolute()) {
      error = "PKCS#11 module path must be absolute";
      return false;
    }
  } catch (...) {
    error = "invalid PKCS#11 module path";
    return false;
  }

#ifdef _WIN32
  handle_ = static_cast<void*>(LoadLibraryExW(std::filesystem::u8path(absolute_path).c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS));
  if (!handle_) error = "unable to load PKCS#11 module";
#else
  handle_ = dlopen(absolute_path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (!handle_) {
    const char* loader_error = dlerror();
    error = loader_error ? loader_error : "unable to load PKCS#11 module";
  }
#endif
  return handle_ != nullptr;
}

void ModuleLoader::close() noexcept {
  if (!handle_) return;
#ifdef _WIN32
  FreeLibrary(static_cast<HMODULE>(handle_));
#else
  dlclose(handle_);
#endif
  handle_ = nullptr;
}

void* ModuleLoader::symbol(const char* name) const noexcept {
  if (!handle_ || !name) return nullptr;
#ifdef _WIN32
  return reinterpret_cast<void*>(GetProcAddress(static_cast<HMODULE>(handle_), name));
#else
  return dlsym(handle_, name);
#endif
}

}  // namespace pkcs11

