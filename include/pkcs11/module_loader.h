#pragma once

#include <string>

namespace pkcs11 {

class ModuleLoader {
 public:
  ModuleLoader() = default;
  ModuleLoader(const ModuleLoader&) = delete;
  ModuleLoader& operator=(const ModuleLoader&) = delete;
  ~ModuleLoader();

  bool open(const std::string& absolute_path, std::string& error) noexcept;
  void close() noexcept;
  void* symbol(const char* name) const noexcept;
  bool is_open() const noexcept { return handle_ != nullptr; }

 private:
  void* handle_ = nullptr;
};

}  // namespace pkcs11

