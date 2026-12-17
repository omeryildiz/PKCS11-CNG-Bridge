#include "common.h"
#include <bcrypt_provider.h>
#include <iostream>
#include <memory>
#include <type_traits>

int wmain(int argc, wchar_t** argv) {
  const std::wstring_view action = argc == 2 ? argv[1] : L"";
  if (action != L"register" && action != L"unregister" && action != L"--check") {
    std::wcerr << L"usage: bridge-register register|unregister (Administrator) or --check\n"; return 2;
  }

  // The SDK import library can omit the CPDK registration exports.
  std::unique_ptr<std::remove_pointer_t<HMODULE>, decltype(&FreeLibrary)> bcrypt(
      LoadLibraryExW(L"bcrypt.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32), FreeLibrary);
  if (!bcrypt) {
    const auto error = GetLastError();
    std::wcerr << L"Cannot load system bcrypt.dll (Win32 error " << error << L")\n";
    return 1;
  }
  const auto resolve = [&](const char* name) {
    const auto address = GetProcAddress(bcrypt.get(), name);
    if (!address) std::cerr << "Missing bcrypt.dll export: " << name << '\n';
    return address;
  };
  const auto register_provider = reinterpret_cast<decltype(&BCryptRegisterProvider)>(
      resolve("BCryptRegisterProvider"));
  const auto unregister_provider = reinterpret_cast<decltype(&BCryptUnregisterProvider)>(
      resolve("BCryptUnregisterProvider"));
  const auto add_provider = reinterpret_cast<decltype(&BCryptAddContextFunctionProvider)>(
      resolve("BCryptAddContextFunctionProvider"));
  const auto remove_provider = reinterpret_cast<decltype(&BCryptRemoveContextFunctionProvider)>(
      resolve("BCryptRemoveContextFunctionProvider"));
  if (!register_provider || !unregister_provider || !add_provider || !remove_provider) return 1;
  if (action == L"--check") return 0;

  const bool install = action == L"register";
  NTSTATUS status;
  if (install) {
    wchar_t image_name[] = L"PKCS11KSP.dll";
    wchar_t storage[] = NCRYPT_KEY_STORAGE_ALGORITHM;
    PWSTR functions[] = {storage};
    CRYPT_INTERFACE_REG interface_reg{NCRYPT_KEY_STORAGE_INTERFACE, 0, 1, functions};
    PCRYPT_INTERFACE_REG interfaces[] = {&interface_reg};
    CRYPT_IMAGE_REG image{image_name, 1, interfaces};
    CRYPT_PROVIDER_REG registration{0, nullptr, &image, nullptr};
    status = register_provider(bridge::provider_name, 0, &registration);
    if (status >= 0) {
      status = add_provider(CRYPT_LOCAL, nullptr, NCRYPT_KEY_STORAGE_INTERFACE,
          NCRYPT_KEY_STORAGE_ALGORITHM, bridge::provider_name, CRYPT_PRIORITY_BOTTOM);
      if (status < 0) unregister_provider(bridge::provider_name);
    }
  } else {
    const auto removed = remove_provider(CRYPT_LOCAL, nullptr, NCRYPT_KEY_STORAGE_INTERFACE,
        NCRYPT_KEY_STORAGE_ALGORITHM, bridge::provider_name);
    status = unregister_provider(bridge::provider_name);
    if (status >= 0 && removed < 0) std::wcerr << L"Context removal returned 0x" << std::hex << removed << L'\n';
  }
  if (status < 0) { std::wcerr << L"Provider registration operation failed: 0x" << std::hex << status << L'\n'; return 1; }
  std::wcout << L"Provider " << (install ? L"registered" : L"unregistered") << L'\n'; return 0;
}
