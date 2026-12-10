#include "common.h"
#include <bcrypt_provider.h>
#include <iostream>
int wmain(int argc, wchar_t** argv) {
  if (argc != 2 || (wcscmp(argv[1], L"register") && wcscmp(argv[1], L"unregister"))) {
    std::wcerr << L"usage: bridge-register register|unregister (Administrator)\n"; return 2;
  }
  const bool install = wcscmp(argv[1], L"register") == 0;
  NTSTATUS status;
  if (install) {
    wchar_t image_name[] = L"PKCS11KSP.dll";
    wchar_t storage[] = NCRYPT_KEY_STORAGE_ALGORITHM;
    PWSTR functions[] = {storage};
    CRYPT_INTERFACE_REG interface_reg{NCRYPT_KEY_STORAGE_INTERFACE, 0, 1, functions};
    PCRYPT_INTERFACE_REG interfaces[] = {&interface_reg};
    CRYPT_IMAGE_REG image{image_name, 1, interfaces};
    CRYPT_PROVIDER_REG registration{0, nullptr, &image, nullptr};
    status = BCryptRegisterProvider(bridge::provider_name, 0, &registration);
    if (status >= 0) {
      status = BCryptAddContextFunctionProvider(CRYPT_LOCAL, nullptr, NCRYPT_KEY_STORAGE_INTERFACE,
          NCRYPT_KEY_STORAGE_ALGORITHM, bridge::provider_name, CRYPT_PRIORITY_BOTTOM);
      if (status < 0) BCryptUnregisterProvider(bridge::provider_name);
    }
  } else {
    const auto removed = BCryptRemoveContextFunctionProvider(CRYPT_LOCAL, nullptr, NCRYPT_KEY_STORAGE_INTERFACE,
        NCRYPT_KEY_STORAGE_ALGORITHM, bridge::provider_name);
    status = BCryptUnregisterProvider(bridge::provider_name);
    if (status >= 0 && removed < 0) std::wcerr << L"Context removal returned 0x" << std::hex << removed << L'\n';
  }
  if (status < 0) { std::wcerr << L"Provider registration operation failed: 0x" << std::hex << status << L'\n'; return 1; }
  std::wcout << L"Provider " << (install ? L"registered" : L"unregistered") << L'\n'; return 0;
}
