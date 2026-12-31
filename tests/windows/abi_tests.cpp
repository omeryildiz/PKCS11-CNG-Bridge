#include "common.h"
#include <ncrypt_provider.h>
#include <filesystem>
#include <iostream>
#include <stdexcept>
int wmain(int argc, wchar_t** argv) {
  if (argc != 2) return 2;
  const auto path = std::filesystem::absolute(argv[1]);
  auto module = LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
  if (!module) { std::cerr << "LoadLibraryExW failed: " << GetLastError() << '\n'; return 1; }
  try {
    auto require = [](bool ok) { if (!ok) throw std::runtime_error("KSP ABI check failed"); };
    auto get = reinterpret_cast<GetKeyStorageInterfaceFn>(GetProcAddress(module, "GetKeyStorageInterface")); require(get != nullptr);
    NCRYPT_KEY_STORAGE_FUNCTION_TABLE* table = nullptr;
    require(get(L"wrong provider", &table, 0) != ERROR_SUCCESS && !table);
    require(get(bridge::provider_name, nullptr, 0) != ERROR_SUCCESS);
    require(get(bridge::provider_name, &table, 0) == ERROR_SUCCESS && table);
    require(table->Version.MajorVersion == 1);
    require(table->OpenProvider && table->OpenKey && table->SignHash && table->EnumKeys && table->FreeBuffer);
    // Sessiz bayrak kabul edilmeli (hata yalnızca yanlış addan gelir), başka bayrak reddedilmeli.
    NCRYPT_PROV_HANDLE provider = 0;
    require(table->OpenProvider(&provider, L"wrong provider", NCRYPT_SILENT_FLAG) == NTE_INVALID_PARAMETER);
    require(table->OpenProvider(&provider, L"wrong provider", NCRYPT_MACHINE_KEY_FLAG) == NTE_BAD_FLAGS);
    require(table->FreeProvider(0) == NTE_INVALID_HANDLE);
    require(table->FreeKey(0, 0) == NTE_INVALID_HANDLE);
    require(table->FreeBuffer(nullptr) == NTE_INVALID_PARAMETER);
    DWORD size = 0;
    require(table->GetProviderProperty(0, NCRYPT_NAME_PROPERTY, nullptr, 0, &size, 0) == NTE_INVALID_HANDLE);
    NCRYPT_KEY_HANDLE key = 0;
    // Üretme ve silme artık destekleniyor (Adım 3): geçersiz tanıtıcı sınırda reddedilmeli.
    require(table->CreatePersistedKey(0, &key, BCRYPT_RSA_ALGORITHM, L"no-create", 0, 0) == NTE_INVALID_HANDLE && !key);
    require(table->FinalizeKey(0, 0, 0) == NTE_INVALID_HANDLE);
    require(table->DeleteKey(0, 0, 0) == NTE_INVALID_HANDLE);
    key = 1;
    require(table->ImportKey(0, 0, BCRYPT_RSAPRIVATE_BLOB, nullptr, &key, nullptr, 0, 0) == NTE_INVALID_HANDLE && !key);
    std::cout << "Official CPDK function table, error boundaries and unsupported operations passed\n";
    FreeLibrary(module); return 0;
  } catch (const std::exception& e) { std::cerr << e.what() << '\n'; FreeLibrary(module); return 1; }
}
