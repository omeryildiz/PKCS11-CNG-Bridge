// PIN kanalının testi. Token ve gerçek PIN kullanmaz; giriş sahte bir işlevle yapılır.
#include "pin_channel.h"
#include <sddl.h>
#include <algorithm>
#include <future>
#include <iostream>
#include <mutex>
namespace {
void require(bool ok, const char* what) { if (!ok) throw std::runtime_error(what); }
constexpr auto wrong = static_cast<SECURITY_STATUS>(SCARD_W_WRONG_CHV);
constexpr auto blocked = static_cast<SECURITY_STATUS>(SCARD_W_CHV_BLOCKED);
constexpr auto timed_out = static_cast<SECURITY_STATUS>(NTE_UI_REQUIRED);
// Test yönetici olmadan da çalışsın diye kanal yalnızca bu kullanıcıya açılır.
std::wstring own_access() {
  HANDLE token = nullptr; BYTE buffer[256]; DWORD size = 0; LPWSTR sid = nullptr;
  require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token), "OpenProcessToken");
  const bool ok = GetTokenInformation(token, TokenUser, buffer, sizeof buffer, &size) &&
                  ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid, &sid);
  CloseHandle(token); require(ok, "user SID");
  const std::wstring out = std::wstring(L"D:P(A;;GA;;;") + sid + L")"; LocalFree(sid); return out;
}
bool elevated() {
  SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY; PSID admins = nullptr; BOOL member = FALSE;
  require(AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admins), "admin SID");
  CheckTokenMembership(nullptr, admins, &member); FreeSid(admins); return member != FALSE;
}
void wait_until_listed(bool listed) {
  for (int i = 0; i < 200; ++i, Sleep(10)) {
    const auto all = bridge::processes_waiting_for_pin();
    if ((std::find(all.begin(), all.end(), GetCurrentProcessId()) != all.end()) == listed) return;
  }
  throw std::runtime_error("channel listing");
}
}
int wmain() {
  try {
    const auto access = own_access(); const auto self = GetCurrentProcessId();
    std::mutex mutex; std::vector<std::string> seen;
    auto login = [&](std::string_view pin) -> SECURITY_STATUS {
      std::lock_guard<std::mutex> lock(mutex); seen.emplace_back(pin);
      return pin == "dogru" ? ERROR_SUCCESS : pin == "kilitli" ? blocked : wrong;
    };
    auto start = [&](DWORD timeout, const wchar_t* rights) {
      return std::async(std::launch::async, [&, timeout, rights] { return bridge::receive_pin(login, timeout, rights); });
    };
    {  // Yanlış PIN'den sonra beklemeye devam eder, doğru PIN'le biter.
      auto server = start(20000, access.c_str()); wait_until_listed(true);
      SECURITY_STATUS result = ERROR_SUCCESS;
      require(bridge::send_pin(self, "yanlis", result) == ERROR_SUCCESS && result == wrong, "wrong PIN reply");
      require(bridge::send_pin(self, "dogru", result) == ERROR_SUCCESS && result == ERROR_SUCCESS, "correct PIN reply");
      require(server.get() == ERROR_SUCCESS && seen == std::vector<std::string>({"yanlis", "dogru"}), "PIN sequence");
      wait_until_listed(false);
    }
    {  // Boş ve çok uzun mesajlar token'a hiç gitmez. Kilitli PIN beklemeyi bitirir.
      seen.clear(); auto server = start(20000, access.c_str()); wait_until_listed(true);
      SECURITY_STATUS result = ERROR_SUCCESS;
      require(bridge::send_pin(self, "", result) == ERROR_INVALID_PARAMETER, "empty PIN");
      require(bridge::send_pin(self, std::string(256, '1'), result) == ERROR_INVALID_PARAMETER, "long PIN");
      const auto pipe = CreateFileW(bridge::pin_channel_path(self).c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
      require(pipe != INVALID_HANDLE_VALUE, "raw client");
      const std::string large(400, '1'); DWORD bytes = 0;
      const bool sent = WriteFile(pipe, large.data(), 400, &bytes, nullptr) && ReadFile(pipe, &result, sizeof result, &bytes, nullptr);
      CloseHandle(pipe);
      require(sent && result == static_cast<SECURITY_STATUS>(NTE_INVALID_PARAMETER) && seen.empty(), "oversized message");
      require(bridge::send_pin(self, "kilitli", result) == ERROR_SUCCESS && result == blocked && server.get() == blocked, "blocked PIN");
    }
    require(bridge::receive_pin(login, 200, access.c_str()) == timed_out, "timeout");
    {  // Varsayılan izinler: yönetici olmayan bir süreç kanalı açamaz.
      auto server = start(1500, bridge::pin_channel_access); wait_until_listed(true);
      if (elevated()) std::cout << "Yönetici olarak çalışıyor: erişim reddi denenmedi\n";
      else {
        SECURITY_STATUS result = ERROR_SUCCESS; seen.clear();
        require(bridge::send_pin(self, "dogru", result) == ERROR_ACCESS_DENIED && seen.empty(), "access check");
      }
      require(server.get() == timed_out, "access check timeout");
    }
    {  // Görünmeyen pencere istasyonu (servislerdeki durum) ayırt edilir.
      const auto original = GetProcessWindowStation();
      const auto hidden = CreateWindowStationW(nullptr, 0, WINSTA_ALL_ACCESS, nullptr);
      require(hidden && SetProcessWindowStation(hidden), "window station");
      const bool visible = bridge::can_show_window();
      SetProcessWindowStation(original); CloseWindowStation(hidden);
      require(!visible, "hidden window station");
      std::cout << "Bu oturumda pencere gösterilebilir: " << (bridge::can_show_window() ? "evet" : "hayır") << '\n';
    }
    std::cout << "PIN channel tests passed\n"; return 0;
  } catch (const std::exception& e) { std::cerr << "PIN channel test failed: " << e.what() << '\n'; return 1; }
}
