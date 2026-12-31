// Ekranı olmayan bir serviste (örneğin AD CS) PIN bekleyen köprüye PIN gönderir.
// Yönetici olarak çalıştırılır. PIN yalnızca klavyeden alınır, hiçbir yere yazılmaz.
#include "pin_channel.h"
#include <wtsapi32.h>
#include <iostream>
namespace {
struct Secret {
  wchar_t text[bridge::max_pin_bytes + 3]{}; std::string narrow;
  ~Secret() { SecureZeroMemory(text, sizeof text); SecureZeroMemory(narrow.data(), narrow.size()); }
};
std::wstring image(DWORD process) {
  wchar_t path[32768]; DWORD size = static_cast<DWORD>(std::size(path)); std::wstring out = L"(bilinmiyor)";
  if (const auto h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process)) {
    if (QueryFullProcessImageNameW(h, 0, path, &size)) out.assign(path, size);
    CloseHandle(h);
  }
  return out;
}
std::wstring account(DWORD process) {
  std::wstring out = L"(bilinmiyor)"; PWTS_PROCESS_INFOW list = nullptr; DWORD count = 0;
  if (!WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &list, &count)) return out;
  for (DWORD i = 0; i < count; ++i) if (list[i].ProcessId == process && list[i].pUserSid) {
    wchar_t name[256], domain[256]; DWORD n = 256, d = 256; SID_NAME_USE use;
    if (LookupAccountSidW(nullptr, list[i].pUserSid, name, &n, domain, &d, &use)) out = std::wstring(domain) + L"\\" + name;
  }
  WTSFreeMemory(list); return out;
}
bool read_line(HANDLE input, wchar_t* text, DWORD capacity, bool echo) {
  DWORD mode = 0, count = 0;
  if (!GetConsoleMode(input, &mode)) return false;
  const DWORD wanted = ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT | (echo ? ENABLE_ECHO_INPUT : 0);
  if (!SetConsoleMode(input, wanted)) return false;
  const bool ok = ReadConsoleW(input, text, capacity - 1, &count, nullptr) != 0;
  SetConsoleMode(input, mode);
  if (!echo) std::cout << '\n';
  if (!ok || !count || text[count - 1] != L'\n') return false;  // satır sığmadıysa kabul etme
  while (count && (text[count - 1] == L'\n' || text[count - 1] == L'\r')) text[--count] = 0;
  return count != 0;
}
}
int wmain() {
  SetConsoleOutputCP(CP_UTF8);
  const auto input = GetStdHandle(STD_INPUT_HANDLE); DWORD mode = 0;
  if (!GetConsoleMode(input, &mode)) { std::cerr << "PIN yalnızca klavyeden girilebilir.\n"; return 2; }
  const auto waiting = bridge::processes_waiting_for_pin();
  if (waiting.empty()) { std::cout << "PIN bekleyen program yok.\n"; return 1; }
  bool failed = false;
  for (const auto process : waiting) {
    std::cout << "PIN bekleyen program:\n  Süreç : " << process << "\n  Dosya : " << bridge::utf8(image(process))
              << "\n  Hesap : " << bridge::utf8(account(process)) << "\nPIN bu programa gönderilsin mi? (e/h): " << std::flush;
    wchar_t answer[16]{};
    if (!read_line(input, answer, 16, true) || (wcscmp(answer, L"e") && wcscmp(answer, L"E"))) { std::cout << "Atlandı.\n"; failed = true; continue; }
    std::cout << "User PIN: " << std::flush;
    Secret pin;
    if (!read_line(input, pin.text, static_cast<DWORD>(std::size(pin.text)), false)) { std::cerr << "PIN okunamadı.\n"; return 1; }
    pin.narrow = bridge::utf8(pin.text);
    SECURITY_STATUS result = ERROR_SUCCESS;
    if (const auto error = bridge::send_pin(process, pin.narrow, result)) {
      failed = true;
      if (error == ERROR_ACCESS_DENIED) std::cerr << "Erişim reddedildi. PowerShell'i yönetici olarak açın.\n";
      else std::cerr << "PIN gönderilemedi (Win32 hatası " << error << ").\n";
    } else if (result == ERROR_SUCCESS) std::cout << "Giriş yapıldı.\n";
    else {
      failed = true;
      if (result == static_cast<SECURITY_STATUS>(SCARD_W_WRONG_CHV)) std::cerr << "PIN yanlış. Program hâlâ bekliyor, bridge-pin'i yeniden çalıştırın.\n";
      else if (result == static_cast<SECURITY_STATUS>(SCARD_W_CHV_BLOCKED)) std::cerr << "PIN kilitli.\n";
      else std::cerr << "Giriş başarısız (0x" << std::hex << static_cast<unsigned long>(result) << std::dec << ").\n";
    }
  }
  return failed ? 1 : 0;
}
