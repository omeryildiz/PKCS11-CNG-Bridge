#include "pin_channel.h"
#include <sddl.h>
#include <memory>
namespace bridge {
namespace {
constexpr wchar_t prefix[] = L"PKCS11-CNG-Bridge-PIN-";
constexpr DWORD client_timeout_ms = 5000;
struct HandleCloser { void operator()(HANDLE h) const { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); } };
using Handle = std::unique_ptr<void, HandleCloser>;
struct LocalCloser { void operator()(void* p) const { LocalFree(p); } };
// Bitmemiş bir kanal işlemini süreyle bekler. Süre dolarsa işlemi iptal eder ve iptalin
// bitmesini bekler; aksi hâlde Windows artık var olmayan tampona yazabilirdi.
DWORD finish(HANDLE pipe, OVERLAPPED& io, BOOL started, DWORD timeout, DWORD& bytes) {
  if (!started) {
    const auto error = GetLastError();
    if (error == ERROR_PIPE_CONNECTED) return ERROR_SUCCESS;
    if (error != ERROR_IO_PENDING) return error;
    if (WaitForSingleObject(io.hEvent, timeout) != WAIT_OBJECT_0) {
      CancelIoEx(pipe, &io);
      // İptalden hemen önce tamamlanmış olabilir; o zaman sonuç geçerlidir.
      return GetOverlappedResult(pipe, &io, &bytes, TRUE) ? ERROR_SUCCESS : WAIT_TIMEOUT;
    }
  }
  return GetOverlappedResult(pipe, &io, &bytes, FALSE) ? ERROR_SUCCESS : GetLastError();
}
struct PinBuffer {
  char data[max_pin_bytes + 1]{};
  ~PinBuffer() { SecureZeroMemory(data, sizeof data); }
};
}
bool can_show_window() {
  USEROBJECTFLAGS flags{}; DWORD size = 0;
  const auto station = GetProcessWindowStation();
  return station && GetUserObjectInformationW(station, UOI_FLAGS, &flags, sizeof flags, &size) && (flags.dwFlags & WSF_VISIBLE);
}
std::wstring pin_channel_path(DWORD process) { return std::wstring(L"\\\\.\\pipe\\") + prefix + std::to_wstring(process); }
SECURITY_STATUS receive_pin(const std::function<SECURITY_STATUS(std::string_view)>& login, DWORD timeout_ms, const wchar_t* access) {
  PSECURITY_DESCRIPTOR raw = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(access, SDDL_REVISION_1, &raw, nullptr)) return NTE_INTERNAL_ERROR;
  const std::unique_ptr<void, LocalCloser> descriptor(raw);
  SECURITY_ATTRIBUTES security{sizeof security, raw, FALSE};
  // FIRST_PIPE_INSTANCE: aynı adla önceden açılmış yabancı bir kanal varsa ona katılma, hata ver.
  const Handle pipe(CreateNamedPipeW(pin_channel_path(GetCurrentProcessId()).c_str(),
      PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
      PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 512, 512, 0, &security));
  const Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (pipe.get() == INVALID_HANDLE_VALUE || !event) return NTE_INTERNAL_ERROR;
  const auto deadline = GetTickCount64() + timeout_ms;
  auto next = [&] { ResetEvent(event.get()); OVERLAPPED io{}; io.hEvent = event.get(); return io; };
  for (;;) {
    const auto now = GetTickCount64();
    if (now >= deadline) return NTE_UI_REQUIRED;
    DWORD bytes = 0;
    auto io = next();
    const auto connected = finish(pipe.get(), io, ConnectNamedPipe(pipe.get(), &io), static_cast<DWORD>(deadline - now), bytes);
    if (connected == WAIT_TIMEOUT) return NTE_UI_REQUIRED;
    if (connected == ERROR_NO_DATA) { DisconnectNamedPipe(pipe.get()); continue; }  // bağlanıp hemen kapattı
    if (connected != ERROR_SUCCESS) return NTE_INTERNAL_ERROR;
    SECURITY_STATUS result = NTE_INVALID_PARAMETER;
    bool attempted = false;
    {
      PinBuffer pin; bytes = 0; io = next();
      const auto read = finish(pipe.get(), io, ReadFile(pipe.get(), pin.data, sizeof pin.data, nullptr, &io), client_timeout_ms, bytes);
      if (read == ERROR_SUCCESS && bytes && bytes <= max_pin_bytes) { attempted = true; result = login({pin.data, bytes}); }
    }
    io = next(); bytes = 0;
    if (finish(pipe.get(), io, WriteFile(pipe.get(), &result, sizeof result, nullptr, &io), client_timeout_ms, bytes) == ERROR_SUCCESS) {
      // Bağlantı kesilince okunmamış cevap kaybolur; bu yüzden karşı tarafın kapatması beklenir.
      // Uzun bir mesajın kalan kısmı varsa atılır.
      const auto limit = GetTickCount64() + client_timeout_ms;
      DWORD rest = ERROR_MORE_DATA;
      while ((rest == ERROR_SUCCESS || rest == ERROR_MORE_DATA) && GetTickCount64() < limit) {
        PinBuffer ignored; io = next(); bytes = 0;
        rest = finish(pipe.get(), io, ReadFile(pipe.get(), ignored.data, sizeof ignored.data, nullptr, &io), client_timeout_ms, bytes);
      }
    }
    DisconnectNamedPipe(pipe.get());
    if (attempted && result != static_cast<SECURITY_STATUS>(SCARD_W_WRONG_CHV)) return result;
  }
}
std::vector<DWORD> processes_waiting_for_pin() {
  std::vector<DWORD> out; WIN32_FIND_DATAW item{};
  const auto search = FindFirstFileW(L"\\\\.\\pipe\\*", &item);
  if (search == INVALID_HANDLE_VALUE) return out;
  constexpr std::size_t n = std::size(prefix) - 1;
  do {
    const std::wstring_view name(item.cFileName);
    if (name.substr(0, n) != prefix) continue;
    const std::wstring digits(name.substr(n)); wchar_t* end = nullptr;
    const auto id = wcstoul(digits.c_str(), &end, 10);
    if (id && std::to_wstring(id) == digits) out.push_back(id);
  } while (FindNextFileW(search, &item));
  FindClose(search); return out;
}
DWORD send_pin(DWORD process, std::string_view pin, SECURITY_STATUS& result) {
  if (pin.empty() || pin.size() > max_pin_bytes) return ERROR_INVALID_PARAMETER;
  const auto path = pin_channel_path(process);
  Handle pipe;
  for (int attempt = 0;; ++attempt) {
    // SECURITY_IDENTIFICATION: karşı taraf yöneticinin kimliğine bürünemez.
    pipe.reset(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                           SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
    if (pipe.get() != INVALID_HANDLE_VALUE) break;
    const auto error = GetLastError();
    if (error != ERROR_PIPE_BUSY || attempt == 5) return error;
    WaitNamedPipeW(path.c_str(), 1000);
  }
  // Kanalı gerçekten adındaki süreç açmış olmalı; PIN başka bir sürece gitmez.
  ULONG owner = 0;
  if (!GetNamedPipeServerProcessId(pipe.get(), &owner)) return GetLastError();
  if (owner != process) return ERROR_ACCESS_DENIED;
  DWORD mode = PIPE_READMODE_MESSAGE, bytes = 0;
  if (!SetNamedPipeHandleState(pipe.get(), &mode, nullptr, nullptr)) return GetLastError();
  if (!WriteFile(pipe.get(), pin.data(), static_cast<DWORD>(pin.size()), &bytes, nullptr)) return GetLastError();
  if (!ReadFile(pipe.get(), &result, sizeof result, &bytes, nullptr)) return GetLastError();
  return bytes == sizeof result ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}
}
