#pragma once
#include "common.h"
#include <functional>
#include <vector>
// Ekranı olmayan süreçler (örneğin AD CS servisi) için PIN kanalı. Köprü PIN penceresi
// gösteremediğinde adlandırılmış bir kanal açıp bekler; yönetici PIN'i bridge-pin.exe ile gönderir.
// PIN diske ya da kayda yazılmaz, kullanıldıktan sonra tamponlardan silinir.
namespace bridge {
// Kanalı yalnızca SYSTEM ve yükseltilmiş yöneticiler açabilir.
inline constexpr wchar_t pin_channel_access[] = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
inline constexpr std::size_t max_pin_bytes = 255;
// Sürecin pencere istasyonu görünür mü, yani kullanıcı burada açılan bir pencereyi görebilir mi?
bool can_show_window();
// PIN gelene kadar bekler ve login'i çağırır. Yanlış PIN'de yöneticinin yeni denemesini bekler;
// kilitli PIN'de ve diğer hatalarda hemen, süre dolunca NTE_UI_REQUIRED ile döner.
SECURITY_STATUS receive_pin(const std::function<SECURITY_STATUS(std::string_view)>& login,
                            DWORD timeout_ms, const wchar_t* access = pin_channel_access);
// Şu an PIN bekleyen süreçlerin kimlikleri.
std::vector<DWORD> processes_waiting_for_pin();
// PIN'i sürece gönderir. Dönüş: Win32 iletişim hatası; result: köprünün giriş sonucu.
DWORD send_pin(DWORD process, std::string_view pin, SECURITY_STATUS& result);
std::wstring pin_channel_path(DWORD process);
}
