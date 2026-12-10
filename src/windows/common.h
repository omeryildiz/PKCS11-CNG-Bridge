#pragma once
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <string>
#include <string_view>
#include <stdexcept>
namespace bridge {
inline constexpr wchar_t provider_name[] = L"PKCS11 CNG Bridge";
inline constexpr wchar_t registry_path[] = L"SOFTWARE\\PKCS11-CNG-Bridge";
inline std::string utf8(std::wstring_view text) {
  if (text.empty()) return {};
  const int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
  if (!n) throw std::invalid_argument("invalid UTF-16");
  std::string out(static_cast<std::size_t>(n), '\0');
  if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), out.data(), n, nullptr, nullptr)) throw std::invalid_argument("invalid UTF-16");
  return out;
}
inline std::wstring wide(const std::string& text) {
  if (text.empty()) return {};
  const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
  if (!n) throw std::invalid_argument("invalid UTF-8");
  std::wstring out(static_cast<std::size_t>(n), L'\0');
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), out.data(), n)) throw std::invalid_argument("invalid UTF-8");
  return out;
}
}
