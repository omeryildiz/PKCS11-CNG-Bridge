#include "pkcs11/backend.h"
#include <future>
#include <iostream>
#include <stdexcept>
#include <vector>
int main(int argc, char** argv) {
  if (argc != 3) return 2;
  try {
    auto require = [](bool condition) { if (!condition) throw std::runtime_error("session check failed"); };
    pkcs11::Backend backend(argv[1], argv[2]);
    const auto key = backend.key(pkcs11::unhex("01")); const pkcs11::Bytes hash(32, 0x42);
    bool no_login = false;
    try { backend.sign(key, "SHA256", "PKCS1", 0, hash); }
    catch (const pkcs11::Error& e) { no_login = e.value == CKR_USER_NOT_LOGGED_IN; }
    require(no_login);
    std::string pin; std::getline(std::cin, pin); backend.login(pin);
    volatile char* clear = pin.empty() ? nullptr : &pin[0]; for (std::size_t i = 0; i < pin.size(); ++i) clear[i] = 0;
    const auto expected = backend.sign(key, "SHA256", "PKCS1", 0, hash);
    std::vector<std::future<pkcs11::Bytes>> workers;
    for (int i = 0; i < 4; ++i) workers.push_back(std::async(std::launch::async, [&] {
      pkcs11::Backend second(argv[1], argv[2]);
      return second.sign(second.key(key.id), "SHA256", "PKCS1", 0, hash);
    }));
    for (auto& worker : workers) require(worker.get() == expected);
    require(backend.sign(key, "SHA256", "PKCS1", 0, hash) == expected);
    require(backend.sign(key, "SHA256", "PSS", 0, hash).size() == expected.size());
    bool bad_padding = false;
    try { backend.sign(key, "SHA256", "OAEP", 0, hash); }
    catch (const pkcs11::Error& e) { bad_padding = e.value == CKR_MECHANISM_INVALID; }
    require(bad_padding);
    require(backend.sign(key, "SHA256", "PKCS1", 0, hash) == expected);
    std::cout << "Shared module/session lifetime, concurrent callers, zero-salt PSS and repeated signing passed\n";
  } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
