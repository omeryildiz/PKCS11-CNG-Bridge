#include "pkcs11/backend.h"
#include "pkcs11/module_loader.h"
#include <iostream>
#include <stdexcept>
int main() {
  auto require = [](bool ok) { if (!ok) throw std::runtime_error("check failed"); };
  require(pkcs11::hex(pkcs11::unhex("00aBff")) == "00abff");
  for (const char* text : {"", "a", "gg", "01/2"}) {
    bool rejected = false; try { pkcs11::unhex(text); } catch (const std::invalid_argument&) { rejected = true; }
    require(rejected);
  }
  pkcs11::ModuleLoader module; std::string error;
  require(!module.open("relative.so", error)); require(!error.empty());
  require(!module.is_open()); require(module.symbol("C_GetFunctionList") == nullptr);
  std::string nul_path = "/tmp/module"; nul_path.push_back('\0'); nul_path += "ignored";
  bool invalid_path = false;
  try { pkcs11::Backend backend(nul_path, "token"); }
  catch (const std::invalid_argument&) { invalid_path = true; }
  require(invalid_path);
  pkcs11::Key rsa; rsa.bits = 2048; require(rsa.signature_size() == 256);
  pkcs11::Key ec; ec.type = CKK_EC; ec.bits = 521; require(ec.signature_size() == 132);
  pkcs11::Bytes sha512(64), sha256(32);
  for (std::size_t i = 0; i < sha512.size(); ++i) sha512[i] = static_cast<unsigned char>(i + 1);
  for (std::size_t i = 0; i < sha256.size(); ++i) sha256[i] = static_cast<unsigned char>(0xff - i);
  auto leftmost = [](const pkcs11::Bytes& b, std::size_t n) { return pkcs11::Bytes(b.begin(), b.begin() + static_cast<std::ptrdiff_t>(n)); };
  require(pkcs11::ecdsa_input(sha512, 256) == leftmost(sha512, 32));
  require(pkcs11::ecdsa_input(sha512, 384) == leftmost(sha512, 48));
  require(pkcs11::ecdsa_input(sha512, 521) == sha512);
  require(pkcs11::ecdsa_input(sha256, 256) == sha256);
  require(pkcs11::ecdsa_input(sha256, 384) == sha256);
  std::cout << "backend utility and ECDSA truncation checks passed\n";
}
