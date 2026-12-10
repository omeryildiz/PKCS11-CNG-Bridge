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
  pkcs11::Key rsa; rsa.bits = 2048; require(rsa.signature_size() == 256);
  pkcs11::Key ec; ec.type = CKK_EC; ec.bits = 521; require(ec.signature_size() == 132);
  std::cout << "backend utility checks passed\n";
}
