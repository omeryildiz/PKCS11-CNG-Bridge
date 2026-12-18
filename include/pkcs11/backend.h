#pragma once
#include "pkcs11/cryptoki.h"
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace pkcs11 {
using Bytes = std::vector<unsigned char>;
class Error : public std::runtime_error {
 public:
  Error(CK_RV value, const char* operation);
  CK_RV value;
};
struct Key {
  Bytes id;
  std::string label;
  CK_KEY_TYPE type = CKK_RSA;
  unsigned bits = 0;
  Bytes modulus, exponent, ec_point;
  std::string curve;
  std::size_t signature_size() const;
};
struct Module;
// A session owns no private-key material. Calls sharing a module are serialized.
class Backend {
 public:
  Backend(const std::string& module_path, const std::string& token_label);
  ~Backend();
  Backend(const Backend&) = delete;
  Backend& operator=(const Backend&) = delete;
  void login(std::string_view pin);
  std::vector<Key> keys();
  Key key(const Bytes& id);
  Bytes certificate(const Bytes& id);
  Bytes sign(const Key&, std::string_view digest, std::string_view padding,
             unsigned salt_length, const Bytes& hash);
 private:
  std::shared_ptr<Module> module_;
  CK_SLOT_ID slot_ = 0;
  CK_SESSION_HANDLE session_ = CK_INVALID_HANDLE;
  std::vector<CK_OBJECT_HANDLE> find(CK_OBJECT_CLASS, const Bytes* id);
  Bytes attribute(CK_OBJECT_HANDLE, CK_ATTRIBUTE_TYPE);
  Key describe(CK_OBJECT_HANDLE);
};
std::string hex(const Bytes&);
Bytes unhex(std::string_view);
// CKM_ECDSA input: the leftmost ceil(bits/8) bytes of a digest longer than the
// curve order (FIPS 186-4 6.4). Some modules reject longer input instead of
// truncating it themselves.
Bytes ecdsa_input(const Bytes& hash, unsigned curve_bits);
} // namespace pkcs11
