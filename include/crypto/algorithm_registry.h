#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace crypto {

enum class KeyType { Rsa, Ecdsa, Unknown };
enum class Operation { Sign, Verify, PublicExport, Generate, Encrypt, Decrypt, Agreement };

struct Capabilities {
  bool sign = false;
  bool verify = false;
  bool public_export = false;
  bool generate = false;
  bool encrypt = false;
  bool decrypt = false;
  bool agreement = false;
  bool supports(Operation operation) const noexcept;
};

struct KeyDescription {
  KeyType type = KeyType::Unknown;
  std::uint32_t bits = 0;
  std::string parameter_set;
  bool can_sign = false;
  bool can_verify = false;
  bool can_export_public = false;
};

struct SignRequest {
  std::string_view algorithm;
  std::string_view digest;
  std::string_view padding;
  std::uint32_t salt_length = 0;
};

struct Mechanism {
  std::uint64_t type = 0;
  std::vector<std::uint8_t> parameters;
};

class AlgorithmHandler {
 public:
  virtual ~AlgorithmHandler() = default;
  virtual std::string_view algorithm() const noexcept = 0;
  virtual KeyType key_type() const noexcept = 0;
  virtual Capabilities capabilities() const noexcept = 0;
  virtual bool accepts(const KeyDescription&, const SignRequest&) const noexcept = 0;
  virtual bool make_sign_mechanism(const KeyDescription&, const SignRequest&, Mechanism&) const noexcept = 0;
};

class AlgorithmRegistry {
 public:
  bool register_handler(std::shared_ptr<const AlgorithmHandler> handler);
  std::shared_ptr<const AlgorithmHandler> find(std::string_view algorithm, KeyType key_type) const noexcept;
  bool supports(std::string_view algorithm, KeyType key_type, Operation operation) const noexcept;
  std::size_t size() const noexcept;

 private:
  std::vector<std::shared_ptr<const AlgorithmHandler>> handlers_;
};

AlgorithmRegistry make_builtin_registry();

}  // namespace crypto

