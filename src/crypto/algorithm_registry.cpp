#include "crypto/algorithm_registry.h"

#include <algorithm>

namespace crypto {

bool Capabilities::supports(const Operation operation) const noexcept {
  switch (operation) {
    case Operation::Sign: return sign;
    case Operation::Verify: return verify;
    case Operation::PublicExport: return public_export;
    case Operation::Generate: return generate;
    case Operation::Encrypt: return encrypt;
    case Operation::Decrypt: return decrypt;
    case Operation::Agreement: return agreement;
  }
  return false;
}

bool AlgorithmRegistry::register_handler(std::shared_ptr<const AlgorithmHandler> handler) {
  if (!handler || handler->algorithm().empty() || handler->key_type() == KeyType::Unknown || find(handler->algorithm(), handler->key_type())) return false;
  handlers_.push_back(std::move(handler));
  return true;
}

std::shared_ptr<const AlgorithmHandler> AlgorithmRegistry::find(const std::string_view algorithm, const KeyType key_type) const noexcept {
  const auto it = std::find_if(handlers_.begin(), handlers_.end(), [&](const auto& handler) {
    return handler->algorithm() == algorithm && handler->key_type() == key_type;
  });
  return it == handlers_.end() ? nullptr : *it;
}

bool AlgorithmRegistry::supports(const std::string_view algorithm, const KeyType key_type, const Operation operation) const noexcept {
  const auto handler = find(algorithm, key_type);
  return handler && handler->capabilities().supports(operation);
}

std::size_t AlgorithmRegistry::size() const noexcept { return handlers_.size(); }

namespace {

class RsaHandler final : public AlgorithmHandler {
 public:
  std::string_view algorithm() const noexcept override { return "RSA"; }
  KeyType key_type() const noexcept override { return KeyType::Rsa; }
  Capabilities capabilities() const noexcept override {
    Capabilities result;
    result.sign = true;
    result.verify = true;
    result.public_export = true;
    return result;
  }
  bool accepts(const KeyDescription& key, const SignRequest& request) const noexcept override {
    return key.type == KeyType::Rsa && key.can_sign && key.bits >= 2048 &&
      (request.padding == "PKCS1" || request.padding == "PSS") &&
      (request.digest == "SHA256" || request.digest == "SHA384" || request.digest == "SHA512");
  }
  bool make_sign_mechanism(const KeyDescription& key, const SignRequest& request, Mechanism& out) const noexcept override {
    if (!accepts(key, request) || (request.padding == "PSS" && request.salt_length == 0)) return false;
    out.type = request.padding == "PSS" ? 0x0000000D : 0x00000001; // CKM_RSA_PKCS_PSS / CKM_RSA_PKCS
    return true;
  }
};

class EcdsaHandler final : public AlgorithmHandler {
 public:
  std::string_view algorithm() const noexcept override { return "ECDSA"; }
  KeyType key_type() const noexcept override { return KeyType::Ecdsa; }
  Capabilities capabilities() const noexcept override {
    Capabilities result;
    result.sign = true;
    result.verify = true;
    result.public_export = true;
    return result;
  }
  bool accepts(const KeyDescription& key, const SignRequest& request) const noexcept override {
    return key.type == KeyType::Ecdsa && key.can_sign &&
      (key.parameter_set == "P-256" || key.parameter_set == "P-384" || key.parameter_set == "P-521") &&
      request.padding.empty() && (request.digest == "SHA256" || request.digest == "SHA384" || request.digest == "SHA512");
  }
  bool make_sign_mechanism(const KeyDescription& key, const SignRequest& request, Mechanism& out) const noexcept override {
    if (!accepts(key, request)) return false;
    out.type = 0x00001041; // CKM_ECDSA
    return true;
  }
};

}  // namespace

AlgorithmRegistry make_builtin_registry() {
  AlgorithmRegistry registry;
  registry.register_handler(std::make_shared<RsaHandler>());
  registry.register_handler(std::make_shared<EcdsaHandler>());
  return registry;
}

}  // namespace crypto

