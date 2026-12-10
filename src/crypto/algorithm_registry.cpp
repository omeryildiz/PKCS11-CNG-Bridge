#include "crypto/algorithm_registry.h"

#include <algorithm>
#include <cstring>
#include "pkcs11/cryptoki.h"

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
    return request.algorithm == "RSA" && key.type == KeyType::Rsa && key.can_sign && key.bits >= 2048 && key.bits <= 16384 &&
      (request.padding == "PKCS1" || request.padding == "PSS") &&
      (request.digest == "SHA256" || request.digest == "SHA384" || request.digest == "SHA512");
  }
  bool make_sign_mechanism(const KeyDescription& key, const SignRequest& request, Mechanism& out) const override {
    if (!accepts(key, request)) return false;
    Mechanism result;
    result.type = request.padding == "PSS" ? CKM_RSA_PKCS_PSS : CKM_RSA_PKCS;
    if (request.padding == "PSS") {
      const unsigned digest_size = request.digest == "SHA256" ? 32 : request.digest == "SHA384" ? 48 : 64;
      if (request.salt_length > (key.bits - 1 + 7) / 8 - digest_size - 2) return false;
      CK_RSA_PKCS_PSS_PARAMS params{};
      params.hashAlg = request.digest == "SHA256" ? CKM_SHA256 : request.digest == "SHA384" ? CKM_SHA384 : CKM_SHA512;
      params.mgf = request.digest == "SHA256" ? CKG_MGF1_SHA256 : request.digest == "SHA384" ? CKG_MGF1_SHA384 : CKG_MGF1_SHA512;
      params.sLen = request.salt_length;
      result.parameters.resize(sizeof params); std::memcpy(result.parameters.data(), &params, sizeof params);
    }
    out = std::move(result); return true;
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
    return request.algorithm == "ECDSA" && key.type == KeyType::Ecdsa && key.can_sign &&
      (key.parameter_set == "P-256" || key.parameter_set == "P-384" || key.parameter_set == "P-521") &&
      request.padding.empty() && (request.digest == "SHA256" || request.digest == "SHA384" || request.digest == "SHA512");
  }
  bool make_sign_mechanism(const KeyDescription& key, const SignRequest& request, Mechanism& out) const override {
    if (!accepts(key, request)) return false;
    out = {}; out.type = CKM_ECDSA;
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

