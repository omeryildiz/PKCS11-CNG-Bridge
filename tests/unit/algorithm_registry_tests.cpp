#include "crypto/algorithm_registry.h"
#include "pkcs11/error_mapper.h"

#include <stdexcept>
#include <cstring>
#include "pkcs11/cryptoki.h"
#define CHECK(condition) do { if (!(condition)) throw std::runtime_error(#condition); } while (false)

int main() {
  const auto registry = crypto::make_builtin_registry();
  CHECK(registry.size() == 2);
  CHECK(registry.supports("RSA", crypto::KeyType::Rsa, crypto::Operation::Sign));
  CHECK(!registry.supports("RSA", crypto::KeyType::Rsa, crypto::Operation::Generate));

  const crypto::KeyDescription rsa{crypto::KeyType::Rsa, 2048, {}, true, true, true};
  const crypto::SignRequest pkcs1{"RSA", "SHA256", "PKCS1", 0};
  auto rsa_handler = registry.find("RSA", crypto::KeyType::Rsa);
  crypto::Mechanism mechanism;
  CHECK(rsa_handler && rsa_handler->accepts(rsa, pkcs1));
  CHECK(rsa_handler->make_sign_mechanism(rsa, pkcs1, mechanism) && mechanism.type == 0x1);

  crypto::SignRequest pss{"RSA", "SHA384", "PSS", 0};
  CHECK(rsa_handler->make_sign_mechanism(rsa, pss, mechanism));
  CHECK(mechanism.parameters.size() == sizeof(CK_RSA_PKCS_PSS_PARAMS));
  CK_RSA_PKCS_PSS_PARAMS params{}; std::memcpy(&params, mechanism.parameters.data(), sizeof params);
  CHECK(params.hashAlg == CKM_SHA384 && params.mgf == CKG_MGF1_SHA384 && params.sLen == 0);
  pss.salt_length = 1000; CHECK(!rsa_handler->make_sign_mechanism(rsa, pss, mechanism));
  CHECK(rsa_handler->make_sign_mechanism(rsa, pkcs1, mechanism) && mechanism.parameters.empty());
  const crypto::SignRequest wrong_algorithm{"ECDSA", "SHA256", "PKCS1", 0};
  CHECK(!rsa_handler->accepts(rsa, wrong_algorithm));

  const crypto::KeyDescription ec{crypto::KeyType::Ecdsa, 256, "P-256", true, true, true};
  const crypto::SignRequest ecdsa{"ECDSA", "SHA256", {}, 0};
  auto ec_handler = registry.find("ECDSA", crypto::KeyType::Ecdsa);
  CHECK(ec_handler && ec_handler->accepts(ec, ecdsa));
  CHECK(ec_handler->make_sign_mechanism(ec, ecdsa, mechanism) && mechanism.type == 0x1041);

  CHECK(pkcs11::map_return_value(pkcs11::ReturnValue::MechanismInvalid) == pkcs11::CngStatus::NotSupported);
  CHECK(pkcs11::map_return_value(pkcs11::ReturnValue::BufferTooSmall) == pkcs11::CngStatus::BufferTooSmall);
}

