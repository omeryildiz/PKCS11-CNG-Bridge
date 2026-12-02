#include "crypto/algorithm_registry.h"
#include "pkcs11/error_mapper.h"

#include <cassert>

int main() {
  const auto registry = crypto::make_builtin_registry();
  assert(registry.size() == 2);
  assert(registry.supports("RSA", crypto::KeyType::Rsa, crypto::Operation::Sign));
  assert(!registry.supports("RSA", crypto::KeyType::Rsa, crypto::Operation::Generate));

  const crypto::KeyDescription rsa{crypto::KeyType::Rsa, 2048, {}, true, true, true};
  const crypto::SignRequest pkcs1{"RSA", "SHA256", "PKCS1", 0};
  auto rsa_handler = registry.find("RSA", crypto::KeyType::Rsa);
  crypto::Mechanism mechanism;
  assert(rsa_handler && rsa_handler->accepts(rsa, pkcs1));
  assert(rsa_handler->make_sign_mechanism(rsa, pkcs1, mechanism) && mechanism.type == 0x1);

  const crypto::KeyDescription ec{crypto::KeyType::Ecdsa, 256, "P-256", true, true, true};
  const crypto::SignRequest ecdsa{"ECDSA", "SHA256", {}, 0};
  auto ec_handler = registry.find("ECDSA", crypto::KeyType::Ecdsa);
  assert(ec_handler && ec_handler->accepts(ec, ecdsa));
  assert(ec_handler->make_sign_mechanism(ec, ecdsa, mechanism) && mechanism.type == 0x1041);

  assert(pkcs11::map_return_value(pkcs11::ReturnValue::MechanismInvalid) == pkcs11::CngStatus::NotSupported);
  assert(pkcs11::map_return_value(pkcs11::ReturnValue::BufferTooSmall) == pkcs11::CngStatus::BufferTooSmall);
}

