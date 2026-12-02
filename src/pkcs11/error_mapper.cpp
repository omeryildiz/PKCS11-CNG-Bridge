#include "pkcs11/error_mapper.h"

namespace pkcs11 {

CngStatus map_return_value(const ReturnValue value) noexcept {
  switch (value) {
    case ReturnValue::Ok: return CngStatus::Success;
    case ReturnValue::ArgumentsBad: return CngStatus::InvalidParameter;
    case ReturnValue::BufferTooSmall: return CngStatus::BufferTooSmall;
    case ReturnValue::KeyHandleInvalid: return CngStatus::BadKey;
    case ReturnValue::MechanismInvalid:
    case ReturnValue::MechanismParamInvalid:
      return CngStatus::NotSupported;
    case ReturnValue::TokenNotPresent:
    case ReturnValue::DeviceRemoved:
    case ReturnValue::DeviceError:
      return CngStatus::DeviceNotReady;
    case ReturnValue::FunctionNotSupported:
      return CngStatus::NotSupported;
    case ReturnValue::GeneralError:
    case ReturnValue::PinIncorrect:
    case ReturnValue::PinLocked:
    case ReturnValue::UserNotLoggedIn:
    case ReturnValue::SessionHandleInvalid:
    case ReturnValue::KeyFunctionNotPermitted:
      return CngStatus::InternalError;
  }
  return CngStatus::InternalError;
}

}  // namespace pkcs11

