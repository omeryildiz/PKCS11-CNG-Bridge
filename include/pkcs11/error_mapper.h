#pragma once

#include <cstdint>

namespace pkcs11 {

enum class CngStatus : std::uint32_t {
  Success = 0,
  InvalidParameter = 0xC000000D,
  BadKey = 0x80090003,
  BadData = 0x80090005,
  BufferTooSmall = 0x80090028,
  NotSupported = 0x80090029,
  DeviceNotReady = 0x80090030,
  InternalError = 0x80090020,
};

// PKCS#11 v2.40/v3.x return values used by the bridge.
enum class ReturnValue : std::uint32_t {
  Ok = 0x00000000,
  GeneralError = 0x00000005,
  FunctionNotSupported = 0x00000054,
  ArgumentsBad = 0x00000007,
  BufferTooSmall = 0x00000150,
  PinIncorrect = 0x000000A0,
  PinLocked = 0x000000A4,
  UserNotLoggedIn = 0x00000101,
  TokenNotPresent = 0x000000E0,
  DeviceRemoved = 0x000000B1,
  SessionHandleInvalid = 0x000000B3,
  KeyHandleInvalid = 0x00000060,
  KeyFunctionNotPermitted = 0x00000068,
  MechanismInvalid = 0x00000070,
  MechanismParamInvalid = 0x00000071,
  DeviceError = 0x00000030,
};

CngStatus map_return_value(ReturnValue value) noexcept;

}  // namespace pkcs11

