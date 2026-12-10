#pragma once
// OASIS headers and the compatible p11-kit/SoftHSM headers are supported.
#ifdef _WIN32
#pragma pack(push, cryptoki, 1)
#endif
#ifndef CK_PTR
#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (* name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (* name)
#define NULL_PTR 0
#endif
#include <pkcs11.h>
#ifdef _WIN32
#pragma pack(pop, cryptoki)
#endif
