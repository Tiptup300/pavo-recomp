/* ghidra.h: the types and helpers Ghidra's decompiler output uses.
 * v1 (step 4b): sizes match the original 32-bit ARM target. Each module's generated
 * <module>.h (ZuneExportC) includes this, then declares that module's own types,
 * functions and globals. How pointers and addresses work on arm64: docs/arena.md. */
#ifndef ZUNE_GHIDRA_H
#define ZUNE_GHIDRA_H

#include <stdint.h>

typedef uint8_t  undefined;
typedef uint8_t  undefined1;
typedef uint16_t undefined2;
typedef uint32_t undefined3;   /* 3-byte values live in a 4-byte slot */
typedef uint32_t undefined4;
typedef uint64_t undefined6;
typedef uint64_t undefined8;
typedef uint8_t  byte;
typedef uint16_t word;
typedef uint32_t dword;
typedef uint64_t qword;
typedef unsigned char  uchar;
typedef unsigned short ushort;
typedef unsigned int   uint;
typedef uint32_t ulong;        /* 32-bit on the original target */
typedef int64_t  longlong;
typedef uint64_t ulonglong;
typedef uint16_t wchar16;     /* WinCE wchar_t; tools/fixc.py renames wchar_t to this */
typedef long double float10;
typedef uint32_t code();       /* unprototyped: Ghidra calls through code * with any arguments */
typedef uint32_t pointer;      /* a 32-bit target address */
typedef uint32_t pointer32;    /* an image-relative 32-bit offset */
typedef uint8_t  bool;
#define true  1
#define false 0
typedef struct { uint32_t Data1; uint16_t Data2, Data3; uint8_t Data4[8]; } GUID;

/* The arena (docs/arena.md): every pointer the firmware C knows is 32 bits, zero-extended
 * to a real address in the low 4 GB (needs -fms-extensions; tools/fixc.py adds P32). */
#define P32 __ptr32 __uptr
/* A call through a firmware pointer: the value is an ARM address, and z_call returns the
 * recompiled C function for it (a generated table, step 4d). */
typedef uint32_t z_fn();
z_fn *z_call(uint32_t address);
#define Z_CALL(x) (z_call((uint32_t)(uintptr_t)(x)))

#define CONCAT11(a, b) ((uint16_t)(((uint16_t)(uint8_t)(a) << 8) | (uint8_t)(b)))
#define CONCAT12(a, b) ((uint32_t)(((uint32_t)(uint8_t)(a) << 16) | (uint16_t)(b)))
#define CONCAT13(a, b) ((uint32_t)(((uint32_t)(uint8_t)(a) << 24) | ((uint32_t)(b) & 0xffffff)))
#define CONCAT21(a, b) ((uint32_t)(((uint32_t)(uint16_t)(a) << 8) | (uint8_t)(b)))
#define CONCAT22(a, b) ((uint32_t)(((uint32_t)(uint16_t)(a) << 16) | (uint16_t)(b)))
#define CONCAT31(a, b) ((uint32_t)(((uint32_t)(a) << 8) | (uint8_t)(b)))
#define CONCAT44(a, b) ((uint64_t)(((uint64_t)(uint32_t)(a) << 32) | (uint32_t)(b)))
#define SUB41(x, n) ((uint8_t)((uint32_t)(x) >> ((n) * 8)))
#define SUB42(x, n) ((uint16_t)((uint32_t)(x) >> ((n) * 8)))
#define SUB81(x, n) ((uint8_t)((uint64_t)(x) >> ((n) * 8)))
#define SUB84(x, n) ((uint32_t)((uint64_t)(x) >> ((n) * 8)))
#define ZEXT14(x) ((uint32_t)(uint8_t)(x))
#define ZEXT24(x) ((uint32_t)(uint16_t)(x))
#define ZEXT48(x) ((uint64_t)(uint32_t)(x))
#define SEXT14(x) ((int32_t)(int8_t)(x))
#define SEXT24(x) ((int32_t)(int16_t)(x))
#define SEXT48(x) ((int64_t)(int32_t)(x))
#define CARRY4(a, b) ((uint32_t)(a) + (uint32_t)(b) < (uint32_t)(a))
#define SCARRY4(a, b) (((int32_t)(a) > 0 && (int32_t)(b) > INT32_MAX - (int32_t)(a)) || \
                       ((int32_t)(a) < 0 && (int32_t)(b) < INT32_MIN - (int32_t)(a)))
#define SBORROW4(a, b) (((int32_t)(b) > 0 && (int32_t)(a) < INT32_MIN + (int32_t)(b)) || \
                        ((int32_t)(b) < 0 && (int32_t)(a) > INT32_MAX + (int32_t)(b)))

#endif
