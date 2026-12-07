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
typedef uint64_t undefined5;   /* 5- to 7-byte values in an 8-byte one */
typedef uint64_t undefined6;
typedef uint64_t undefined7;
typedef uint64_t undefined8;
typedef _BitInt(24) int3;      /* 24 bits, as fixc's header rule makes them (FUN_41855a90) */
typedef unsigned _BitInt(24) uint3;
typedef int64_t  int5, int6, int7;
typedef uint64_t uint5, uint6, uint7;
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

/* ARM instructions Ghidra writes as calls. VCVT's result is a float register, which Ghidra
 * treats as 4 raw bytes (its casts of the result are bit casts, fixc's __builtin_bit_cast).
 * The rounding-mode argument comes from in_fpscr, which the C never sets: conversion
 * rounds to nearest, the FPSCR default. */
/* VCVT converts the integer in a float register's bits: an argument Ghidra typed float (a
 * stack slot it reuses for floats) is those bits, not a value to convert. xuidll's
 * FUN_4183ddc0 reads a nine-grid brush's width so, and converting 24 as a float (3e-44)
 * made it 0, clamped to 1: the frame's u coordinates came out in pixels and the texture
 * repeated across every album tile. */
static inline uint32_t z_vbits_f(float x) { return __builtin_bit_cast(uint32_t, x); }
static inline uint32_t z_vbits_u(uint32_t x) { return x; }
#define Z_VBITS(x) _Generic((x), float: z_vbits_f, default: z_vbits_u)(_Generic((x), float: (x), default: (uintptr_t)(x)))
#define VectorSignedToFloat(x, mode)   __builtin_bit_cast(uint32_t, (float)(int32_t)Z_VBITS(x))
#define VectorUnsignedToFloat(x, mode) __builtin_bit_cast(uint32_t, (float)(uint32_t)Z_VBITS(x))
#define VectorSignedToFloat_8(x, mode)   __builtin_bit_cast(uint64_t, (double)(int32_t)Z_VBITS(x))
#define VectorUnsignedToFloat_8(x, mode) __builtin_bit_cast(uint64_t, (double)(uint32_t)Z_VBITS(x))
/* The low sizeof(T) bytes of x, as a T: bytes Ghidra cut out of a wider value (a SUBPIECE)
 * with a float on either side, such as one float of a 64-bit load that holds two. */
#define ZLOWBITS(T, x) ({ __typeof_unqual__(x) z_lb = (x); T z_lt; __builtin_memcpy(&z_lt, &z_lb, sizeof(T)); z_lt; })
typedef int8_t sbyte;
#define NAN(x) __builtin_isnan(x)
#define SQRT(x) _Generic((x), float: __builtin_sqrtf, default: __builtin_sqrt)(x)
#define HintPreloadData(x) ((void)(x))
/* An instruction Ghidra can't decode, such as WinCE's DebugBreak (0xe6000010). The shim
 * logs the caller and aborts, which is what an unhandled breakpoint did on the Zune. */
_Noreturn void halt_baddata(void);

/* x._4_4_ in Ghidra's output: bytes n.. of variable x, as type T (ZuneExportC prints it
 * with the type the decompiler gave the piece); usable on either side of "=". A 3-byte
 * piece is a 24-bit field, so writing it leaves the 4th byte alone. */
#define ZPIECE(T, x, n) (*(T *)((char *)&(x) + (n)))
struct z_u24 { uint32_t v : 24; } __attribute__((packed));
#define ZPIECE3(x, n) (((struct z_u24 *)((char *)&(x) + (n)))->v)

/* Ghidra's PIECE and SUBPIECE helpers work on bytes, so each operand is taken as its raw
 * bytes (the low ones, if it's wider): a float operand is its bit pattern, as when the
 * Zune passed a double in two integer registers (xuidll's XuiGetCharMetrics builds one
 * with CONCAT44(high, fVar4)). For integers this is the same as a conversion. The type
 * of (x) + 0 is x's value type: no address space, and a 24-bit ZPIECE3 field becomes int. */
#define Z_RAW32(x) ({ __typeof__((x) + 0) z_v = (x); uint32_t z_r = 0;     __builtin_memcpy(&z_r, &z_v, sizeof z_v < 4 ? sizeof z_v : 4); z_r; })
#define Z_RAW64(x) ({ __typeof__((x) + 0) z_v = (x); uint64_t z_r = 0;     __builtin_memcpy(&z_r, &z_v, sizeof z_v < 8 ? sizeof z_v : 8); z_r; })
#define CONCAT11(a, b) ((uint16_t)(((Z_RAW32(a) & 0xff) << 8) | (Z_RAW32(b) & 0xff)))
#define CONCAT12(a, b) ((uint32_t)(((Z_RAW32(a) & 0xff) << 16) | (Z_RAW32(b) & 0xffff)))
#define CONCAT13(a, b) ((uint32_t)(((Z_RAW32(a) & 0xff) << 24) | (Z_RAW32(b) & 0xffffff)))
#define CONCAT21(a, b) ((uint32_t)(((Z_RAW32(a) & 0xffff) << 8) | (Z_RAW32(b) & 0xff)))
#define CONCAT22(a, b) ((uint32_t)(((Z_RAW32(a) & 0xffff) << 16) | (Z_RAW32(b) & 0xffff)))
#define CONCAT31(a, b) ((uint32_t)((Z_RAW32(a) << 8) | (Z_RAW32(b) & 0xff)))
#define CONCAT14(a, b) ((uint64_t)(((uint64_t)(Z_RAW32(a) & 0xff) << 32) | Z_RAW32(b)))
#define CONCAT24(a, b) ((uint64_t)(((uint64_t)(Z_RAW32(a) & 0xffff) << 32) | Z_RAW32(b)))
#define CONCAT34(a, b) ((uint64_t)(((uint64_t)(Z_RAW32(a) & 0xffffff) << 32) | Z_RAW32(b)))
#define CONCAT44(a, b) ((uint64_t)(((uint64_t)Z_RAW32(a) << 32) | Z_RAW32(b)))
/* gemstone's FUN_0005bd8c passes a double to L"%lf" as two stack bytes over six */
#define CONCAT26(a, b) ((uint64_t)(((uint64_t)(Z_RAW32(a) & 0xffff) << 48) | (Z_RAW64(b) & 0xffffffffffffull)))
#define SUB41(x, n) ((uint8_t)(Z_RAW32(x) >> ((n) * 8)))
#define SUB42(x, n) ((uint16_t)(Z_RAW32(x) >> ((n) * 8)))
#define SUB81(x, n) ((uint8_t)(Z_RAW64(x) >> ((n) * 8)))
#define SUB84(x, n) ((uint32_t)(Z_RAW64(x) >> ((n) * 8)))
#define ZEXT14(x) ((uint32_t)(uint8_t)(x))
#define ZEXT24(x) ((uint32_t)(uint16_t)(x))
#define ZEXT48(x) ((uint64_t)Z_RAW32(x))
#define SEXT14(x) ((int32_t)(int8_t)(x))
#define SEXT24(x) ((int32_t)(int16_t)(x))
#define SEXT48(x) ((int64_t)(int32_t)Z_RAW32(x))
#define CARRY4(a, b) ((uint32_t)(a) + (uint32_t)(b) < (uint32_t)(a))
#define SCARRY4(a, b) (((int32_t)(a) > 0 && (int32_t)(b) > INT32_MAX - (int32_t)(a)) || \
                       ((int32_t)(a) < 0 && (int32_t)(b) < INT32_MIN - (int32_t)(a)))
#define SBORROW4(a, b) (((int32_t)(b) > 0 && (int32_t)(a) < INT32_MIN + (int32_t)(b)) || \
                        ((int32_t)(b) < 0 && (int32_t)(a) > INT32_MAX + (int32_t)(b)))

#endif
