/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#ifndef CDISASM_CDISASM_CONFIG_H
#define CDISASM_CDISASM_CONFIG_H

#define CDISASM_CONFIG_USE_ARCH_X86 1
#define CDISASM_CONFIG_USE_ARCH_ARM 1
#define CDISASM_CONFIG_USE_ARCH_MIPS 1
#define CDISASM_CONFIG_USE_ARCH_M68K 1
#define CDISASM_CONFIG_USE_ARCH_PPC 1
#define CDISASM_CONFIG_USE_ARCH_SPU 1
#define CDISASM_CONFIG_USE_ARCH_MOS65XX 1
#define CDISASM_CONFIG_USE_ARCH_Z80 1
#define CDISASM_CONFIG_USE_ARCH_M680X 1
#define CDISASM_CONFIG_USE_ARCH_IA64 1
#define CDISASM_CONFIG_USE_DISASM_FORMAT                                                                                                                          \
    (CDISASM_CONFIG_USE_ARCH_X86 || CDISASM_CONFIG_USE_ARCH_ARM || CDISASM_CONFIG_USE_ARCH_MIPS || CDISASM_CONFIG_USE_ARCH_M68K || CDISASM_CONFIG_USE_ARCH_PPC || \
     CDISASM_CONFIG_USE_ARCH_SPU || CDISASM_CONFIG_USE_ARCH_MOS65XX || CDISASM_CONFIG_USE_ARCH_Z80 || CDISASM_CONFIG_USE_ARCH_M680X || CDISASM_CONFIG_USE_ARCH_IA64)
#define CDISASM_CONFIG_USE_EXTRA_OPCODES (CDISASM_CONFIG_USE_ARCH_X86 || CDISASM_CONFIG_USE_ARCH_ARM || CDISASM_CONFIG_USE_ARCH_MIPS)
#define CDISASM_CONFIG_USE_MIPS_ALLEGREX_UNVERIFIED 0
#define CDISASM_CONFIG_MIPS_FAMILY_MASK 0x7ffffffffffULL

#if defined(USE_ARCH_X86)
#if USE_ARCH_X86 != CDISASM_CONFIG_USE_ARCH_X86
#error "USE_ARCH_X86 conflicts with the configured cdisasm library"
#endif
#else
#define USE_ARCH_X86 CDISASM_CONFIG_USE_ARCH_X86
#endif

#if defined(USE_ARCH_ARM)
#if USE_ARCH_ARM != CDISASM_CONFIG_USE_ARCH_ARM
#error "USE_ARCH_ARM conflicts with the configured cdisasm library"
#endif
#else
#define USE_ARCH_ARM CDISASM_CONFIG_USE_ARCH_ARM
#endif

#if defined(USE_ARCH_MIPS)
#if USE_ARCH_MIPS != CDISASM_CONFIG_USE_ARCH_MIPS
#error "USE_ARCH_MIPS conflicts with the configured cdisasm library"
#endif
#else
#define USE_ARCH_MIPS CDISASM_CONFIG_USE_ARCH_MIPS
#endif

#if defined(USE_ARCH_M68K)
#if USE_ARCH_M68K != CDISASM_CONFIG_USE_ARCH_M68K
#error "USE_ARCH_M68K conflicts with the configured cdisasm library"
#endif
#else
#define USE_ARCH_M68K CDISASM_CONFIG_USE_ARCH_M68K
#endif

#if defined(USE_ARCH_PPC)
#if USE_ARCH_PPC != CDISASM_CONFIG_USE_ARCH_PPC
#error "USE_ARCH_PPC conflicts with the configured cdisasm library"
#endif
#else
#define USE_ARCH_PPC CDISASM_CONFIG_USE_ARCH_PPC
#endif

#if defined(USE_ARCH_SPU)
#if USE_ARCH_SPU != CDISASM_CONFIG_USE_ARCH_SPU
#error "USE_ARCH_SPU conflicts with the configured cdisasm library"
#endif
#else
#define USE_ARCH_SPU CDISASM_CONFIG_USE_ARCH_SPU
#endif

#if defined(USE_ARCH_MOS65XX)
#if USE_ARCH_MOS65XX != CDISASM_CONFIG_USE_ARCH_MOS65XX
#error "USE_ARCH_MOS65XX conflicts with the configured cdisasm library"
#endif
#else
#define USE_ARCH_MOS65XX CDISASM_CONFIG_USE_ARCH_MOS65XX
#endif
#if defined(USE_ARCH_Z80)
#if USE_ARCH_Z80 != CDISASM_CONFIG_USE_ARCH_Z80
#error "USE_ARCH_Z80 conflicts with the configured cdisasm library"
#endif
#else
#define USE_ARCH_Z80 CDISASM_CONFIG_USE_ARCH_Z80
#endif
#if defined(USE_ARCH_M680X)
#if USE_ARCH_M680X != CDISASM_CONFIG_USE_ARCH_M680X
#error "USE_ARCH_M680X conflicts with the configured cdisasm library"
#endif
#else
#define USE_ARCH_M680X CDISASM_CONFIG_USE_ARCH_M680X
#endif
#if defined(USE_ARCH_IA64)
#if USE_ARCH_IA64 != CDISASM_CONFIG_USE_ARCH_IA64
#error "USE_ARCH_IA64 conflicts with the configured cdisasm library"
#endif
#else
#define USE_ARCH_IA64 CDISASM_CONFIG_USE_ARCH_IA64
#endif

/* ARC is not part of the source-tree fallback set: off unless the build defines it. */
#ifndef USE_ARCH_ARC
#define USE_ARCH_ARC 0
#endif

/* MicroBlaze is not part of the source-tree fallback set: off unless the build defines it. */
#ifndef USE_ARCH_MICROBLAZE
#define USE_ARCH_MICROBLAZE 0
#endif

#ifndef USE_ARCH_RISCV
#define USE_ARCH_RISCV 0
#endif

#ifndef USE_ARCH_S390X
#define USE_ARCH_S390X 0
#endif

#ifndef USE_ARCH_LOONGARCH
#define USE_ARCH_LOONGARCH 0
#endif

#ifndef USE_ARCH_ALPHA
#define USE_ARCH_ALPHA 0
#endif

#ifndef USE_ARCH_AMDGPU
#define USE_ARCH_AMDGPU 0
#endif

#ifndef USE_ARCH_AVR
#define USE_ARCH_AVR 0
#endif

#ifndef USE_ARCH_CRIS
#define USE_ARCH_CRIS 0
#endif

#ifndef USE_ARCH_H8300
#define USE_ARCH_H8300 0
#endif

#ifndef USE_ARCH_HEXAGON
#define USE_ARCH_HEXAGON 0
#endif

#ifndef USE_ARCH_HPPA
#define USE_ARCH_HPPA 0
#endif

#ifndef USE_ARCH_LANAI
#define USE_ARCH_LANAI 0
#endif

#ifndef USE_ARCH_M32R
#define USE_ARCH_M32R 0
#endif

#ifndef USE_ARCH_MCS51
#define USE_ARCH_MCS51 0
#endif

#ifndef USE_ARCH_MSP430
#define USE_ARCH_MSP430 0
#endif

#ifndef USE_ARCH_NS32K
#define USE_ARCH_NS32K 0
#endif

#ifndef USE_ARCH_PDP11
#define USE_ARCH_PDP11 0
#endif

#ifndef USE_ARCH_RL78
#define USE_ARCH_RL78 0
#endif

#ifndef USE_ARCH_RX
#define USE_ARCH_RX 0
#endif

#ifndef USE_ARCH_SH
#define USE_ARCH_SH 0
#endif

#ifndef USE_ARCH_SPARC
#define USE_ARCH_SPARC 0
#endif

#ifndef USE_ARCH_TRICORE
#define USE_ARCH_TRICORE 0
#endif

#ifndef USE_ARCH_V850
#define USE_ARCH_V850 0
#endif

#ifndef USE_ARCH_VAX
#define USE_ARCH_VAX 0
#endif

#ifndef USE_ARCH_VE
#define USE_ARCH_VE 0
#endif

#ifndef USE_ARCH_XCORE
#define USE_ARCH_XCORE 0
#endif

#ifndef USE_ARCH_XTENSA
#define USE_ARCH_XTENSA 0
#endif

#ifndef USE_ARCH_Z8000
#define USE_ARCH_Z8000 0
#endif

#ifndef USE_ARCH_CSKY
#define USE_ARCH_CSKY 0
#endif

#ifndef USE_ARCH_M32C
#define USE_ARCH_M32C 0
#endif

#ifndef USE_ARCH_OR1K
#define USE_ARCH_OR1K 0
#endif

#ifndef USE_ARCH_S12Z
#define USE_ARCH_S12Z 0
#endif

#ifndef USE_ARCH_TIC4X
#define USE_ARCH_TIC4X 0
#endif

#ifndef USE_ARCH_TIC54X
#define USE_ARCH_TIC54X 0
#endif

#ifndef USE_ARCH_TIC6X
#define USE_ARCH_TIC6X 0
#endif

#ifndef USE_ARCH_XGATE
#define USE_ARCH_XGATE 0
#endif

#if defined(USE_DISASM_FORMAT)
#if USE_DISASM_FORMAT != CDISASM_CONFIG_USE_DISASM_FORMAT
#error "USE_DISASM_FORMAT conflicts with the configured cdisasm library"
#endif
#else
#define USE_DISASM_FORMAT CDISASM_CONFIG_USE_DISASM_FORMAT
#endif

#if defined(USE_EXTRA_OPCODES)
#if USE_EXTRA_OPCODES != CDISASM_CONFIG_USE_EXTRA_OPCODES
#error "USE_EXTRA_OPCODES conflicts with the configured cdisasm library"
#endif
#else
#define USE_EXTRA_OPCODES CDISASM_CONFIG_USE_EXTRA_OPCODES
#endif

#if defined(USE_MIPS_ALLEGREX_UNVERIFIED)
#if USE_MIPS_ALLEGREX_UNVERIFIED != CDISASM_CONFIG_USE_MIPS_ALLEGREX_UNVERIFIED
#error "USE_MIPS_ALLEGREX_UNVERIFIED conflicts with the configured cdisasm library"
#endif
#else
#define USE_MIPS_ALLEGREX_UNVERIFIED CDISASM_CONFIG_USE_MIPS_ALLEGREX_UNVERIFIED
#endif

#endif
