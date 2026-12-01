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
#define CDISASM_CONFIG_USE_ARCH_EBPF 0
#define CDISASM_CONFIG_USE_DISASM_FORMAT                                                                                                                          \
    (CDISASM_CONFIG_USE_ARCH_X86 || CDISASM_CONFIG_USE_ARCH_ARM || CDISASM_CONFIG_USE_ARCH_MIPS || CDISASM_CONFIG_USE_ARCH_M68K || CDISASM_CONFIG_USE_ARCH_PPC || \
     CDISASM_CONFIG_USE_ARCH_SPU || CDISASM_CONFIG_USE_ARCH_MOS65XX || CDISASM_CONFIG_USE_ARCH_Z80 || CDISASM_CONFIG_USE_ARCH_M680X || CDISASM_CONFIG_USE_ARCH_EBPF)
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

#if defined(USE_ARCH_EBPF)
#if USE_ARCH_EBPF != CDISASM_CONFIG_USE_ARCH_EBPF
#error "USE_ARCH_EBPF conflicts with the configured cdisasm library"
#endif
#else
#define USE_ARCH_EBPF CDISASM_CONFIG_USE_ARCH_EBPF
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
