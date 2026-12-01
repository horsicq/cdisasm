/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#ifndef CDISASM_CDISASM_H
#define CDISASM_CDISASM_H

/* Umbrella for the common API and every decoder enabled in this build. New
 * code may include the specific architecture header it uses instead. */
#include "cdisasm_common.h"

#if USE_ARCH_X86
#include "cdisasm_x86.h"
#endif

#if USE_ARCH_ARM
#include "cdisasm_arm.h"
#endif

#if USE_ARCH_MIPS
#include "cdisasm_mips.h"
#include "cdisasm_mips_v2.h"
#include "cdisasm_mips_v3.h"
#endif

#if USE_ARCH_PPC
#include "cdisasm_ppc.h"
#endif
#if USE_ARCH_SPU
#include "cdisasm_spu.h"
#endif
#if USE_ARCH_MOS65XX
#include "cdisasm_mos65xx.h"
#endif
#if USE_ARCH_Z80
#include "cdisasm_z80.h"
#endif
#if USE_ARCH_M680X
#include "cdisasm_m680x.h"
#endif
#if USE_ARCH_EBPF
#include "cdisasm_ebpf.h"
#endif

#if USE_ARCH_M68K
#include "cdisasm_m68k.h"
#endif

#endif
