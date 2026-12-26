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
#if USE_ARCH_IA64
#include "cdisasm_ia64.h"
#endif
#if USE_ARCH_XGATE
#include "cdisasm_xgate.h"
#endif
#if USE_ARCH_TIC6X
#include "cdisasm_tic6x.h"
#endif
#if USE_ARCH_TIC54X
#include "cdisasm_tic54x.h"
#endif
#if USE_ARCH_TIC4X
#include "cdisasm_tic4x.h"
#endif
#if USE_ARCH_S12Z
#include "cdisasm_s12z.h"
#endif
#if USE_ARCH_OR1K
#include "cdisasm_or1k.h"
#endif
#if USE_ARCH_MICROBLAZE
#include "cdisasm_microblaze.h"
#endif
#if USE_ARCH_M32C
#include "cdisasm_m32c.h"
#endif
#if USE_ARCH_CSKY
#include "cdisasm_csky.h"
#endif
#if USE_ARCH_ARC
#include "cdisasm_arc.h"
#endif
#if USE_ARCH_Z8000
#include "cdisasm_z8000.h"
#endif
#if USE_ARCH_XTENSA
#include "cdisasm_xtensa.h"
#endif
#if USE_ARCH_XCORE
#include "cdisasm_xcore.h"
#endif
#if USE_ARCH_VE
#include "cdisasm_ve.h"
#endif
#if USE_ARCH_VAX
#include "cdisasm_vax.h"
#endif
#if USE_ARCH_V850
#include "cdisasm_v850.h"
#endif
#if USE_ARCH_TRICORE
#include "cdisasm_tricore.h"
#endif
#if USE_ARCH_SPARC
#include "cdisasm_sparc.h"
#endif
#if USE_ARCH_SH
#include "cdisasm_sh.h"
#endif
#if USE_ARCH_RX
#include "cdisasm_rx.h"
#endif
#if USE_ARCH_RL78
#include "cdisasm_rl78.h"
#endif
#if USE_ARCH_PDP11
#include "cdisasm_pdp11.h"
#endif
#if USE_ARCH_NS32K
#include "cdisasm_ns32k.h"
#endif
#if USE_ARCH_MSP430
#include "cdisasm_msp430.h"
#endif
#if USE_ARCH_MCS51
#include "cdisasm_mcs51.h"
#endif
#if USE_ARCH_M32R
#include "cdisasm_m32r.h"
#endif
#if USE_ARCH_LANAI
#include "cdisasm_lanai.h"
#endif
#if USE_ARCH_HPPA
#include "cdisasm_hppa.h"
#endif
#if USE_ARCH_HEXAGON
#include "cdisasm_hexagon.h"
#endif
#if USE_ARCH_H8300
#include "cdisasm_h8300.h"
#endif
#if USE_ARCH_CRIS
#include "cdisasm_cris.h"
#endif
#if USE_ARCH_AVR
#include "cdisasm_avr.h"
#endif
#if USE_ARCH_AMDGPU
#include "cdisasm_amdgpu.h"
#endif
#if USE_ARCH_ALPHA
#include "cdisasm_alpha.h"
#endif
#if USE_ARCH_LOONGARCH
#include "cdisasm_loongarch.h"
#endif
#if USE_ARCH_S390X
#include "cdisasm_s390x.h"
#endif
#if USE_ARCH_RISCV
#include "cdisasm_riscv.h"
#endif

#if USE_ARCH_M68K
#include "cdisasm_m68k.h"
#endif

#endif
