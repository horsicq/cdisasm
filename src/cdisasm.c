/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#include "cdisasm/cdisasm.h"

_Static_assert(sizeof(cdisasm_decode_flags) == CDISASM_DECODE_FLAGS_SIZE, "decode-flags ABI size does not match its public constant");

size_t CDISASM_CALL cdisasm_instruction_size(cdisasm_cpu_id cpu_id)
{
    switch (CDISASM_CPU_GROUP_OF(cpu_id)) {
#if USE_ARCH_X86
        case CDISASM_CPU_GROUP_X86: return sizeof(cdisasm_x86_instruction);
#endif
#if USE_ARCH_ARM
        case CDISASM_CPU_GROUP_ARM: return sizeof(cdisasm_arm_instruction);
#endif
#if USE_ARCH_MIPS
        case CDISASM_CPU_GROUP_MIPS: return sizeof(cdisasm_mips_instruction);
#endif
#if USE_ARCH_M68K
        case CDISASM_CPU_GROUP_M68K: return sizeof(cdisasm_m68k_instruction);
#endif
#if USE_ARCH_PPC
        case CDISASM_CPU_GROUP_PPC: return sizeof(cdisasm_ppc_instruction);
#endif
#if USE_ARCH_SPU
        case CDISASM_CPU_GROUP_SPU: return sizeof(cdisasm_spu_instruction);
#endif
#if USE_ARCH_MOS65XX
        case CDISASM_CPU_GROUP_MOS65XX: return sizeof(cdisasm_mos65xx_instruction);
#endif
#if USE_ARCH_Z80
        case CDISASM_CPU_GROUP_Z80: return sizeof(cdisasm_z80_instruction);
#endif
#if USE_ARCH_M680X
        case CDISASM_CPU_GROUP_M680X: return sizeof(cdisasm_m680x_instruction);
#endif
#if USE_ARCH_IA64
        case CDISASM_CPU_GROUP_IA64: return sizeof(cdisasm_ia64_bundle);
#endif
#if USE_ARCH_XGATE
        case CDISASM_CPU_GROUP_XGATE: return sizeof(cdisasm_xgate_instruction);
#endif
#if USE_ARCH_TIC6X
        case CDISASM_CPU_GROUP_TIC6X: return sizeof(cdisasm_tic6x_instruction);
#endif
#if USE_ARCH_TIC54X
        case CDISASM_CPU_GROUP_TIC54X: return sizeof(cdisasm_tic54x_instruction);
#endif
#if USE_ARCH_TIC4X
        case CDISASM_CPU_GROUP_TIC4X: return sizeof(cdisasm_tic4x_instruction);
#endif
#if USE_ARCH_S12Z
        case CDISASM_CPU_GROUP_S12Z: return sizeof(cdisasm_s12z_instruction);
#endif
#if USE_ARCH_OR1K
        case CDISASM_CPU_GROUP_OR1K: return sizeof(cdisasm_or1k_instruction);
#endif
#if USE_ARCH_MICROBLAZE
        case CDISASM_CPU_GROUP_MICROBLAZE: return sizeof(cdisasm_microblaze_instruction);
#endif
#if USE_ARCH_M32C
        case CDISASM_CPU_GROUP_M32C: return sizeof(cdisasm_m32c_instruction);
#endif
#if USE_ARCH_CSKY
        case CDISASM_CPU_GROUP_CSKY: return sizeof(cdisasm_csky_instruction);
#endif
#if USE_ARCH_ARC
        case CDISASM_CPU_GROUP_ARC: return sizeof(cdisasm_arc_instruction);
#endif
#if USE_ARCH_Z8000
        case CDISASM_CPU_GROUP_Z8000: return sizeof(cdisasm_z8000_instruction);
#endif
#if USE_ARCH_XTENSA
        case CDISASM_CPU_GROUP_XTENSA: return sizeof(cdisasm_xtensa_instruction);
#endif
#if USE_ARCH_XCORE
        case CDISASM_CPU_GROUP_XCORE: return sizeof(cdisasm_xcore_instruction);
#endif
#if USE_ARCH_VE
        case CDISASM_CPU_GROUP_VE: return sizeof(cdisasm_ve_instruction);
#endif
#if USE_ARCH_VAX
        case CDISASM_CPU_GROUP_VAX: return sizeof(cdisasm_vax_instruction);
#endif
#if USE_ARCH_V850
        case CDISASM_CPU_GROUP_V850: return sizeof(cdisasm_v850_instruction);
#endif
#if USE_ARCH_TRICORE
        case CDISASM_CPU_GROUP_TRICORE: return sizeof(cdisasm_tricore_instruction);
#endif
#if USE_ARCH_SPARC
        case CDISASM_CPU_GROUP_SPARC: return sizeof(cdisasm_sparc_instruction);
#endif
#if USE_ARCH_SH
        case CDISASM_CPU_GROUP_SH: return sizeof(cdisasm_sh_instruction);
#endif
#if USE_ARCH_RX
        case CDISASM_CPU_GROUP_RX: return sizeof(cdisasm_rx_instruction);
#endif
#if USE_ARCH_RL78
        case CDISASM_CPU_GROUP_RL78: return sizeof(cdisasm_rl78_instruction);
#endif
#if USE_ARCH_PDP11
        case CDISASM_CPU_GROUP_PDP11: return sizeof(cdisasm_pdp11_instruction);
#endif
#if USE_ARCH_NS32K
        case CDISASM_CPU_GROUP_NS32K: return sizeof(cdisasm_ns32k_instruction);
#endif
#if USE_ARCH_MSP430
        case CDISASM_CPU_GROUP_MSP430: return sizeof(cdisasm_msp430_instruction);
#endif
#if USE_ARCH_MCS51
        case CDISASM_CPU_GROUP_MCS51: return sizeof(cdisasm_mcs51_instruction);
#endif
#if USE_ARCH_M32R
        case CDISASM_CPU_GROUP_M32R: return sizeof(cdisasm_m32r_instruction);
#endif
#if USE_ARCH_LANAI
        case CDISASM_CPU_GROUP_LANAI: return sizeof(cdisasm_lanai_instruction);
#endif
#if USE_ARCH_HPPA
        case CDISASM_CPU_GROUP_HPPA: return sizeof(cdisasm_hppa_instruction);
#endif
#if USE_ARCH_HEXAGON
        case CDISASM_CPU_GROUP_HEXAGON: return sizeof(cdisasm_hexagon_packet);
#endif
#if USE_ARCH_H8300
        case CDISASM_CPU_GROUP_H8300: return sizeof(cdisasm_h8300_instruction);
#endif
#if USE_ARCH_CRIS
        case CDISASM_CPU_GROUP_CRIS: return sizeof(cdisasm_cris_instruction);
#endif
#if USE_ARCH_AVR
        case CDISASM_CPU_GROUP_AVR: return sizeof(cdisasm_avr_instruction);
#endif
#if USE_ARCH_AMDGPU
        case CDISASM_CPU_GROUP_AMDGPU: return sizeof(cdisasm_amdgpu_instruction);
#endif
#if USE_ARCH_ALPHA
        case CDISASM_CPU_GROUP_ALPHA: return sizeof(cdisasm_alpha_instruction);
#endif
#if USE_ARCH_LOONGARCH
        case CDISASM_CPU_GROUP_LOONGARCH: return sizeof(cdisasm_loongarch_instruction);
#endif
#if USE_ARCH_S390X
        case CDISASM_CPU_GROUP_S390X: return sizeof(cdisasm_s390x_instruction);
#endif
#if USE_ARCH_RISCV
        case CDISASM_CPU_GROUP_RISCV: return sizeof(cdisasm_riscv_instruction);
#endif
        default: return 0;
    }
}

cdisasm_status CDISASM_CALL cdisasm_cpu_decode_flag_mask(cdisasm_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;

    switch (CDISASM_CPU_GROUP_OF(cpu_id)) {
#if USE_ARCH_X86
        case CDISASM_CPU_GROUP_X86: return cdisasm_x86_cpu_decode_flag_mask(cpu_id, mode, flags);
#endif
#if USE_ARCH_ARM
        case CDISASM_CPU_GROUP_ARM: return cdisasm_arm_cpu_decode_flag_mask(cpu_id, mode, flags);
#endif
#if USE_ARCH_MIPS
        case CDISASM_CPU_GROUP_MIPS: return cdisasm_mips_cpu_decode_flag_mask(cpu_id, mode, flags);
#endif
#if USE_ARCH_M68K
        case CDISASM_CPU_GROUP_M68K: return cdisasm_m68k_cpu_decode_flag_mask(cpu_id, mode, flags);
#endif
#if USE_ARCH_PPC
        case CDISASM_CPU_GROUP_PPC: return cdisasm_ppc_cpu_decode_flag_mask(cpu_id, mode, flags);
#endif
#if USE_ARCH_SPU
        case CDISASM_CPU_GROUP_SPU: return cdisasm_spu_cpu_decode_flag_mask(cpu_id, mode, flags);
#endif
#if USE_ARCH_MOS65XX
        case CDISASM_CPU_GROUP_MOS65XX: return cdisasm_mos65xx_cpu_decode_flag_mask(cpu_id, mode, flags);
#endif
#if USE_ARCH_Z80
        case CDISASM_CPU_GROUP_Z80: return cdisasm_z80_cpu_decode_flag_mask(cpu_id, mode, flags);
#endif
#if USE_ARCH_M680X
        case CDISASM_CPU_GROUP_M680X: return cdisasm_m680x_cpu_decode_flag_mask(cpu_id, mode, flags);
#endif
#if USE_ARCH_IA64
        case CDISASM_CPU_GROUP_IA64: return cdisasm_ia64_cpu_decode_flag_mask(cpu_id, mode, flags);
#endif
#if USE_ARCH_XGATE
        case CDISASM_CPU_GROUP_XGATE: return cdisasm_xgate_cpu_decode_flag_mask((cdisasm_xgate_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_TIC6X
        case CDISASM_CPU_GROUP_TIC6X: return cdisasm_tic6x_cpu_decode_flag_mask((cdisasm_tic6x_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_TIC54X
        case CDISASM_CPU_GROUP_TIC54X: return cdisasm_tic54x_cpu_decode_flag_mask((cdisasm_tic54x_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_TIC4X
        case CDISASM_CPU_GROUP_TIC4X: return cdisasm_tic4x_cpu_decode_flag_mask((cdisasm_tic4x_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_S12Z
        case CDISASM_CPU_GROUP_S12Z: return cdisasm_s12z_cpu_decode_flag_mask((cdisasm_s12z_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_OR1K
        case CDISASM_CPU_GROUP_OR1K: return cdisasm_or1k_cpu_decode_flag_mask((cdisasm_or1k_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_MICROBLAZE
        case CDISASM_CPU_GROUP_MICROBLAZE: return cdisasm_microblaze_cpu_decode_flag_mask((cdisasm_microblaze_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_M32C
        case CDISASM_CPU_GROUP_M32C: return cdisasm_m32c_cpu_decode_flag_mask((cdisasm_m32c_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_CSKY
        case CDISASM_CPU_GROUP_CSKY: return cdisasm_csky_cpu_decode_flag_mask((cdisasm_csky_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_ARC
        case CDISASM_CPU_GROUP_ARC: return cdisasm_arc_cpu_decode_flag_mask((cdisasm_arc_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_Z8000
        case CDISASM_CPU_GROUP_Z8000: return cdisasm_z8000_cpu_decode_flag_mask((cdisasm_z8000_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_XTENSA
        case CDISASM_CPU_GROUP_XTENSA: return cdisasm_xtensa_cpu_decode_flag_mask((cdisasm_xtensa_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_XCORE
        case CDISASM_CPU_GROUP_XCORE: return cdisasm_xcore_cpu_decode_flag_mask((cdisasm_xcore_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_VE
        case CDISASM_CPU_GROUP_VE: return cdisasm_ve_cpu_decode_flag_mask((cdisasm_ve_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_VAX
        case CDISASM_CPU_GROUP_VAX: return cdisasm_vax_cpu_decode_flag_mask((cdisasm_vax_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_V850
        case CDISASM_CPU_GROUP_V850: return cdisasm_v850_cpu_decode_flag_mask((cdisasm_v850_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_TRICORE
        case CDISASM_CPU_GROUP_TRICORE: return cdisasm_tricore_cpu_decode_flag_mask((cdisasm_tricore_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_SPARC
        case CDISASM_CPU_GROUP_SPARC: return cdisasm_sparc_cpu_decode_flag_mask((cdisasm_sparc_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_SH
        case CDISASM_CPU_GROUP_SH: return cdisasm_sh_cpu_decode_flag_mask((cdisasm_sh_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_RX
        case CDISASM_CPU_GROUP_RX: return cdisasm_rx_cpu_decode_flag_mask((cdisasm_rx_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_RL78
        case CDISASM_CPU_GROUP_RL78: return cdisasm_rl78_cpu_decode_flag_mask((cdisasm_rl78_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_PDP11
        case CDISASM_CPU_GROUP_PDP11: return cdisasm_pdp11_cpu_decode_flag_mask((cdisasm_pdp11_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_NS32K
        case CDISASM_CPU_GROUP_NS32K: return cdisasm_ns32k_cpu_decode_flag_mask((cdisasm_ns32k_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_MSP430
        case CDISASM_CPU_GROUP_MSP430: return cdisasm_msp430_cpu_decode_flag_mask((cdisasm_msp430_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_MCS51
        case CDISASM_CPU_GROUP_MCS51: return cdisasm_mcs51_cpu_decode_flag_mask((cdisasm_mcs51_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_M32R
        case CDISASM_CPU_GROUP_M32R: return cdisasm_m32r_cpu_decode_flag_mask((cdisasm_m32r_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_LANAI
        case CDISASM_CPU_GROUP_LANAI: return cdisasm_lanai_cpu_decode_flag_mask((cdisasm_lanai_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_HPPA
        case CDISASM_CPU_GROUP_HPPA: return cdisasm_hppa_cpu_decode_flag_mask((cdisasm_hppa_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_HEXAGON
        case CDISASM_CPU_GROUP_HEXAGON: return cdisasm_hexagon_cpu_decode_flag_mask((cdisasm_hexagon_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_H8300
        case CDISASM_CPU_GROUP_H8300: return cdisasm_h8300_cpu_decode_flag_mask((cdisasm_h8300_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_CRIS
        case CDISASM_CPU_GROUP_CRIS: return cdisasm_cris_cpu_decode_flag_mask((cdisasm_cris_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_AVR
        case CDISASM_CPU_GROUP_AVR: return cdisasm_avr_cpu_decode_flag_mask((cdisasm_avr_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_AMDGPU
        case CDISASM_CPU_GROUP_AMDGPU: return cdisasm_amdgpu_cpu_decode_flag_mask((cdisasm_amdgpu_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_ALPHA
        case CDISASM_CPU_GROUP_ALPHA: return cdisasm_alpha_cpu_decode_flag_mask((cdisasm_alpha_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_LOONGARCH
        case CDISASM_CPU_GROUP_LOONGARCH: return cdisasm_loongarch_cpu_decode_flag_mask((cdisasm_loongarch_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_S390X
        case CDISASM_CPU_GROUP_S390X: return cdisasm_s390x_cpu_decode_flag_mask((cdisasm_s390x_cpu_id)cpu_id, mode, flags);
#endif
#if USE_ARCH_RISCV
        case CDISASM_CPU_GROUP_RISCV: return cdisasm_riscv_cpu_decode_flag_mask((cdisasm_riscv_cpu_id)cpu_id, mode, flags);
#endif
        default:
            cdisasm_decode_flags_reset(flags);
            return CDISASM_STATUS_INVALID_ARGUMENT;
    }
}

uint32_t CDISASM_CALL cdisasm_decode(cdisasm_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address, const cdisasm_decode_flags *flags,
                                     void *instruction)
{
    (void)mode;
    (void)code;
    (void)code_size;
    (void)address;
    (void)flags;
    (void)instruction;

    switch (CDISASM_CPU_GROUP_OF(cpu_id)) {
#if USE_ARCH_X86
        case CDISASM_CPU_GROUP_X86: return cdisasm_x86_decode(cpu_id, mode, code, code_size, address, flags, instruction);
#endif
#if USE_ARCH_ARM
        case CDISASM_CPU_GROUP_ARM: return cdisasm_arm_decode(cpu_id, mode, code, code_size, address, flags, instruction);
#endif
#if USE_ARCH_MIPS
        case CDISASM_CPU_GROUP_MIPS: return cdisasm_mips_decode(cpu_id, mode, code, code_size, address, flags, instruction);
#endif
#if USE_ARCH_M68K
        case CDISASM_CPU_GROUP_M68K: return cdisasm_m68k_decode(cpu_id, mode, code, code_size, address, flags, instruction);
#endif
#if USE_ARCH_PPC
        case CDISASM_CPU_GROUP_PPC: return cdisasm_ppc_decode(cpu_id, mode, code, code_size, address, flags, instruction);
#endif
#if USE_ARCH_SPU
        case CDISASM_CPU_GROUP_SPU: return cdisasm_spu_decode(cpu_id, mode, code, code_size, address, flags, instruction);
#endif
#if USE_ARCH_MOS65XX
        case CDISASM_CPU_GROUP_MOS65XX: return cdisasm_mos65xx_decode(cpu_id, mode, code, code_size, address, flags, instruction);
#endif
#if USE_ARCH_Z80
        case CDISASM_CPU_GROUP_Z80: return cdisasm_z80_decode(cpu_id, mode, code, code_size, address, flags, instruction);
#endif
#if USE_ARCH_M680X
        case CDISASM_CPU_GROUP_M680X: return cdisasm_m680x_decode(cpu_id, mode, code, code_size, address, flags, instruction);
#endif
#if USE_ARCH_IA64
        case CDISASM_CPU_GROUP_IA64: return cdisasm_ia64_decode_bundle(cpu_id, mode, code, code_size, address, flags, instruction);
#endif
#if USE_ARCH_XGATE
        case CDISASM_CPU_GROUP_XGATE: return cdisasm_xgate_decode((cdisasm_xgate_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_xgate_instruction *)instruction);
#endif
#if USE_ARCH_TIC6X
        case CDISASM_CPU_GROUP_TIC6X: return cdisasm_tic6x_decode((cdisasm_tic6x_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_tic6x_instruction *)instruction);
#endif
#if USE_ARCH_TIC54X
        case CDISASM_CPU_GROUP_TIC54X: return cdisasm_tic54x_decode((cdisasm_tic54x_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_tic54x_instruction *)instruction);
#endif
#if USE_ARCH_TIC4X
        case CDISASM_CPU_GROUP_TIC4X: return cdisasm_tic4x_decode((cdisasm_tic4x_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_tic4x_instruction *)instruction);
#endif
#if USE_ARCH_S12Z
        case CDISASM_CPU_GROUP_S12Z: return cdisasm_s12z_decode((cdisasm_s12z_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_s12z_instruction *)instruction);
#endif
#if USE_ARCH_OR1K
        case CDISASM_CPU_GROUP_OR1K: return cdisasm_or1k_decode((cdisasm_or1k_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_or1k_instruction *)instruction);
#endif
#if USE_ARCH_MICROBLAZE
        case CDISASM_CPU_GROUP_MICROBLAZE: return cdisasm_microblaze_decode((cdisasm_microblaze_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_microblaze_instruction *)instruction);
#endif
#if USE_ARCH_M32C
        case CDISASM_CPU_GROUP_M32C: return cdisasm_m32c_decode((cdisasm_m32c_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_m32c_instruction *)instruction);
#endif
#if USE_ARCH_CSKY
        case CDISASM_CPU_GROUP_CSKY: return cdisasm_csky_decode((cdisasm_csky_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_csky_instruction *)instruction);
#endif
#if USE_ARCH_ARC
        case CDISASM_CPU_GROUP_ARC: return cdisasm_arc_decode((cdisasm_arc_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_arc_instruction *)instruction);
#endif
#if USE_ARCH_Z8000
        case CDISASM_CPU_GROUP_Z8000: return cdisasm_z8000_decode((cdisasm_z8000_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_z8000_instruction *)instruction);
#endif
#if USE_ARCH_XTENSA
        case CDISASM_CPU_GROUP_XTENSA: return cdisasm_xtensa_decode((cdisasm_xtensa_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_xtensa_instruction *)instruction);
#endif
#if USE_ARCH_XCORE
        case CDISASM_CPU_GROUP_XCORE: return cdisasm_xcore_decode((cdisasm_xcore_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_xcore_instruction *)instruction);
#endif
#if USE_ARCH_VE
        case CDISASM_CPU_GROUP_VE: return cdisasm_ve_decode((cdisasm_ve_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_ve_instruction *)instruction);
#endif
#if USE_ARCH_VAX
        case CDISASM_CPU_GROUP_VAX: return cdisasm_vax_decode((cdisasm_vax_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_vax_instruction *)instruction);
#endif
#if USE_ARCH_V850
        case CDISASM_CPU_GROUP_V850: return cdisasm_v850_decode((cdisasm_v850_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_v850_instruction *)instruction);
#endif
#if USE_ARCH_TRICORE
        case CDISASM_CPU_GROUP_TRICORE: return cdisasm_tricore_decode((cdisasm_tricore_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_tricore_instruction *)instruction);
#endif
#if USE_ARCH_SPARC
        case CDISASM_CPU_GROUP_SPARC: return cdisasm_sparc_decode((cdisasm_sparc_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_sparc_instruction *)instruction);
#endif
#if USE_ARCH_SH
        case CDISASM_CPU_GROUP_SH: return cdisasm_sh_decode((cdisasm_sh_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_sh_instruction *)instruction);
#endif
#if USE_ARCH_RX
        case CDISASM_CPU_GROUP_RX: return cdisasm_rx_decode((cdisasm_rx_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_rx_instruction *)instruction);
#endif
#if USE_ARCH_RL78
        case CDISASM_CPU_GROUP_RL78: return cdisasm_rl78_decode((cdisasm_rl78_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_rl78_instruction *)instruction);
#endif
#if USE_ARCH_PDP11
        case CDISASM_CPU_GROUP_PDP11: return cdisasm_pdp11_decode((cdisasm_pdp11_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_pdp11_instruction *)instruction);
#endif
#if USE_ARCH_NS32K
        case CDISASM_CPU_GROUP_NS32K: return cdisasm_ns32k_decode((cdisasm_ns32k_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_ns32k_instruction *)instruction);
#endif
#if USE_ARCH_MSP430
        case CDISASM_CPU_GROUP_MSP430: return cdisasm_msp430_decode((cdisasm_msp430_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_msp430_instruction *)instruction);
#endif
#if USE_ARCH_MCS51
        case CDISASM_CPU_GROUP_MCS51: return cdisasm_mcs51_decode((cdisasm_mcs51_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_mcs51_instruction *)instruction);
#endif
#if USE_ARCH_M32R
        case CDISASM_CPU_GROUP_M32R: return cdisasm_m32r_decode((cdisasm_m32r_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_m32r_instruction *)instruction);
#endif
#if USE_ARCH_LANAI
        case CDISASM_CPU_GROUP_LANAI: return cdisasm_lanai_decode((cdisasm_lanai_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_lanai_instruction *)instruction);
#endif
#if USE_ARCH_HPPA
        case CDISASM_CPU_GROUP_HPPA: return cdisasm_hppa_decode((cdisasm_hppa_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_hppa_instruction *)instruction);
#endif
#if USE_ARCH_HEXAGON
        case CDISASM_CPU_GROUP_HEXAGON: return cdisasm_hexagon_decode((cdisasm_hexagon_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_hexagon_packet *)instruction);
#endif
#if USE_ARCH_H8300
        case CDISASM_CPU_GROUP_H8300: return cdisasm_h8300_decode((cdisasm_h8300_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_h8300_instruction *)instruction);
#endif
#if USE_ARCH_CRIS
        case CDISASM_CPU_GROUP_CRIS: return cdisasm_cris_decode((cdisasm_cris_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_cris_instruction *)instruction);
#endif
#if USE_ARCH_AVR
        case CDISASM_CPU_GROUP_AVR: return cdisasm_avr_decode((cdisasm_avr_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_avr_instruction *)instruction);
#endif
#if USE_ARCH_AMDGPU
        case CDISASM_CPU_GROUP_AMDGPU: return cdisasm_amdgpu_decode((cdisasm_amdgpu_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_amdgpu_instruction *)instruction);
#endif
#if USE_ARCH_ALPHA
        case CDISASM_CPU_GROUP_ALPHA: return cdisasm_alpha_decode((cdisasm_alpha_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_alpha_instruction *)instruction);
#endif
#if USE_ARCH_LOONGARCH
        case CDISASM_CPU_GROUP_LOONGARCH: return cdisasm_loongarch_decode((cdisasm_loongarch_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_loongarch_instruction *)instruction);
#endif
#if USE_ARCH_S390X
        case CDISASM_CPU_GROUP_S390X: return cdisasm_s390x_decode((cdisasm_s390x_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_s390x_instruction *)instruction);
#endif
#if USE_ARCH_RISCV
        case CDISASM_CPU_GROUP_RISCV: return cdisasm_riscv_decode((cdisasm_riscv_cpu_id)cpu_id, mode, code, code_size, address, flags, (cdisasm_riscv_instruction *)instruction);
#endif
        default: return 0;
    }
}

uint32_t CDISASM_CALL cdisasm_decode_checked(cdisasm_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                             const cdisasm_decode_flags *flags, void *instruction, size_t instruction_size)
{
    const size_t required_size = cdisasm_instruction_size(cpu_id);

    if (required_size == 0 || instruction == NULL || instruction_size != required_size) {
        return 0;
    }

    return cdisasm_decode(cpu_id, mode, code, code_size, address, flags, instruction);
}

uint32_t CDISASM_CALL cdisasm_version(void)
{
    return ((uint32_t)CDISASM_VERSION_MAJOR << 16) | ((uint32_t)CDISASM_VERSION_MINOR << 8) | (uint32_t)CDISASM_VERSION_PATCH;
}

const char *CDISASM_CALL cdisasm_version_string(void)
{
    return CDISASM_VERSION_STRING;
}

const char *CDISASM_CALL cdisasm_status_string(cdisasm_status status)
{
    switch (status) {
        case CDISASM_STATUS_OK: return "success";
        case CDISASM_STATUS_INVALID_ARGUMENT: return "invalid argument";
        case CDISASM_STATUS_END_OF_INPUT: return "end of input";
        case CDISASM_STATUS_TRUNCATED: return "truncated instruction";
        case CDISASM_STATUS_INVALID_INSTRUCTION: return "invalid instruction";
        case CDISASM_STATUS_UNSUPPORTED_INSTRUCTION: return "unsupported instruction";
        case CDISASM_STATUS_INTERNAL_ERROR: return "internal error";
        default: return "unknown status";
    }
}
