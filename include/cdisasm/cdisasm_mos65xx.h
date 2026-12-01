/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_MOS65XX_H
#define CDISASM_CDISASM_MOS65XX_H
#include "cdisasm_common.h"
#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_mos65xx_cpu_id;
#ifndef CDISASM_CPU_GROUP_MOS65XX
#define CDISASM_CPU_GROUP_MOS65XX UINT32_C(0x00070000)
#endif
#define CDISASM_MOS65XX_CPU_6502 (CDISASM_CPU_GROUP_MOS65XX | UINT32_C(0))
/* Compatibility profile with CDISASM_MOS65XX_DECODE_UNDOCUMENTED enabled
 * even when the caller supplies no flags. */
#define CDISASM_MOS65XX_CPU_6502_UNDOC (CDISASM_CPU_GROUP_MOS65XX | UINT32_C(1))
#define CDISASM_MOS65XX_CPU_6510 CDISASM_MOS65XX_CPU_6502_UNDOC
#define CDISASM_MOS65XX_CPU_65C02 (CDISASM_CPU_GROUP_MOS65XX | UINT32_C(2))
#define CDISASM_MOS65XX_CPU_R65C02 (CDISASM_CPU_GROUP_MOS65XX | UINT32_C(3))
#define CDISASM_MOS65XX_CPU_W65C02S (CDISASM_CPU_GROUP_MOS65XX | UINT32_C(4))
#define CDISASM_MOS65XX_CPU_65816 (CDISASM_CPU_GROUP_MOS65XX | UINT32_C(5))
#define CDISASM_MOS65XX_CPU_65802 (CDISASM_CPU_GROUP_MOS65XX | UINT32_C(6))
/* 65802 retains24-bit logical bank state; its physical bus exposes16 bits
 * (WDC Programming the65816,2007,pp44,55). */
#define CDISASM_MOS65XX_CPU_65CE02 (CDISASM_CPU_GROUP_MOS65XX | UINT32_C(7))
#define CDISASM_MOS65XX_CPU_HUC6280 (CDISASM_CPU_GROUP_MOS65XX | UINT32_C(8))
#define CDISASM_MOS65XX_CPU_COUNT 9u
#define CDISASM_MOS65XX_MODE_16 16u
#define CDISASM_MOS65XX_MODE_24 24u
#define CDISASM_MOS65XX_MODE_MASK_16 1u
#define CDISASM_MOS65XX_MODE_MASK_24 2u
#define CDISASM_MOS65XX_DECODE_NATIVE UINT64_C(1)
#define CDISASM_MOS65XX_DECODE_M16 UINT64_C(2)
#define CDISASM_MOS65XX_DECODE_X16 UINT64_C(4)
/* Include community-documented NMOS opcodes on the 6502. A decoded
 * undocumented form carries CDISASM_MOS65XX_FLAG_UNDOCUMENTED. */
#define CDISASM_MOS65XX_DECODE_UNDOCUMENTED UINT64_C(8)
#define CDISASM_MOS65XX_MAX_OPERANDS 8u
#define CDISASM_MOS65XX_MAX_LENGTH 16u
#define CDISASM_MOS65XX_REG_NONE 0u
#define CDISASM_MOS65XX_REG_A 1u
#define CDISASM_MOS65XX_REG_X 2u
#define CDISASM_MOS65XX_REG_Y 3u
#define CDISASM_MOS65XX_REG_S 4u
#define CDISASM_MOS65XX_REG_Z 5u
#define CDISASM_MOS65XX_REG_B 6u
#define CDISASM_MOS65XX_OP_REGISTER 1u
#define CDISASM_MOS65XX_OP_IMMEDIATE 2u
#define CDISASM_MOS65XX_OP_MEMORY 3u
#define CDISASM_MOS65XX_OP_ADDRESS 4u
#define CDISASM_MOS65XX_OP_BANK 5u
#define CDISASM_MOS65XX_WIDTH_FIXED 0u
#define CDISASM_MOS65XX_WIDTH_M 1u
#define CDISASM_MOS65XX_WIDTH_X 2u
#define CDISASM_MOS65XX_OPERAND_RELATIVE 1u
#define CDISASM_MOS65XX_OPERAND_SIGNED 2u
#define CDISASM_MOS65XX_OPERAND_DIRECT 4u
#define CDISASM_MOS65XX_OPERAND_TARGET_KNOWN 8u
#define CDISASM_MOS65XX_FLAG_BRANCH 1u
#define CDISASM_MOS65XX_FLAG_JUMP 2u
#define CDISASM_MOS65XX_FLAG_CALL 4u
#define CDISASM_MOS65XX_FLAG_RETURN 8u
#define CDISASM_MOS65XX_FLAG_STOP 16u
#define CDISASM_MOS65XX_FLAG_STATE_CHANGE 32u
/* These forms are community-documented, not manufacturer-documented. */
#define CDISASM_MOS65XX_FLAG_UNDOCUMENTED 64u
/* pc_base=END means the end of the complete instruction, wrapped within
 * its 16-bit program bank. The 65CE02 word-relative base is 2 (the
 * third instruction byte), per CSG datasheet p6. Zero is non-relative. */
#define CDISASM_MOS65XX_PC_END 255u

typedef enum cdisasm_mos65xx_address_mode {
    CDISASM_MOS65XX_AM_IMP, CDISASM_MOS65XX_AM_ACC, CDISASM_MOS65XX_AM_IMM,
    CDISASM_MOS65XX_AM_DP, CDISASM_MOS65XX_AM_DPX, CDISASM_MOS65XX_AM_DPY,
    CDISASM_MOS65XX_AM_ABS, CDISASM_MOS65XX_AM_ABSX, CDISASM_MOS65XX_AM_ABSY,
    CDISASM_MOS65XX_AM_LONG, CDISASM_MOS65XX_AM_LONGX,
    CDISASM_MOS65XX_AM_INDX, CDISASM_MOS65XX_AM_INDY, CDISASM_MOS65XX_AM_IND,
    CDISASM_MOS65XX_AM_DPIND, CDISASM_MOS65XX_AM_LIND, CDISASM_MOS65XX_AM_LINDY,
    CDISASM_MOS65XX_AM_ABSINDX, CDISASM_MOS65XX_AM_ABSLIND,
    CDISASM_MOS65XX_AM_STACK, CDISASM_MOS65XX_AM_STACKINDY,
    CDISASM_MOS65XX_AM_REL8, CDISASM_MOS65XX_AM_REL16,
    CDISASM_MOS65XX_AM_BITBRANCH, CDISASM_MOS65XX_AM_BLOCK,
    CDISASM_MOS65XX_AM_INDZ, CDISASM_MOS65XX_AM_TRANSFER,
    CDISASM_MOS65XX_AM_TSTDP, CDISASM_MOS65XX_AM_TSTDPX,
    CDISASM_MOS65XX_AM_TSTABS, CDISASM_MOS65XX_AM_TSTABSX
} cdisasm_mos65xx_address_mode;

/* Encoded fields are little-endian contiguous bytes. bytes is the short
 * width; M/X-sensitive fields gain one byte on 816 when that flag is set.
 * Register operands have no encoded bytes. indirect is 0,16 or24 pointer
 * width; index is a named register. A data address remains an encoded
 * offset: no DP/DBR/index execution state is invented. */
typedef struct cdisasm_mos65xx_form_operand {
    uint8_t kind, offset, bytes, width_state;
    uint8_t reg, index, indirect, pc_base;
    uint16_t flags, reserved;
} cdisasm_mos65xx_form_operand;
typedef struct cdisasm_mos65xx_form {
    uint64_t profile_mask;
    uint32_t name_id, flags;
    uint8_t opcode, address_mode, operand_count, min_length, max_length, exact_selector, reserved[2];
    cdisasm_mos65xx_form_operand operand[CDISASM_MOS65XX_MAX_OPERANDS];
} cdisasm_mos65xx_form;
typedef struct cdisasm_mos65xx_profile {
    uint32_t cpu_id, mode, max_length;
    uint64_t profile_mask;
    const char *name;
} cdisasm_mos65xx_profile;
typedef struct cdisasm_mos65xx_alias {
    const char *name;
    uint32_t form_id;
} cdisasm_mos65xx_alias;
typedef struct cdisasm_mos65xx_operand {
    uint32_t raw;
    int64_t value;
    uint64_t target, pc_base;
    uint8_t type, bits, size, reg, index, indirect, address_mode, reserved;
    uint16_t flags, reserved2;
} cdisasm_mos65xx_operand;
typedef struct cdisasm_mos65xx_instruction {
    uint64_t address, branch_target, state;
    uint32_t cpu_id, mode, length, form_id, name_id, flags;
    cdisasm_status status;
    uint8_t operand_count, e, m, x;
    cdisasm_mos65xx_operand operand[CDISASM_MOS65XX_MAX_OPERANDS];
    uint8_t bytes[CDISASM_MOS65XX_MAX_LENGTH];
} cdisasm_mos65xx_instruction;

CDISASM_API const char *CDISASM_CALL cdisasm_mos65xx_cpu_name(cdisasm_mos65xx_cpu_id cpu);
CDISASM_API cdisasm_mos65xx_cpu_id CDISASM_CALL cdisasm_mos65xx_cpu_from_name(const char *name);
CDISASM_API uint32_t CDISASM_CALL cdisasm_mos65xx_cpu_mode_mask(cdisasm_mos65xx_cpu_id cpu);
CDISASM_API uint32_t CDISASM_CALL cdisasm_mos65xx_profile_count(void);
CDISASM_API const cdisasm_mos65xx_profile *CDISASM_CALL cdisasm_mos65xx_profiles(void);
CDISASM_API const cdisasm_mos65xx_profile *CDISASM_CALL cdisasm_mos65xx_profile_at(uint32_t index);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_mos65xx_cpu_decode_flag_mask(cdisasm_mos65xx_cpu_id cpu, uint32_t mode, cdisasm_decode_flags *flags);
/* All input bits in all eight bitmap words are checked. Mode0 uses the
 * profile default (16, or24 for816); M16/X16 require NATIVE and816. State
 * is declarative, never inferred from preceding REP/SEP/PLP/RTI/XCE.
 * A non-NULL result is cleared and status is initialized on every failure.
 * Empty input is END_OF_INPUT; BRK needs its signature byte except
 * HuC6280, whose manual defines a one-byte instruction (S8-30).
 * Buffers describe fetch order, including PC wrap within an816 bank. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_mos65xx_decode(cdisasm_mos65xx_cpu_id cpu, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
    const cdisasm_decode_flags *flags, cdisasm_mos65xx_instruction *instruction);
CDISASM_API uint32_t CDISASM_CALL cdisasm_mos65xx_form_count(void);
CDISASM_API const cdisasm_mos65xx_form *CDISASM_CALL cdisasm_mos65xx_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_mos65xx_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_mos65xx_alias_count(void);
CDISASM_API const cdisasm_mos65xx_alias *CDISASM_CALL cdisasm_mos65xx_aliases(void);
CDISASM_API int CDISASM_CALL cdisasm_mos65xx_form_available(const cdisasm_mos65xx_form *form, cdisasm_mos65xx_cpu_id cpu, uint32_t mode, const cdisasm_decode_flags *flags);
CDISASM_API uint32_t CDISASM_CALL cdisasm_mos65xx_operand_bytes(const cdisasm_mos65xx_form_operand *operand, cdisasm_mos65xx_cpu_id cpu, const cdisasm_decode_flags *flags);
CDISASM_API uint32_t CDISASM_CALL cdisasm_mos65xx_form_length(const cdisasm_mos65xx_form *form, cdisasm_mos65xx_cpu_id cpu, uint32_t mode, const cdisasm_decode_flags *flags);
CDISASM_API int CDISASM_CALL cdisasm_mos65xx_form_valid(const cdisasm_mos65xx_form *form, cdisasm_mos65xx_cpu_id cpu, uint32_t mode, const cdisasm_decode_flags *flags,
    const uint8_t *code, size_t code_size);
CDISASM_API uint32_t CDISASM_CALL cdisasm_mos65xx_form_sample(uint32_t form_id, cdisasm_mos65xx_cpu_id cpu, uint32_t mode, const cdisasm_decode_flags *flags,
    uint8_t *code, size_t capacity);
#define CDISASM_MOS65XX_FORMAT_EXACT_ENCODING 1u
/* Both modes qualify direct/absolute/long fields with z:/a:/f: to preserve
 * addressing semantics. Exact output adds .opXX to duplicate NOP, JAM, ANC and SBC opcodes. Ignored NOP payload bytes are explicit
 * immediates, preserving every byte without pretending they access memory.
 * MVN/MVP source,destination operands follow manual assembly syntax; their
 * encoded order is destination then source (W65C816S section3.5). */
CDISASM_API size_t CDISASM_CALL cdisasm_mos65xx_format(const cdisasm_mos65xx_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_mos65xx_format_operand(const cdisasm_mos65xx_instruction *instruction, uint32_t index, uint32_t options, char *text, size_t capacity);
#ifdef __cplusplus
}
#endif
#endif
