/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_Z80_H
#define CDISASM_CDISASM_Z80_H
#include "cdisasm_common.h"
#ifdef __cplusplus
extern "C" {
#endif
#ifndef CDISASM_CPU_GROUP_Z80
#define CDISASM_CPU_GROUP_Z80 UINT32_C(0x00080000)
#endif
typedef cdisasm_cpu_id cdisasm_z80_cpu_id;
#define CDISASM_Z80_CPU_Z80 (CDISASM_CPU_GROUP_Z80 | 0u)
/* Ordinal 1 is reserved. Enumerate profiles via cdisasm_z80_profile_at(). */
#define CDISASM_Z80_CPU_8080 (CDISASM_CPU_GROUP_Z80 | 2u)
#define CDISASM_Z80_CPU_8085 (CDISASM_CPU_GROUP_Z80 | 3u)
#define CDISASM_Z80_CPU_Z180 (CDISASM_CPU_GROUP_Z80 | 4u)
#define CDISASM_Z80_CPU_HD64180 (CDISASM_CPU_GROUP_Z80 | 5u)
#define CDISASM_Z80_CPU_SM83 (CDISASM_CPU_GROUP_Z80 | 6u)
#define CDISASM_Z80_CPU_EZ80 (CDISASM_CPU_GROUP_Z80 | 7u)
#define CDISASM_Z80_CPU_EZ80_ADL (CDISASM_CPU_GROUP_Z80 | 8u)
#define CDISASM_Z80_CPU_COUNT 8u
/* Word 0: enable community-documented opcodes on the original Z80. */
#define CDISASM_Z80_DECODE_UNDOCUMENTED UINT64_C(1)
#define CDISASM_Z80_MODE_16 16u
#define CDISASM_Z80_MODE_MASK_16 1u
#define CDISASM_Z80_MODE_24 24u
#define CDISASM_Z80_MODE_MASK_24 2u
#define CDISASM_Z80_MAX_OPERANDS 8u
#define CDISASM_Z80_MAX_LENGTH 16u
#define CDISASM_Z80_PAGE_BASE 0u
#define CDISASM_Z80_PAGE_CB 1u
#define CDISASM_Z80_PAGE_ED 2u
#define CDISASM_Z80_PAGE_DD 3u
#define CDISASM_Z80_PAGE_FD 4u
#define CDISASM_Z80_PAGE_DDCB 5u
#define CDISASM_Z80_PAGE_FDCB 6u
#define CDISASM_Z80_OP_LITERAL 0u
#define CDISASM_Z80_OP_IMMEDIATE 1u
#define CDISASM_Z80_OP_MEMORY 2u
#define CDISASM_Z80_OP_ADDRESS 3u
#define CDISASM_Z80_OP_PORT 4u
#define CDISASM_Z80_OP_REGISTER 5u
#define CDISASM_Z80_OP_CONDITION 6u
#define CDISASM_Z80_AM_NONE 0u
#define CDISASM_Z80_AM_INDIRECT 1u
#define CDISASM_Z80_AM_ABSOLUTE 2u
#define CDISASM_Z80_AM_INDEXED 3u
#define CDISASM_Z80_AM_HIGH_IO 4u
#define CDISASM_Z80_AM_RELATIVE 5u
#define CDISASM_Z80_OPERAND_SIGNED 1u
#define CDISASM_Z80_OPERAND_RELATIVE 2u
#define CDISASM_Z80_OPERAND_TARGET_KNOWN 4u
#define CDISASM_Z80_OPERAND_INDEXED 8u
#define CDISASM_Z80_OPERAND_HIGH_IO 16u
/* target is a logical offset; physical target needs caller-supplied MBASE.
 * TARGET_KNOWN is clear when this flag is set. */
#define CDISASM_Z80_OPERAND_MBASE_DEPENDENT 32u
#define CDISASM_Z80_FLAG_BRANCH 1u
#define CDISASM_Z80_FLAG_JUMP 2u
#define CDISASM_Z80_FLAG_CALL 4u
#define CDISASM_Z80_FLAG_RETURN 8u
#define CDISASM_Z80_FLAG_STOP 16u
#define CDISASM_Z80_FLAG_STATE_CHANGE 32u
/* Form and decoded instruction require CDISASM_Z80_DECODE_UNDOCUMENTED. */
#define CDISASM_Z80_FLAG_UNDOCUMENTED 64u
#define CDISASM_Z80_PC_END 255u
/* Register identifiers preserve register and memory-base identity. */
#define CDISASM_Z80_REG_NONE 0u
#define CDISASM_Z80_REG_B 1u
#define CDISASM_Z80_REG_C 2u
#define CDISASM_Z80_REG_D 3u
#define CDISASM_Z80_REG_E 4u
#define CDISASM_Z80_REG_H 5u
#define CDISASM_Z80_REG_L 6u
#define CDISASM_Z80_REG_A 7u
#define CDISASM_Z80_REG_BC 8u
#define CDISASM_Z80_REG_DE 9u
#define CDISASM_Z80_REG_HL 10u
#define CDISASM_Z80_REG_SP 11u
#define CDISASM_Z80_REG_AF 12u
#define CDISASM_Z80_REG_AF_ALT 13u
#define CDISASM_Z80_REG_IX 14u
#define CDISASM_Z80_REG_IY 15u
#define CDISASM_Z80_REG_I 16u
#define CDISASM_Z80_REG_R 17u
#define CDISASM_Z80_REG_IXH 18u
#define CDISASM_Z80_REG_IXL 19u
#define CDISASM_Z80_REG_IYH 20u
#define CDISASM_Z80_REG_IYL 21u
#define CDISASM_Z80_REG_F 22u
#define CDISASM_Z80_REG_MB 23u
/* Each resolved form describes one terminal opcode. Constant operands have
 * bytes=0 and fixed_value; literal operands use prefix verbatim. Numeric
 * fields are contiguous LE bytes. prefix/suffix surround their value.
 * intel_text, when non-NULL, replaces an entire operand in Intel syntax;
 * intel_hidden suppresses it. Intel numeric operands omit memory parentheses.
 * SIGNED+INDEXED prints an explicit +/- displacement. RELATIVE prints target.
 * Opcode offsets are explicit: DD CB displacement terminal uses offsets0,1,3.
 * No production client needs a second opcode catalog. */
typedef struct cdisasm_z80_form_operand {
  uint8_t kind, offset, bytes, reg, index, indirect, pc_base, intel_hidden;
  uint16_t flags, reserved;
  uint8_t literal_type, address_mode, reg_class, size;
  int8_t update;
  int32_t fixed_value;
  const char *prefix, *suffix, *intel_text;
} cdisasm_z80_form_operand;
typedef struct cdisasm_z80_form {
  uint64_t profile_mask;
  uint32_t name_id, flags;
  const char *intel_name;
  uint8_t page, opcode, opcode_count, length, operand_count, exact_selector,
      mode, width_prefix;
  uint8_t opcode_bytes[4], opcode_offsets[4];
  cdisasm_z80_form_operand operand[CDISASM_Z80_MAX_OPERANDS];
} cdisasm_z80_form;
typedef struct cdisasm_z80_profile {
  uint32_t cpu_id, mode, max_length;
  uint64_t profile_mask;
  const char *name;
} cdisasm_z80_profile;
typedef struct cdisasm_z80_alias {
  const char *name;
  uint32_t form_id;
} cdisasm_z80_alias;
typedef struct cdisasm_z80_operand {
  uint32_t raw;
  int64_t value;
  uint64_t target, pc_base;
  uint8_t type, bits, size, reg, index, indirect, address_mode, reserved;
  uint16_t flags, reserved2;
  int8_t update;
  uint8_t reg_class, reserved3[2];
} cdisasm_z80_operand;
typedef struct cdisasm_z80_instruction {
  uint64_t address, branch_target, state;
  uint32_t cpu_id, mode, length, form_id, name_id, flags;
  cdisasm_status status;
  uint8_t operand_count, reserved[3];
  cdisasm_z80_operand operand[CDISASM_Z80_MAX_OPERANDS];
  uint8_t bytes[CDISASM_Z80_MAX_LENGTH];
} cdisasm_z80_instruction;
CDISASM_API const char *CDISASM_CALL
cdisasm_z80_cpu_name(cdisasm_z80_cpu_id cpu);
CDISASM_API cdisasm_z80_cpu_id CDISASM_CALL
cdisasm_z80_cpu_from_name(const char *name);
CDISASM_API uint32_t CDISASM_CALL
cdisasm_z80_cpu_mode_mask(cdisasm_z80_cpu_id cpu);
CDISASM_API uint32_t CDISASM_CALL cdisasm_z80_profile_count(void);
CDISASM_API const cdisasm_z80_profile *CDISASM_CALL cdisasm_z80_profiles(void);
CDISASM_API const cdisasm_z80_profile *CDISASM_CALL
cdisasm_z80_profile_at(uint32_t index);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_z80_cpu_decode_flag_mask(
    cdisasm_z80_cpu_id cpu, uint32_t mode, cdisasm_decode_flags *flags);
/* The base Z80 accepts CDISASM_Z80_DECODE_UNDOCUMENTED in flag word 0.
 * NULL or zero flags select documented instructions. Other CPUs accept
 * only zero flags. The result retains the caller's CPU ID and
 * stores the explicit word 0 flags in state, so both can be reused.
 * Mode 0 selects the profile default. eZ80 accepts 16- and 24-bit modes,
 * and all other profiles accept 16-bit mode. Addresses must fit the mode.
 * Undocumented decoding admits one ignored DD/FD prefix before
 * an unprefixed instruction. Repeated/continuation
 * DD/FD chains remain UNSUPPORTED. eZ80 admits one source-qualified mode
 * prefix40/49/52/5B before the traditional prefix, never repeated chains;
 * form.mode is0 for mode-independent forms,16/24 otherwise; width_prefix
 * is0 or the explicit eZ80 prefix. No implicit ADL state is carried between
 * decode calls. Targets are logical addresses (no MBASE context is supplied);
 * supported prefixes with missing required bytes are TRUNCATED. SM83 STOP
 * requires the documented second byte00. No unbounded prefix scanning. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_z80_decode(
    cdisasm_z80_cpu_id cpu, uint32_t mode, const uint8_t *code,
    size_t code_size, uint64_t address, const cdisasm_decode_flags *flags,
    cdisasm_z80_instruction *instruction);
CDISASM_API uint32_t CDISASM_CALL cdisasm_z80_form_count(void);
CDISASM_API const cdisasm_z80_form *CDISASM_CALL cdisasm_z80_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_z80_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_z80_alias_count(void);
CDISASM_API const cdisasm_z80_alias *CDISASM_CALL cdisasm_z80_aliases(void);
CDISASM_API int CDISASM_CALL
cdisasm_z80_form_available(const cdisasm_z80_form *form, cdisasm_z80_cpu_id cpu,
                           uint32_t mode, const cdisasm_decode_flags *flags);
CDISASM_API uint32_t CDISASM_CALL
cdisasm_z80_form_length(const cdisasm_z80_form *form, cdisasm_z80_cpu_id cpu,
                        uint32_t mode, const cdisasm_decode_flags *flags);
CDISASM_API int CDISASM_CALL cdisasm_z80_form_valid(
    const cdisasm_z80_form *form, cdisasm_z80_cpu_id cpu, uint32_t mode,
    const cdisasm_decode_flags *flags, const uint8_t *code, size_t code_size);
CDISASM_API uint32_t CDISASM_CALL cdisasm_z80_form_sample(
    uint32_t form_id, cdisasm_z80_cpu_id cpu, uint32_t mode,
    const cdisasm_decode_flags *flags, uint8_t *code, size_t capacity);
#define CDISASM_Z80_FORMAT_EXACT_ENCODING 1u
#define CDISASM_Z80_FORMAT_INTEL_MNEMONICS 2u
CDISASM_API size_t CDISASM_CALL
cdisasm_z80_format(const cdisasm_z80_instruction *instruction, uint32_t options,
                   char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_z80_format_operand(
    const cdisasm_z80_instruction *instruction, uint32_t index,
    uint32_t options, char *text, size_t capacity);
#ifdef __cplusplus
}
#endif
#endif
