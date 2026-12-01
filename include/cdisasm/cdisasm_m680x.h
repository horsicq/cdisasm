/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_M680X_H
#define CDISASM_CDISASM_M680X_H
#include "cdisasm_common.h"
#ifdef __cplusplus
extern "C" {
#endif
#ifndef CDISASM_CPU_GROUP_M680X
#define CDISASM_CPU_GROUP_M680X UINT32_C(0x00090000)
#endif
typedef cdisasm_cpu_id cdisasm_m680x_cpu_id;
#define CDISASM_M680X_CPU_6800 (CDISASM_CPU_GROUP_M680X | 0u)
#define CDISASM_M680X_CPU_6801 (CDISASM_CPU_GROUP_M680X | 1u)
#define CDISASM_M680X_CPU_6803 (CDISASM_CPU_GROUP_M680X | 2u)
#define CDISASM_M680X_CPU_HD6301 (CDISASM_CPU_GROUP_M680X | 3u)
#define CDISASM_M680X_CPU_HD6303 (CDISASM_CPU_GROUP_M680X | 4u)
#define CDISASM_M680X_CPU_6805 (CDISASM_CPU_GROUP_M680X | 5u)
#define CDISASM_M680X_CPU_68HC05 (CDISASM_CPU_GROUP_M680X | 6u)
#define CDISASM_M680X_CPU_68HC08 (CDISASM_CPU_GROUP_M680X | 7u)
#define CDISASM_M680X_CPU_68HCS08 (CDISASM_CPU_GROUP_M680X | 8u)
#define CDISASM_M680X_CPU_6809 (CDISASM_CPU_GROUP_M680X | 9u)
/* Enhanced HD6309: community-documented, not manufacturer-documented.
 * The same opcodes decode in emulation and native execution modes. */
#define CDISASM_M680X_CPU_HD6309 (CDISASM_CPU_GROUP_M680X | 10u)
#define CDISASM_M680X_CPU_68HC11 (CDISASM_CPU_GROUP_M680X | 11u)
#define CDISASM_M680X_CPU_68HC12 (CDISASM_CPU_GROUP_M680X | 12u)
#define CDISASM_M680X_CPU_COUNT 13u
#define CDISASM_M680X_DECODE_BIG_ENDIAN UINT64_C(2)
#define CDISASM_M680X_MODE_16 16u
#define CDISASM_M680X_MODE_MASK_16 1u
#define CDISASM_M680X_MAX_OPERANDS 8u
#define CDISASM_M680X_MAX_LENGTH 16u
#define CDISASM_M680X_OP_IMMEDIATE 1u
#define CDISASM_M680X_OP_MEMORY 2u
#define CDISASM_M680X_OP_ADDRESS 3u
#define CDISASM_M680X_OP_REGISTER 4u
#define CDISASM_M680X_OP_REGLIST 5u
#define CDISASM_M680X_OP_BIT 6u
#define CDISASM_M680X_AM_NONE 0u
#define CDISASM_M680X_AM_DIRECT 1u
#define CDISASM_M680X_AM_EXTENDED 2u
#define CDISASM_M680X_AM_INDEXED 3u
#define CDISASM_M680X_AM_RELATIVE 4u
#define CDISASM_M680X_OPERAND_SIGNED 1u
#define CDISASM_M680X_OPERAND_RELATIVE 2u
#define CDISASM_M680X_OPERAND_TARGET_KNOWN 4u
#define CDISASM_M680X_OPERAND_PRE_UPDATE 8u
#define CDISASM_M680X_OPERAND_FIXED 16u
#define CDISASM_M680X_FLAG_BRANCH 1u
#define CDISASM_M680X_FLAG_JUMP 2u
#define CDISASM_M680X_FLAG_CALL 4u
#define CDISASM_M680X_FLAG_RETURN 8u
#define CDISASM_M680X_FLAG_STOP 16u
#define CDISASM_M680X_FLAG_STATE_CHANGE 32u
#define CDISASM_M680X_PC_END 255u
#define CDISASM_M680X_REG_NONE 0u
#define CDISASM_M680X_REG_A 1u
#define CDISASM_M680X_REG_B 2u
#define CDISASM_M680X_REG_D 3u
#define CDISASM_M680X_REG_X 4u
#define CDISASM_M680X_REG_Y 5u
#define CDISASM_M680X_REG_U 6u
#define CDISASM_M680X_REG_S 7u
#define CDISASM_M680X_REG_PC 8u
#define CDISASM_M680X_REG_CC 9u
#define CDISASM_M680X_REG_DP 10u
#define CDISASM_M680X_REG_H 11u
#define CDISASM_M680X_REG_HX 12u
#define CDISASM_M680X_REG_SP 13u
#define CDISASM_M680X_REG_E 14u
#define CDISASM_M680X_REG_F 15u
#define CDISASM_M680X_REG_W 16u
#define CDISASM_M680X_REG_Q 17u
#define CDISASM_M680X_REG_V 18u
#define CDISASM_M680X_REG_MD 19u
#define CDISASM_M680X_REG_ZERO 20u
#define CDISASM_M680X_RECIPE_FIXED 0u
#define CDISASM_M680X_RECIPE_INDEX_6809 1u
#define CDISASM_M680X_RECIPE_PAIR_6809 2u
#define CDISASM_M680X_RECIPE_LIST_6809 3u
#define CDISASM_M680X_RECIPE_INDEX_CPU12 4u
#define CDISASM_M680X_RECIPE_PAIR_CPU12 5u
#define CDISASM_M680X_RECIPE_LOOP_CPU12 6u
#define CDISASM_M680X_RECIPE_MOVE_CPU12 7u
#define CDISASM_M680X_RECIPE_SEX_CPU12 8u
#define CDISASM_M680X_RECIPE_INDEX_6309 9u
#define CDISASM_M680X_RECIPE_PAIR_6309 10u
#define CDISASM_M680X_RECIPE_TFM_6309 11u
#define CDISASM_M680X_RECIPE_BIT_6309 12u
/* Numeric bytes are big endian. Zero bytes means fixed_value (including
 * embedded postbyte fields). bits is the encoded width, size the access width
 * in bits (zero if not established). reg identifies a direct register operand;
 * index is a memory base and offset_reg an accumulator displacement register.
 * Resolved recipes have no hidden opcode-specific behavior. */
typedef struct cdisasm_m680x_form_operand {
  uint8_t kind, offset, bytes, bits, size, reg, index, offset_reg;
  uint8_t indirect, address_mode, pc_base, reserved;
  int8_t update;
  uint8_t reg_class;
  uint16_t flags;
  int32_t fixed_value;
} cdisasm_m680x_form_operand;
typedef struct cdisasm_m680x_form {
  uint64_t profile_mask;
  uint32_t name_id, flags;
  uint8_t opcode_count, length, operand_count, recipe;
  uint8_t opcode_bytes[3], opcode_offsets[3];
  uint8_t postbyte_count, postbyte_offsets[2], recipe_operand, recipe_aux;
  cdisasm_m680x_form_operand operand[CDISASM_M680X_MAX_OPERANDS];
} cdisasm_m680x_form;
typedef struct cdisasm_m680x_profile {
  uint32_t cpu_id, mode, max_length;
  uint64_t profile_mask;
  const char *name;
} cdisasm_m680x_profile;
typedef struct cdisasm_m680x_alias {
  const char *name;
  uint32_t form_id;
} cdisasm_m680x_alias;
typedef struct cdisasm_m680x_operand {
  uint32_t raw;
  int64_t value;
  uint64_t target, pc_base;
  uint8_t type, bits, size, reg, index, offset_reg, indirect, address_mode;
  int8_t update;
  uint8_t reg_class;
  uint16_t flags;
} cdisasm_m680x_operand;
typedef struct cdisasm_m680x_instruction {
  uint64_t address, branch_target, state;
  uint32_t cpu_id, mode, length, form_id, name_id, flags;
  cdisasm_status status;
  uint8_t operand_count, postbyte_count, postbytes[2];
  cdisasm_m680x_operand operand[CDISASM_M680X_MAX_OPERANDS];
  uint8_t bytes[CDISASM_M680X_MAX_LENGTH];
} cdisasm_m680x_instruction;
CDISASM_API const char *CDISASM_CALL
cdisasm_m680x_cpu_name(cdisasm_m680x_cpu_id cpu);
CDISASM_API cdisasm_m680x_cpu_id CDISASM_CALL
cdisasm_m680x_cpu_from_name(const char *name);
CDISASM_API uint32_t CDISASM_CALL
cdisasm_m680x_cpu_mode_mask(cdisasm_m680x_cpu_id cpu);
CDISASM_API uint32_t CDISASM_CALL cdisasm_m680x_profile_count(void);
CDISASM_API const cdisasm_m680x_profile *CDISASM_CALL
cdisasm_m680x_profiles(void);
CDISASM_API const cdisasm_m680x_profile *CDISASM_CALL
cdisasm_m680x_profile_at(uint32_t index);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_m680x_cpu_decode_flag_mask(
    cdisasm_m680x_cpu_id cpu, uint32_t mode, cdisasm_decode_flags *flags);
CDISASM_API uint32_t CDISASM_CALL cdisasm_m680x_decode(
    cdisasm_m680x_cpu_id cpu, uint32_t mode, const uint8_t *code,
    size_t code_size, uint64_t address, const cdisasm_decode_flags *flags,
    cdisasm_m680x_instruction *instruction);
CDISASM_API uint32_t CDISASM_CALL cdisasm_m680x_form_count(void);
CDISASM_API const cdisasm_m680x_form *CDISASM_CALL cdisasm_m680x_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_m680x_name(uint32_t name_id);
CDISASM_API const char *CDISASM_CALL cdisasm_m680x_register_name(uint32_t reg);
CDISASM_API uint32_t CDISASM_CALL cdisasm_m680x_alias_count(void);
CDISASM_API const cdisasm_m680x_alias *CDISASM_CALL cdisasm_m680x_aliases(void);
CDISASM_API int CDISASM_CALL cdisasm_m680x_form_available(
    const cdisasm_m680x_form *form, cdisasm_m680x_cpu_id cpu, uint32_t mode,
    const cdisasm_decode_flags *flags);
/* Minimum length before resolving postbytes. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_m680x_form_length(
    const cdisasm_m680x_form *form, cdisasm_m680x_cpu_id cpu, uint32_t mode,
    const cdisasm_decode_flags *flags);
/* Resolve explicit control bytes into ordinary public fields. Does not inspect
 * an instruction or decode bytes. Returns0 for reserved/invalid combinations.
 * Output can equal input. Caller can enumerate all256 controls to select a
 * width/form before encoding. postbyte offsets are fixed in the input recipe.
 */
CDISASM_API int CDISASM_CALL cdisasm_m680x_resolve_form(
    const cdisasm_m680x_form *form, const uint8_t *postbytes, size_t count,
    cdisasm_m680x_form *resolved);
CDISASM_API int CDISASM_CALL cdisasm_m680x_form_valid(
    const cdisasm_m680x_form *form, cdisasm_m680x_cpu_id cpu, uint32_t mode,
    const cdisasm_decode_flags *flags, const uint8_t *code, size_t code_size);
CDISASM_API uint32_t CDISASM_CALL cdisasm_m680x_form_sample(
    uint32_t form_id, cdisasm_m680x_cpu_id cpu, uint32_t mode,
    const cdisasm_decode_flags *flags, uint8_t *code, size_t capacity);
#define CDISASM_M680X_FORMAT_EXACT_ENCODING 1u
/* Both formatters return the full text length excluding the terminator.
 * A NULL buffer or zero capacity can be used to query the length. A shorter
 * writable buffer receives a NUL-terminated prefix. On a formatting error,
 * the return value is zero and a writable buffer receives an empty string. */
CDISASM_API size_t CDISASM_CALL
cdisasm_m680x_format(const cdisasm_m680x_instruction *instruction,
                     uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_m680x_format_operand(
    const cdisasm_m680x_instruction *instruction, uint32_t index,
    uint32_t options, char *text, size_t capacity);
#ifdef __cplusplus
}
#endif
#endif
