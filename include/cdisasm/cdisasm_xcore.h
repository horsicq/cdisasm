/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_XCORE_H
#define CDISASM_CDISASM_XCORE_H

/* XCore (XMOS XS1): every instruction LLVM 21's XCore back end decodes,
 * 16-bit (3R, 2RUS, 2R, RUS, 1R, 0R, RU6, U6, U10), PFIX-prefixed 32-bit
 * (LRU6, LU6, LU10) and 32-bit long forms (L3R, L2RUS, L2R, LR2R, L4R,
 * L5R, L6R), printed as llvm-objdump prints them. Little-endian halfwords;
 * a 32-bit instruction is its first halfword | the second << 16.
 *
 * The form table (tools/data/xcore/xcore_forms.txt) was derived by probing
 * llvm-objdump as a black box; tools/validation/xcore_llvm_diff.py checks
 * this decoder against it. LLVM has one XCore CPU (xs1b-generic) and no
 * features. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_xcore_cpu_id;

#ifndef CDISASM_CPU_GROUP_XCORE
#define CDISASM_CPU_GROUP_XCORE UINT32_C(0x00130000)
#endif

#define CDISASM_XCORE_CPU_GENERIC (CDISASM_CPU_GROUP_XCORE | UINT32_C(0)) /* "xs1b-generic" (also "xcore", "generic") */
#define CDISASM_XCORE_CPU_COUNT 1u

/* Encoding formats (CDISASM_XCORE_FMT_*); see tools/xcore/make_forms.py. */
#define CDISASM_XCORE_FMT_R3 0u
#define CDISASM_XCORE_FMT_R2 1u
#define CDISASM_XCORE_FMT_R1 2u
#define CDISASM_XCORE_FMT_R0 3u
#define CDISASM_XCORE_FMT_RU6 4u
#define CDISASM_XCORE_FMT_RU6L 5u
#define CDISASM_XCORE_FMT_U6 6u
#define CDISASM_XCORE_FMT_U10 7u
#define CDISASM_XCORE_FMT_PRU6 8u
#define CDISASM_XCORE_FMT_PRU6L 9u
#define CDISASM_XCORE_FMT_PU6 10u
#define CDISASM_XCORE_FMT_PU10 11u
#define CDISASM_XCORE_FMT_L3R 12u
#define CDISASM_XCORE_FMT_L2R 13u
#define CDISASM_XCORE_FMT_L4R 14u
#define CDISASM_XCORE_FMT_L5R 15u
#define CDISASM_XCORE_FMT_L6R 16u

/* Operand kinds (CDISASM_XCORE_OPK_*): register fields A..F (A B C from
 * the first halfword, D E F from the second of a long form), a register
 * field as a number (BU CU) or a bit position (BB CB), the immediate (I) or
 * the immediate negated (N). */
#define CDISASM_XCORE_OPK_NONE 0u
#define CDISASM_XCORE_OPK_A 1u
#define CDISASM_XCORE_OPK_B 2u
#define CDISASM_XCORE_OPK_C 3u
#define CDISASM_XCORE_OPK_D 4u
#define CDISASM_XCORE_OPK_E 5u
#define CDISASM_XCORE_OPK_F 6u
#define CDISASM_XCORE_OPK_BU 7u
#define CDISASM_XCORE_OPK_CU 8u
#define CDISASM_XCORE_OPK_BB 9u
#define CDISASM_XCORE_OPK_CB 10u
#define CDISASM_XCORE_OPK_I 11u
#define CDISASM_XCORE_OPK_N 12u

/* Decoded operand types. */
#define CDISASM_XCORE_OP_NONE 0u
#define CDISASM_XCORE_OP_REG 1u /* reg: 0..11 r0..r11, 12 cp, 13 dp, 14 sp, 15 lr */
#define CDISASM_XCORE_OP_IMM 2u /* value, printed in decimal */

/* Form flags. */
#define CDISASM_XCORE_FORM_BRANCH 0x01u
#define CDISASM_XCORE_FORM_CALL 0x02u
#define CDISASM_XCORE_FORM_CONDITIONAL 0x04u
#define CDISASM_XCORE_FORM_BACKWARD 0x08u /* the immediate is a backward displacement (printed negated) */
#define CDISASM_XCORE_FORM_INDIRECT 0x10u
#define CDISASM_XCORE_FORM_RETURN 0x20u
#define CDISASM_XCORE_FORM_LOAD 0x40u
#define CDISASM_XCORE_FORM_STORE 0x80u

/* Instruction flags (the form flags, and RELATIVE when branch_target is set). */
#define CDISASM_XCORE_FLAG_BRANCH 0x01u
#define CDISASM_XCORE_FLAG_CALL 0x02u
#define CDISASM_XCORE_FLAG_CONDITIONAL 0x04u
#define CDISASM_XCORE_FLAG_INDIRECT 0x10u
#define CDISASM_XCORE_FLAG_RETURN 0x20u
#define CDISASM_XCORE_FLAG_LOAD 0x40u
#define CDISASM_XCORE_FLAG_STORE 0x80u
#define CDISASM_XCORE_FLAG_RELATIVE 0x100u /* branch_target = address + size + 2 * displacement */

#define CDISASM_XCORE_MAX_OPERANDS 6u

typedef struct cdisasm_xcore_operand {
    uint8_t type; /* CDISASM_XCORE_OP_* */
    uint8_t reg;
    uint8_t reserved[6];
    int64_t value;
} cdisasm_xcore_operand;

typedef struct cdisasm_xcore_instruction {
    uint64_t address;
    uint64_t branch_target;
    uint32_t word; /* 16-bit: the halfword; 32-bit: first | second << 16 */
    uint32_t flags; /* CDISASM_XCORE_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t size; /* 2 or 4 */
    uint8_t operand_count;
    uint8_t reserved[2];
    cdisasm_xcore_operand operand[CDISASM_XCORE_MAX_OPERANDS];
} cdisasm_xcore_instruction;

typedef struct cdisasm_xcore_form {
    uint32_t mask;
    uint32_t match;
    uint16_t name_id;
    uint16_t template_id;
    uint8_t form_flags; /* CDISASM_XCORE_FORM_* */
    uint8_t format;     /* CDISASM_XCORE_FMT_* */
    uint8_t size;
    uint8_t operand_count;
    uint8_t operand_kind[CDISASM_XCORE_MAX_OPERANDS]; /* CDISASM_XCORE_OPK_* */
} cdisasm_xcore_form;

/* "xs1b-generic" ("xcore", "generic"). */
CDISASM_API const char *CDISASM_CALL cdisasm_xcore_cpu_name(cdisasm_xcore_cpu_id cpu_id);
CDISASM_API cdisasm_xcore_cpu_id CDISASM_CALL cdisasm_xcore_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_xcore_cpu_decode_flag_mask(cdisasm_xcore_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns 2 or 4, 0 when invalid or truncated. As
 * LLVM, a halfword that is a 16-bit instruction is never the start of a
 * 32-bit one. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_xcore_decode(cdisasm_xcore_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                      const cdisasm_decode_flags *flags, cdisasm_xcore_instruction *instruction);
/* Same, for the halfwords: size 2 decodes word & 0xFFFF only, size 4 the
 * 32-bit form (0 if the first halfword is a 16-bit instruction). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_xcore_decode_word(uint32_t word, uint32_t size, uint64_t address, cdisasm_xcore_instruction *instruction);
/* Form of a 16-bit (size 2) or 32-bit (size 4) word, 0xFFFFFFFF when none. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_xcore_find_form(uint32_t word, uint32_t size);

CDISASM_API uint32_t CDISASM_CALL cdisasm_xcore_form_count(void);
CDISASM_API const cdisasm_xcore_form *CDISASM_CALL cdisasm_xcore_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_xcore_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_xcore_name_count(void);
/* A form's operand template: "%0, %1[%2]", "t[%0]:pc, %1", ... */
CDISASM_API const char *CDISASM_CALL cdisasm_xcore_form_template(uint32_t form_id);
/* Bit position of a register field value 0..11: 32 1 2 3 4 5 6 7 8 16 24 32; 0 when out of range. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_xcore_bitp(uint32_t field);

/* Formatting (USE_DISASM_FORMAT), as llvm-objdump prints it: "add r1, r2, r3",
 * "ldw r0, dp[5]", "init t[r2]:pc, r1", "lmul r1, r0, r2, r3, r0, r0".
 * XCore has no alternative styles in LLVM; options are reserved (pass 0). */
CDISASM_API size_t CDISASM_CALL cdisasm_xcore_format(const cdisasm_xcore_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_xcore_format_operand(const cdisasm_xcore_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                            size_t capacity);
/* "r0".."r11", "cp", "dp", "sp", "lr". */
CDISASM_API const char *CDISASM_CALL cdisasm_xcore_register_name(uint32_t reg);

#ifdef __cplusplus
}
#endif

#endif
