/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_S390X_H
#define CDISASM_CDISASM_S390X_H

/* IBM z/Architecture (s390x): every instruction LLVM 21's SystemZ back end
 * knows, z10 through z17, including the vector, vector-enhancements, NNP,
 * crypto, decimal-floating-point and system (privileged and I/O)
 * instructions, with the extended mnemonics ("jne", "ber", "locgre",
 * "crje", "vstrcb", ...) that disassemblers print.
 *
 * The form table (tools/data/s390x/s390x_opcodes.txt) was derived by
 * probing llvm-objdump as a black box; tools/validation/s390x_llvm_diff.py
 * checks this decoder against it for every CPU level. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_s390x_cpu_id;

#ifndef CDISASM_CPU_GROUP_S390X
#define CDISASM_CPU_GROUP_S390X UINT32_C(0x000C0000)
#endif

#define CDISASM_S390X_CPU_ALL (CDISASM_CPU_GROUP_S390X | UINT32_C(0))  /* "s390x": every facility (z17) */
#define CDISASM_S390X_CPU_Z10 (CDISASM_CPU_GROUP_S390X | UINT32_C(1))  /* "z10" (arch8) and everything before it */
#define CDISASM_S390X_CPU_Z196 (CDISASM_CPU_GROUP_S390X | UINT32_C(2)) /* "z196" (arch9) */
#define CDISASM_S390X_CPU_ZEC12 (CDISASM_CPU_GROUP_S390X | UINT32_C(3)) /* "zec12" (arch10) */
#define CDISASM_S390X_CPU_Z13 (CDISASM_CPU_GROUP_S390X | UINT32_C(4))  /* "z13" (arch11): vector facility */
#define CDISASM_S390X_CPU_Z14 (CDISASM_CPU_GROUP_S390X | UINT32_C(5))  /* "z14" (arch12) */
#define CDISASM_S390X_CPU_Z15 (CDISASM_CPU_GROUP_S390X | UINT32_C(6))  /* "z15" (arch13) */
#define CDISASM_S390X_CPU_Z16 (CDISASM_CPU_GROUP_S390X | UINT32_C(7))  /* "z16" (arch14) */
#define CDISASM_S390X_CPU_Z17 (CDISASM_CPU_GROUP_S390X | UINT32_C(8))  /* "z17" (arch15) */
#define CDISASM_S390X_CPU_COUNT 9u

/* Levels of the form table: CPU n (1-8) has level n-1; "s390x" has 7. */
#define CDISASM_S390X_LEVEL_Z10 0u
#define CDISASM_S390X_LEVEL_Z196 1u
#define CDISASM_S390X_LEVEL_ZEC12 2u
#define CDISASM_S390X_LEVEL_Z13 3u
#define CDISASM_S390X_LEVEL_Z14 4u
#define CDISASM_S390X_LEVEL_Z15 5u
#define CDISASM_S390X_LEVEL_Z16 6u
#define CDISASM_S390X_LEVEL_Z17 7u

/* Operand kinds (also the kinds of cdisasm_s390x_form_operand). */
#define CDISASM_S390X_OP_NONE 0u
#define CDISASM_S390X_OP_GPR 1u   /* reg */
#define CDISASM_S390X_OP_GPR0 2u  /* reg; 0 prints as "0" (no register) */
#define CDISASM_S390X_OP_FPR 3u
#define CDISASM_S390X_OP_VR 4u
#define CDISASM_S390X_OP_FVR 5u   /* %f0-%f15 or %v16-%v31 */
#define CDISASM_S390X_OP_AR 6u
#define CDISASM_S390X_OP_CR 7u
#define CDISASM_S390X_OP_UIMM 8u  /* value */
#define CDISASM_S390X_OP_SIMM 9u  /* value */
#define CDISASM_S390X_OP_REL 10u  /* value = byte offset, target = address + value */
#define CDISASM_S390X_OP_MEM_X 11u /* value = displacement, index, base */
#define CDISASM_S390X_OP_MEM_B 12u /* value = displacement, base */
#define CDISASM_S390X_OP_MEM_L 13u /* value = displacement, length (1-256 or 1-16), base */
#define CDISASM_S390X_OP_MEM_R 14u /* value = displacement, reg, base */
#define CDISASM_S390X_OP_MEM_V 15u /* value = displacement, index (vector register), base */

#define CDISASM_S390X_FLAG_BRANCH 0x01u      /* transfers control (also on a condition) */
#define CDISASM_S390X_FLAG_CONDITIONAL 0x02u /* may fall through */
#define CDISASM_S390X_FLAG_CALL 0x04u        /* saves a return address */
#define CDISASM_S390X_FLAG_RELATIVE 0x08u    /* has a PC-relative operand */

#define CDISASM_S390X_MAX_OPERANDS 6u
#define CDISASM_S390X_MAX_LENGTH 6u
#define CDISASM_S390X_MAX_SEGMENTS 2u

typedef struct cdisasm_s390x_operand {
    uint8_t type;    /* CDISASM_S390X_OP_* */
    uint8_t reg;     /* register; MEM_R: the register in d(r,b) */
    uint8_t index;   /* MEM_X: index register; MEM_V: vector index register */
    uint8_t base;    /* MEM_*: base register (0 = none) */
    uint32_t length; /* MEM_L: operand length in bytes */
    int64_t value;   /* immediate, displacement, REL: byte offset */
    uint64_t target; /* REL: address + value */
} cdisasm_s390x_operand;

typedef struct cdisasm_s390x_instruction {
    uint64_t address;
    uint64_t branch_target; /* REL target of a branch or call */
    uint32_t length;        /* 2, 4 or 6 */
    uint32_t flags;         /* CDISASM_S390X_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t operand_count;  /* every operand of the form */
    uint8_t printed_count;  /* operands the text shows (trailing zeros may be left out) */
    uint8_t level;          /* CDISASM_S390X_LEVEL_* this encoding needs */
    uint8_t reserved;
    cdisasm_s390x_operand operand[CDISASM_S390X_MAX_OPERANDS];
    uint8_t bytes[CDISASM_S390X_MAX_LENGTH];
} cdisasm_s390x_instruction;

/* Form table (generated from tools/data/s390x/). A field's value is the
 * concatenation of its segments, most significant first, each shifted
 * left by its shift; signed fields are sign-extended at the top segment's
 * shift + width; then bias is added. Bit positions count from the most
 * significant bit of the instruction. */
typedef struct cdisasm_s390x_segment {
    uint8_t pos;
    uint8_t width;
    uint8_t shift;
} cdisasm_s390x_segment;

typedef struct cdisasm_s390x_field {
    uint8_t segment_count; /* 0: the constant bias */
    uint8_t is_signed;
    int8_t bias;
    uint8_t reserved;
    cdisasm_s390x_segment segment[CDISASM_S390X_MAX_SEGMENTS];
} cdisasm_s390x_field;

typedef struct cdisasm_s390x_form_operand {
    uint8_t kind;  /* CDISASM_S390X_OP_* */
    uint8_t reserved[3];
    cdisasm_s390x_field field[3]; /* value operands: [0]; storage operands: displacement, first part, base */
} cdisasm_s390x_form_operand;

/* A level rule raises a form's level when every listed operand's value v
 * has bit v set in its bitmap. */
typedef struct cdisasm_s390x_rule {
    uint8_t level;
    uint8_t count;
    uint8_t operand[3];
    uint16_t values[3];
} cdisasm_s390x_rule;

typedef struct cdisasm_s390x_form {
    uint64_t mask;
    uint64_t match;
    uint16_t name_id;
    uint16_t rule_first;
    uint8_t length;
    uint8_t level;
    uint8_t min_operands;
    uint8_t operand_count;
    uint8_t flags;
    uint8_t rule_count;
    uint16_t operand_id[CDISASM_S390X_MAX_OPERANDS]; /* into cdisasm_s390x_form_operands() */
} cdisasm_s390x_form;

/* "s390x", "z10" ... "z17", "zec12"; arch8 ... arch15 are accepted too. */
CDISASM_API const char *CDISASM_CALL cdisasm_s390x_cpu_name(cdisasm_s390x_cpu_id cpu_id);
CDISASM_API cdisasm_s390x_cpu_id CDISASM_CALL cdisasm_s390x_cpu_from_name(const char *name);
/* Level of a CPU; -1 when the ID is not an s390x CPU. */
CDISASM_API int CDISASM_CALL cdisasm_s390x_cpu_level(cdisasm_s390x_cpu_id cpu_id);

CDISASM_API cdisasm_status CDISASM_CALL cdisasm_s390x_cpu_decode_flag_mask(cdisasm_s390x_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length (0 when invalid or truncated). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_s390x_decode(cdisasm_s390x_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                     const cdisasm_decode_flags *flags, cdisasm_s390x_instruction *instruction);
/* Same, for a level (CDISASM_S390X_LEVEL_*). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_s390x_decode_level(uint32_t level, const uint8_t *code, size_t code_size, uint64_t address,
                                                           cdisasm_s390x_instruction *instruction);

CDISASM_API uint32_t CDISASM_CALL cdisasm_s390x_form_count(void);
CDISASM_API const cdisasm_s390x_form *CDISASM_CALL cdisasm_s390x_forms(void);
CDISASM_API const cdisasm_s390x_rule *CDISASM_CALL cdisasm_s390x_rules(void);
CDISASM_API const cdisasm_s390x_form_operand *CDISASM_CALL cdisasm_s390x_form_operands(void);
CDISASM_API const char *CDISASM_CALL cdisasm_s390x_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_s390x_name_count(void);
/* Field value of a form in the instruction bits (bits: the instruction,
 * big-endian, in the low 8 * length bits). */
CDISASM_API int64_t CDISASM_CALL cdisasm_s390x_field_value(const cdisasm_s390x_field *field, uint64_t bits, uint32_t length);
/* Level an encoding of a form needs (form level and rules). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_s390x_form_level(uint32_t form_id, uint64_t bits);

/* Formatting (USE_DISASM_FORMAT): "lg %r1,8(%r2,%r15)", "jne 0x1000",
 * "mvc 0(8,%r1),0(%r2)". Registers as %r/%f/%v/%a/%c, numbers in decimal,
 * targets as absolute hexadecimal addresses. */
CDISASM_API size_t CDISASM_CALL cdisasm_s390x_format(const cdisasm_s390x_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_s390x_format_operand(const cdisasm_s390x_instruction *instruction, uint32_t index, uint32_t options,
                                                           char *text, size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
