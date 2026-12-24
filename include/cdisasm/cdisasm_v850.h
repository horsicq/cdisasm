/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_V850_H
#define CDISASM_CDISASM_V850_H

/* Renesas/NEC V850 family: V850, V850E (E1), V850E2, V850E2V3 and
 * V850E3V5 (RH850, = V850E2V4 for the disassembler): every instruction GNU
 * objdump 2.47 decodes for -m v850 / v850e / v850e1 / v850e2 / v850e2v3 /
 * v850e2v4 / v850e3v5 / v850-rh850, printed the way it prints them
 * ("ld.w -4[sp], r10", "jarl 0x1000, lp", "prepare {r20 - r21, lp}, 4").
 *
 * An instruction is one to four little-endian halfwords (2, 4, 6 or 8
 * bytes). Branch targets are 32-bit addresses.
 *
 * The form table (tools/data/v850/v850_forms.txt) holds the encodings of
 * the Renesas V850/V850E/V850E2/RH850 architecture manuals; which machine
 * decodes what, and the text, were checked against objdump as a black box
 * (tools/validation/v850_objdump_diff.py). The CPU ids are the machine
 * classes objdump distinguishes; v850-rh850 decodes as v850, v850e1 as
 * v850e and v850e2v4 as v850e3v5 in objdump, and so in cdisasm. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_v850_cpu_id;

#ifndef CDISASM_CPU_GROUP_V850
#define CDISASM_CPU_GROUP_V850 UINT32_C(0x001A0000)
#endif

#define CDISASM_V850_CPU_V850 (CDISASM_CPU_GROUP_V850 | UINT32_C(0))     /* "v850" (objdump -m v850, v850-rh850; gas -mv850) */
#define CDISASM_V850_CPU_V850E (CDISASM_CPU_GROUP_V850 | UINT32_C(1))    /* "v850e" (-m v850e, v850e1) */
#define CDISASM_V850_CPU_V850E2 (CDISASM_CPU_GROUP_V850 | UINT32_C(2))   /* "v850e2" (-m v850e2) */
#define CDISASM_V850_CPU_V850E2V3 (CDISASM_CPU_GROUP_V850 | UINT32_C(3)) /* "v850e2v3" (-m v850e2v3): + FPU */
#define CDISASM_V850_CPU_V850E3V5 (CDISASM_CPU_GROUP_V850 | UINT32_C(4)) /* "v850e3v5" (-m v850e3v5, v850e2v4): RH850 */
#define CDISASM_V850_CPU_COUNT 5u

/* Operand kinds of the form table (also cdisasm_v850_operand.type). */
#define CDISASM_V850_OPK_NONE 0u
#define CDISASM_V850_OPK_REG 1u    /* rN (r3 sp, r4 gp, r30 ep, r31 lp); value */
#define CDISASM_V850_OPK_VREG 2u   /* vrN */
#define CDISASM_V850_OPK_IMM 3u    /* signed decimal */
#define CDISASM_V850_OPK_HEX 4u    /* 0x%x, 32 bits */
#define CDISASM_V850_OPK_MEM 5u    /* value[reg]: displacement, base register in reg */
#define CDISASM_V850_OPK_MEMI 6u   /* [reg] */
#define CDISASM_V850_OPK_PCREL 7u  /* address + displacement; value is the target */
#define CDISASM_V850_OPK_PCNEG 8u  /* loop: address - displacement; value is the target */
#define CDISASM_V850_OPK_LIST 9u   /* prepare/dispose register list: value is the 12-bit list field */
#define CDISASM_V850_OPK_COND 10u  /* condition code 0..15 */
#define CDISASM_V850_OPK_FCOND 11u /* cmpf condition 0..15 */
#define CDISASM_V850_OPK_SREG 12u  /* system register regID; reg = selID */
#define CDISASM_V850_OPK_CACHE 13u /* cache operation */
#define CDISASM_V850_OPK_PREF 14u  /* prefetch operation */
#define CDISASM_V850_OPK_RANGE 15u /* rA-rB: value A, reg B */
#define CDISASM_V850_OPK_WIDTH 16u /* bins width: value (msb - lsb + 1, 64-bit) */
#define CDISASM_V850_OPK_COUNT 17u

/* Form / instruction flags. */
#define CDISASM_V850_FLAG_BRANCH 0x01u /* any control transfer */
#define CDISASM_V850_FLAG_CONDITIONAL 0x02u
#define CDISASM_V850_FLAG_CALL 0x04u
#define CDISASM_V850_FLAG_RETURN 0x08u
#define CDISASM_V850_FLAG_INDIRECT 0x10u /* target in a register */
#define CDISASM_V850_FLAG_LOOP 0x20u

#define CDISASM_V850_MAX_OPERANDS 4u
#define CDISASM_V850_MAX_LENGTH 8u
#define CDISASM_V850_MAX_SEGMENTS 3u
#define CDISASM_V850_MAX_CONDITIONS 2u

/* A field expression: value = concat(segments of W) [sign-extended] * scale + bias,
 * or the constant bias when is_const. W is the instruction as a 64-bit
 * little-endian number (halfword 0 in bits 15..0). */
typedef struct cdisasm_v850_expr {
    uint8_t segments;  /* most significant first */
    uint8_t is_signed;
    uint8_t is_const;
    uint8_t reserved;
    int32_t scale;
    int32_t bias;
    struct {
        uint8_t pos;
        uint8_t width;
    } seg[CDISASM_V850_MAX_SEGMENTS];
} cdisasm_v850_expr;

typedef struct cdisasm_v850_form {
    uint64_t mask; /* (W & mask) == match */
    uint64_t match;
    uint16_t name_id;
    uint8_t length; /* bytes */
    uint8_t cpus;   /* bit n: CPU id n decodes it */
    uint8_t flags;  /* CDISASM_V850_FLAG_* */
    uint8_t operand_count;
    uint8_t condition_count;
    uint8_t kind[CDISASM_V850_MAX_OPERANDS]; /* CDISASM_V850_OPK_* */
    uint16_t expr_a[CDISASM_V850_MAX_OPERANDS]; /* cdisasm_v850_exprs() index; 0 none */
    uint16_t expr_b[CDISASM_V850_MAX_OPERANDS]; /* MEM base, SREG sel, RANGE end, WIDTH lsb */
    uint16_t cond_expr[CDISASM_V850_MAX_CONDITIONS]; /* field (raw) that must (not) equal cond_value */
    uint8_t cond_not_equal[CDISASM_V850_MAX_CONDITIONS];
    uint8_t cond_value[CDISASM_V850_MAX_CONDITIONS];
} cdisasm_v850_form;

typedef struct cdisasm_v850_operand {
    uint8_t type; /* CDISASM_V850_OPK_* */
    uint8_t reg;  /* MEM / MEMI base, SREG selID, RANGE end */
    uint8_t reserved[6];
    int64_t value; /* register, immediate, displacement, target, list, condition, ... */
} cdisasm_v850_operand;

typedef struct cdisasm_v850_instruction {
    uint64_t address;
    uint64_t branch_target; /* direct branches, calls and loop */
    uint8_t bytes[CDISASM_V850_MAX_LENGTH];
    uint8_t length;
    uint8_t operand_count;
    uint8_t cpus; /* CPU ids that have the instruction (bit n: id n) */
    uint8_t reserved;
    uint32_t flags; /* CDISASM_V850_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    cdisasm_v850_operand operand[CDISASM_V850_MAX_OPERANDS];
} cdisasm_v850_instruction;

/* "v850", "v850e", "v850e2", "v850e2v3", "v850e3v5"; cdisasm_v850_cpu_from_name
 * also takes objdump's "v850-rh850", "v850e1" and "v850e2v4". */
CDISASM_API const char *CDISASM_CALL cdisasm_v850_cpu_name(cdisasm_v850_cpu_id cpu_id);
CDISASM_API cdisasm_v850_cpu_id CDISASM_CALL cdisasm_v850_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_v850_cpu_decode_flag_mask(cdisasm_v850_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length (2, 4, 6, 8), or 0 when invalid or truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_v850_decode(cdisasm_v850_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                     const cdisasm_decode_flags *flags, cdisasm_v850_instruction *instruction);
/* Form the CPU decodes the bytes as (0xFFFFFFFF when none). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_v850_find_form(cdisasm_v850_cpu_id cpu_id, const uint8_t *code, size_t code_size);

CDISASM_API uint32_t CDISASM_CALL cdisasm_v850_form_count(void);
CDISASM_API const cdisasm_v850_form *CDISASM_CALL cdisasm_v850_forms(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_v850_expr_count(void);
CDISASM_API const cdisasm_v850_expr *CDISASM_CALL cdisasm_v850_exprs(void);
CDISASM_API const char *CDISASM_CALL cdisasm_v850_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_v850_name_count(void);
/* Raw field bits of an expression (no sign extension, scale or bias), its width, its value; put writes raw bits. */
CDISASM_API uint64_t CDISASM_CALL cdisasm_v850_expr_raw(const cdisasm_v850_expr *expr, uint64_t word);
CDISASM_API uint32_t CDISASM_CALL cdisasm_v850_expr_width(const cdisasm_v850_expr *expr);
CDISASM_API int64_t CDISASM_CALL cdisasm_v850_expr_value(const cdisasm_v850_expr *expr, uint64_t word);
CDISASM_API void CDISASM_CALL cdisasm_v850_expr_put(const cdisasm_v850_expr *expr, uint64_t *word, uint64_t raw);

/* Names; NULL when out of range (or, for cache / pref, an unnamed operation). */
CDISASM_API const char *CDISASM_CALL cdisasm_v850_reg_name(uint32_t reg);       /* "r0" .. "lp" */
CDISASM_API const char *CDISASM_CALL cdisasm_v850_cond_name(uint32_t cond);     /* "v", "c/l", "z", ... */
CDISASM_API const char *CDISASM_CALL cdisasm_v850_fcond_name(uint32_t cond);    /* "f/t", "un/or", ... */
CDISASM_API const char *CDISASM_CALL cdisasm_v850_sreg_name(uint32_t reg);      /* "eipc/vip/mpm", ... "bsel" (selID 0) */
CDISASM_API const char *CDISASM_CALL cdisasm_v850_cache_name(uint32_t op);      /* "chbii", ... */
CDISASM_API const char *CDISASM_CALL cdisasm_v850_pref_name(uint32_t op);       /* "prefi", "prefd" */
/* prepare/dispose list field bit (0..11) -> register number. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_v850_list_register(uint32_t bit);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it, operands separated by ", ".
 * A system register with selID != 0 prints as its number (objdump: "<invalid s-reg number>"). */
CDISASM_API size_t CDISASM_CALL cdisasm_v850_format(const cdisasm_v850_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_v850_format_operand(const cdisasm_v850_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                           size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
