/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_LOONGARCH_H
#define CDISASM_CDISASM_LOONGARCH_H

/* LoongArch (LA64 and LA32): every instruction LLVM 21's LoongArch back
 * end knows: the base integer, privileged and float instructions, LSX
 * (128-bit vectors), LASX (256-bit vectors), LBT (binary translation:
 * x86 and ARM flag and stack helpers), LVZ (virtualization) and the
 * LoongArch v1.1 additions (FRECIPE, LAM-BH, LAMCAS, SCQ, LLACQ/SCREL),
 * with the aliases ("nop", "move", "ret", "jr", "blez", ...) that
 * disassemblers print.
 *
 * The form table (tools/data/loongarch/loongarch_opcodes.txt) was derived
 * by probing llvm-objdump as a black box; tools/validation/
 * loongarch_llvm_diff.py checks this decoder against it. LLVM decodes
 * every extension on every CPU, and so does CDISASM_LOONGARCH_CPU_LA64;
 * the feature of each form (cdisasm_loongarch_form.feature) is a
 * classification by register class and mnemonic family, not an oracle
 * result. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_loongarch_cpu_id;

#ifndef CDISASM_CPU_GROUP_LOONGARCH
#define CDISASM_CPU_GROUP_LOONGARCH UINT32_C(0x000D0000)
#endif

#define CDISASM_LOONGARCH_CPU_LA64 (CDISASM_CPU_GROUP_LOONGARCH | UINT32_C(0))  /* "loongarch64": LA64, every extension */
#define CDISASM_LOONGARCH_CPU_LA32 (CDISASM_CPU_GROUP_LOONGARCH | UINT32_C(1))  /* "loongarch32": LA32 forms, every extension */
#define CDISASM_LOONGARCH_CPU_LA464 (CDISASM_CPU_GROUP_LOONGARCH | UINT32_C(2)) /* "la464": LA64 + F/D, LSX, LASX, LBT, LVZ (3A5000) */
#define CDISASM_LOONGARCH_CPU_LA664 (CDISASM_CPU_GROUP_LOONGARCH | UINT32_C(3)) /* "la664": la464 + the v1.1 additions (3A6000) */
#define CDISASM_LOONGARCH_CPU_LA64_BASE (CDISASM_CPU_GROUP_LOONGARCH | UINT32_C(4)) /* "la64-base": integer and privileged only */
#define CDISASM_LOONGARCH_CPU_COUNT 5u

/* Features (bit numbers of cdisasm_loongarch_cpu_features()). */
#define CDISASM_LOONGARCH_FEATURE_BASE 0u
#define CDISASM_LOONGARCH_FEATURE_F 1u
#define CDISASM_LOONGARCH_FEATURE_D 2u
#define CDISASM_LOONGARCH_FEATURE_LSX 3u
#define CDISASM_LOONGARCH_FEATURE_LASX 4u
#define CDISASM_LOONGARCH_FEATURE_LBT 5u
#define CDISASM_LOONGARCH_FEATURE_LVZ 6u
#define CDISASM_LOONGARCH_FEATURE_FRECIPE 7u
#define CDISASM_LOONGARCH_FEATURE_LAM_BH 8u
#define CDISASM_LOONGARCH_FEATURE_LAMCAS 9u
#define CDISASM_LOONGARCH_FEATURE_SCQ 10u
#define CDISASM_LOONGARCH_FEATURE_LLACQ 11u
#define CDISASM_LOONGARCH_FEATURE_COUNT 12u
#define CDISASM_LOONGARCH_FEATURES_ALL ((UINT32_C(1) << CDISASM_LOONGARCH_FEATURE_COUNT) - 1u)

/* Operand kinds. */
#define CDISASM_LOONGARCH_OP_NONE 0u
#define CDISASM_LOONGARCH_OP_GPR 1u  /* $r0-$r31 */
#define CDISASM_LOONGARCH_OP_FPR 2u  /* $f0-$f31 */
#define CDISASM_LOONGARCH_OP_VR 3u   /* $vr0-$vr31 (LSX) */
#define CDISASM_LOONGARCH_OP_XR 4u   /* $xr0-$xr31 (LASX) */
#define CDISASM_LOONGARCH_OP_FCC 5u  /* $fcc0-$fcc7 */
#define CDISASM_LOONGARCH_OP_FCSR 6u /* $fcsr0-$fcsr31 */
#define CDISASM_LOONGARCH_OP_SCR 7u  /* $scr0-$scr3 (LBT) */
#define CDISASM_LOONGARCH_OP_UIMM 8u
#define CDISASM_LOONGARCH_OP_SIMM 9u
#define CDISASM_LOONGARCH_OP_REL 10u /* value = byte offset, target = address + value */

/* Form flags. */
#define CDISASM_LOONGARCH_FORM_LA64 0x01u /* not in LA32 */
#define CDISASM_LOONGARCH_FORM_PRIV 0x02u /* privileged (CSR, IOCSR, TLB, cache, LVZ guest) */

/* Instruction flags. */
#define CDISASM_LOONGARCH_FLAG_BRANCH 0x01u      /* transfers control (b, bl, b<cond>, bceqz/bcnez, jirl) */
#define CDISASM_LOONGARCH_FLAG_CONDITIONAL 0x02u /* may fall through */
#define CDISASM_LOONGARCH_FLAG_CALL 0x04u        /* bl, jirl with rd != $zero */
#define CDISASM_LOONGARCH_FLAG_INDIRECT 0x08u    /* jirl */
#define CDISASM_LOONGARCH_FLAG_RETURN 0x10u      /* jirl $zero, $ra, 0 */

#define CDISASM_LOONGARCH_MAX_OPERANDS 4u
#define CDISASM_LOONGARCH_MAX_SEGMENTS 2u

typedef struct cdisasm_loongarch_operand {
    uint8_t type;    /* CDISASM_LOONGARCH_OP_* */
    uint8_t reg;     /* register number */
    uint8_t reserved[2];
    int64_t value;   /* immediate; REL: byte offset */
    uint64_t target; /* REL: address + value */
} cdisasm_loongarch_operand;

typedef struct cdisasm_loongarch_instruction {
    uint64_t address;
    uint64_t branch_target; /* REL target of a direct branch */
    uint32_t word;          /* the instruction (little-endian in memory) */
    uint32_t flags;         /* CDISASM_LOONGARCH_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint16_t alias_id;      /* index + 1 into cdisasm_loongarch_aliases(); 0 = none applies */
    uint8_t operand_count;
    uint8_t feature;        /* CDISASM_LOONGARCH_FEATURE_* of the form */
    cdisasm_loongarch_operand operand[CDISASM_LOONGARCH_MAX_OPERANDS];
} cdisasm_loongarch_instruction;

/* A field's value is the concatenation of its segments, most significant
 * first, each shifted left by its shift; signed fields are sign-extended
 * at the top segment's shift + width; then bias is added. Bit positions
 * count from bit 0 (least significant) of the instruction word. */
typedef struct cdisasm_loongarch_segment {
    uint8_t pos;
    uint8_t width;
    uint8_t shift;
} cdisasm_loongarch_segment;

typedef struct cdisasm_loongarch_field {
    uint8_t segment_count;
    uint8_t is_signed;
    int8_t bias;
    uint8_t reserved;
    cdisasm_loongarch_segment segment[CDISASM_LOONGARCH_MAX_SEGMENTS];
} cdisasm_loongarch_field;

typedef struct cdisasm_loongarch_form_operand {
    uint8_t kind; /* CDISASM_LOONGARCH_OP_* */
    uint8_t reserved[3];
    cdisasm_loongarch_field field;
} cdisasm_loongarch_form_operand;

typedef struct cdisasm_loongarch_form {
    uint32_t mask;
    uint32_t match;
    uint16_t name_id;
    uint8_t feature;       /* CDISASM_LOONGARCH_FEATURE_* */
    uint8_t form_flags;    /* CDISASM_LOONGARCH_FORM_* */
    uint8_t operand_count;
    uint8_t reserved[3];
    uint16_t operand_id[CDISASM_LOONGARCH_MAX_OPERANDS]; /* into cdisasm_loongarch_form_operands() */
} cdisasm_loongarch_form;

/* An alias applies to a form when every condition (operand == value)
 * holds; the first alias of a form that applies wins. It prints name_id
 * with the listed operands of the form, in that order. */
typedef struct cdisasm_loongarch_alias {
    uint16_t form_id;
    uint16_t name_id;
    uint8_t condition_count;
    uint8_t operand_count;
    uint8_t condition_operand[3];
    uint8_t operand[3];
    int16_t condition_value[3];
} cdisasm_loongarch_alias;

/* "loongarch64" (also "la64"), "loongarch32" ("la32"), "la464", "la664", "la64-base". */
CDISASM_API const char *CDISASM_CALL cdisasm_loongarch_cpu_name(cdisasm_loongarch_cpu_id cpu_id);
CDISASM_API cdisasm_loongarch_cpu_id CDISASM_CALL cdisasm_loongarch_cpu_from_name(const char *name);
/* Feature bitmask of a CPU; 0 when the ID is not a LoongArch CPU. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_loongarch_cpu_features(cdisasm_loongarch_cpu_id cpu_id);
/* 1 for the LA32 CPU, 0 otherwise. */
CDISASM_API int CDISASM_CALL cdisasm_loongarch_cpu_is_la32(cdisasm_loongarch_cpu_id cpu_id);
CDISASM_API const char *CDISASM_CALL cdisasm_loongarch_feature_name(uint32_t feature);
CDISASM_API int CDISASM_CALL cdisasm_loongarch_feature_from_name(const char *name);

CDISASM_API cdisasm_status CDISASM_CALL cdisasm_loongarch_cpu_decode_flag_mask(cdisasm_loongarch_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one 4-byte instruction; returns 4, or 0 when invalid, truncated
 * or not available on the CPU. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_loongarch_decode(cdisasm_loongarch_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                          uint64_t address, const cdisasm_decode_flags *flags, cdisasm_loongarch_instruction *instruction);
/* Same, for a feature mask and LA32/LA64. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_loongarch_decode_features(uint32_t features, int la32, const uint8_t *code, size_t code_size, uint64_t address,
                                                                   cdisasm_loongarch_instruction *instruction);
/* Form of a word (0xFFFFFFFF when none), ignoring features. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_loongarch_find_form(uint32_t word);

CDISASM_API uint32_t CDISASM_CALL cdisasm_loongarch_form_count(void);
CDISASM_API const cdisasm_loongarch_form *CDISASM_CALL cdisasm_loongarch_forms(void);
CDISASM_API const cdisasm_loongarch_form_operand *CDISASM_CALL cdisasm_loongarch_form_operands(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_loongarch_alias_count(void);
CDISASM_API const cdisasm_loongarch_alias *CDISASM_CALL cdisasm_loongarch_aliases(void);
CDISASM_API const char *CDISASM_CALL cdisasm_loongarch_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_loongarch_name_count(void);
CDISASM_API int64_t CDISASM_CALL cdisasm_loongarch_field_value(const cdisasm_loongarch_field *field, uint32_t word);

/* Formatting (USE_DISASM_FORMAT), as llvm-objdump prints it:
 * "ld.d $a0, $sp, 8", "beq $a0, $a1, 16", "move $a0, $a1".
 * Branch operands are byte offsets unless FORMAT_TARGET is given. */
#define CDISASM_LOONGARCH_FORMAT_NUMERIC 0x01u    /* $r4 / $f0 instead of $a0 / $fa0 */
#define CDISASM_LOONGARCH_FORMAT_NO_ALIASES 0x02u /* "or $a0, $a1, $zero", not "move $a0, $a1" */
#define CDISASM_LOONGARCH_FORMAT_TARGET 0x04u     /* branch operands as absolute hexadecimal targets */
CDISASM_API size_t CDISASM_CALL cdisasm_loongarch_format(const cdisasm_loongarch_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_loongarch_format_operand(const cdisasm_loongarch_instruction *instruction, uint32_t index, uint32_t options,
                                                                char *text, size_t capacity);
/* Register names: kind CDISASM_LOONGARCH_OP_*; NULL when out of range. */
CDISASM_API const char *CDISASM_CALL cdisasm_loongarch_register_name(uint32_t kind, uint32_t reg, uint32_t options);

#ifdef __cplusplus
}
#endif

#endif
