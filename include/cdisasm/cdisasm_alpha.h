/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_ALPHA_H
#define CDISASM_CDISASM_ALPHA_H

/* DEC Alpha (AXP): every instruction GNU objdump 2.47 decodes: the base
 * integer, memory, branch and floating-point (VAX F/G/D and IEEE S/T with
 * every qualifier) instructions, BWX (EV56), MAX (PCA56), FIX and CIX
 * (EV6/EV67), CALL_PAL with the OSF/1 function names objdump prints
 * (halt, draina, bpt, bugchk, callsys, imb, rduniq, wruniq, gentrap), the
 * PALcode-mode hw_* instructions of the EV4, EV5 and EV6 PALcode
 * environments, and the aliases objdump prints (nop, unop, mov, clr, negq,
 * sextl, not, fmov, fneg, fabs, fclr, fnop, ret, ...).
 *
 * The form table (tools/data/alpha/alpha_opcodes.txt) was derived by probing
 * objdump as a black box (tools/alpha/derive.py); tools/validation/
 * alpha_objdump_diff.py checks this decoder against it. objdump decodes BWX,
 * MAX, FIX and CIX on every machine and so does this decoder; the CPUs
 * differ only in the PALcode-mode instructions of opcodes 0x19, 0x1B, 0x1D,
 * 0x1E and 0x1F (printed as pal19 ... pal1f where a CPU has none). The
 * feature of each form is a classification by mnemonic (Alpha Architecture
 * Handbook), not an oracle result. Code is little-endian 32-bit words. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_alpha_cpu_id;

#ifndef CDISASM_CPU_GROUP_ALPHA
#define CDISASM_CPU_GROUP_ALPHA UINT32_C(0x00160000)
#endif

#define CDISASM_ALPHA_CPU_ALPHA (CDISASM_CPU_GROUP_ALPHA | UINT32_C(0)) /* "alpha": objdump -m alpha, no PALcode-mode instructions */
#define CDISASM_ALPHA_CPU_EV4 (CDISASM_CPU_GROUP_ALPHA | UINT32_C(1))   /* "ev4": 21064/21066/21068 PALcode (objdump -m alpha:ev4) */
#define CDISASM_ALPHA_CPU_EV5 (CDISASM_CPU_GROUP_ALPHA | UINT32_C(2))   /* "ev5": 21164, EV56, PCA56 PALcode (objdump -m alpha:ev5) */
#define CDISASM_ALPHA_CPU_EV6 (CDISASM_CPU_GROUP_ALPHA | UINT32_C(3))   /* "ev6": 21264, EV67, EV68 PALcode (objdump -m alpha:ev6) */
#define CDISASM_ALPHA_CPU_COUNT 4u

/* Features (cdisasm_alpha_form.feature). */
#define CDISASM_ALPHA_FEATURE_BASE 0u
#define CDISASM_ALPHA_FEATURE_BWX 1u /* byte/word extension (EV56): ldbu, ldwu, stb, stw, sextb, sextw */
#define CDISASM_ALPHA_FEATURE_MAX 2u /* multimedia (PCA56): perr, min/max, pack/unpack */
#define CDISASM_ALPHA_FEATURE_FIX 3u /* square root and register moves (EV6): sqrt*, itof*, ftoi* */
#define CDISASM_ALPHA_FEATURE_CIX 4u /* count extension (EV67): ctpop, ctlz, cttz */
#define CDISASM_ALPHA_FEATURE_PAL 5u /* PALcode-mode instructions (hw_*, pal19 ... pal1f) */
#define CDISASM_ALPHA_FEATURE_COUNT 6u

/* Operand kinds. */
#define CDISASM_ALPHA_OP_NONE 0u
#define CDISASM_ALPHA_OP_GPR 1u   /* integer register $0-$31 */
#define CDISASM_ALPHA_OP_FPR 2u   /* floating-point register $f0-$f31 */
#define CDISASM_ALPHA_OP_BASE 3u  /* integer register in parentheses: "(sp)" */
#define CDISASM_ALPHA_OP_DISP 4u  /* signed displacement, printed in decimal */
#define CDISASM_ALPHA_OP_UIMM 5u  /* unsigned number, printed in hexadecimal (literal, PAL function, hint, IPR) */
#define CDISASM_ALPHA_OP_REL 6u   /* value = word displacement, target = address + 4 + 4 * value */

/* Instruction flags. */
#define CDISASM_ALPHA_FLAG_BRANCH 0x01u      /* transfers control */
#define CDISASM_ALPHA_FLAG_CONDITIONAL 0x02u /* conditional branch */
#define CDISASM_ALPHA_FLAG_CALL 0x04u        /* bsr, jsr, jsr_coroutine, hw_jsr */
#define CDISASM_ALPHA_FLAG_INDIRECT 0x08u    /* jmp/jsr/ret/jcr and the hw_* jumps: target in a register */
#define CDISASM_ALPHA_FLAG_RETURN 0x10u      /* ret, jsr_coroutine, hw_rei, hw_ret */
#define CDISASM_ALPHA_FLAG_PALCALL 0x20u     /* call_pal (and its named forms) */

#define CDISASM_ALPHA_MAX_OPERANDS 4u
#define CDISASM_ALPHA_MAX_CONSTRAINTS 2u

typedef struct cdisasm_alpha_operand {
    uint8_t type; /* CDISASM_ALPHA_OP_* */
    uint8_t reg;  /* register number */
    uint8_t reserved[2];
    int64_t value;   /* DISP/UIMM: the number; REL: word displacement */
    uint64_t target; /* REL: address + 4 + 4 * value (64-bit wrap) */
} cdisasm_alpha_operand;

typedef struct cdisasm_alpha_instruction {
    uint64_t address;
    uint64_t branch_target; /* target of a direct branch (br, bsr, b<cond>, fb<cond>) */
    uint32_t word;          /* the instruction (little-endian in memory) */
    uint32_t flags;         /* CDISASM_ALPHA_FLAG_* */
    uint16_t form_id;       /* the form objdump prints */
    uint16_t name_id;
    uint16_t base_form_id;  /* form_id, or the general form an alias stands for */
    uint8_t operand_count;
    uint8_t feature;        /* CDISASM_ALPHA_FEATURE_* of the form */
    cdisasm_alpha_operand operand[CDISASM_ALPHA_MAX_OPERANDS];
} cdisasm_alpha_instruction;

/* A field: width bits at pos (bit 0 = least significant bit of the word). */
typedef struct cdisasm_alpha_form_operand {
    uint8_t kind; /* CDISASM_ALPHA_OP_* */
    uint8_t pos;
    uint8_t width;
    uint8_t reserved;
} cdisasm_alpha_form_operand;

/* Register fields named by constraints. */
#define CDISASM_ALPHA_FIELD_RA 0u /* bits 25..21 */
#define CDISASM_ALPHA_FIELD_RB 1u /* bits 20..16 */
#define CDISASM_ALPHA_FIELD_RC 2u /* bits 4..0 */

/* A form applies to a word when (word & mask) == match, the CPU is in
 * cpus (bit = CPU ordinal) and every constraint holds: constraint[k] =
 * (first << 4) | second, register fields CDISASM_ALPHA_FIELD_* that must be
 * equal. The forms that apply are tried in table order (more mask bits and
 * constraints first); the first one wins. base_form is the general form an
 * alias stands for (0xFFFF when the form is not an alias): "mov t0,t1" is
 * "or zero,t0,t1". */
typedef struct cdisasm_alpha_form {
    uint32_t mask;
    uint32_t match;
    uint16_t name_id;
    uint16_t base_form;
    uint8_t feature; /* CDISASM_ALPHA_FEATURE_* */
    uint8_t cpus;    /* bit n: CPU ordinal n */
    uint8_t operand_count;
    uint8_t constraint_count;
    uint8_t constraint[CDISASM_ALPHA_MAX_CONSTRAINTS];
    uint8_t reserved[2];
    uint16_t operand_id[CDISASM_ALPHA_MAX_OPERANDS]; /* into cdisasm_alpha_form_operands() */
} cdisasm_alpha_form;

/* "alpha", "ev4", "ev5", "ev6"; also "alpha:ev4" ..., "ev45" (ev4),
 * "ev56", "pca56", "pca57" (ev5), "ev67", "ev68" (ev6). */
CDISASM_API const char *CDISASM_CALL cdisasm_alpha_cpu_name(cdisasm_alpha_cpu_id cpu_id);
CDISASM_API cdisasm_alpha_cpu_id CDISASM_CALL cdisasm_alpha_cpu_from_name(const char *name);
CDISASM_API const char *CDISASM_CALL cdisasm_alpha_feature_name(uint32_t feature);

CDISASM_API cdisasm_status CDISASM_CALL cdisasm_alpha_cpu_decode_flag_mask(cdisasm_alpha_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one 4-byte little-endian instruction; returns 4, or 0 when the
 * word is invalid on the CPU (objdump prints ".long") or truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_alpha_decode(cdisasm_alpha_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                      uint64_t address, const cdisasm_decode_flags *flags, cdisasm_alpha_instruction *instruction);
/* Same, for a word. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_alpha_decode_word(cdisasm_alpha_cpu_id cpu_id, uint32_t word, uint64_t address,
                                                           cdisasm_alpha_instruction *instruction);
/* Form of a word on a CPU (0xFFFFFFFF when none). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_alpha_find_form(cdisasm_alpha_cpu_id cpu_id, uint32_t word);

CDISASM_API uint32_t CDISASM_CALL cdisasm_alpha_form_count(void);
CDISASM_API const cdisasm_alpha_form *CDISASM_CALL cdisasm_alpha_forms(void);
CDISASM_API const cdisasm_alpha_form_operand *CDISASM_CALL cdisasm_alpha_form_operands(void);
CDISASM_API const char *CDISASM_CALL cdisasm_alpha_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_alpha_name_count(void);
/* Field value of an operand (sign-extended for DISP and REL). */
CDISASM_API int64_t CDISASM_CALL cdisasm_alpha_field_value(const cdisasm_alpha_form_operand *operand, uint32_t word);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it, with one space
 * after the mnemonic: "ldq t0,8(sp)", "addq t0,0x10,t1", "br 0x1004",
 * "ret", "call_pal 0x83" -> "callsys". */
#define CDISASM_ALPHA_FORMAT_NUMERIC 0x01u    /* "$1" / "$f1" register names (GNU as syntax), not "t0" / "$f1" */
#define CDISASM_ALPHA_FORMAT_NO_ALIASES 0x02u /* the general form: "or zero,t0,t1", not "mov t0,t1" */
CDISASM_API size_t CDISASM_CALL cdisasm_alpha_format(const cdisasm_alpha_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_alpha_format_operand(const cdisasm_alpha_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                            size_t capacity);
/* Register names: kind CDISASM_ALPHA_OP_GPR/BASE/FPR; NULL when out of range.
 * Integer registers: v0 t0-t7 s0-s5 fp a0-a5 t8-t11 ra t12 at gp sp zero. */
CDISASM_API const char *CDISASM_CALL cdisasm_alpha_register_name(uint32_t kind, uint32_t reg, uint32_t options);

#ifdef __cplusplus
}
#endif

#endif
