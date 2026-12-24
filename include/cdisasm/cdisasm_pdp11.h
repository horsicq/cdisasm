/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_PDP11_H
#define CDISASM_CDISASM_PDP11_H

/* DEC PDP-11: every instruction GNU objdump 2.47 decodes for -m pdp11:
 * the base instruction set, the limited and full EIS, FIS (KEV11), the
 * FP11 floating-point processor (FPP), the commercial instruction set
 * (CIS), CSM, MFPT, MTPS/MFPS, SPL, TSTSET/WRTLCK and the KD11-K
 * microcode instructions (LDUB, MED, XFC), with all eight addressing modes
 * on every general operand (and the PC modes immediate, absolute, relative
 * and relative deferred).
 *
 * An instruction is one 16-bit little-endian word and up to two extension
 * words (source first). Text is as objdump prints it: "mov $1234, r0"
 * (numbers in octal: immediates and indexes signed, absolute addresses
 * unsigned), "mov 1234(sp), r1", "mov *$1234, r0" (absolute), "mov $0x4e0, r0"
 * and "mov *$0x4f0, r0" (relative and relative deferred: the target
 * address in hexadecimal), "jmp 0x360" (JMP/JSR targets without the '$'),
 * "br 0x172", "sys 377" (TRAP), "mulf fr1, fr0".
 *
 * The form table (tools/data/pdp11/pdp11_opcodes.txt) holds the encodings
 * of DEC's processor handbooks; the text was found by probing objdump as a
 * black box, and tools/validation/pdp11_objdump_diff.py checks all 65,536
 * first words (with sampled extension words) against it. objdump decodes
 * every extension, and so does CDISASM_PDP11_CPU_PDP11; the other CPU ids
 * are GNU as's CPU models (-mka11 ... -mt11), each the extension set its
 * --help text gives it: an instruction outside it is invalid. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_pdp11_cpu_id;

#ifndef CDISASM_CPU_GROUP_PDP11
#define CDISASM_CPU_GROUP_PDP11 UINT32_C(0x001F0000)
#endif

/* Instruction-set extensions (cdisasm_pdp11_form.extension, as gas -m names them). */
#define CDISASM_PDP11_EXT_BASE 0x000u
#define CDISASM_PDP11_EXT_LEIS 0x001u      /* limited EIS: XOR, SOB, SXT, MARK, RTT */
#define CDISASM_PDP11_EXT_EIS 0x002u       /* full EIS: + MUL, DIV, ASH, ASHC */
#define CDISASM_PDP11_EXT_FIS 0x004u       /* KEV11: FADD, FSUB, FMUL, FDIV */
#define CDISASM_PDP11_EXT_FPP 0x008u       /* FP11 */
#define CDISASM_PDP11_EXT_CIS 0x010u       /* commercial instruction set */
#define CDISASM_PDP11_EXT_CSM 0x020u
#define CDISASM_PDP11_EXT_MFPT 0x040u
#define CDISASM_PDP11_EXT_MXPS 0x080u      /* MTPS, MFPS */
#define CDISASM_PDP11_EXT_SPL 0x100u
#define CDISASM_PDP11_EXT_MULTIPROC 0x200u /* TSTSET, WRTLCK */
#define CDISASM_PDP11_EXT_UCODE 0x400u     /* LDUB, MED, XFC */
#define CDISASM_PDP11_EXT_ALL 0x7FFu

/* CPU ids. PDP11: every extension (objdump). The others: GNU as's CPU
 * models, with the extensions its --help text lists (gas itself differs
 * for kd11k, f11, j11, t11 and 11/34a: see docs/pdp11_coverage.md). */
#define CDISASM_PDP11_CPU_PDP11 (CDISASM_CPU_GROUP_PDP11 | UINT32_C(0))  /* "pdp11": all extensions */
#define CDISASM_PDP11_CPU_KA11 (CDISASM_CPU_GROUP_PDP11 | UINT32_C(1))   /* 11/15, 11/20: base */
#define CDISASM_PDP11_CPU_KB11 (CDISASM_CPU_GROUP_PDP11 | UINT32_C(2))   /* 11/45, 11/50, 11/55, 11/70: EIS, SPL */
#define CDISASM_PDP11_CPU_KD11A (CDISASM_CPU_GROUP_PDP11 | UINT32_C(3))  /* 11/35, 11/40: limited EIS */
#define CDISASM_PDP11_CPU_KD11B (CDISASM_CPU_GROUP_PDP11 | UINT32_C(4))  /* 11/05, 11/10: base */
#define CDISASM_PDP11_CPU_KD11D (CDISASM_CPU_GROUP_PDP11 | UINT32_C(5))  /* 11/04: base */
#define CDISASM_PDP11_CPU_KD11E (CDISASM_CPU_GROUP_PDP11 | UINT32_C(6))  /* 11/34: EIS, MXPS */
#define CDISASM_PDP11_CPU_KD11F (CDISASM_CPU_GROUP_PDP11 | UINT32_C(7))  /* 11/03: limited EIS, MXPS */
#define CDISASM_PDP11_CPU_KD11H (CDISASM_CPU_GROUP_PDP11 | UINT32_C(8))  /* limited EIS, MXPS */
#define CDISASM_PDP11_CPU_KD11Q (CDISASM_CPU_GROUP_PDP11 | UINT32_C(9))  /* limited EIS, MXPS */
#define CDISASM_PDP11_CPU_KD11K (CDISASM_CPU_GROUP_PDP11 | UINT32_C(10)) /* 11/60: EIS, MXPS, UCODE, MFPT */
#define CDISASM_PDP11_CPU_KD11Z (CDISASM_CPU_GROUP_PDP11 | UINT32_C(11)) /* 11/44: EIS, MXPS, MFPT, SPL, CSM */
#define CDISASM_PDP11_CPU_F11 (CDISASM_CPU_GROUP_PDP11 | UINT32_C(12))   /* 11/23, 11/24: EIS, MXPS, MFPT */
#define CDISASM_PDP11_CPU_J11 (CDISASM_CPU_GROUP_PDP11 | UINT32_C(13))   /* 11/53-11/94: EIS, MXPS, MFPT, SPL, CSM, MULTIPROC */
#define CDISASM_PDP11_CPU_T11 (CDISASM_CPU_GROUP_PDP11 | UINT32_C(14))   /* 11/21: limited EIS, MXPS */
#define CDISASM_PDP11_CPU_1134A (CDISASM_CPU_GROUP_PDP11 | UINT32_C(15)) /* "11/34a": KD11-E with FP11 */
#define CDISASM_PDP11_CPU_COUNT 16u

/* Operand kinds of a form (cdisasm_pdp11_form.kind). */
#define CDISASM_PDP11_KIND_SRC 1u    /* general operand, bits 11..6 */
#define CDISASM_PDP11_KIND_DST 2u    /* general operand, bits 5..0 */
#define CDISASM_PDP11_KIND_JUMP 3u   /* general operand, bits 5..0, JMP/JSR text */
#define CDISASM_PDP11_KIND_FLOAT 4u  /* FP11 operand, bits 5..0 */
#define CDISASM_PDP11_KIND_FAC 5u    /* FP11 accumulator, bits 7..6 */
#define CDISASM_PDP11_KIND_REG 6u    /* register, bits 8..6 */
#define CDISASM_PDP11_KIND_REGLOW 7u /* register, bits 2..0 */
#define CDISASM_PDP11_KIND_BRANCH 8u /* signed word offset, bits 7..0 */
#define CDISASM_PDP11_KIND_SOB 9u    /* word offset back, bits 5..0 */
#define CDISASM_PDP11_KIND_NUMBER 10u /* number in the low bits (mask in cdisasm_pdp11_form.number_mask) */

/* Operand modes (cdisasm_pdp11_operand.mode). */
#define CDISASM_PDP11_MODE_NONE 0u
#define CDISASM_PDP11_MODE_REGISTER 1u   /* rN (also the R/r kinds) */
#define CDISASM_PDP11_MODE_DEFERRED 2u   /* (rN) */
#define CDISASM_PDP11_MODE_AUTOINC 3u    /* (rN)+ */
#define CDISASM_PDP11_MODE_AUTOINCDEF 4u /* *(rN)+ */
#define CDISASM_PDP11_MODE_AUTODEC 5u    /* -(rN) */
#define CDISASM_PDP11_MODE_AUTODECDEF 6u /* *-(rN) */
#define CDISASM_PDP11_MODE_INDEX 7u      /* X(rN): value = X (signed) */
#define CDISASM_PDP11_MODE_INDEXDEF 8u   /* *X(rN) */
#define CDISASM_PDP11_MODE_IMMEDIATE 9u  /* (pc)+: value = the word (signed) */
#define CDISASM_PDP11_MODE_ABSOLUTE 10u  /* *(pc)+: value = the address (unsigned) */
#define CDISASM_PDP11_MODE_RELATIVE 11u  /* X(pc): value = X, target */
#define CDISASM_PDP11_MODE_RELDEF 12u    /* *X(pc): value = X, target */
#define CDISASM_PDP11_MODE_FREG 13u      /* FP11 register fr0-fr7 (mode 0 of a FLOAT operand, and FAC) */
#define CDISASM_PDP11_MODE_BRANCH 14u    /* value = byte offset from the instruction, target */
#define CDISASM_PDP11_MODE_NUMBER 15u    /* value */

/* Instruction flags. */
#define CDISASM_PDP11_FLAG_BRANCH 0x01u
#define CDISASM_PDP11_FLAG_CONDITIONAL 0x02u
#define CDISASM_PDP11_FLAG_CALL 0x04u     /* JSR */
#define CDISASM_PDP11_FLAG_RETURN 0x08u   /* RTS, RTI, RTT, MARK */
#define CDISASM_PDP11_FLAG_INDIRECT 0x10u /* JMP, JSR */
#define CDISASM_PDP11_FLAG_TRAP 0x20u     /* BPT, IOT, EMT, TRAP (sys), CSM */
#define CDISASM_PDP11_FLAG_PRIVILEGED 0x40u /* HALT, WAIT, RESET, SPL */

#define CDISASM_PDP11_MAX_OPERANDS 2u

typedef struct cdisasm_pdp11_operand {
    uint8_t mode;   /* CDISASM_PDP11_MODE_* */
    uint8_t reg;    /* register 0-7 (6 sp, 7 pc), FP11 register 0-7 */
    uint8_t field;  /* the 6-bit mode/register field of a general operand */
    uint8_t kind;   /* CDISASM_PDP11_KIND_* */
    uint8_t ext;    /* index of its extension word in cdisasm_pdp11_instruction.word (1 or 2), 0 = none */
    uint8_t reserved[3];
    int64_t value;
    uint64_t target; /* RELATIVE, RELDEF, BRANCH (32-bit, as objdump computes it) */
} cdisasm_pdp11_operand;

typedef struct cdisasm_pdp11_instruction {
    uint64_t address;
    uint64_t branch_target;
    uint16_t word[3]; /* first word and extension words */
    uint16_t form_id;
    uint16_t name_id;
    uint16_t extension; /* CDISASM_PDP11_EXT_* of the form */
    uint32_t flags;     /* CDISASM_PDP11_FLAG_* */
    uint8_t length;     /* 2, 4 or 6 bytes */
    uint8_t operand_count;
    uint8_t reserved[2];
    cdisasm_pdp11_operand operand[CDISASM_PDP11_MAX_OPERANDS];
} cdisasm_pdp11_instruction;

typedef struct cdisasm_pdp11_form {
    uint16_t mask; /* fixed bits of the first word */
    uint16_t match;
    uint16_t name_id;
    uint16_t extension;   /* CDISASM_PDP11_EXT_* */
    uint16_t number_mask; /* NUMBER operand bits */
    uint8_t flags;        /* CDISASM_PDP11_FLAG_* */
    uint8_t operand_count;
    uint8_t kind[CDISASM_PDP11_MAX_OPERANDS]; /* CDISASM_PDP11_KIND_*, in objdump's order */
    uint8_t reserved[2];
} cdisasm_pdp11_form;

/* "pdp11", the gas CPU models "ka11" ... "t11", "11/34a"; also gas'
 * machine model names "11/03" ... "11/94" and "generic". */
CDISASM_API const char *CDISASM_CALL cdisasm_pdp11_cpu_name(cdisasm_pdp11_cpu_id cpu_id);
CDISASM_API cdisasm_pdp11_cpu_id CDISASM_CALL cdisasm_pdp11_cpu_from_name(const char *name);
/* The extensions (CDISASM_PDP11_EXT_*) of a CPU; 0 for an unknown id. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_pdp11_cpu_extensions(cdisasm_pdp11_cpu_id cpu_id);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_pdp11_cpu_decode_flag_mask(cdisasm_pdp11_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length (2, 4 or 6), or 0 when the
 * word is invalid (or not in the CPU's extensions), truncated, or the CPU
 * is not a PDP-11 CPU. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_pdp11_decode(cdisasm_pdp11_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                      uint64_t address, const cdisasm_decode_flags *flags, cdisasm_pdp11_instruction *instruction);
/* Form of a first word (0xFFFFFFFF when none). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_pdp11_find_form(uint32_t first_word);

CDISASM_API uint32_t CDISASM_CALL cdisasm_pdp11_form_count(void);
CDISASM_API const cdisasm_pdp11_form *CDISASM_CALL cdisasm_pdp11_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_pdp11_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_pdp11_name_count(void);

/* Formatting (USE_DISASM_FORMAT); objdump's text by default.
 * GAS: the syntax GNU as (pdp11-aout) reads with the same meaning: octal
 * numbers with a leading 0 ("$01234", "-02(r1)", "sys 0377"), relative
 * operands and branch targets as ".+N" / ".-N" (from the instruction),
 * relative deferred as "*.+N", absolute as "*$0N". */
#define CDISASM_PDP11_FORMAT_GAS 0x02u
CDISASM_API size_t CDISASM_CALL cdisasm_pdp11_format(const cdisasm_pdp11_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_pdp11_format_operand(const cdisasm_pdp11_instruction *instruction, uint32_t index, uint32_t options,
                                                            char *text, size_t capacity);
/* r0-r5, sp, pc. */
CDISASM_API const char *CDISASM_CALL cdisasm_pdp11_register_name(uint32_t reg);

#ifdef __cplusplus
}
#endif

#endif
