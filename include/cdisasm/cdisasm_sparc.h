/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_SPARC_H
#define CDISASM_CDISASM_SPARC_H

/* SPARC: V8 (32-bit) and V9 (64-bit), with every extension LLVM 21's SPARC
 * back end decodes: VIS, VIS2, VIS3, the UltraSPARC 2005/2007 additions
 * (hyperprivileged window ops, fused multiply-add), Oracle SPARC
 * Architecture 2011 (compare-and-branch, pause, fpmaddx), the crypto
 * instructions and the LEON compare-and-swap; V8 coprocessor
 * instructions; the aliases llvm-objdump prints ("mov", "cmp", "tst",
 * "ret", "retl", "jmp", "call %reg", "nop", "cas", ...).
 *
 * The form table (tools/data/sparc/sparc_opcodes.txt) follows the
 * published SPARC V8/V9 and UltraSPARC/OSA 2011 manuals; mnemonics,
 * aliases and per-CPU availability were taken from llvm-objdump-21 run as
 * a black box, and tools/validation/sparc_llvm_diff.py checks this
 * decoder against it.
 *
 * Instructions are 4 bytes. SPARC is big-endian; "sparcel" (and the
 * CDISASM_SPARC_MODE_LITTLE_ENDIAN mode bit) reads little-endian words.
 * The mode's low byte is the address width used for branch targets: 32
 * or 64; 0 picks 32 for V8 CPUs and 64 for V9 CPUs (llvm-objdump's
 * "sparc" and "sparcv9" triples). */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_sparc_cpu_id;

#ifndef CDISASM_CPU_GROUP_SPARC
#define CDISASM_CPU_GROUP_SPARC UINT32_C(0x00110000)
#endif

/* CPU classes; cdisasm_sparc_cpu_from_name() also accepts every LLVM
 * -mcpu name (v7, leon3, gr740, ma2100, niagara2, ...). */
#define CDISASM_SPARC_CPU_V8 (CDISASM_CPU_GROUP_SPARC | UINT32_C(0))          /* "v8": V8 (also v7, sparclite, leon2, leon3, ...) */
#define CDISASM_SPARC_CPU_LEON4 (CDISASM_CPU_GROUP_SPARC | UINT32_C(1))       /* "leon4": V8 + casa (gr712rc, gr740, myriad2, ...) */
#define CDISASM_SPARC_CPU_V9 (CDISASM_CPU_GROUP_SPARC | UINT32_C(2))          /* "v9" */
#define CDISASM_SPARC_CPU_ULTRASPARC (CDISASM_CPU_GROUP_SPARC | UINT32_C(3))  /* "ultrasparc": V9 + VIS */
#define CDISASM_SPARC_CPU_ULTRASPARC3 (CDISASM_CPU_GROUP_SPARC | UINT32_C(4)) /* "ultrasparc3": V9 + VIS + VIS2 */
#define CDISASM_SPARC_CPU_NIAGARA (CDISASM_CPU_GROUP_SPARC | UINT32_C(5))     /* "niagara" (and niagara2): ultrasparc3 + UA2005 */
#define CDISASM_SPARC_CPU_NIAGARA3 (CDISASM_CPU_GROUP_SPARC | UINT32_C(6))    /* "niagara3": niagara + VIS3 + UA2007 */
#define CDISASM_SPARC_CPU_NIAGARA4 (CDISASM_CPU_GROUP_SPARC | UINT32_C(7))    /* "niagara4": niagara3 + OSA2011 + crypto (all) */
#define CDISASM_SPARC_CPU_SPARCEL (CDISASM_CPU_GROUP_SPARC | UINT32_C(8))     /* "sparcel": V8, little-endian */
#define CDISASM_SPARC_CPU_COUNT 9u

/* Features (bits of cdisasm_sparc_cpu_features()). */
#define CDISASM_SPARC_FEATURE_V9 0x001u
#define CDISASM_SPARC_FEATURE_VIS 0x002u
#define CDISASM_SPARC_FEATURE_VIS2 0x004u
#define CDISASM_SPARC_FEATURE_VIS3 0x008u
#define CDISASM_SPARC_FEATURE_UA2005 0x010u
#define CDISASM_SPARC_FEATURE_UA2007 0x020u
#define CDISASM_SPARC_FEATURE_OSA2011 0x040u
#define CDISASM_SPARC_FEATURE_CRYPTO 0x080u
#define CDISASM_SPARC_FEATURE_CASA 0x100u /* LEON casa on V8 */
#define CDISASM_SPARC_FEATURE_COUNT 9u
#define CDISASM_SPARC_FEATURES_ALL 0x0FFu

/* Mode: low byte = address width (0, 32 or 64), plus: */
#define CDISASM_SPARC_MODE_LITTLE_ENDIAN 0x100u

/* Instruction flags. */
#define CDISASM_SPARC_FLAG_BRANCH 0x001u      /* transfers control (b, fb, cb, br, cwb/cxb, jmpl, jmp) */
#define CDISASM_SPARC_FLAG_CONDITIONAL 0x002u /* may fall through */
#define CDISASM_SPARC_FLAG_CALL 0x004u        /* call, jmpl with rd = %o7 */
#define CDISASM_SPARC_FLAG_RETURN 0x008u      /* ret, retl, rett, done, retry */
#define CDISASM_SPARC_FLAG_INDIRECT 0x010u    /* register target (jmpl, rett) */
#define CDISASM_SPARC_FLAG_ANNUL 0x020u       /* annul bit set (",a"): the delay slot runs only when taken */
#define CDISASM_SPARC_FLAG_TRAP 0x040u        /* t<cond>, unimp/illtrap, sir */
#define CDISASM_SPARC_FLAG_DELAY_SLOT 0x080u  /* followed by a delay slot (not cwb/cxb) */
#define CDISASM_SPARC_FLAG_LOAD 0x100u
#define CDISASM_SPARC_FLAG_STORE 0x200u

/* Operand placeholders of the print templates (byte 0x80 + value). */
enum {
    CDISASM_SPARC_PH_RD, CDISASM_SPARC_PH_RS1, CDISASM_SPARC_PH_RS2, CDISASM_SPARC_PH_RDP,
    CDISASM_SPARC_PH_FSRD, CDISASM_SPARC_PH_FSRS1, CDISASM_SPARC_PH_FSRS2, CDISASM_SPARC_PH_FSRS3,
    CDISASM_SPARC_PH_FDRD, CDISASM_SPARC_PH_FDRS1, CDISASM_SPARC_PH_FDRS2, CDISASM_SPARC_PH_FDRS3,
    CDISASM_SPARC_PH_FQRD, CDISASM_SPARC_PH_FQRS1, CDISASM_SPARC_PH_FQRS2, CDISASM_SPARC_PH_FQRS3,
    CDISASM_SPARC_PH_CRD, CDISASM_SPARC_PH_CPRD, CDISASM_SPARC_PH_SIMM13, CDISASM_SPARC_PH_UIMM13,
    CDISASM_SPARC_PH_SHCNT6, CDISASM_SPARC_PH_IMM22, CDISASM_SPARC_PH_CONST22, CDISASM_SPARC_PH_UIMM11,
    CDISASM_SPARC_PH_UIMM10, CDISASM_SPARC_PH_SIMM5, CDISASM_SPARC_PH_SIMM5_9, CDISASM_SPARC_PH_UIMM3,
    CDISASM_SPARC_PH_MRR, CDISASM_SPARC_PH_MRI, CDISASM_SPARC_PH_MR, CDISASM_SPARC_PH_JRR, CDISASM_SPARC_PH_JRI,
    CDISASM_SPARC_PH_ASI, CDISASM_SPARC_PH_TRR, CDISASM_SPARC_PH_TRI,
    CDISASM_SPARC_PH_D30, CDISASM_SPARC_PH_D22, CDISASM_SPARC_PH_D19, CDISASM_SPARC_PH_D16, CDISASM_SPARC_PH_D10,
    CDISASM_SPARC_PH_FCC20, CDISASM_SPARC_PH_FCC25, CDISASM_SPARC_PH_PF, CDISASM_SPARC_PH_MEMBAR,
    CDISASM_SPARC_PH_ASR_RS1, CDISASM_SPARC_PH_ASR_RD,
    CDISASM_SPARC_PH_COUNT
};

/* Operand types. */
#define CDISASM_SPARC_OP_NONE 0u
#define CDISASM_SPARC_OP_GPR 1u      /* reg: 0-31 */
#define CDISASM_SPARC_OP_GPR_PAIR 2u /* reg: even register of the pair */
#define CDISASM_SPARC_OP_FPR 3u      /* reg: %f number (0-63); size 4, 8 or 16 */
#define CDISASM_SPARC_OP_CPR 4u      /* coprocessor %cN; size 4 or 8 (pair) */
#define CDISASM_SPARC_OP_IMM 5u      /* value */
#define CDISASM_SPARC_OP_MEM 6u      /* reg = rs1; index = rs2 (has_imm 0) or value = displacement (has_imm 1) */
#define CDISASM_SPARC_OP_ASI 7u      /* value: immediate ASI */
#define CDISASM_SPARC_OP_TRAP 8u     /* reg = rs1; index = rs2 or value = trap number (has_imm 1) */
#define CDISASM_SPARC_OP_TARGET 9u   /* value: byte displacement, target: address */
#define CDISASM_SPARC_OP_FCC 10u     /* reg: %fcc number */
#define CDISASM_SPARC_OP_PREFETCH 11u /* value: prefetch function */
#define CDISASM_SPARC_OP_MEMBAR 12u  /* value: mask */
#define CDISASM_SPARC_OP_ASR 13u     /* reg: ancillary state register number */

#define CDISASM_SPARC_MAX_OPERANDS 4u

typedef struct cdisasm_sparc_operand {
    uint8_t type;        /* CDISASM_SPARC_OP_* */
    uint8_t placeholder; /* CDISASM_SPARC_PH_* */
    uint8_t reg;
    uint8_t index;
    uint8_t has_imm;
    uint8_t size;        /* register size in bytes (FPR, CPR, GPR pair) */
    uint8_t reserved[2];
    int64_t value;
    uint64_t target;
} cdisasm_sparc_operand;

typedef struct cdisasm_sparc_instruction {
    uint64_t address;
    uint64_t branch_target; /* target of a PC-relative branch or call */
    uint32_t word;          /* the instruction word */
    uint32_t flags;         /* CDISASM_SPARC_FLAG_* */
    uint32_t features;      /* features of the CPU it was decoded for */
    uint16_t form_id;
    uint16_t name_id;
    uint16_t template_id;
    uint8_t operand_count;
    uint8_t wide;           /* 64-bit addresses */
    cdisasm_sparc_operand operand[CDISASM_SPARC_MAX_OPERANDS];
} cdisasm_sparc_instruction;

/* A form applies when (word & mask) == match, (any == 0 || features & any)
 * and !(features & none); the decoder tries the forms of a word's bucket
 * (op, op2, op3) with the most mask bits first. */
typedef struct cdisasm_sparc_form {
    uint32_t mask;
    uint32_t match;
    uint16_t name_id;
    uint16_t template_id;
    uint16_t any;
    uint16_t none;
    uint16_t flags;        /* CDISASM_SPARC_FLAG_* */
    uint8_t operand_count;
    uint8_t reserved;
} cdisasm_sparc_form;

/* "v8", "leon4", "v9", "ultrasparc", "ultrasparc3", "niagara", "niagara3", "niagara4", "sparcel". */
CDISASM_API const char *CDISASM_CALL cdisasm_sparc_cpu_name(cdisasm_sparc_cpu_id cpu_id);
CDISASM_API cdisasm_sparc_cpu_id CDISASM_CALL cdisasm_sparc_cpu_from_name(const char *name);
CDISASM_API uint32_t CDISASM_CALL cdisasm_sparc_cpu_features(cdisasm_sparc_cpu_id cpu_id);
/* 1 for V9 CPUs (64-bit addresses by default). */
CDISASM_API int CDISASM_CALL cdisasm_sparc_cpu_is_v9(cdisasm_sparc_cpu_id cpu_id);
/* 1 for "sparcel". */
CDISASM_API int CDISASM_CALL cdisasm_sparc_cpu_is_little_endian(cdisasm_sparc_cpu_id cpu_id);
CDISASM_API const char *CDISASM_CALL cdisasm_sparc_feature_name(uint32_t feature_bit);
CDISASM_API uint32_t CDISASM_CALL cdisasm_sparc_feature_from_name(const char *name);

CDISASM_API cdisasm_status CDISASM_CALL cdisasm_sparc_cpu_decode_flag_mask(cdisasm_sparc_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one 4-byte instruction; returns 4, or 0 when invalid, truncated
 * or not available on the CPU. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_sparc_decode(cdisasm_sparc_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                      const cdisasm_decode_flags *flags, cdisasm_sparc_instruction *instruction);
/* Decodes an instruction word for a feature mask (wide: 64-bit addresses). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_sparc_decode_word(uint32_t features, int wide, uint32_t word, uint64_t address,
                                                           cdisasm_sparc_instruction *instruction);
/* Form chosen for a word and feature mask (0xFFFFFFFF when none). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_sparc_find_form(uint32_t word, uint32_t features);

CDISASM_API uint32_t CDISASM_CALL cdisasm_sparc_form_count(void);
CDISASM_API const cdisasm_sparc_form *CDISASM_CALL cdisasm_sparc_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_sparc_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_sparc_name_count(void);
/* Print template of a form: the text with placeholder bytes (0x80 + CDISASM_SPARC_PH_*). */
CDISASM_API const char *CDISASM_CALL cdisasm_sparc_template(uint32_t template_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_sparc_template_count(void);
/* Name of a placeholder ("rd", "simm13", "mrr", ...). */
CDISASM_API const char *CDISASM_CALL cdisasm_sparc_placeholder_name(uint32_t placeholder);
/* Names used by the formatter: GPR (0-31), immediate ASI and prefetch
 * names (NULL when printed as a number), membar bit names. */
CDISASM_API const char *CDISASM_CALL cdisasm_sparc_gpr_name(uint32_t reg);
CDISASM_API const char *CDISASM_CALL cdisasm_sparc_asi_name(uint32_t asi);
CDISASM_API const char *CDISASM_CALL cdisasm_sparc_prefetch_name(uint32_t fcn);
CDISASM_API const char *CDISASM_CALL cdisasm_sparc_membar_name(uint32_t bit);

/* Formatting (USE_DISASM_FORMAT), as llvm-objdump prints it:
 * "ld [%o1+0x10], %g1", "bne,a 0x24", "ble,pn %icc, 0x40",
 * "lda [%g2] #ASI_P, %g1". */
#define CDISASM_SPARC_FORMAT_DECIMAL 0x01u /* immediates in decimal (llvm-objdump --no-print-imm-hex) */
CDISASM_API size_t CDISASM_CALL cdisasm_sparc_format(const cdisasm_sparc_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_sparc_format_operand(const cdisasm_sparc_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                            size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
