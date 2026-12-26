/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_ARC_H
#define CDISASM_CDISASM_ARC_H

/* Synopsys DesignWare ARC: ARCompact (ARC600, ARC601, ARC700) and ARCv2
 * (ARC EM, ARC HS): every instruction GNU objdump 2.47 decodes for
 * -m ARC600 / ARC700 / ARCv2 with -M cpu=arc600 / arc700 / em / hs and the
 * extension options dsp, spfp, dpfp, quarkse_em, fpuda, fpus, fpud and
 * nps400, printed the way it prints them ("add.f r0,r1,0x10",
 * "ld.ab r3,[sp,4]", "breq_s r0,0,18 ;0x2e", "mov r0,0x12345678").
 *
 * Instructions are 16 or 32 bits (ARCompact: major opcodes 0x0C..0x1F are
 * 16-bit; ARCv2: 0x08..0x1F), optionally followed by a 32-bit long
 * immediate (limm), so 2, 4, 6 or 8 bytes; NPS-400 adds 48- and 64-bit
 * forms. A 32-bit word is stored as two 16-bit halves, most significant
 * half first, each half in the CPU's byte order (mode bit 0: big-endian).
 * A ".d" suffix marks a branch with a delay slot (CDISASM_ARC_FLAG_DELAY).
 *
 * The decode table (tools/data/arc/arc_forms.txt) was learned from objdump
 * run as a black box (tools/arc/arc_learn.py); the instruction formats are
 * those of the Synopsys ARCompact and ARCv2 ISA programmer's reference
 * manuals. No binutils source or table was used. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_arc_cpu_id;

#ifndef CDISASM_CPU_GROUP_ARC
#define CDISASM_CPU_GROUP_ARC UINT32_C(0x00260000)
#endif

/* Cores (bits 3..0 of the CPU id). */
#define CDISASM_ARC_CPU_ARC600 (CDISASM_CPU_GROUP_ARC | UINT32_C(0)) /* objdump -m ARC600 -M cpu=arc600 */
#define CDISASM_ARC_CPU_ARC601 (CDISASM_CPU_GROUP_ARC | UINT32_C(1)) /* cpu=arc601: decodes as ARC600 */
#define CDISASM_ARC_CPU_ARC700 (CDISASM_CPU_GROUP_ARC | UINT32_C(2)) /* -m ARC700 -M cpu=arc700 */
#define CDISASM_ARC_CPU_EM (CDISASM_CPU_GROUP_ARC | UINT32_C(3))     /* -m ARCv2 -M cpu=em */
#define CDISASM_ARC_CPU_HS (CDISASM_CPU_GROUP_ARC | UINT32_C(4))     /* -m ARCv2 -M cpu=hs */
#define CDISASM_ARC_CORE_COUNT 5u
#define CDISASM_ARC_CORE_MASK UINT32_C(0x000F)

/* Extension sets (objdump -M options), ORed into the CPU id. Without any,
 * an instruction of an extension is still decoded (objdump's "guessed
 * opcode class"); a selected extension wins where encodings overlap. */
#define CDISASM_ARC_FEATURE_DSP UINT32_C(0x0010)        /* -M dsp: ARCv2 DSP */
#define CDISASM_ARC_FEATURE_SPFP UINT32_C(0x0020)       /* -M spfp: FPX single precision */
#define CDISASM_ARC_FEATURE_DPFP UINT32_C(0x0040)       /* -M dpfp: FPX double precision */
#define CDISASM_ARC_FEATURE_QUARKSE_EM UINT32_C(0x0080) /* -M quarkse_em: Quark SE FPU */
#define CDISASM_ARC_FEATURE_FPUDA UINT32_C(0x0100)      /* -M fpuda: double assist FPU */
#define CDISASM_ARC_FEATURE_FPUS UINT32_C(0x0200)       /* -M fpus: ARCv2 single precision FPU */
#define CDISASM_ARC_FEATURE_FPUD UINT32_C(0x0400)       /* -M fpud: ARCv2 double precision FPU */
#define CDISASM_ARC_FEATURE_NPS400 UINT32_C(0x0800)     /* -M nps400: EZchip NPS-400 (ARC700) */
#define CDISASM_ARC_FEATURE_MASK UINT32_C(0x0FF0)
#define CDISASM_ARC_FEATURE_COUNT 8u

/* Named combinations. */
#define CDISASM_ARC_CPU_NPS400 (CDISASM_ARC_CPU_ARC700 | CDISASM_ARC_FEATURE_NPS400)
#define CDISASM_ARC_CPU_EM_DSP (CDISASM_ARC_CPU_EM | CDISASM_ARC_FEATURE_DSP)
#define CDISASM_ARC_CPU_EM_FPUS (CDISASM_ARC_CPU_EM | CDISASM_ARC_FEATURE_FPUS)
#define CDISASM_ARC_CPU_EM_FPUDA (CDISASM_ARC_CPU_EM | CDISASM_ARC_FEATURE_FPUS | CDISASM_ARC_FEATURE_FPUDA)
#define CDISASM_ARC_CPU_HS_DSP (CDISASM_ARC_CPU_HS | CDISASM_ARC_FEATURE_DSP)
#define CDISASM_ARC_CPU_HS_FPUD (CDISASM_ARC_CPU_HS | CDISASM_ARC_FEATURE_FPUS | CDISASM_ARC_FEATURE_FPUD)

#define CDISASM_ARC_MODE_BIG_ENDIAN 1u

/* Form spaces. */
#define CDISASM_ARC_SPACE_CW 0u  /* ARCompact, 32-bit word */
#define CDISASM_ARC_SPACE_CH 1u  /* ARCompact, 16-bit */
#define CDISASM_ARC_SPACE_V2W 2u /* ARCv2, 32-bit word */
#define CDISASM_ARC_SPACE_V2H 3u /* ARCv2, 16-bit */
#define CDISASM_ARC_SPACE_COUNT 4u

/* Operand kinds of the table (cdisasm_arc_operand_desc.kind). */
#define CDISASM_ARC_OPK_NONE 0u
#define CDISASM_ARC_OPK_TEXT 1u  /* fixed text (a: string id) */
#define CDISASM_ARC_OPK_REG 2u   /* core register; code "limm" -> long immediate, code "zero" -> "0" */
#define CDISASM_ARC_OPK_PAIR 3u  /* register pair "rNrN+1" */
#define CDISASM_ARC_OPK_IMM 4u   /* number: style 0 "0x%x" (0 as "0"), 1 "%d"; base 0 none, 1 + pcl, 2 + pc */
#define CDISASM_ARC_OPK_TABLE 5u /* text chosen by an instruction field */

/* Operand types of a decoded instruction (cdisasm_arc_operand.type). */
#define CDISASM_ARC_OP_NONE 0u
#define CDISASM_ARC_OP_TEXT 1u /* text: string id */
#define CDISASM_ARC_OP_REG 2u  /* value: register 0..63 */
#define CDISASM_ARC_OP_PAIR 3u /* value: first register of the pair */
#define CDISASM_ARC_OP_IMM 4u  /* value; text != 0: auxiliary register name */
#define CDISASM_ARC_OP_LIMM 5u /* value: the long immediate; text != 0: auxiliary register name */
#define CDISASM_ARC_OP_ZERO 6u /* "0" in a register place (no destination) */

/* Operand flags. */
#define CDISASM_ARC_OPF_DECIMAL 0x01u /* printed as a signed decimal */
#define CDISASM_ARC_OPF_PCREL 0x02u   /* value includes the program counter */

/* Instruction flags. */
#define CDISASM_ARC_FLAG_BRANCH 0x01u
#define CDISASM_ARC_FLAG_CONDITIONAL 0x02u
#define CDISASM_ARC_FLAG_CALL 0x04u
#define CDISASM_ARC_FLAG_RETURN 0x08u   /* j [blink], j [ilink], leave_s [..,pcl], rtie */
#define CDISASM_ARC_FLAG_INDIRECT 0x10u /* target in a register */
#define CDISASM_ARC_FLAG_LOOP 0x20u     /* lp: zero-overhead loop set-up */
#define CDISASM_ARC_FLAG_TRAP 0x40u
#define CDISASM_ARC_FLAG_DELAY 0x80u    /* ".d": the next instruction is a delay slot */
#define CDISASM_ARC_FLAG_LIMM 0x100u    /* a long immediate follows */
#define CDISASM_ARC_FLAG_GUESSED 0x200u /* extension not selected (objdump warns) */
#define CDISASM_ARC_FLAG_TARGET 0x400u  /* branch_target is valid */

#define CDISASM_ARC_MAX_OPERANDS 16u
#define CDISASM_ARC_MAX_SUFFIXES 6u
#define CDISASM_ARC_MAX_LENGTH 8u

/* Formatting options. */
#define CDISASM_ARC_FORMAT_HEX 0x01u        /* objdump -M hex: every number in hexadecimal */
#define CDISASM_ARC_FORMAT_NO_COMMENT 0x02u /* no " ;0x..." target / address comment */

/* value = constant + sum of coef over the set bits; bit 0..31 of the
 * instruction word (16-bit instruction: bits 0..15), 32..63 of the limm. */
typedef struct cdisasm_arc_term {
    uint8_t bit;
    int64_t coef;
} cdisasm_arc_term;

typedef struct cdisasm_arc_expr {
    uint32_t first; /* cdisasm_arc_terms() index */
    uint16_t count;
    int32_t constant;
} cdisasm_arc_expr;

/* A mnemonic suffix: kind 0 always (a: string), 1 by bit pos (a: set, b: clear), 2 by field pos/width (a: cdisasm_arc_tabs() index). */
typedef struct cdisasm_arc_flag_desc {
    uint8_t kind;
    uint8_t pos;
    uint8_t width;
    uint16_t a;
    uint16_t b;
} cdisasm_arc_flag_desc;

typedef struct cdisasm_arc_operand_desc {
    uint8_t kind;  /* CDISASM_ARC_OPK_* */
    uint8_t style; /* IMM: 0 hex, 1 decimal */
    uint8_t base;  /* IMM: 0 none, 1 pcl (address & ~3), 2 address */
    uint8_t aux;   /* IMM, and the long immediate of REG: auxiliary register names apply */
    uint8_t limm;  /* REG: register code that means the long immediate (255: none) */
    uint8_t zero;  /* REG: register code printed as "0" (255: none) */
    uint16_t expr;
    uint8_t pos;   /* TABLE field */
    uint8_t width;
    uint16_t a;    /* TEXT: string id; TABLE: cdisasm_arc_tabs() index */
} cdisasm_arc_operand_desc;

typedef struct cdisasm_arc_template {
    uint16_t name; /* string id */
    uint16_t flag_first; /* cdisasm_arc_flag_lists() index */
    uint8_t flag_count;
    uint16_t operand_first; /* cdisasm_arc_operand_lists() index */
    uint8_t operand_count;
    uint16_t shape; /* string id: operand text with '#' per operand */
    uint16_t comment_expr;
    uint8_t comment_base; /* 0: objdump's implicit rule (pcl + the last immediate when the last register
                           * operand is pcl), comment_expr is the mask of the operands whose register
                           * counts; else comment_expr is an expression: 1 plain, 2 + pcl, 3 + pc */
    uint8_t length;       /* bytes without the long immediate */
    uint8_t attrs;        /* CDISASM_ARC_FLAG_* of the mnemonic */
} cdisasm_arc_template;

typedef struct cdisasm_arc_form {
    uint32_t mask; /* (word & mask) == match */
    uint32_t match;
    uint32_t limm_mask; /* same on the four bytes after the word */
    uint32_t limm_match;
    uint32_t columns; /* bit n: column n decodes it */
    uint32_t guess;   /* columns where it is only a guess */
    uint16_t template_id; /* 0: invalid */
    uint8_t prefer;       /* GNU as emits this form: among equal encodings an assembler takes the highest */
    uint32_t fill;        /* the value GNU as gives the word bits that no operand names */
} cdisasm_arc_form;

typedef struct cdisasm_arc_aux {
    uint32_t value;
    uint16_t name;
    uint32_t columns;
} cdisasm_arc_aux;

typedef struct cdisasm_arc_operand {
    uint8_t type;  /* CDISASM_ARC_OP_* */
    uint8_t flags; /* CDISASM_ARC_OPF_* */
    uint16_t text; /* string id (TEXT, named IMM) */
    uint32_t reserved;
    int64_t value;
} cdisasm_arc_operand;

typedef struct cdisasm_arc_instruction {
    uint64_t address;
    uint64_t branch_target; /* CDISASM_ARC_FLAG_TARGET */
    uint8_t bytes[CDISASM_ARC_MAX_LENGTH];
    uint8_t length;
    uint8_t operand_count;
    uint8_t suffix_count;
    uint8_t space;  /* CDISASM_ARC_SPACE_* */
    uint8_t column; /* table column that decoded it */
    uint8_t has_comment;
    uint16_t name_id;
    uint16_t template_id;
    uint16_t shape_id;
    uint32_t form_id; /* index in the space's forms */
    uint32_t flags;   /* CDISASM_ARC_FLAG_* */
    uint32_t word;    /* instruction word */
    uint32_t limm;    /* the four bytes after it (when present) */
    uint32_t comment; /* value objdump prints after ';' */
    uint16_t suffix[CDISASM_ARC_MAX_SUFFIXES]; /* string ids, print order */
    cdisasm_arc_operand operand[CDISASM_ARC_MAX_OPERANDS];
} cdisasm_arc_instruction;

/* "arc600", "arc601", "arc700", "em", "hs" for the core of an id; cdisasm_arc_cpu_from_name
 * takes a core, the objdump / gas cpu names (arcem, archs, hs38, em4_fpus, nps400, ...) and
 * "+dsp", "+spfp", "+dpfp", "+quarkse_em", "+fpuda", "+fpus", "+fpud", "+nps400" suffixes. */
CDISASM_API const char *CDISASM_CALL cdisasm_arc_cpu_name(cdisasm_arc_cpu_id cpu_id);
CDISASM_API cdisasm_arc_cpu_id CDISASM_CALL cdisasm_arc_cpu_from_name(const char *name);
CDISASM_API const char *CDISASM_CALL cdisasm_arc_feature_name(uint32_t feature_index); /* "dsp" ... "nps400" */
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_arc_cpu_decode_flag_mask(cdisasm_arc_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length (2, 4, 6, 8), or 0 when invalid or truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_arc_decode(cdisasm_arc_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                    const cdisasm_decode_flags *flags, cdisasm_arc_instruction *instruction);

/* Table access (for the assembler). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_arc_column_count(void);
/* Column of a core with one extension (feature_index 0..7) or none (0xFFFFFFFF); 0xFFFFFFFF when the pair has no column. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_arc_column(cdisasm_arc_cpu_id core, uint32_t feature_index);
CDISASM_API uint32_t CDISASM_CALL cdisasm_arc_cpu_space(cdisasm_arc_cpu_id cpu_id, int is_16bit);
CDISASM_API uint32_t CDISASM_CALL cdisasm_arc_form_count(uint32_t space);
CDISASM_API const cdisasm_arc_form *CDISASM_CALL cdisasm_arc_forms(uint32_t space);
CDISASM_API uint32_t CDISASM_CALL cdisasm_arc_template_count(void);
CDISASM_API const cdisasm_arc_template *CDISASM_CALL cdisasm_arc_templates(void);
CDISASM_API const cdisasm_arc_flag_desc *CDISASM_CALL cdisasm_arc_flag_descs(void);
CDISASM_API const uint16_t *CDISASM_CALL cdisasm_arc_flag_lists(void);
CDISASM_API const cdisasm_arc_operand_desc *CDISASM_CALL cdisasm_arc_operand_descs(void);
CDISASM_API const uint16_t *CDISASM_CALL cdisasm_arc_operand_lists(void);
CDISASM_API const cdisasm_arc_expr *CDISASM_CALL cdisasm_arc_exprs(void);
CDISASM_API const cdisasm_arc_term *CDISASM_CALL cdisasm_arc_terms(void);
CDISASM_API const uint16_t *CDISASM_CALL cdisasm_arc_tabs(void);
CDISASM_API const char *CDISASM_CALL cdisasm_arc_string(uint32_t string_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_arc_string_count(void);
CDISASM_API int64_t CDISASM_CALL cdisasm_arc_expr_value(uint32_t expr_id, uint64_t bits);
/* Register name in a column ("r0" .. "gp", "blink", "pcl"); NULL when out of range. */
CDISASM_API const char *CDISASM_CALL cdisasm_arc_reg_name(uint32_t column, uint32_t reg);
/* Auxiliary register name of a value in a column, NULL when it has none; the n-th table entry. */
CDISASM_API const char *CDISASM_CALL cdisasm_arc_aux_name(uint32_t column, uint32_t value);
CDISASM_API uint32_t CDISASM_CALL cdisasm_arc_aux_count(void);
CDISASM_API const cdisasm_arc_aux *CDISASM_CALL cdisasm_arc_aux_table(void);
/* Decodes the word in one column, the way cdisasm_arc_decode does for a CPU with that one
 * extension; address 0. Returns the length or 0. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_arc_decode_column(uint32_t column, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                           cdisasm_arc_instruction *instruction);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it: "mnemonic[.suffix] operands[ ;0xcomment]". */
CDISASM_API size_t CDISASM_CALL cdisasm_arc_format(const cdisasm_arc_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_arc_format_operand(const cdisasm_arc_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                          size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
