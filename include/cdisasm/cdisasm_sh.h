/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_SH_H
#define CDISASM_CDISASM_SH_H

/* Hitachi/Renesas SuperH: SH-1, SH-2, SH-2E, SH-2A (with its 32-bit
 * forms), SH-DSP, SH-3, SH-3E, SH-3-DSP, SH-4, SH-4A, SH-4AL-DSP and the
 * no-FPU / no-MMU variants, in both byte orders.
 *
 * One CPU id per machine GNU objdump distinguishes (-m sh, sh2, ...). The
 * form table (tools/data/sh/sh_forms.txt) was derived from GNU objdump's
 * output as a black box (tools/sh/probe.py, tools/sh/infer.py): every
 * 16-bit word on every machine, the SH-2A 32-bit forms and the SH-DSP
 * parallel forms. The text is objdump's, with its whitespace collapsed
 * ("mov.l @(4,r5),r1", "bra 0x1004", "mov.l 0x108,r1 ! 12345678"); the
 * known objdump artifacts it reproduces are flagged (CDISASM_SH_FORM_QUIRK,
 * CDISASM_SH_FLAG_QUIRK) and listed in xxasm/docs/sh_coverage.md.
 *
 * Forms live in three spaces:
 *   CDISASM_SH_SPACE_16    16-bit words;
 *   CDISASM_SH_SPACE_32    SH-2A 32-bit words (first half << 16 | second);
 *   CDISASM_SH_SPACE_DSP   the ALU operation in the second half of an
 *                          SH-DSP parallel word (first half 0xF800-0xFBFF).
 * A parallel word prints its ALU operation, then the X/Y data moves of
 * the first half's low 10 bits, which are the 16-bit form of
 * 0xF000 | those bits ("nopx nopy" prints nothing there). */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_sh_cpu_id;

#ifndef CDISASM_CPU_GROUP_SH
#define CDISASM_CPU_GROUP_SH UINT32_C(0x00170000)
#endif

/* CPU ids, in objdump's machine names. */
#define CDISASM_SH_CPU_SH1 (CDISASM_CPU_GROUP_SH | UINT32_C(0))                      /* "sh" (SH-1) */
#define CDISASM_SH_CPU_SH2 (CDISASM_CPU_GROUP_SH | UINT32_C(1))                      /* "sh2" */
#define CDISASM_SH_CPU_SH2E (CDISASM_CPU_GROUP_SH | UINT32_C(2))                     /* "sh2e" */
#define CDISASM_SH_CPU_SH_DSP (CDISASM_CPU_GROUP_SH | UINT32_C(3))                   /* "sh-dsp" */
#define CDISASM_SH_CPU_SH3 (CDISASM_CPU_GROUP_SH | UINT32_C(4))                      /* "sh3" */
#define CDISASM_SH_CPU_SH3_NOMMU (CDISASM_CPU_GROUP_SH | UINT32_C(5))                /* "sh3-nommu" */
#define CDISASM_SH_CPU_SH3_DSP (CDISASM_CPU_GROUP_SH | UINT32_C(6))                  /* "sh3-dsp" */
#define CDISASM_SH_CPU_SH3E (CDISASM_CPU_GROUP_SH | UINT32_C(7))                     /* "sh3e" */
#define CDISASM_SH_CPU_SH4 (CDISASM_CPU_GROUP_SH | UINT32_C(8))                      /* "sh4" */
#define CDISASM_SH_CPU_SH4A (CDISASM_CPU_GROUP_SH | UINT32_C(9))                     /* "sh4a" */
#define CDISASM_SH_CPU_SH4AL_DSP (CDISASM_CPU_GROUP_SH | UINT32_C(10))               /* "sh4al-dsp" */
#define CDISASM_SH_CPU_SH4_NOFPU (CDISASM_CPU_GROUP_SH | UINT32_C(11))               /* "sh4-nofpu" */
#define CDISASM_SH_CPU_SH4_NOMMU_NOFPU (CDISASM_CPU_GROUP_SH | UINT32_C(12))         /* "sh4-nommu-nofpu" */
#define CDISASM_SH_CPU_SH4A_NOFPU (CDISASM_CPU_GROUP_SH | UINT32_C(13))              /* "sh4a-nofpu" */
#define CDISASM_SH_CPU_SH2A (CDISASM_CPU_GROUP_SH | UINT32_C(14))                    /* "sh2a" */
#define CDISASM_SH_CPU_SH2A_NOFPU (CDISASM_CPU_GROUP_SH | UINT32_C(15))              /* "sh2a-nofpu" */
#define CDISASM_SH_CPU_SH2A_NOFPU_OR_SH4_NOMMU_NOFPU (CDISASM_CPU_GROUP_SH | UINT32_C(16)) /* "sh2a-nofpu-or-sh4-nommu-nofpu" */
#define CDISASM_SH_CPU_SH2A_NOFPU_OR_SH3_NOMMU (CDISASM_CPU_GROUP_SH | UINT32_C(17)) /* "sh2a-nofpu-or-sh3-nommu" */
#define CDISASM_SH_CPU_SH2A_OR_SH4 (CDISASM_CPU_GROUP_SH | UINT32_C(18))             /* "sh2a-or-sh4" */
#define CDISASM_SH_CPU_SH2A_OR_SH3E (CDISASM_CPU_GROUP_SH | UINT32_C(19))            /* "sh2a-or-sh3e" */
#define CDISASM_SH_CPU_COUNT 20u

/* Decode mode: little-endian unless this bit is set. */
#define CDISASM_SH_MODE_BIG_ENDIAN 0x100u

#define CDISASM_SH_SPACE_16 0u
#define CDISASM_SH_SPACE_32 1u
#define CDISASM_SH_SPACE_DSP 2u

/* Operand kinds (cdisasm_sh_operand_spec.kind). */
#define CDISASM_SH_OPK_TABLE 1u    /* a name from a register table (cdisasm_sh_table_entry) */
#define CDISASM_SH_OPK_UNSIGNED 2u /* scale * field + offset, field unsigned */
#define CDISASM_SH_OPK_SIGNED 3u   /* scale * field + offset, field signed */
#define CDISASM_SH_OPK_BRANCH 4u   /* address + 4 + scale * signed field (bra, bsr, bt, bf, ...) */
#define CDISASM_SH_OPK_PCREL 5u    /* address + 4 + scale * field (mov.w @(disp,pc), ldrs, ldre) */
#define CDISASM_SH_OPK_PCREL4 6u   /* (address & ~3) + 4 + scale * field (mov.l @(disp,pc), mova) */

/* Form flags. */
#define CDISASM_SH_FORM_QUIRK 0x01u      /* text is an objdump artifact; xxasm does not assemble it */
#define CDISASM_SH_FORM_PREFIX32 0x02u   /* 16-bit pseudo form: first half of an SH-2A 32-bit word */
#define CDISASM_SH_FORM_PARALLEL 0x04u   /* 16-bit pseudo form: first half of an SH-DSP parallel word */
#define CDISASM_SH_FORM_BRANCH 0x08u     /* transfers control */
#define CDISASM_SH_FORM_CONDITIONAL 0x10u
#define CDISASM_SH_FORM_CALL 0x20u
#define CDISASM_SH_FORM_RETURN 0x40u     /* rts, rte, rts/n, rtv/n */
#define CDISASM_SH_FORM_INDIRECT 0x80u   /* braf, bsrf, jmp, jsr, jsr/n */
#define CDISASM_SH_FORM_DELAYED 0x100u   /* has a delay slot */
#define CDISASM_SH_FORM_DSP_MOVE 0x200u  /* 16-bit SH-DSP X/Y data move (0xF000-0xF3FF) */

/* Instruction flags: the form flags of the decoded form, plus: */
#define CDISASM_SH_FLAG_QUIRK 0x01u      /* (also) a parallel word with an undefined half */
#define CDISASM_SH_FLAG_LITERAL 0x1000u  /* literal (the PC-relative datum) was in the buffer */

#define CDISASM_SH_MAX_OPERANDS 12u /* parallel words: up to 6 ALU + 4 move operands */
#define CDISASM_SH_MAX_SEGMENTS 3u
#define CDISASM_SH_NO_FORM 0xFFFFu

typedef struct cdisasm_sh_operand {
    uint8_t kind;    /* CDISASM_SH_OPK_* */
    uint8_t table;   /* TABLE: table id */
    uint16_t index;  /* TABLE: entry */
    int64_t value;   /* numbers; PC-relative kinds: the target address */
} cdisasm_sh_operand;

typedef struct cdisasm_sh_instruction {
    uint64_t address;
    uint64_t target;         /* PC-relative target (branch or datum), 0 when none */
    uint32_t word;           /* 16-bit word, or first half << 16 | second half */
    uint32_t flags;          /* CDISASM_SH_FORM_* / CDISASM_SH_FLAG_* */
    uint32_t literal;        /* the datum a PC-relative load reads, when FLAG_LITERAL */
    uint16_t form_id;        /* the form; for a parallel word its ALU form (NO_FORM: undefined) */
    uint16_t move_form_id;   /* parallel word: the 16-bit X/Y move form (NO_FORM: undefined) */
    uint8_t size;            /* 2 or 4 */
    uint8_t parallel;        /* 1: SH-DSP parallel word */
    uint8_t literal_size;    /* 2 or 4 when FLAG_LITERAL */
    uint8_t operand_count;
    cdisasm_sh_operand operand[CDISASM_SH_MAX_OPERANDS]; /* parallel: ALU operands, then the moves' */
} cdisasm_sh_instruction;

/* A field is the concatenation of its segments, most significant first.
 * Bit positions count from bit 0 of the form's word (bit 16 and up is the
 * first half of a 32-bit word). */
typedef struct cdisasm_sh_segment {
    uint8_t pos;
    uint8_t width;
} cdisasm_sh_segment;

typedef struct cdisasm_sh_operand_spec {
    uint8_t kind;          /* CDISASM_SH_OPK_* */
    uint8_t table;         /* TABLE */
    uint8_t hex;           /* numbers: printed as 0x... */
    uint8_t literal_size;  /* PC-relative loads objdump comments with the datum: 2 or 4; else 0 */
    uint8_t segment_count;
    uint8_t reserved[3];
    int32_t scale;
    int32_t offset;
    cdisasm_sh_segment segment[CDISASM_SH_MAX_SEGMENTS];
} cdisasm_sh_operand_spec;

typedef struct cdisasm_sh_form {
    uint32_t mask;
    uint32_t match;
    uint32_t machines;     /* bit n: CPU ordinal n has the form */
    uint32_t flags;        /* CDISASM_SH_FORM_* */
    uint16_t name_id;      /* the first word of the text */
    uint16_t template_id;  /* cdisasm_sh_template() */
    uint16_t first_operand; /* into cdisasm_sh_operand_specs() */
    uint8_t operand_count;
    uint8_t space;         /* CDISASM_SH_SPACE_* */
} cdisasm_sh_form;

/* "sh" (also "sh1"), "sh2", ... as objdump names them. */
CDISASM_API const char *CDISASM_CALL cdisasm_sh_cpu_name(cdisasm_sh_cpu_id cpu_id);
CDISASM_API cdisasm_sh_cpu_id CDISASM_CALL cdisasm_sh_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_sh_cpu_decode_flag_mask(cdisasm_sh_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction (2 or 4 bytes); returns its size, or 0 when the
 * bytes are not an instruction of the CPU (objdump's ".word") or are
 * truncated. A PC-relative load whose datum lies inside the buffer
 * (code[0] is at address) gets FLAG_LITERAL and the datum. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_sh_decode(cdisasm_sh_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                    const cdisasm_decode_flags *flags, cdisasm_sh_instruction *instruction);

/* Form lookup ignoring the operands' validity elsewhere: CDISASM_SH_NO_FORM when none. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_sh_find_form(uint32_t space, uint32_t word, uint32_t cpu_ordinal);

CDISASM_API uint32_t CDISASM_CALL cdisasm_sh_form_count(void);
CDISASM_API const cdisasm_sh_form *CDISASM_CALL cdisasm_sh_forms(void);
CDISASM_API const cdisasm_sh_operand_spec *CDISASM_CALL cdisasm_sh_operand_specs(void);
/* The text of a form: literal characters, and byte 1 + i for operand i. */
CDISASM_API const char *CDISASM_CALL cdisasm_sh_template(uint32_t template_id);
CDISASM_API const char *CDISASM_CALL cdisasm_sh_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_sh_name_count(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_sh_table_count(void);
/* Number of entries of a table (a power of two); entries are NULL where no word prints one. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_sh_table_size(uint32_t table);
CDISASM_API const char *CDISASM_CALL cdisasm_sh_table_entry(uint32_t table, uint32_t index);
CDISASM_API uint32_t CDISASM_CALL cdisasm_sh_field_value(const cdisasm_sh_operand_spec *spec, uint32_t word);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it with its tabs
 * collapsed to single spaces. */
#define CDISASM_SH_FORMAT_NO_LITERAL 0x01u /* leave out the " ! datum" comment of PC-relative loads */
CDISASM_API size_t CDISASM_CALL cdisasm_sh_format(const cdisasm_sh_instruction *instruction, uint32_t options, char *text, size_t capacity);
/* Text of one form for a word at an address, without a literal comment. */
CDISASM_API size_t CDISASM_CALL cdisasm_sh_format_form(uint32_t form_id, uint32_t word, uint64_t address, char *text, size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
