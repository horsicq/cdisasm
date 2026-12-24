/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_HPPA_H
#define CDISASM_CDISASM_HPPA_H

/* HP PA-RISC: PA-RISC 1.0, 1.1, 2.0 (narrow) and 2.0W (wide, 64-bit
 * addresses). Big-endian 32-bit instruction words.
 *
 * The form table (tools/data/hppa/hppa_opcodes.txt) was derived from the
 * PA-RISC 1.1 and 2.0 architecture manuals (encodings, field layouts,
 * completer and condition names) and by running GNU objdump 2.47
 * (-m hppa1.0/hppa1.1/hppa2.0/hppa2.0w) as a black box to learn which
 * words it decodes and how it prints them; tools/validation/
 * hppa_objdump_diff.py checks this decoder against it. No binutils source
 * or table was read or copied.
 *
 * GNU objdump decodes every PA-RISC 2.0 instruction on every level; so
 * does this decoder unless CDISASM_HPPA_MODE_STRICT_LEVEL is given. The
 * level of a form (cdisasm_hppa_form.level) is the first architecture
 * level that defines it (from the manuals and the GNU assembler's .LEVEL
 * checks). PA-RISC 2.0W differs from 2.0 in the decoder only by 64-bit
 * branch targets. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_hppa_cpu_id;

#ifndef CDISASM_CPU_GROUP_HPPA
#define CDISASM_CPU_GROUP_HPPA UINT32_C(0x00180000)
#endif

#define CDISASM_HPPA_CPU_PA10 (CDISASM_CPU_GROUP_HPPA | UINT32_C(0))  /* "hppa1.0": PA-RISC 1.0 */
#define CDISASM_HPPA_CPU_PA11 (CDISASM_CPU_GROUP_HPPA | UINT32_C(1))  /* "hppa1.1": PA-RISC 1.1 */
#define CDISASM_HPPA_CPU_PA20 (CDISASM_CPU_GROUP_HPPA | UINT32_C(2))  /* "hppa2.0": PA-RISC 2.0, narrow (32-bit addresses) */
#define CDISASM_HPPA_CPU_PA20W (CDISASM_CPU_GROUP_HPPA | UINT32_C(3)) /* "hppa2.0w": PA-RISC 2.0, wide (64-bit addresses) */
#define CDISASM_HPPA_CPU_COUNT 4u

/* Architecture levels (cdisasm_hppa_form.level, cdisasm_hppa_cpu_level()). */
#define CDISASM_HPPA_LEVEL_10 0u
#define CDISASM_HPPA_LEVEL_11 1u
#define CDISASM_HPPA_LEVEL_20 2u

/* Decode modes. */
#define CDISASM_HPPA_MODE_STRICT_LEVEL 0x01u /* reject forms above the CPU's level */

/* Token kinds (cdisasm_hppa_token.kind). Tokens are the variable parts of
 * a form's text, in print order: operands and completers. */
#define CDISASM_HPPA_TOKEN_NONE 0u
#define CDISASM_HPPA_TOKEN_GPR 1u      /* general register r0-r31 */
#define CDISASM_HPPA_TOKEN_FPR 2u      /* floating-point register (fr0-fr31; fr0-fr3 print as status names) */
#define CDISASM_HPPA_TOKEN_FPR_HALF 3u /* PA-RISC 1.1 single-precision half: 5-bit register + L/R bit */
#define CDISASM_HPPA_TOKEN_SR 4u       /* space register sr0-sr7 */
#define CDISASM_HPPA_TOKEN_SR_OPT 5u   /* "srN," before a base register, nothing for sr0 */
#define CDISASM_HPPA_TOKEN_CR 6u       /* control register */
#define CDISASM_HPPA_TOKEN_UHEX 7u     /* unsigned number, hexadecimal */
#define CDISASM_HPPA_TOKEN_SHEX 8u     /* signed number, hexadecimal */
#define CDISASM_HPPA_TOKEN_UDEC 9u     /* unsigned number, decimal */
#define CDISASM_HPPA_TOKEN_SDEC 10u    /* signed number, decimal */
#define CDISASM_HPPA_TOKEN_REL 11u     /* branch target: address + 8 + value */
#define CDISASM_HPPA_TOKEN_TABLE 12u   /* completer: the value selects a string of a table */
#define CDISASM_HPPA_TOKEN_FPR_X 13u   /* single-precision register of fmpyadd/fmpysub: fr16-fr31 and the R half (printed only with FORMAT_PERCENT, as GNU objdump leaves it out) */
#define CDISASM_HPPA_TOKEN_UHEX_SUB 14u /* number = bias - field, hexadecimal */
#define CDISASM_HPPA_TOKEN_UDEC_SUB 15u /* number = bias - field, decimal (bit positions such as 31-p, lengths such as 32-len) */
#define CDISASM_HPPA_TOKEN_KIND_COUNT 16u

#define CDISASM_HPPA_MAX_SEGMENTS 5u
#define CDISASM_HPPA_MAX_FIELDS 12u

/* Instruction flags. */
#define CDISASM_HPPA_FLAG_BRANCH 0x01u      /* transfers control */
#define CDISASM_HPPA_FLAG_CONDITIONAL 0x02u /* may fall through (compare-and-branch, bb, movb, addb, ...) */
#define CDISASM_HPPA_FLAG_CALL 0x04u        /* branch and link with a link register other than r0 */
#define CDISASM_HPPA_FLAG_INDIRECT 0x08u    /* target from a register (bv, bve, be, blr) */
#define CDISASM_HPPA_FLAG_RETURN 0x10u      /* bv r0(rp), bve (rp) */
#define CDISASM_HPPA_FLAG_PRIVILEGED 0x20u  /* system control, TLB and cache-control operations */
#define CDISASM_HPPA_FLAG_SKIP 0x40u        /* may nullify (skip) the next instruction by its condition */

/* Form flags (cdisasm_hppa_form.form_flags). */
#define CDISASM_HPPA_FORM_JUMP 0x01u    /* unconditional branch */
#define CDISASM_HPPA_FORM_CJUMP 0x02u   /* conditional branch */
#define CDISASM_HPPA_FORM_LINK 0x04u    /* writes a return address */
#define CDISASM_HPPA_FORM_IND 0x08u     /* register target */
#define CDISASM_HPPA_FORM_PRIV 0x10u    /* privileged */
#define CDISASM_HPPA_FORM_QUIRK 0x20u   /* a reserved encoding GNU objdump prints with a placeholder ("(null)", "?") */
#define CDISASM_HPPA_FORM_SKIP 0x40u    /* condition nullifies the next instruction */

typedef struct cdisasm_hppa_field_value {
    uint8_t token;  /* index into cdisasm_hppa_tokens() */
    uint8_t kind;   /* CDISASM_HPPA_TOKEN_* of the token */
    uint8_t reg;    /* register number (FPR_HALF: register * 2 + R bit) */
    uint8_t reserved;
    int64_t value;  /* the field value (TABLE: string index; REL: displacement in bytes, without the +8) */
    uint64_t target; /* REL: the branch target */
} cdisasm_hppa_field_value;

typedef struct cdisasm_hppa_instruction {
    uint64_t address;
    uint64_t branch_target; /* REL target of a direct branch */
    uint32_t word;          /* the instruction (big-endian in memory) */
    uint32_t flags;         /* CDISASM_HPPA_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;       /* base mnemonic */
    uint8_t level;          /* CDISASM_HPPA_LEVEL_* of the form */
    uint8_t wide;           /* 1 for PA-RISC 2.0W (64-bit targets) */
    uint8_t field_count;    /* tokens of the form's text, in print order */
    uint8_t reserved;
    cdisasm_hppa_field_value field[CDISASM_HPPA_MAX_FIELDS];
} cdisasm_hppa_instruction;

/* A token's value is the concatenation of its segments, most significant
 * first, each shifted left by its shift; signed fields are sign-extended
 * at the top segment's shift + width; then scale (left shift) and bias are
 * applied: value = (raw << scale) + bias (kinds *_SUB: value = bias - raw).
 * An inverted segment contributes the complement of its bits. Bit positions count from bit 0,
 * the least significant bit of the word (PA-RISC bit 31). */
typedef struct cdisasm_hppa_segment {
    uint8_t pos;
    uint8_t width;
    uint8_t shift;
    uint8_t invert; /* 1: the bits are stored inverted */
} cdisasm_hppa_segment;

typedef struct cdisasm_hppa_token {
    uint8_t kind;          /* CDISASM_HPPA_TOKEN_* */
    uint8_t segment_count;
    uint8_t is_signed;     /* 1 signed; 2 signed, and segment 1 is XORed with the sign (PA-RISC 2.0 16-bit displacements) */
    uint8_t scale;
    int16_t bias;
    uint16_t table;        /* TABLE: index into cdisasm_hppa_table_* */
    cdisasm_hppa_segment segment[CDISASM_HPPA_MAX_SEGMENTS];
} cdisasm_hppa_token;

typedef struct cdisasm_hppa_form {
    uint32_t mask;
    uint32_t match;
    uint16_t name_id;
    uint8_t level;      /* CDISASM_HPPA_LEVEL_* */
    uint8_t form_flags; /* CDISASM_HPPA_FORM_* */
    uint32_t text;      /* offset of the template in cdisasm_hppa_templates() */
} cdisasm_hppa_form;

/* Templates: bytes; 0xFF is followed by a token index, 0x00 ends the
 * template, every other byte is printed as is. */
#define CDISASM_HPPA_TEMPLATE_TOKEN 0xFFu

/* "hppa1.0", "hppa1.1", "hppa2.0", "hppa2.0w" (also "pa1.0", "pa1.1", "pa2.0",
 * "pa2.0w", "hppa", "hppa64", "hppa2.0n"). */
CDISASM_API const char *CDISASM_CALL cdisasm_hppa_cpu_name(cdisasm_hppa_cpu_id cpu_id);
CDISASM_API cdisasm_hppa_cpu_id CDISASM_CALL cdisasm_hppa_cpu_from_name(const char *name);
/* CDISASM_HPPA_LEVEL_* of a CPU; -1 when the ID is not a PA-RISC CPU. */
CDISASM_API int CDISASM_CALL cdisasm_hppa_cpu_level(cdisasm_hppa_cpu_id cpu_id);
/* 1 for PA-RISC 2.0W. */
CDISASM_API int CDISASM_CALL cdisasm_hppa_cpu_is_wide(cdisasm_hppa_cpu_id cpu_id);
CDISASM_API const char *CDISASM_CALL cdisasm_hppa_level_name(uint32_t level);

CDISASM_API cdisasm_status CDISASM_CALL cdisasm_hppa_cpu_decode_flag_mask(cdisasm_hppa_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one 4-byte big-endian instruction; returns 4, or 0 when invalid
 * (GNU objdump prints such words as "#xxxxxxxx"), truncated, or (with
 * CDISASM_HPPA_MODE_STRICT_LEVEL) above the CPU's level. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_hppa_decode(cdisasm_hppa_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                     const cdisasm_decode_flags *flags, cdisasm_hppa_instruction *instruction);
/* Same, for a word: level is the highest accepted CDISASM_HPPA_LEVEL_* and
 * wide selects 64-bit targets. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_hppa_decode_word(uint32_t word, uint32_t level, int wide, uint64_t address, cdisasm_hppa_instruction *instruction);
/* Form of a word (0xFFFFFFFF when none): the first form of the table that matches. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_hppa_find_form(uint32_t word);

CDISASM_API uint32_t CDISASM_CALL cdisasm_hppa_form_count(void);
CDISASM_API const cdisasm_hppa_form *CDISASM_CALL cdisasm_hppa_forms(void);
CDISASM_API const uint8_t *CDISASM_CALL cdisasm_hppa_templates(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_hppa_token_count(void);
CDISASM_API const cdisasm_hppa_token *CDISASM_CALL cdisasm_hppa_tokens(void);
/* Strings of a completer table: entry index (NULL past the end or for an
 * entry GNU objdump prints as "(null)", see cdisasm_hppa_table_is_null()). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_hppa_table_size(uint32_t table);
CDISASM_API const char *CDISASM_CALL cdisasm_hppa_table_entry(uint32_t table, uint32_t index);
CDISASM_API const char *CDISASM_CALL cdisasm_hppa_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_hppa_name_count(void);
/* The raw value of a token in a word (before scale and bias) and the final value. */
CDISASM_API uint64_t CDISASM_CALL cdisasm_hppa_token_raw(const cdisasm_hppa_token *token, uint32_t word);
CDISASM_API int64_t CDISASM_CALL cdisasm_hppa_token_value(const cdisasm_hppa_token *token, uint32_t word);
/* Writes a value into a word's token bits (inverse of cdisasm_hppa_token_value);
 * returns 0 when the token cannot hold the value exactly (range, alignment). */
CDISASM_API int CDISASM_CALL cdisasm_hppa_token_insert(const cdisasm_hppa_token *token, int64_t value, uint32_t *word);
/* Bits of the word a token reads. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_hppa_token_mask(const cdisasm_hppa_token *token);

/* Formatting (USE_DISASM_FORMAT), as GNU objdump prints it:
 * "ldw -4(sp),rp", "add,l,tr r1,rp,r3", "cmpb,=,n r1,rp,0x18",
 * "ldil L%12345000,r1". Numbers are hexadecimal without a prefix unless
 * FORMAT_HEX_PREFIX is given ("ldo 0x40(sp),sp", "ldil L%0x12345000,r1";
 * the syntax xxasm and GNU as read). */
#define CDISASM_HPPA_FORMAT_HEX_PREFIX 0x01u  /* "0x" before hexadecimal numbers */
#define CDISASM_HPPA_FORMAT_NUMERIC 0x02u     /* r2/r27/r28/r29/r30 instead of rp/dp/ret0/ret1/sp */
#define CDISASM_HPPA_FORMAT_PERCENT 0x04u     /* "%r1", "%sr0", "%fr4", "%sar" (GNU as register syntax; %cr0 and %cr10 by number) */
CDISASM_API size_t CDISASM_CALL cdisasm_hppa_format(const cdisasm_hppa_instruction *instruction, uint32_t options, char *text, size_t capacity);
/* One token of the text (completers included), as cdisasm_hppa_format prints it. */
CDISASM_API size_t CDISASM_CALL cdisasm_hppa_format_field(const cdisasm_hppa_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                         size_t capacity);
/* Register names: kind CDISASM_HPPA_TOKEN_GPR, FPR, FPR_HALF, FPR_X, SR or CR; NULL when out of range. */
CDISASM_API const char *CDISASM_CALL cdisasm_hppa_register_name(uint32_t kind, uint32_t reg, uint32_t options);

#ifdef __cplusplus
}
#endif

#endif
