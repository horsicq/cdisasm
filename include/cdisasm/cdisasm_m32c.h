/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_M32C_H
#define CDISASM_CDISASM_M32C_H

/* Renesas M16C (the M16C/60, /30, /20, /10 and Tiny instruction set) and
 * M32C (M32C/80, M16C/80) decoders. The two CPUs share registers and
 * mnemonics but not encodings; they are two CPU ids of one target.
 *
 * Instructions are 1 to 8 bytes (M16C) or 1 to 10 bytes (M32C, with a
 * 0x01 opcode-map byte): one or two
 * opcode bytes that hold the addressing modes, then the displacement /
 * absolute bytes of the operands and the immediates, little-endian.
 *
 * The form table (tools/data/m32c/m32c_forms.txt) was derived by probing
 * GNU binutils 2.47 (all-objdump and m32c-elf-as) as a black box, each
 * checked against the other; no binutils source or table was used, and
 * the Renesas software manuals were not available. The decoder is what
 * binutils decodes: the M32C indirect-addressing prefix bytes 0x09 / 0x41 /
 * 0x49 are the one-byte instructions "dest-indirect" / "src-indirect" /
 * "src-dest-indirect" (as objdump prints them), M32C btst:s holds the bit
 * number plus one (modulo 8) in its opcode field, and M16C jmpi.w / jmpi.a
 * take dsp:16[a0] / dsp:16[a1] (jsri: dsp:20). There are no mode bits
 * (mode must be 0). The text is objdump's: "mov.w:g #1234,0x10[a0]",
 * "bclr:g 3,-4[fb]", "jmp.w 0x1234", "pushm r0,r1,fb". Labels are printed
 * with "0x" (objdump prints bare hexadecimal). See docs in
 * xxasm/docs/m32c_coverage.md for the classified differences. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_m32c_cpu_id;

#ifndef CDISASM_CPU_GROUP_M32C
#define CDISASM_CPU_GROUP_M32C UINT32_C(0x002D0000)
#endif

#define CDISASM_M32C_CPU_M16C (CDISASM_CPU_GROUP_M32C | UINT32_C(0)) /* "m16c": objdump -m m16c, ELF e_flags 0x75 */
#define CDISASM_M32C_CPU_M32C (CDISASM_CPU_GROUP_M32C | UINT32_C(1)) /* "m32c": objdump -m m32c, ELF e_flags 0x78 */
#define CDISASM_M32C_CPU_COUNT 2u

/* Operand kinds of the form table (tools/data/m32c/m32c_forms.txt). */
#define CDISASM_M32C_OPK_NONE 0u
#define CDISASM_M32C_OPK_FIXED 1u   /* fixed text (arg: text id) */
#define CDISASM_M32C_OPK_GEN 2u     /* general operand, mode in the field (sub: CDISASM_M32C_SIZE_*, arg: allowed modes) */
#define CDISASM_M32C_OPK_IMM 3u     /* immediate bytes (arg: count; sub: CDISASM_M32C_IMM_*) */
#define CDISASM_M32C_OPK_FIMM 4u    /* immediate in the field (sub: CDISASM_M32C_FIMM_*) */
#define CDISASM_M32C_OPK_LABEL 5u   /* pc-relative displacement bytes (arg: count; sub: 0 from the displacement, n from address + n - 1) */
#define CDISASM_M32C_OPK_FLABEL 6u  /* address + arg + field */
#define CDISASM_M32C_OPK_ALABEL 7u  /* absolute address bytes (arg: count) */
#define CDISASM_M32C_OPK_DSPX 8u    /* fixed-mode memory operand (sub: CDISASM_M32C_DSPX_*) */
#define CDISASM_M32C_OPK_SHORT 9u   /* short-format operand (sub: CDISASM_M32C_SHORT_*, arg: allowed values) */
#define CDISASM_M32C_OPK_FREG 10u   /* register selected by the field (sub: CDISASM_M32C_FREG_*) */
#define CDISASM_M32C_OPK_BIT 11u    /* bit operand (sub: CDISASM_M32C_BIT_*) */
#define CDISASM_M32C_OPK_CREG 12u   /* control register (sub: CDISASM_M32C_CREG_*) */
#define CDISASM_M32C_OPK_FLAG 13u   /* flag c d z s b o i u */
#define CDISASM_M32C_OPK_REGLIST 14u /* pushm / popm register list byte (sub: CDISASM_M32C_REGLIST_*) */
#define CDISASM_M32C_OPK_KEY 15u    /* a byte with the value arg; not an operand of the instruction */

#define CDISASM_M32C_SIZE_B 0u
#define CDISASM_M32C_SIZE_W 1u
#define CDISASM_M32C_SIZE_L 2u
#define CDISASM_M32C_SIZE_A 3u /* address: r2r0 / r3r1 / a1a0 (M16C jmpi.a) */
#define CDISASM_M32C_SIZE_JW 4u /* W with dsp:20[a0] / dsp:20[a1] in place of dsp:16 (M16C jsri.w; jmpi.w keeps dsp:16) */
#define CDISASM_M32C_SIZE_JA 5u /* A with dsp:20[a0] / dsp:20[a1] (M16C jsri.a; jmpi.a keeps dsp:16) */
#define CDISASM_M32C_SIZE_COUNT 6u

#define CDISASM_M32C_IMM_SIGNED 0u   /* #-31 */
#define CDISASM_M32C_IMM_HEX 1u      /* #0xf2 */
#define CDISASM_M32C_IMM_UNSIGNED 2u /* #242 */

#define CDISASM_M32C_FIMM_SIGNED 0u   /* #simm (field width bits) */
#define CDISASM_M32C_FIMM_NEGATED 1u  /* #-simm */
#define CDISASM_M32C_FIMM_SHIFT 2u    /* 0-7: #1..8, 8-15: #-1..-8 */
#define CDISASM_M32C_FIMM_UNSIGNED 3u /* #n */
#define CDISASM_M32C_FIMM_HEX 4u      /* #0xn */
#define CDISASM_M32C_FIMM_PLAIN 5u    /* n */
#define CDISASM_M32C_FIMM_PLUS1 6u    /* #n+1 */
#define CDISASM_M32C_FIMM_BITNO 7u    /* M32C bit number: 0xn before a register or [a0] / [a1], else n */
#define CDISASM_M32C_FIMM_BTSTS 8u    /* M32C btst:s bit number: (n + 1) & 7 */

#define CDISASM_M32C_DSPX_SP8 0u   /* dsp:8[sp], signed decimal */
#define CDISASM_M32C_DSPX_ABS20 1u /* 3 bytes, 0xn */
#define CDISASM_M32C_DSPX_D20A0 2u /* 3 bytes, 0xn[a0] */
#define CDISASM_M32C_DSPX_SB8 3u   /* 0xn[sb] */
#define CDISASM_M32C_DSPX_ABS16 4u /* 0xn */
#define CDISASM_M32C_DSPX_ABS24 5u /* 0xn */
#define CDISASM_M32C_DSPX_FB8 6u   /* dsp:8[fb], signed decimal */

/* Addressing modes of a decoded operand. */
#define CDISASM_M32C_AM_NONE 0u
#define CDISASM_M32C_AM_FIXED 1u    /* fixed text: cdisasm_m32c_fixed_text(value) */
#define CDISASM_M32C_AM_REG 2u      /* reg */
#define CDISASM_M32C_AM_AN 3u       /* [a0] / [a1] (reg) */
#define CDISASM_M32C_AM_DSP_AN 4u   /* value[a0 / a1], unsigned */
#define CDISASM_M32C_AM_DSP_SB 5u   /* value[sb], unsigned */
#define CDISASM_M32C_AM_DSP_FB 6u   /* value[fb], signed */
#define CDISASM_M32C_AM_DSP_SP 7u   /* value[sp], signed */
#define CDISASM_M32C_AM_ABS 8u      /* absolute address */
#define CDISASM_M32C_AM_IMM 9u      /* immediate */
#define CDISASM_M32C_AM_LABEL 10u   /* branch target */
#define CDISASM_M32C_AM_CREG 11u    /* control register: cdisasm_m32c_creg_name(sub, value) */
#define CDISASM_M32C_AM_FLAG 12u    /* flag: "cdzsboiu"[value] */
#define CDISASM_M32C_AM_REGLIST 13u /* register list; value: one bit per register of cdisasm_m32c_reglist_name() */

/* Registers (operand.reg). */
#define CDISASM_M32C_REG_R0L 0u
#define CDISASM_M32C_REG_R0H 1u
#define CDISASM_M32C_REG_R1L 2u
#define CDISASM_M32C_REG_R1H 3u
#define CDISASM_M32C_REG_R0 4u
#define CDISASM_M32C_REG_R1 5u
#define CDISASM_M32C_REG_R2 6u
#define CDISASM_M32C_REG_R3 7u
#define CDISASM_M32C_REG_A0 8u
#define CDISASM_M32C_REG_A1 9u
#define CDISASM_M32C_REG_R2R0 10u
#define CDISASM_M32C_REG_R3R1 11u
#define CDISASM_M32C_REG_A1A0 12u
#define CDISASM_M32C_REG_SB 13u
#define CDISASM_M32C_REG_FB 14u
#define CDISASM_M32C_REG_SP 15u
#define CDISASM_M32C_REG_COUNT 16u
#define CDISASM_M32C_REG_NONE 0xFFu

/* Flags. */
#define CDISASM_M32C_FLAG_BRANCH 0x01u
#define CDISASM_M32C_FLAG_CONDITIONAL 0x02u
#define CDISASM_M32C_FLAG_CALL 0x04u
#define CDISASM_M32C_FLAG_RETURN 0x08u
#define CDISASM_M32C_FLAG_INDIRECT 0x10u
#define CDISASM_M32C_FLAG_PREFIX 0x20u /* an M32C indirect-addressing prefix (dest-indirect / src-indirect / src-dest-indirect) */

#define CDISASM_M32C_MAX_OPERANDS 4u
#define CDISASM_M32C_NO_BIT 0xFFu

typedef struct cdisasm_m32c_form_operand {
    uint8_t kind;   /* CDISASM_M32C_OPK_* */
    uint8_t sub;    /* variant of the kind */
    uint8_t shift;  /* field: lowest bit in the opcode word (head bytes, big-endian, in the high bytes of 32 bits) */
    uint8_t width;  /* 0: no field */
    uint8_t shift2; /* low part of a split field */
    uint8_t width2;
    uint8_t order;  /* position among the operand bytes after the opcode */
    uint32_t arg;   /* GEN / SHORT: allowed modes; FIXED: text id; IMM / LABEL / ALABEL: bytes; FLABEL: bias; KEY: value */
} cdisasm_m32c_form_operand;

typedef struct cdisasm_m32c_form {
    uint32_t mask;  /* over the opcode word */
    uint32_t value;
    uint16_t name_id;
    uint8_t cpu;    /* 0 M16C, 1 M32C */
    uint8_t head;   /* opcode bytes */
    uint8_t operand_count; /* with KEY operands */
    uint8_t flags;  /* CDISASM_M32C_FLAG_* */
    uint8_t min_length; /* shortest encoding */
    cdisasm_m32c_form_operand operand[CDISASM_M32C_MAX_OPERANDS];
} cdisasm_m32c_form;

typedef struct cdisasm_m32c_operand {
    uint8_t kind;     /* CDISASM_M32C_OPK_* of the form */
    uint8_t sub;      /* its variant */
    uint8_t mode;     /* CDISASM_M32C_AM_* */
    uint8_t reg;      /* register / base register, CDISASM_M32C_REG_NONE none */
    uint8_t size;     /* bytes of the displacement / address / immediate after the opcode */
    uint8_t offset;   /* where they are in the instruction */
    uint8_t bit;      /* bit number of a bit operand, CDISASM_M32C_NO_BIT none */
    uint8_t bitstyle; /* bit operands: how objdump prints it (internal) */
    uint8_t form_index; /* operand of the form */
    uint16_t field;   /* the opcode field */
    uint32_t raw;     /* the bytes as encoded */
    int64_t value;    /* displacement (signed for fb / sp), address, immediate, target, list bits, fixed text id */
} cdisasm_m32c_operand;

typedef struct cdisasm_m32c_instruction {
    uint64_t address;
    uint64_t branch_target; /* direct branches and calls */
    uint32_t flags;         /* CDISASM_M32C_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t length;
    uint8_t operand_count;
    uint8_t cpu;            /* 0 M16C, 1 M32C */
    uint8_t bytes[16];
    cdisasm_m32c_operand operand[CDISASM_M32C_MAX_OPERANDS];
} cdisasm_m32c_instruction;

/* "m16c", "m32c" (also "m16c/60", "m32c/80", "r8c"). */
CDISASM_API const char *CDISASM_CALL cdisasm_m32c_cpu_name(cdisasm_m32c_cpu_id cpu_id);
CDISASM_API cdisasm_m32c_cpu_id CDISASM_CALL cdisasm_m32c_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_m32c_cpu_decode_flag_mask(cdisasm_m32c_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length, or 0 when invalid or truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_m32c_decode(cdisasm_m32c_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                     const cdisasm_decode_flags *flags, cdisasm_m32c_instruction *instruction);

CDISASM_API uint32_t CDISASM_CALL cdisasm_m32c_form_count(void);
CDISASM_API const cdisasm_m32c_form *CDISASM_CALL cdisasm_m32c_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_m32c_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_m32c_name_count(void);
CDISASM_API const char *CDISASM_CALL cdisasm_m32c_register_name(uint32_t reg);
CDISASM_API const char *CDISASM_CALL cdisasm_m32c_fixed_text(uint32_t text_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_m32c_fixed_count(void);
/* Control register of table `table` (form operand sub); NULL when the value is not a register. */
CDISASM_API const char *CDISASM_CALL cdisasm_m32c_creg_name(uint32_t table, uint32_t value);
/* Register of a FREG table; CDISASM_M32C_REG_NONE when out of range. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_m32c_freg(uint32_t table, uint32_t value);
/* Register name for bit `bit` (0-7) of a pushm / popm list (table: form operand sub). */
CDISASM_API const char *CDISASM_CALL cdisasm_m32c_reglist_name(uint32_t table, uint32_t bit);
/* Decodes general-operand mode `mode` of the CPU and size: fills mode, reg and size (bytes that follow);
 * returns 0 when the mode does not exist. */
CDISASM_API int CDISASM_CALL cdisasm_m32c_general_mode(uint32_t cpu, uint32_t size, uint32_t mode, cdisasm_m32c_operand *operand);
/* The same for a SHORT table value. */
CDISASM_API int CDISASM_CALL cdisasm_m32c_short_mode(uint32_t table, uint32_t value, cdisasm_m32c_operand *operand);
/* The same for a BIT operand (sub, mode value); bitstyle says where the bit number is. */
CDISASM_API int CDISASM_CALL cdisasm_m32c_bit_mode(uint32_t sub, uint32_t value, cdisasm_m32c_operand *operand);

/* Formatting (USE_DISASM_FORMAT). Options are reserved (pass 0). */
CDISASM_API size_t CDISASM_CALL cdisasm_m32c_format(const cdisasm_m32c_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_m32c_format_operand(const cdisasm_m32c_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                           size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
