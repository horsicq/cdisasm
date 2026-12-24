/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_VAX_H
#define CDISASM_CDISASM_VAX_H

/* DEC VAX: every instruction GNU objdump 2.47 decodes for -m vax (the
 * VAX base set with the decimal-string, character-string, queue and CRC
 * instructions and the F, D, G and H floating-point formats; 306 opcodes:
 * one-byte opcodes and the two-byte 0xFD xx / 0xFF xx ones), with every
 * operand specifier mode: short literal, register, register deferred,
 * autodecrement, autoincrement, immediate, autoincrement deferred,
 * absolute, byte/word/long displacement and displacement deferred, the
 * PC-relative forms of those, and index mode on any base.
 *
 * Text is as objdump prints it: "movl 0x10(r0)[r4],r1", "movl $0x5,r1"
 * (short literal), "movl $0x00000005,r1" (immediate: full width),
 * "movf $0x40400000 [f-float],r1" (floating values as their raw hexadecimal
 * bits, tagged with the format), "brb 0x3d2" (branch targets),
 * "movl 0x24,r1" (PC-relative: the target address).
 *
 * The form table (tools/data/vax/vax_opcodes.txt) holds the opcodes,
 * access types and data types of the VAX Architecture Reference Manual;
 * the mnemonics and the data type objdump reads for each operand were found
 * by probing objdump as a black box, and tools/validation/vax_objdump_diff.py
 * checks every opcode with every specifier byte in every operand position
 * against it.
 *
 * Like objdump, the decoder accepts specifiers that the architecture
 * makes a reserved addressing mode fault or UNPREDICTABLE (a literal as a
 * written operand, register mode for an address operand, index mode on a
 * register, literal, index or immediate base, PC as the index register):
 * they decode as objdump prints them, with CDISASM_VAX_FLAG_RESERVED set.
 * The displacement table after CASEB/CASEW/CASEL is not decoded (objdump
 * does not either). */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_vax_cpu_id;

#ifndef CDISASM_CPU_GROUP_VAX
#define CDISASM_CPU_GROUP_VAX UINT32_C(0x001E0000)
#endif

/* One CPU id: objdump has one VAX machine and decodes every instruction. */
#define CDISASM_VAX_CPU_VAX (CDISASM_CPU_GROUP_VAX | UINT32_C(0)) /* "vax" */
#define CDISASM_VAX_CPU_COUNT 1u

/* Operand access types (cdisasm_vax_form.operand >> 4). */
#define CDISASM_VAX_ACCESS_READ 1u
#define CDISASM_VAX_ACCESS_MODIFY 2u
#define CDISASM_VAX_ACCESS_WRITE 3u
#define CDISASM_VAX_ACCESS_ADDRESS 4u
#define CDISASM_VAX_ACCESS_FIELD 5u  /* "v": a bit field base: an address, or a register */
#define CDISASM_VAX_ACCESS_BRANCH 6u /* branch displacement, no specifier */

/* Operand data types (cdisasm_vax_form.operand & 15). */
#define CDISASM_VAX_TYPE_BYTE 1u
#define CDISASM_VAX_TYPE_WORD 2u
#define CDISASM_VAX_TYPE_LONG 3u
#define CDISASM_VAX_TYPE_QUAD 4u
#define CDISASM_VAX_TYPE_OCTA 5u
#define CDISASM_VAX_TYPE_F 6u /* F_floating, 4 bytes */
#define CDISASM_VAX_TYPE_D 7u /* D_floating, 8 bytes */
#define CDISASM_VAX_TYPE_G 8u /* G_floating, 8 bytes */
#define CDISASM_VAX_TYPE_H 9u /* H_floating, 16 bytes */

/* Operand modes (cdisasm_vax_operand.mode). */
#define CDISASM_VAX_MODE_NONE 0u
#define CDISASM_VAX_MODE_LITERAL 1u       /* S^#n, 0-63: value */
#define CDISASM_VAX_MODE_REGISTER 2u      /* rn */
#define CDISASM_VAX_MODE_DEFERRED 3u      /* (rn) */
#define CDISASM_VAX_MODE_AUTODEC 4u       /* -(rn) */
#define CDISASM_VAX_MODE_AUTOINC 5u       /* (rn)+ */
#define CDISASM_VAX_MODE_IMMEDIATE 6u     /* (pc)+: imm[] (size bytes); value = the low 64 bits */
#define CDISASM_VAX_MODE_AUTOINCDEF 7u    /* @(rn)+ */
#define CDISASM_VAX_MODE_ABSOLUTE 8u      /* @(pc)+: value = the address */
#define CDISASM_VAX_MODE_DISP 9u          /* d(rn): value = d, disp_size 1, 2 or 4 */
#define CDISASM_VAX_MODE_DISPDEF 10u      /* @d(rn) */
#define CDISASM_VAX_MODE_RELATIVE 11u     /* d(pc): value = d, target */
#define CDISASM_VAX_MODE_RELDEF 12u       /* @d(pc): value = d, target */
#define CDISASM_VAX_MODE_BRANCH 13u       /* branch displacement: value = d, target */
#define CDISASM_VAX_MODE_INVALID_BASE 14u /* index mode on a register, literal, index or immediate
                                           * base: objdump prints "[invalid base][rx]" and does not
                                           * consume the base specifier */

/* Instruction flags. */
#define CDISASM_VAX_FLAG_BRANCH 0x01u      /* transfers control */
#define CDISASM_VAX_FLAG_CONDITIONAL 0x02u
#define CDISASM_VAX_FLAG_CALL 0x04u        /* BSBB, BSBW, JSB, CALLG, CALLS */
#define CDISASM_VAX_FLAG_RETURN 0x08u      /* RET, RSB, REI */
#define CDISASM_VAX_FLAG_INDIRECT 0x10u    /* the target is an operand (JMP, JSB, CALLx, CASEx) */
#define CDISASM_VAX_FLAG_CASE 0x20u        /* CASEB/W/L: a displacement table follows (not decoded) */
#define CDISASM_VAX_FLAG_TRAP 0x40u        /* BPT, CHMx, XFC, BUGL, BUGW */
#define CDISASM_VAX_FLAG_PRIVILEGED 0x80u  /* HALT, LDPCTX, SVPCTX, MTPR, MFPR */
#define CDISASM_VAX_FLAG_RESERVED 0x100u   /* an operand is a reserved addressing mode (see above) */

#define CDISASM_VAX_MAX_OPERANDS 6u
#define CDISASM_VAX_INDEX_NONE 0xFFu

typedef struct cdisasm_vax_operand {
    uint8_t mode;      /* CDISASM_VAX_MODE_* */
    uint8_t reg;       /* base register 0-15 (12 ap, 13 fp, 14 sp, 15 pc) */
    uint8_t index;     /* index register, or CDISASM_VAX_INDEX_NONE */
    uint8_t access;    /* CDISASM_VAX_ACCESS_* */
    uint8_t type;      /* CDISASM_VAX_TYPE_* */
    uint8_t size;      /* bytes of the operand's data type */
    uint8_t disp_size; /* DISP, DISPDEF, RELATIVE, RELDEF, BRANCH: 1, 2 or 4 bytes */
    uint8_t offset;    /* the operand's first byte in the instruction (the index prefix, if any) */
    uint8_t length;    /* bytes of the operand (specifiers and extension) */
    uint8_t reserved[7];
    int64_t value;     /* literal, displacement (sign-extended), absolute address, low 64 immediate bits */
    uint64_t target;   /* RELATIVE, RELDEF, BRANCH: the address (32-bit) */
    uint8_t imm[16];   /* IMMEDIATE: the bytes, in memory order */
} cdisasm_vax_operand;

typedef struct cdisasm_vax_instruction {
    uint64_t address;
    uint64_t branch_target; /* the branch displacement operand's target */
    uint16_t opcode;        /* 0x00-0xFF, or 0xFDxx / 0xFFxx (first byte high) */
    uint16_t form_id;
    uint16_t name_id;
    uint16_t length;        /* bytes */
    uint32_t flags;         /* CDISASM_VAX_FLAG_* */
    uint8_t operand_count;
    uint8_t opcode_length;  /* 1 or 2 */
    uint8_t reserved[2];
    cdisasm_vax_operand operand[CDISASM_VAX_MAX_OPERANDS];
} cdisasm_vax_instruction;

typedef struct cdisasm_vax_form {
    uint16_t opcode;  /* 0xXX or 0xFDXX / 0xFFXX */
    uint16_t name_id;
    uint16_t flags;   /* CDISASM_VAX_FLAG_* */
    uint8_t operand_count;
    uint8_t operand[CDISASM_VAX_MAX_OPERANDS]; /* access << 4 | type */
    uint8_t reserved;
} cdisasm_vax_form;

/* Another mnemonic of a form (DEC's or gas'), accepted by assemblers; never printed. */
typedef struct cdisasm_vax_alias {
    uint16_t name_id;
    uint16_t form_id;
} cdisasm_vax_alias;

/* "vax". */
CDISASM_API const char *CDISASM_CALL cdisasm_vax_cpu_name(cdisasm_vax_cpu_id cpu_id);
CDISASM_API cdisasm_vax_cpu_id CDISASM_CALL cdisasm_vax_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_vax_cpu_decode_flag_mask(cdisasm_vax_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length, or 0 when the opcode is
 * reserved, the bytes are truncated, or the CPU is not a VAX CPU. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_vax_decode(cdisasm_vax_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                    const cdisasm_decode_flags *flags, cdisasm_vax_instruction *instruction);
/* Form of an opcode (0xXX, 0xFDXX, 0xFFXX); 0xFFFFFFFF when reserved. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_vax_find_form(uint32_t opcode);
/* Bytes of a data type (1, 2, 4, 8 or 16; 0 when unknown). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_vax_type_size(uint32_t type);

CDISASM_API uint32_t CDISASM_CALL cdisasm_vax_form_count(void);
CDISASM_API const cdisasm_vax_form *CDISASM_CALL cdisasm_vax_forms(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_vax_alias_count(void);
CDISASM_API const cdisasm_vax_alias *CDISASM_CALL cdisasm_vax_aliases(void);
CDISASM_API const char *CDISASM_CALL cdisasm_vax_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_vax_name_count(void);

/* Formatting (USE_DISASM_FORMAT); objdump's text by default.
 * EXPLICIT: size prefixes, so that the text gives the same bytes back:
 *   B^, W^, L^ before displacements and PC-relative targets ("L^0x10(r0)",
 *   "*W^0x2b3"), S^ before short literals, I^ before immediates.
 * GAS: the syntax GNU as (vax-netbsdelf) reads: '%' before registers,
 *   '`' size prefixes (B`, W`, L`, S`, I`), PC-relative modes as
 *   "B`d(%pc)", autoincrement deferred as "*(%r0)+", branch targets as
 *   ".+N" / ".-N" (from the instruction), no floating-point tags. */
#define CDISASM_VAX_FORMAT_EXPLICIT 0x02u
#define CDISASM_VAX_FORMAT_GAS 0x04u
CDISASM_API size_t CDISASM_CALL cdisasm_vax_format(const cdisasm_vax_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_vax_format_operand(const cdisasm_vax_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                          size_t capacity);
/* r0-r11, ap, fp, sp, pc. */
CDISASM_API const char *CDISASM_CALL cdisasm_vax_register_name(uint32_t reg);

#ifdef __cplusplus
}
#endif

#endif
