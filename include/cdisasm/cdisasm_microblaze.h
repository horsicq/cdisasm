/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_MICROBLAZE_H
#define CDISASM_CDISASM_MICROBLAZE_H

/* Xilinx (AMD) MicroBlaze, 32-bit: every instruction GNU objdump 2.47
 * (-m MicroBlaze) decodes, printed as objdump prints it (objdump's tabs
 * are single blanks here: "addik r1, r2, 6144", "bri 16 // 80000028").
 *
 * Every instruction is one 32-bit word: opcode 31..26, rd 25..21, ra 20..16,
 * then rb 15..11 and an 11-bit function (type A) or a 16-bit immediate
 * (type B). Byte order: big-endian by default; mode
 * CDISASM_MICROBLAZE_MODE_LITTLE reads the word little-endian (objdump -EL).
 *
 * The imm prefix. "imm HI" supplies the high 16 bits of the immediate of
 * the type B instruction that follows it (and only of that one). objdump
 * prints both words on their own lines and uses the prefix only for the
 * target comment of a PC-relative branch. cdisasm decodes one word per call
 * and does not look behind the word: the caller passes the prefix on.
 * cdisasm_microblaze_decode_imm() takes it as arguments; the generic entry
 * takes it in the decode flags (cdisasm_microblaze_imm_flags() builds them
 * from the decoded "imm"). The decoded instruction then has
 * CDISASM_MICROBLAZE_FLAG_HAS_IMM set and imm32 holds the 32-bit value.
 *
 * The form table (tools/data/microblaze/microblaze_forms.txt) was derived by
 * running objdump over all 2^32 words as a black box (tools/microblaze/
 * probe.py) and named after the MicroBlaze Processor Reference Guide
 * (UG984). This objdump has no 64-bit MicroBlaze instructions, so there are
 * none here. Where objdump is looser than UG984 the default follows objdump
 * and CDISASM_MICROBLAZE_MODE_STRICT follows the guide (see the modes). */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_microblaze_cpu_id;

#ifndef CDISASM_CPU_GROUP_MICROBLAZE
#define CDISASM_CPU_GROUP_MICROBLAZE UINT32_C(0x00280000)
#endif

#define CDISASM_MICROBLAZE_CPU_MICROBLAZE (CDISASM_CPU_GROUP_MICROBLAZE | UINT32_C(0)) /* "microblaze" */
#define CDISASM_MICROBLAZE_CPU_COUNT 1u

/* mode bits */
#define CDISASM_MICROBLAZE_MODE_LITTLE 0x1u /* little-endian words */
/* UG984 instead of objdump: bsrai and bslli have their names (objdump prints
 * all three barrel-shift immediates as bsrli), "neg" (objdump's name for
 * opcode 0x01 with a nonzero function field) is invalid, a word with a bit
 * set that is neither opcode nor operand is invalid, so is an unnamed
 * special register (objdump prints rpc), a bsifi or bsefi whose width is
 * below 1 and a bsefi whose width and shift exceed 32 together. This is the
 * set microblaze-elf-as assembles. */
#define CDISASM_MICROBLAZE_MODE_STRICT 0x2u

/* Decode flags, bitmap[0]: the imm prefix that precedes the word. */
#define CDISASM_MICROBLAZE_DECODE_HAS_IMM UINT64_C(0x1)
#define CDISASM_MICROBLAZE_DECODE_IMM_SHIFT 16u /* bits 31..16: the prefix's 16 bits */
#define CDISASM_MICROBLAZE_DECODE_MASK UINT64_C(0xFFFF0001)

/* Operand kinds of the form table (see microblaze_forms.txt). */
#define CDISASM_MICROBLAZE_OPK_NONE 0u
#define CDISASM_MICROBLAZE_OPK_RD 1u
#define CDISASM_MICROBLAZE_OPK_RA 2u
#define CDISASM_MICROBLAZE_OPK_RB 3u
#define CDISASM_MICROBLAZE_OPK_IMM 4u
#define CDISASM_MICROBLAZE_OPK_REL 5u
#define CDISASM_MICROBLAZE_OPK_IMMHI 6u
#define CDISASM_MICROBLAZE_OPK_UIMM15 7u
#define CDISASM_MICROBLAZE_OPK_IMM5 8u
#define CDISASM_MICROBLAZE_OPK_WIDTH 9u
#define CDISASM_MICROBLAZE_OPK_IWIDTH 10u
#define CDISASM_MICROBLAZE_OPK_FSL 11u
#define CDISASM_MICROBLAZE_OPK_SPRF 12u
#define CDISASM_MICROBLAZE_OPK_SPRT 13u
#define CDISASM_MICROBLAZE_OPK_MBAR 14u

/* Decoded operand types. */
#define CDISASM_MICROBLAZE_OP_NONE 0u
#define CDISASM_MICROBLAZE_OP_REG 1u  /* reg: r0..r31 */
#define CDISASM_MICROBLAZE_OP_IMM 2u  /* value: the field as objdump prints it (decimal) */
#define CDISASM_MICROBLAZE_OP_REL 3u  /* value: the 16-bit displacement; the target is branch_target */
#define CDISASM_MICROBLAZE_OP_FSL 4u  /* value: stream link 0..15 ("rfsl0".."rfsl15") */
#define CDISASM_MICROBLAZE_OP_SPR 5u  /* value: special register number (14 bits) */

/* Form flags. */
#define CDISASM_MICROBLAZE_FORM_BRANCH 0x001u
#define CDISASM_MICROBLAZE_FORM_CONDITIONAL 0x002u
#define CDISASM_MICROBLAZE_FORM_CALL 0x004u     /* links: brld, brald, brlid, bralid */
#define CDISASM_MICROBLAZE_FORM_INDIRECT 0x008u /* target in a register */
#define CDISASM_MICROBLAZE_FORM_ABSOLUTE 0x010u /* bra..., brk...: the operand is the target */
#define CDISASM_MICROBLAZE_FORM_DELAY 0x020u    /* the next instruction is executed first */
#define CDISASM_MICROBLAZE_FORM_RETURN 0x040u   /* rtsd, rtid, rtbd, rted */
#define CDISASM_MICROBLAZE_FORM_TRAP 0x080u     /* brk, brki */
#define CDISASM_MICROBLAZE_FORM_LOAD 0x100u
#define CDISASM_MICROBLAZE_FORM_STORE 0x200u
#define CDISASM_MICROBLAZE_FORM_PREFIX 0x400u /* imm */
#define CDISASM_MICROBLAZE_FORM_STREAM 0x800u /* FSL / AXI4-Stream get and put */
#define CDISASM_MICROBLAZE_FORM_OBJDUMP 0x1000u /* a form of the default (objdump) mode only */
#define CDISASM_MICROBLAZE_FORM_STRICT 0x2000u  /* a form of CDISASM_MICROBLAZE_MODE_STRICT only */

/* Instruction flags: the form flags, plus */
#define CDISASM_MICROBLAZE_FLAG_HAS_IMM 0x10000u    /* an imm prefix was applied: imm32 is the 32-bit value */
#define CDISASM_MICROBLAZE_FLAG_HAS_TARGET 0x20000u /* branch_target is valid */

#define CDISASM_MICROBLAZE_MAX_OPERANDS 4u

typedef struct cdisasm_microblaze_operand {
    uint8_t type; /* CDISASM_MICROBLAZE_OP_* */
    uint8_t reg;
    uint8_t reserved[6];
    int64_t value;
} cdisasm_microblaze_operand;

typedef struct cdisasm_microblaze_instruction {
    uint64_t address;
    uint64_t branch_target; /* FLAG_HAS_TARGET: PC-relative (32-bit wrap) or absolute immediate target */
    int64_t imm32;          /* forms with an IMM or REL operand: the immediate, sign-extended from 16 bits or joined with the prefix (signed 32-bit) */
    uint32_t word;
    uint32_t flags; /* CDISASM_MICROBLAZE_FORM_* | CDISASM_MICROBLAZE_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t size; /* 4 */
    uint8_t operand_count;
    uint8_t reserved[2];
    cdisasm_microblaze_operand operand[CDISASM_MICROBLAZE_MAX_OPERANDS];
} cdisasm_microblaze_instruction;

typedef struct cdisasm_microblaze_form {
    uint32_t mask;
    uint32_t match;
    uint32_t ignored; /* bits that are neither opcode nor operand */
    uint16_t name_id;
    uint16_t form_flags; /* CDISASM_MICROBLAZE_FORM_* */
    uint8_t operand_count;
    uint8_t operand_kind[CDISASM_MICROBLAZE_MAX_OPERANDS]; /* CDISASM_MICROBLAZE_OPK_* */
} cdisasm_microblaze_form;

/* "microblaze". */
CDISASM_API const char *CDISASM_CALL cdisasm_microblaze_cpu_name(cdisasm_microblaze_cpu_id cpu_id);
CDISASM_API cdisasm_microblaze_cpu_id CDISASM_CALL cdisasm_microblaze_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_microblaze_cpu_decode_flag_mask(cdisasm_microblaze_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one 4-byte word; returns 4, or 0 when truncated or invalid
 * (objdump prints ".long 0x..."). flags (may be NULL): the imm prefix; any
 * other flag bit set is an error (returns 0). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_microblaze_decode(cdisasm_microblaze_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                           uint64_t address, const cdisasm_decode_flags *flags,
                                                           cdisasm_microblaze_instruction *instruction);
/* The same with the prefix as arguments: has_imm nonzero when the word before this one is "imm imm_high". */
CDISASM_API uint32_t CDISASM_CALL cdisasm_microblaze_decode_imm(cdisasm_microblaze_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                               uint64_t address, int has_imm, uint32_t imm_high,
                                                               cdisasm_microblaze_instruction *instruction);
/* The same for the word value itself (mode: CDISASM_MICROBLAZE_MODE_STRICT only matters). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_microblaze_decode_word(cdisasm_microblaze_cpu_id cpu_id, uint32_t mode, uint32_t word, uint64_t address,
                                                                int has_imm, uint32_t imm_high, cdisasm_microblaze_instruction *instruction);
/* Decode flags for the word after instruction: the prefix when instruction
 * is an "imm", none otherwise. Returns 1 when it is an "imm". */
CDISASM_API int CDISASM_CALL cdisasm_microblaze_imm_flags(const cdisasm_microblaze_instruction *instruction, cdisasm_decode_flags *flags);
/* Form of a word in the mode; 0xFFFFFFFF when none. Checks the fixed bits
 * only, not the strict mode's operand rules. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_microblaze_find_form(uint32_t mode, uint32_t word);

CDISASM_API uint32_t CDISASM_CALL cdisasm_microblaze_form_count(void);
CDISASM_API const cdisasm_microblaze_form *CDISASM_CALL cdisasm_microblaze_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_microblaze_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_microblaze_name_count(void);
/* Bits of the word an operand kind reads. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_microblaze_operand_bits(uint32_t operand_kind);

/* Special registers of mfs/mfse (to_register 0) and mts/mtse (1): the name
 * objdump prints for the 14-bit number ("rpc", "rmsr", ..., "rpvr0"...; the
 * text is written to a caller buffer because of the numbered PVRs). Returns
 * the length; 0 when the number is not valid there. *named (may be NULL) is
 * 0 when objdump prints "rpc" for a number it does not know. */
CDISASM_API size_t CDISASM_CALL cdisasm_microblaze_special_register_name(uint32_t number, int to_register, char *text, size_t capacity, int *named);
/* The number of a name ("rmsr", "rpvr3", ...); 0xFFFFFFFF when unknown. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_microblaze_special_register_number(const char *name);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it with its tabs as
 * single blanks: "addik r1, r2, 6144", "bnei r2, -16 // 10", "get r1, rfsl4",
 * "mfs r0, rmsr". */
#define CDISASM_MICROBLAZE_FORMAT_NO_COMMENT 0x1u /* without the "// target" of PC-relative branches */
#define CDISASM_MICROBLAZE_FORMAT_IMM32 0x2u      /* after an imm prefix print the 32-bit value in place of the low 16 bits */
CDISASM_API size_t CDISASM_CALL cdisasm_microblaze_format(const cdisasm_microblaze_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_microblaze_format_operand(const cdisasm_microblaze_instruction *instruction, uint32_t index, uint32_t options,
                                                                 char *text, size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
