/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_OR1K_H
#define CDISASM_CDISASM_OR1K_H

/* OpenRISC 1000 (or1k): every instruction GNU objdump 2.47 decodes for
 * -m or1k and -m or1knd, printed as objdump prints it: ORBIS32 (with
 * l.adrp, l.lwa/l.swa, l.muld/l.muldu and the l.cust forms), ORFPX32 and
 * ORFPX64 on 32-bit register pairs (OpenRISC 1000 Architecture Manual 1.3).
 *
 * An instruction is one 32-bit big-endian word. The two CPUs decode the
 * same words to the same text; they differ in the delay slot: on "or1k"
 * the instruction after a jump or branch (l.j, l.jal, l.bf, l.bnf, l.jr,
 * l.jalr) is executed before the transfer (CDISASM_OR1K_FLAG_DELAY_SLOT),
 * on "or1knd" (no delay slot) it is not.
 *
 * The form table (tools/data/or1k/or1k_forms.txt) was written from the
 * architecture manual and by probing objdump as a black box
 * (tools/or1k/probe.py, tools/validation/or1k_objdump_diff.py). Like
 * objdump, the decoder rejects a word with a reserved bit set. objdump
 * decodes no 64-bit load or store (l.ld, l.sd) and no ORVDX64 (lv.*)
 * instruction; neither does cdisasm. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_or1k_cpu_id;

#ifndef CDISASM_CPU_GROUP_OR1K
#define CDISASM_CPU_GROUP_OR1K UINT32_C(0x00290000)
#endif

#define CDISASM_OR1K_CPU_OR1K (CDISASM_CPU_GROUP_OR1K | UINT32_C(0))   /* "or1k": with delay slot */
#define CDISASM_OR1K_CPU_OR1KND (CDISASM_CPU_GROUP_OR1K | UINT32_C(1)) /* "or1knd": no delay slot */
#define CDISASM_OR1K_CPU_COUNT 2u

/* mode: none (must be 0); or1k code is big-endian. */

/* cdisasm_or1k_form.isa_class */
#define CDISASM_OR1K_CLASS_ORBIS32 0u
#define CDISASM_OR1K_CLASS_ORFPX32 1u
#define CDISASM_OR1K_CLASS_ORFPX64 2u /* double precision in 32-bit register pairs */

/* Operand kinds of the form table (see or1k_forms.txt). */
#define CDISASM_OR1K_OPK_NONE 0u
#define CDISASM_OR1K_OPK_RD 1u
#define CDISASM_OR1K_OPK_RA 2u
#define CDISASM_OR1K_OPK_RB 3u
#define CDISASM_OR1K_OPK_RDP 4u
#define CDISASM_OR1K_OPK_RAP 5u
#define CDISASM_OR1K_OPK_RBP 6u
#define CDISASM_OR1K_OPK_DISP26 7u
#define CDISASM_OR1K_OPK_ADRP 8u
#define CDISASM_OR1K_OPK_UIMM16 9u
#define CDISASM_OR1K_OPK_SIMM16 10u
#define CDISASM_OR1K_OPK_UIMM16S 11u
#define CDISASM_OR1K_OPK_UIMM6 12u
#define CDISASM_OR1K_OPK_MEM 13u
#define CDISASM_OR1K_OPK_MEMS 14u

/* Decoded operand types. */
#define CDISASM_OR1K_OP_NONE 0u
#define CDISASM_OR1K_OP_REG 1u     /* reg: 0..31 */
#define CDISASM_OR1K_OP_REGPAIR 2u /* reg (high word), reg2 (low word: reg + 1 or reg + 2, up to 33) */
#define CDISASM_OR1K_OP_IMM 3u     /* value, printed 0x... */
#define CDISASM_OR1K_OP_SIMM 4u    /* value, printed signed decimal */
#define CDISASM_OR1K_OP_MEM 5u     /* value(reg) */
#define CDISASM_OR1K_OP_TARGET 6u  /* value: absolute branch target */
#define CDISASM_OR1K_OP_ADDRESS 7u /* value: absolute page address (l.adrp) */

/* Form flags. */
#define CDISASM_OR1K_FORM_BRANCH 0x01u
#define CDISASM_OR1K_FORM_CONDITIONAL 0x02u
#define CDISASM_OR1K_FORM_CALL 0x04u
#define CDISASM_OR1K_FORM_INDIRECT 0x08u
#define CDISASM_OR1K_FORM_LOAD 0x10u
#define CDISASM_OR1K_FORM_STORE 0x20u
#define CDISASM_OR1K_FORM_TRAP 0x40u

/* Instruction flags: the form flags, plus */
#define CDISASM_OR1K_FLAG_RETURN 0x100u     /* l.jr r9; l.rfe (return from exception) */
#define CDISASM_OR1K_FLAG_DELAY_SLOT 0x200u /* the next instruction is executed first (or1k, not or1knd) */

#define CDISASM_OR1K_MAX_OPERANDS 3u

typedef struct cdisasm_or1k_operand {
    uint8_t type; /* CDISASM_OR1K_OP_* */
    uint8_t reg;  /* register, pair's first register or memory base */
    uint8_t reg2; /* REGPAIR: the second register */
    uint8_t reserved[5];
    int64_t value; /* immediate, displacement, target or address */
} cdisasm_or1k_operand;

typedef struct cdisasm_or1k_instruction {
    uint64_t address;
    uint64_t branch_target; /* direct jumps and branches */
    uint32_t word;
    uint32_t flags; /* CDISASM_OR1K_FORM_* | CDISASM_OR1K_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t size; /* 4 */
    uint8_t operand_count;
    uint8_t reserved[2];
    cdisasm_or1k_operand operand[CDISASM_OR1K_MAX_OPERANDS];
} cdisasm_or1k_instruction;

typedef struct cdisasm_or1k_form {
    uint32_t mask;
    uint32_t match;
    uint32_t ignored; /* bits the decoder ignores (neither fixed nor read by an operand) */
    uint16_t name_id;
    uint8_t isa_class;  /* CDISASM_OR1K_CLASS_* */
    uint8_t form_flags; /* CDISASM_OR1K_FORM_* */
    uint8_t operand_count;
    uint8_t operand_kind[CDISASM_OR1K_MAX_OPERANDS]; /* CDISASM_OR1K_OPK_* */
} cdisasm_or1k_form;

/* "or1k", "or1knd". */
CDISASM_API const char *CDISASM_CALL cdisasm_or1k_cpu_name(cdisasm_or1k_cpu_id cpu_id);
CDISASM_API cdisasm_or1k_cpu_id CDISASM_CALL cdisasm_or1k_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_or1k_cpu_decode_flag_mask(cdisasm_or1k_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one 4-byte big-endian word; returns 4, or 0 when truncated or
 * not an instruction (objdump prints "*unknown*"). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_or1k_decode(cdisasm_or1k_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                     const cdisasm_decode_flags *flags, cdisasm_or1k_instruction *instruction);
/* The same for the word value itself. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_or1k_decode_word(cdisasm_or1k_cpu_id cpu_id, uint32_t word, uint64_t address,
                                                          cdisasm_or1k_instruction *instruction);
/* Form of a word; 0xFFFFFFFF when none. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_or1k_find_form(uint32_t word);

CDISASM_API uint32_t CDISASM_CALL cdisasm_or1k_form_count(void);
CDISASM_API const cdisasm_or1k_form *CDISASM_CALL cdisasm_or1k_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_or1k_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_or1k_name_count(void);
/* Bits of the word an operand kind reads (CDISASM_OR1K_OPK_*). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_or1k_operand_kind_bits(uint32_t kind);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it: "l.addi r1,r1,-4",
 * "l.sw 8(r1),r9", "l.j 0x2000", "lf.add.d r3,r4,r5,r6,r7,r9".
 * Options are reserved (pass 0). */
CDISASM_API size_t CDISASM_CALL cdisasm_or1k_format(const cdisasm_or1k_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_or1k_format_operand(const cdisasm_or1k_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                           size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
