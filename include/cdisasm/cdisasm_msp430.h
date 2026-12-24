/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_MSP430_H
#define CDISASM_CDISASM_MSP430_H

/* Texas Instruments MSP430: the 16-bit MSP430 CPU instruction set (27 core
 * instructions with every addressing mode and the constant generators),
 * printed as LLVM 21's MSP430 back end prints it, with its emulated
 * instructions (ret, pop, br, clr, inc, tst, setc, eint, ...).
 *
 * An instruction is one 16-bit little-endian word and up to two extension
 * words (source first). The form table (tools/data/msp430/msp430_opcodes.txt)
 * holds the encodings of TI's family user's guides; the text was found by
 * probing llvm-objdump as a black box, and
 * tools/validation/msp430_llvm_diff.py checks every first word against it.
 *
 * Not decoded: the MSP430X (CPUX) extension words and 20-bit instructions
 * (0x0000-0x0FFF, 0x1380-0x13FF, 0x1400-0x1FFF): LLVM 21 decodes none of
 * them, for any CPU, so there is no oracle; they are invalid here. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_msp430_cpu_id;

#ifndef CDISASM_CPU_GROUP_MSP430
#define CDISASM_CPU_GROUP_MSP430 UINT32_C(0x00100000)
#endif

/* CPU ids: LLVM's MSP430 CPUs. LLVM 21 decodes the same instructions for
 * both (it has no MSP430X instructions); the id is kept for callers. */
#define CDISASM_MSP430_CPU_MSP430 (CDISASM_CPU_GROUP_MSP430 | UINT32_C(0))  /* "msp430" (also "generic") */
#define CDISASM_MSP430_CPU_MSP430X (CDISASM_CPU_GROUP_MSP430 | UINT32_C(1)) /* "msp430x": the MSP430 instructions of an MSP430X CPU */
#define CDISASM_MSP430_CPU_COUNT 2u

/* Operand kinds of a form (how the first word's fields are read). */
#define CDISASM_MSP430_KIND_SRC 1u  /* format I source: register bits 11..8, As bits 5..4 */
#define CDISASM_MSP430_KIND_DST 2u  /* format I destination: register bits 3..0, Ad bit 7 */
#define CDISASM_MSP430_KIND_RMW 3u  /* RRC, SWPB, RRA, SXT: register bits 3..0, As bits 5..4 */
#define CDISASM_MSP430_KIND_CALL 4u /* CALL */
#define CDISASM_MSP430_KIND_PUSH 5u /* PUSH */
#define CDISASM_MSP430_KIND_JUMP 6u /* Jxx: signed word offset, bits 9..0 */

/* Operand addressing modes (cdisasm_msp430_operand.mode). */
#define CDISASM_MSP430_MODE_NONE 0u
#define CDISASM_MSP430_MODE_REGISTER 1u  /* rN */
#define CDISASM_MSP430_MODE_INDEXED 2u   /* X(rN): value = X (signed 16-bit) */
#define CDISASM_MSP430_MODE_SYMBOLIC 3u  /* X(r0), printed "X": value = X, target = extension word address + X */
#define CDISASM_MSP430_MODE_ABSOLUTE 4u  /* &X: value = X */
#define CDISASM_MSP430_MODE_INDIRECT 5u  /* @rN */
#define CDISASM_MSP430_MODE_POSTINC 6u   /* @rN+ */
#define CDISASM_MSP430_MODE_IMMEDIATE 7u /* #X from an extension word (@r0+): value = X (unsigned 16-bit) */
#define CDISASM_MSP430_MODE_CONSTANT 8u  /* #0, #1, #2, #4, #8, #-1 from the constant generators r2/r3 */
#define CDISASM_MSP430_MODE_JUMP 9u      /* value = byte offset from the instruction (2 + 2 * offset), target = address + value */

/* Instruction flags. */
#define CDISASM_MSP430_FLAG_BRANCH 0x01u      /* transfers control: Jxx, CALL, RETI, and MOV/BR/RET with destination r0 */
#define CDISASM_MSP430_FLAG_CONDITIONAL 0x02u /* Jxx except JMP */
#define CDISASM_MSP430_FLAG_CALL 0x04u
#define CDISASM_MSP430_FLAG_RETURN 0x08u      /* RETI, RET */
#define CDISASM_MSP430_FLAG_INDIRECT 0x10u    /* CALL, and a write to r0 other than RET */
#define CDISASM_MSP430_FLAG_BYTE 0x20u        /* .b: byte operation */

#define CDISASM_MSP430_MAX_OPERANDS 2u

typedef struct cdisasm_msp430_operand {
    uint8_t mode; /* CDISASM_MSP430_MODE_* */
    uint8_t reg;  /* register, 0-15 (r0 PC, r1 SP, r2 SR/CG1, r3 CG2) */
    uint8_t as;   /* the As (or Ad) bits */
    uint8_t reserved;
    int64_t value;
    uint64_t target; /* SYMBOLIC, JUMP */
} cdisasm_msp430_operand;

typedef struct cdisasm_msp430_instruction {
    uint64_t address;
    uint64_t branch_target; /* JUMP target */
    uint16_t word[3];       /* first word and extension words */
    uint16_t form_id;
    uint16_t name_id;
    uint16_t alias_id; /* index + 1 into cdisasm_msp430_aliases(); 0 = none */
    uint32_t flags;    /* CDISASM_MSP430_FLAG_* */
    uint8_t length;    /* 2, 4 or 6 bytes */
    uint8_t operand_count;
    uint8_t reserved[2];
    cdisasm_msp430_operand operand[CDISASM_MSP430_MAX_OPERANDS];
} cdisasm_msp430_instruction;

typedef struct cdisasm_msp430_form {
    uint16_t mask; /* fixed bits of the first word */
    uint16_t match;
    uint16_t name_id;
    uint8_t has_byte; /* bit 6 selects .b */
    uint8_t flags;    /* CDISASM_MSP430_FLAG_* */
    uint8_t operand_count;
    uint8_t kind[CDISASM_MSP430_MAX_OPERANDS]; /* CDISASM_MSP430_KIND_* */
    uint8_t reserved;
} cdisasm_msp430_form;

/* An alias applies when (first word & mask) == match; the first alias that
 * applies wins. name_id 0xFFFF: no alias (the form prints as itself). */
typedef struct cdisasm_msp430_alias {
    uint16_t mask;
    uint16_t match;
    uint16_t name_id;
    uint16_t form_id;
    uint8_t operand_count;
    uint8_t operand[CDISASM_MSP430_MAX_OPERANDS];
    uint8_t reserved;
} cdisasm_msp430_alias;

/* "msp430" (also "generic"), "msp430x". */
CDISASM_API const char *CDISASM_CALL cdisasm_msp430_cpu_name(cdisasm_msp430_cpu_id cpu_id);
CDISASM_API cdisasm_msp430_cpu_id CDISASM_CALL cdisasm_msp430_cpu_from_name(const char *name);

CDISASM_API cdisasm_status CDISASM_CALL cdisasm_msp430_cpu_decode_flag_mask(cdisasm_msp430_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length (2, 4 or 6), or 0 when the
 * words are invalid or truncated, or the CPU is not an MSP430 CPU. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_msp430_decode(cdisasm_msp430_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                       uint64_t address, const cdisasm_decode_flags *flags, cdisasm_msp430_instruction *instruction);
/* Form of a first word (0xFFFFFFFF when none). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_msp430_find_form(uint32_t first_word);
/* 1 when the addressing mode (as, reg) is valid for the operand kind, as LLVM decodes it. */
CDISASM_API int CDISASM_CALL cdisasm_msp430_mode_valid(uint32_t kind, uint32_t as, uint32_t reg);

CDISASM_API uint32_t CDISASM_CALL cdisasm_msp430_form_count(void);
CDISASM_API const cdisasm_msp430_form *CDISASM_CALL cdisasm_msp430_forms(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_msp430_alias_count(void);
CDISASM_API const cdisasm_msp430_alias *CDISASM_CALL cdisasm_msp430_aliases(void);
CDISASM_API const char *CDISASM_CALL cdisasm_msp430_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_msp430_name_count(void);

/* Formatting (USE_DISASM_FORMAT), as llvm-objdump prints it:
 * "mov #4660, r15", "add.b @r4+, 2(r5)", "mov &512, r4", "jne $+10",
 * "call #4660", "ret", "pop r10". Numbers in decimal: extension-word
 * immediates unsigned, indexes, absolute and symbolic addresses signed. */
#define CDISASM_MSP430_FORMAT_NO_ALIASES 0x02u /* "mov @r1+, r0", not "ret" */
#define CDISASM_MSP430_FORMAT_TARGET 0x04u     /* jump operands as absolute hexadecimal targets */
#define CDISASM_MSP430_FORMAT_REGNAMES 0x08u   /* pc, sp, sr, cg for r0-r3 */
CDISASM_API size_t CDISASM_CALL cdisasm_msp430_format(const cdisasm_msp430_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_msp430_format_operand(const cdisasm_msp430_instruction *instruction, uint32_t index, uint32_t options,
                                                             char *text, size_t capacity);
CDISASM_API const char *CDISASM_CALL cdisasm_msp430_register_name(uint32_t reg, uint32_t options);

#ifdef __cplusplus
}
#endif

#endif
