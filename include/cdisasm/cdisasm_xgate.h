/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_XGATE_H
#define CDISASM_CDISASM_XGATE_H

/* NXP/Freescale XGATE (the RISC co-processor of the S12X families): fixed
 * 16-bit instructions, stored big-endian. Text is GNU objdump's (binutils
 * 2.47, -m xgate): "ldb R1, (R2, #0x3)", "andl R1, #0x12", "bcc *-34",
 * "tfr R3, PC", without the " Abs* 0x..." notes objdump appends (they depend
 * on the instruction before; see xxasm/docs/xgate_coverage.md).
 *
 * The form table (tools/data/xgate/xgate_opcodes.txt) follows the XGATE block
 * guide; objdump and gas were run as black boxes
 * (tools/validation/xgate_objdump_diff.py sweeps all 65,536 words).
 *
 * Addresses are 16-bit: branch targets wrap at 64 KB. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_xgate_cpu_id;

#ifndef CDISASM_CPU_GROUP_XGATE
#define CDISASM_CPU_GROUP_XGATE UINT32_C(0x002F0000)
#endif

#define CDISASM_XGATE_CPU_XGATE (CDISASM_CPU_GROUP_XGATE | UINT32_C(0)) /* "xgate" (also "m9s12xg", "s12xgate", "generic") */
#define CDISASM_XGATE_CPU_COUNT 1u

/* Operand kinds. */
#define CDISASM_XGATE_KIND_NONE 0u
#define CDISASM_XGATE_KIND_REG 1u      /* reg: R0-R7 */
#define CDISASM_XGATE_KIND_CCR 2u
#define CDISASM_XGATE_KIND_PC 3u
#define CDISASM_XGATE_KIND_IMM 4u      /* #value */
#define CDISASM_XGATE_KIND_MEM_OFF 5u  /* (reg, #value) */
#define CDISASM_XGATE_KIND_MEM_IDX 6u  /* (reg, index) */
#define CDISASM_XGATE_KIND_MEM_INC 7u  /* (reg, index+) */
#define CDISASM_XGATE_KIND_MEM_DEC 8u  /* (reg, -index) */
#define CDISASM_XGATE_KIND_REL 9u      /* value = target, offset = target - instruction address */
#define CDISASM_XGATE_KIND_COUNT 10u

/* Form operand tokens (cdisasm_xgate_form.token[]). */
#define CDISASM_XGATE_TOKEN_NONE 0u
#define CDISASM_XGATE_TOKEN_RD 1u      /* bits 10..8 */
#define CDISASM_XGATE_TOKEN_RS 2u      /* bits 7..5 */
#define CDISASM_XGATE_TOKEN_RT 3u      /* bits 4..2 */
#define CDISASM_XGATE_TOKEN_CCR 4u
#define CDISASM_XGATE_TOKEN_PC 5u
#define CDISASM_XGATE_TOKEN_IMM3 6u    /* bits 10..8 */
#define CDISASM_XGATE_TOKEN_IMM4 7u    /* bits 7..4 */
#define CDISASM_XGATE_TOKEN_IMM8 8u    /* bits 7..0 */
#define CDISASM_XGATE_TOKEN_MEM_OFF 9u /* (RS, #bits 4..0) */
#define CDISASM_XGATE_TOKEN_MEM_IDX 10u
#define CDISASM_XGATE_TOKEN_MEM_INC 11u
#define CDISASM_XGATE_TOKEN_MEM_DEC 12u
#define CDISASM_XGATE_TOKEN_REL9 13u
#define CDISASM_XGATE_TOKEN_REL10 14u
#define CDISASM_XGATE_TOKEN_COUNT 15u

/* Instruction flags. */
#define CDISASM_XGATE_FLAG_BRANCH 0x01u      /* transfers control */
#define CDISASM_XGATE_FLAG_CONDITIONAL 0x02u /* Bcc */
#define CDISASM_XGATE_FLAG_CALL 0x04u        /* JAL */
#define CDISASM_XGATE_FLAG_RETURN 0x08u      /* RTS */
#define CDISASM_XGATE_FLAG_INDIRECT 0x10u    /* JAL RD */
#define CDISASM_XGATE_FLAG_TRAP 0x20u        /* BRK */

#define CDISASM_XGATE_MAX_OPERANDS 3u

typedef struct cdisasm_xgate_operand {
    uint8_t kind;  /* CDISASM_XGATE_KIND_* */
    uint8_t reg;   /* REG, MEM_*: 0-7 */
    uint8_t index; /* MEM_IDX, MEM_INC, MEM_DEC: 0-7 */
    uint8_t reserved;
    uint16_t value; /* IMM, MEM_OFF, REL (target) */
    int16_t offset; /* REL: target - instruction address (2 + 2 * displacement) */
} cdisasm_xgate_operand;

typedef struct cdisasm_xgate_instruction {
    uint64_t address;
    uint64_t branch_target; /* REL target (0 when none) */
    cdisasm_xgate_cpu_id cpu_id;
    uint32_t flags; /* CDISASM_XGATE_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint16_t word;
    uint8_t bytes[2];
    uint8_t length; /* 2 */
    uint8_t operand_count;
    uint8_t reserved[2];
    cdisasm_xgate_operand operand[CDISASM_XGATE_MAX_OPERANDS];
} cdisasm_xgate_instruction;

typedef struct cdisasm_xgate_form {
    uint16_t mask; /* fixed bits of the word */
    uint16_t match;
    uint16_t name_id;
    uint8_t flags; /* CDISASM_XGATE_FLAG_* */
    uint8_t token_count;
    uint8_t token[CDISASM_XGATE_MAX_OPERANDS]; /* CDISASM_XGATE_TOKEN_* */
} cdisasm_xgate_form;

CDISASM_API const char *CDISASM_CALL cdisasm_xgate_cpu_name(cdisasm_xgate_cpu_id cpu_id);
CDISASM_API cdisasm_xgate_cpu_id CDISASM_CALL cdisasm_xgate_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_xgate_cpu_decode_flag_mask(cdisasm_xgate_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction (2 bytes, big-endian); returns 2, or 0 when the
 * word is not an instruction, fewer than 2 bytes are given, or the CPU is
 * not an XGATE CPU. mode is reserved (0). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_xgate_decode(cdisasm_xgate_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                      uint64_t address, const cdisasm_decode_flags *flags, cdisasm_xgate_instruction *instruction);
/* Form of a word; 0xFFFFFFFF when it is not an instruction. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_xgate_find_form(uint32_t word);

CDISASM_API uint32_t CDISASM_CALL cdisasm_xgate_form_count(void);
CDISASM_API const cdisasm_xgate_form *CDISASM_CALL cdisasm_xgate_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_xgate_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_xgate_name_count(void);
/* Name id of a mnemonic (lower case); 0xFFFFFFFF when unknown. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_xgate_name_id(const char *name);

/* Formatting (USE_DISASM_FORMAT). Default: objdump -m xgate: upper-case
 * registers, immediates as "#0x12" (8-bit and shift counts with two digits),
 * branch operands as "*N" with N = target - instruction address. */
#define CDISASM_XGATE_FORMAT_M9S12XG 0x01u /* objdump -m m9s12xg: shift counts as "#0xf", branch operands as the target "0x8002" */
#define CDISASM_XGATE_FORMAT_ALIASES 0x02u /* the manual's aliases: mov, com, neg, tst, cmp, cpc (objdump prints none) */
CDISASM_API size_t CDISASM_CALL cdisasm_xgate_format(const cdisasm_xgate_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_xgate_format_operand(const cdisasm_xgate_instruction *instruction, uint32_t index, uint32_t options,
                                                            char *text, size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
