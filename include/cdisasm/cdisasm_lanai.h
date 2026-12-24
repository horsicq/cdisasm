/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_LANAI_H
#define CDISASM_CDISASM_LANAI_H

/* Lanai (Google's 32-bit big-endian RISC): every instruction LLVM 21's
 * Lanai back end decodes (RI/RR ALU with flags and conditions, RM/RRM/SLS/
 * SPLS loads and stores, BR/BRR branches, SCC, SLI, popc/leadz/trailz)
 * with the aliases llvm-objdump prints (mov, nop, log_N).
 *
 * The form table (tools/data/lanai/lanai_forms.txt) was derived by probing
 * llvm-objdump as a black box; tools/validation/lanai_llvm_diff.py checks
 * this decoder against it. LLVM has one Lanai CPU and no features. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_lanai_cpu_id;

#ifndef CDISASM_CPU_GROUP_LANAI
#define CDISASM_CPU_GROUP_LANAI UINT32_C(0x00140000)
#endif

#define CDISASM_LANAI_CPU_GENERIC (CDISASM_CPU_GROUP_LANAI | UINT32_C(0)) /* "lanai" (also "generic"): the only Lanai CPU */
#define CDISASM_LANAI_CPU_COUNT 1u

/* Operand kinds of the form table (CDISASM_LANAI_OPK_*): where an operand
 * comes from and how it prints. */
#define CDISASM_LANAI_OPK_NONE 0u
#define CDISASM_LANAI_OPK_RD 1u       /* register, bits 27..23 */
#define CDISASM_LANAI_OPK_RS1 2u      /* register, bits 22..18 */
#define CDISASM_LANAI_OPK_RS2 3u      /* register, bits 15..11 */
#define CDISASM_LANAI_OPK_IMM 4u      /* bits 15..0 */
#define CDISASM_LANAI_OPK_IMMHI 5u    /* bits 15..0 << 16 */
#define CDISASM_LANAI_OPK_ANDLO 6u    /* 0xffff0000 | bits 15..0 */
#define CDISASM_LANAI_OPK_ANDHI 7u    /* bits 15..0 << 16 | 0xffff */
#define CDISASM_LANAI_OPK_SHIFT 8u    /* bits 15..0, signed */
#define CDISASM_LANAI_OPK_MEMRM 9u    /* rs1, P/Q (17, 16), 16-bit signed offset */
#define CDISASM_LANAI_OPK_MEMSPLS2 10u /* rs1, P/Q (11, 10), 10-bit signed offset, halfword */
#define CDISASM_LANAI_OPK_MEMSPLS1 11u /* the same, byte */
#define CDISASM_LANAI_OPK_MEMRRM 12u  /* rs1, P/Q (17, 16), rs2, ALU operation */
#define CDISASM_LANAI_OPK_ADDR 13u    /* [bits 22..18 << 16 | bits 15..0] */
#define CDISASM_LANAI_OPK_CONST21 14u /* bits 22..18 << 16 | bits 15..0 */
#define CDISASM_LANAI_OPK_TARGET 15u  /* bits 24..2 << 2: absolute branch target */
#define CDISASM_LANAI_OPK_ROFF 16u    /* bits 15..2 << 2 (BRR) */
#define CDISASM_LANAI_OPK_JR 17u      /* "rs1 add rs2": or rs1, rs2, %pc printed as a register branch */

/* Decoded operand types. */
#define CDISASM_LANAI_OP_NONE 0u
#define CDISASM_LANAI_OP_REG 1u    /* reg */
#define CDISASM_LANAI_OP_IMM 2u    /* value (unsigned, printed in hexadecimal) */
#define CDISASM_LANAI_OP_SIMM 3u   /* value (signed, printed in signed hexadecimal) */
#define CDISASM_LANAI_OP_MEM 4u    /* reg (base), index (RRM), value (offset), mem_mode, alu, size */
#define CDISASM_LANAI_OP_ADDR 5u   /* value: absolute address, printed [0x...] */
#define CDISASM_LANAI_OP_TARGET 6u /* value: absolute branch target */
#define CDISASM_LANAI_OP_ROFF 7u   /* value: BRR offset */
#define CDISASM_LANAI_OP_JR 8u     /* reg (rs1) and index (rs2): the target is rs1 | rs2 */

/* mem_mode: P/Q bits. */
#define CDISASM_LANAI_MEM_BASE 0u   /* P=0 Q=0: [base], offset ignored (prints 0[%rN]; RRM: [%rN op %r0]) */
#define CDISASM_LANAI_MEM_POST 1u   /* P=0 Q=1: offset[%rN*], base updated after */
#define CDISASM_LANAI_MEM_OFFSET 2u /* P=1 Q=0: offset[%rN] */
#define CDISASM_LANAI_MEM_PRE 3u    /* P=1 Q=1: offset[*%rN], base updated before */

/* alu of an RRM memory operand: 0 add .. 6 xor, 7 sh, 8 sha. */
#define CDISASM_LANAI_ALU_SH 7u
#define CDISASM_LANAI_ALU_SHA 8u

/* Form flags. */
#define CDISASM_LANAI_FORM_BRANCH 0x01u
#define CDISASM_LANAI_FORM_CONDITIONAL 0x02u
#define CDISASM_LANAI_FORM_LOAD 0x04u
#define CDISASM_LANAI_FORM_STORE 0x08u

/* Instruction flags. */
#define CDISASM_LANAI_FLAG_BRANCH 0x01u      /* BR / BRR */
#define CDISASM_LANAI_FLAG_CONDITIONAL 0x02u /* conditional branch */
#define CDISASM_LANAI_FLAG_RELATIVE 0x04u    /* BRR: the offset is relative */
#define CDISASM_LANAI_FLAG_INDIRECT 0x40u    /* register branch (JR operand) */
#define CDISASM_LANAI_FLAG_WRITES_PC 0x08u   /* an ALU operation, mov or load with %pc as destination (a jump) */
#define CDISASM_LANAI_FLAG_LOAD 0x10u
#define CDISASM_LANAI_FLAG_STORE 0x20u

#define CDISASM_LANAI_MAX_OPERANDS 3u

typedef struct cdisasm_lanai_operand {
    uint8_t type;     /* CDISASM_LANAI_OP_* */
    uint8_t reg;      /* register; MEM: base */
    uint8_t index;    /* MEM (RRM): rs2 */
    uint8_t mem_mode; /* MEM: CDISASM_LANAI_MEM_* */
    uint8_t alu;      /* MEM (RRM): CDISASM_LANAI_ALU_* or 0..6; 0xFF for RM/SPLS */
    uint8_t size;     /* MEM: access size in bytes (1, 2, 4) */
    uint8_t reserved[2];
    int64_t value;    /* immediate, offset, address or target */
} cdisasm_lanai_operand;

typedef struct cdisasm_lanai_instruction {
    uint64_t address;
    uint64_t branch_target; /* BR: the absolute target */
    uint32_t word;          /* the instruction (big-endian in memory) */
    uint32_t flags;         /* CDISASM_LANAI_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t operand_count;
    uint8_t reserved[3];
    cdisasm_lanai_operand operand[CDISASM_LANAI_MAX_OPERANDS];
} cdisasm_lanai_instruction;

typedef struct cdisasm_lanai_form {
    uint32_t mask;
    uint32_t match;
    uint32_t ignored; /* bits the decoder ignores (neither opcode nor operand) */
    uint16_t name_id;
    uint8_t form_flags; /* CDISASM_LANAI_FORM_* */
    uint8_t operand_count;
    uint8_t operand_kind[CDISASM_LANAI_MAX_OPERANDS]; /* CDISASM_LANAI_OPK_* */
} cdisasm_lanai_form;

/* "lanai" ("generic"). */
CDISASM_API const char *CDISASM_CALL cdisasm_lanai_cpu_name(cdisasm_lanai_cpu_id cpu_id);
CDISASM_API cdisasm_lanai_cpu_id CDISASM_CALL cdisasm_lanai_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_lanai_cpu_decode_flag_mask(cdisasm_lanai_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one 4-byte big-endian instruction; returns 4, or 0 when invalid or truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_lanai_decode(cdisasm_lanai_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                      const cdisasm_decode_flags *flags, cdisasm_lanai_instruction *instruction);
/* Same, for the instruction word itself. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_lanai_decode_word(uint32_t word, uint64_t address, cdisasm_lanai_instruction *instruction);
/* Form of a word (0xFFFFFFFF when none). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_lanai_find_form(uint32_t word);

CDISASM_API uint32_t CDISASM_CALL cdisasm_lanai_form_count(void);
CDISASM_API const cdisasm_lanai_form *CDISASM_CALL cdisasm_lanai_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_lanai_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_lanai_name_count(void);
/* RRM ALU operation names: "add" .. "xor", "sh", "sha"; NULL when out of range. */
CDISASM_API const char *CDISASM_CALL cdisasm_lanai_alu_name(uint32_t alu);
/* Condition names by code 0..15: "t", "f", "ugt", "ule", "ult", "uge", "ne", "eq", "vc", "vs", "pl", "mi", "ge", "lt", "gt", "le". */
CDISASM_API const char *CDISASM_CALL cdisasm_lanai_condition_name(uint32_t condition);

/* Formatting (USE_DISASM_FORMAT), as llvm-objdump prints it:
 * "add %r1, 0x10000, %r3", "ld -4[*%r6], %r3", "st.b %r3, [%r6 add %r7]".
 * Lanai has no alternative styles in LLVM; options are reserved (pass 0). */
CDISASM_API size_t CDISASM_CALL cdisasm_lanai_format(const cdisasm_lanai_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_lanai_format_operand(const cdisasm_lanai_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                            size_t capacity);
/* "%r0", "%r1", "%pc", "%r3", "%sp", "%fp", "%r6", "%r7", "%rv", "%r9", "%rr1", "%rr2", "%r12".."%r14", "%rca", "%r16".."%r31". */
CDISASM_API const char *CDISASM_CALL cdisasm_lanai_register_name(uint32_t reg);

#ifdef __cplusplus
}
#endif

#endif
