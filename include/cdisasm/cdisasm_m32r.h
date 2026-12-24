/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_M32R_H
#define CDISASM_CDISASM_M32R_H

/* Renesas M32R family (M32R, M32RX, M32R2): every instruction GNU objdump
 * 2.47 decodes, printed as objdump prints it.
 *
 * Code is a sequence of 32-bit words. A word with bit 31 set is one 32-bit
 * instruction; otherwise it holds two 16-bit instructions, the second of
 * which is executed in parallel with the first when bit 15 is set ("a || b")
 * and after it otherwise ("a -> b"). One decode reads one word and yields
 * one or two slots; the text is the whole word, as objdump prints it.
 *
 * Byte order: big-endian by default (the M32R default); mode
 * CDISASM_M32R_MODE_LITTLE reads the word little-endian (objdump -EL: the
 * whole 32-bit word is byte-reversed).
 *
 * The form table (tools/data/m32r/m32r_forms.txt) was written from the
 * Renesas software manuals and checked against objdump as a black box
 * (tools/validation/m32r_objdump_diff.py). objdump decodes every form for
 * every machine (m32r, m32rx, m32r2); cdisasm does the same, and with
 * CDISASM_M32R_MODE_STRICT rejects the forms the CPU's assembler does not
 * accept (cdisasm_m32r_form.cpus). */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_m32r_cpu_id;

#ifndef CDISASM_CPU_GROUP_M32R
#define CDISASM_CPU_GROUP_M32R UINT32_C(0x00230000)
#endif

#define CDISASM_M32R_CPU_M32R (CDISASM_CPU_GROUP_M32R | UINT32_C(0))  /* "m32r" */
#define CDISASM_M32R_CPU_M32RX (CDISASM_CPU_GROUP_M32R | UINT32_C(1)) /* "m32rx" */
#define CDISASM_M32R_CPU_M32R2 (CDISASM_CPU_GROUP_M32R | UINT32_C(2)) /* "m32r2" */
#define CDISASM_M32R_CPU_COUNT 3u

/* mode bits */
#define CDISASM_M32R_MODE_LITTLE 0x1u /* little-endian words */
#define CDISASM_M32R_MODE_STRICT 0x2u /* only the forms of the CPU (as its assembler accepts them) */

/* cdisasm_m32r_form.cpus bits */
#define CDISASM_M32R_CPUBIT_M32R 0x1u
#define CDISASM_M32R_CPUBIT_M32RX 0x2u
#define CDISASM_M32R_CPUBIT_M32R2 0x4u

/* Operand kinds of the form table (see m32r_forms.txt). */
#define CDISASM_M32R_OPK_NONE 0u
#define CDISASM_M32R_OPK_R1 1u
#define CDISASM_M32R_OPK_R2 2u
#define CDISASM_M32R_OPK_C1 3u
#define CDISASM_M32R_OPK_C2 4u
#define CDISASM_M32R_OPK_AT2 5u
#define CDISASM_M32R_OPK_ATP2 6u
#define CDISASM_M32R_OPK_ATI2 7u
#define CDISASM_M32R_OPK_ATD2 8u
#define CDISASM_M32R_OPK_DISP16 9u
#define CDISASM_M32R_OPK_ACCD 10u
#define CDISASM_M32R_OPK_ACCS 11u
#define CDISASM_M32R_OPK_ACC7 12u
#define CDISASM_M32R_OPK_IMM1 13u
#define CDISASM_M32R_OPK_BIT3 14u
#define CDISASM_M32R_OPK_IMM4 15u
#define CDISASM_M32R_OPK_UIMM5 16u
#define CDISASM_M32R_OPK_UIMM8 17u
#define CDISASM_M32R_OPK_SIMM8 18u
#define CDISASM_M32R_OPK_SIMM16 19u
#define CDISASM_M32R_OPK_UIMM16 20u
#define CDISASM_M32R_OPK_UIMM24 21u
#define CDISASM_M32R_OPK_DISP8 22u
#define CDISASM_M32R_OPK_DISP16B 23u
#define CDISASM_M32R_OPK_DISP24 24u

/* Decoded operand types. */
#define CDISASM_M32R_OP_NONE 0u
#define CDISASM_M32R_OP_REG 1u    /* reg: 0..15 (13 fp, 14 lr, 15 sp) */
#define CDISASM_M32R_OP_CREG 2u   /* reg: control register 0..15 */
#define CDISASM_M32R_OP_ACC 3u    /* reg: accumulator 0..3 (2, 3 print "???") */
#define CDISASM_M32R_OP_IMM 4u    /* value, printed #0x... */
#define CDISASM_M32R_OP_SIMM 5u   /* value, printed #N (signed decimal) */
#define CDISASM_M32R_OP_CONST 6u  /* value, printed 0x... (ld24) */
#define CDISASM_M32R_OP_MEM 7u    /* reg (base), mem_mode, value (displacement) */
#define CDISASM_M32R_OP_TARGET 8u /* value: absolute branch target */

/* mem_mode */
#define CDISASM_M32R_MEM_PLAIN 0u /* @R */
#define CDISASM_M32R_MEM_POSTINC 1u /* @R+ */
#define CDISASM_M32R_MEM_PREINC 2u  /* @+R */
#define CDISASM_M32R_MEM_PREDEC 3u  /* @-R */
#define CDISASM_M32R_MEM_DISP 4u    /* @(disp,R) */

/* Form flags. */
#define CDISASM_M32R_FORM_BRANCH 0x01u
#define CDISASM_M32R_FORM_CONDITIONAL 0x02u
#define CDISASM_M32R_FORM_CALL 0x04u
#define CDISASM_M32R_FORM_INDIRECT 0x08u
#define CDISASM_M32R_FORM_LOAD 0x10u
#define CDISASM_M32R_FORM_STORE 0x20u
#define CDISASM_M32R_FORM_TRAP 0x40u

/* Slot flags: the form flags, plus */
#define CDISASM_M32R_FLAG_RETURN 0x100u /* jmp lr */

/* Instruction flags. */
#define CDISASM_M32R_INSN_PAIR 0x1u     /* two 16-bit slots */
#define CDISASM_M32R_INSN_PARALLEL 0x2u /* ... executed in parallel (bit 15 of the word) */

#define CDISASM_M32R_MAX_OPERANDS 3u

typedef struct cdisasm_m32r_operand {
    uint8_t type;     /* CDISASM_M32R_OP_* */
    uint8_t reg;      /* register, accumulator or memory base */
    uint8_t mem_mode; /* MEM: CDISASM_M32R_MEM_* */
    uint8_t reserved[5];
    int64_t value; /* immediate, displacement or target */
} cdisasm_m32r_operand;

typedef struct cdisasm_m32r_slot {
    uint64_t address;       /* of the slot (word address, +2 for the second slot) */
    uint64_t branch_target; /* direct branches */
    uint32_t bits;          /* the instruction: 16 bits (without the parallel bit) or 32 */
    uint32_t flags;         /* CDISASM_M32R_FORM_* | CDISASM_M32R_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t size; /* 2 or 4 */
    uint8_t operand_count;
    uint8_t reserved[2];
    cdisasm_m32r_operand operand[CDISASM_M32R_MAX_OPERANDS];
} cdisasm_m32r_slot;

typedef struct cdisasm_m32r_instruction {
    uint64_t address;
    uint32_t word;  /* the 32-bit word (bit 31 set: a 32-bit instruction) */
    uint32_t flags; /* CDISASM_M32R_INSN_* */
    uint8_t slot_count;
    uint8_t reserved[7];
    cdisasm_m32r_slot slot[2];
} cdisasm_m32r_instruction;

typedef struct cdisasm_m32r_form {
    uint32_t mask;  /* 16-bit forms: in the high halfword */
    uint32_t match;
    uint32_t ignored; /* bits the decoder ignores (neither opcode nor operand) */
    uint16_t name_id;
    uint8_t size;  /* 2 or 4 */
    uint8_t cpus;  /* CDISASM_M32R_CPUBIT_* */
    uint8_t form_flags; /* CDISASM_M32R_FORM_* */
    uint8_t operand_count;
    uint8_t operand_kind[CDISASM_M32R_MAX_OPERANDS]; /* CDISASM_M32R_OPK_* */
} cdisasm_m32r_form;

/* "m32r", "m32rx", "m32r2". */
CDISASM_API const char *CDISASM_CALL cdisasm_m32r_cpu_name(cdisasm_m32r_cpu_id cpu_id);
CDISASM_API cdisasm_m32r_cpu_id CDISASM_CALL cdisasm_m32r_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_m32r_cpu_decode_flag_mask(cdisasm_m32r_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one 4-byte word; returns 4, or 0 when truncated or when a slot is
 * invalid (objdump prints "*unknown*" for it). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_m32r_decode(cdisasm_m32r_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                     const cdisasm_decode_flags *flags, cdisasm_m32r_instruction *instruction);
/* The same for the word value itself (mode: CDISASM_M32R_MODE_STRICT only matters). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_m32r_decode_word(cdisasm_m32r_cpu_id cpu_id, uint32_t mode, uint32_t word, uint64_t address,
                                                          cdisasm_m32r_instruction *instruction);
/* One instruction: a 16-bit one (bits < 0x8000; address: of the slot) or a
 * 32-bit one (bit 31 set). Returns its size (2 or 4), 0 when invalid. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_m32r_decode_slot(cdisasm_m32r_cpu_id cpu_id, uint32_t mode, uint32_t bits, uint64_t address,
                                                          cdisasm_m32r_slot *slot);
/* Form of a 16-bit instruction (bits < 0x8000) or a 32-bit word; 0xFFFFFFFF when none. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_m32r_find_form(uint32_t bits);

CDISASM_API uint32_t CDISASM_CALL cdisasm_m32r_form_count(void);
CDISASM_API const cdisasm_m32r_form *CDISASM_CALL cdisasm_m32r_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_m32r_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_m32r_name_count(void);
/* CDISASM_M32R_CPUBIT_* of a CPU; 0 when unknown. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_m32r_cpu_bit(cdisasm_m32r_cpu_id cpu_id);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it: "ld24 r3,0x123456",
 * "nop -> add r1,r2", "mv r0,r1 || nop", "st r1,@-sp", "ld r0,@(4,fp)".
 * Options are reserved (pass 0). */
CDISASM_API size_t CDISASM_CALL cdisasm_m32r_format(const cdisasm_m32r_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_m32r_format_slot(const cdisasm_m32r_slot *slot, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_m32r_format_operand(const cdisasm_m32r_slot *slot, uint32_t index, uint32_t options, char *text, size_t capacity);
/* Names (also without USE_DISASM_FORMAT): "r0".."r12", "fp", "lr", "sp". */
CDISASM_API const char *CDISASM_CALL cdisasm_m32r_register_name(uint32_t reg);
/* "psw", "cbr", "spi", "spu", "cr4", "evb", "bpc", "cr7", "bbpsw", "cr9".."cr13", "bbpc", "cr15". */
CDISASM_API const char *CDISASM_CALL cdisasm_m32r_control_register_name(uint32_t reg);
/* "a0", "a1", "???" (2, 3). */
CDISASM_API const char *CDISASM_CALL cdisasm_m32r_accumulator_name(uint32_t acc);

#ifdef __cplusplus
}
#endif

#endif
