/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_CRIS_H
#define CDISASM_CDISASM_CRIS_H

/* Axis CRIS: v0..v10 (ETRAX 1..100LX), the common subset of v10 and v32,
 * and CRISv32 (ETRAX FS / ARTPEC-3): every instruction GNU objdump 2.47
 * decodes, printed as objdump prints it (-m cris, -m cris:common_v10_v32,
 * -m crisv32; registers with the "$" prefix).
 *
 * Code is little-endian 16-bit opcode words, followed by the immediate or
 * branch offset an instruction takes (1..4 bytes, rounded up to a word).
 * On v0..v10 (and the common CPU) the address prefixes bdap, biap and dip
 * modify the memory operand of the next instruction: one decode then reads
 * the prefix and that instruction, and the text is the pair, as objdump
 * prints it ("move.d [$r1+4],$r3"). A prefix that is not followed by an
 * instruction with a memory operand decodes (and prints) alone.
 *
 * The form table (tools/data/cris/cris_forms.txt) was written from the Axis
 * programmer's manuals and checked against objdump as a black box
 * (tools/validation/cris_objdump_diff.py). */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_cris_cpu_id;

#ifndef CDISASM_CPU_GROUP_CRIS
#define CDISASM_CPU_GROUP_CRIS UINT32_C(0x00220000)
#endif

#define CDISASM_CRIS_CPU_V0_V10 (CDISASM_CPU_GROUP_CRIS | UINT32_C(0))        /* "cris" (v0..v10) */
#define CDISASM_CRIS_CPU_COMMON_V10_V32 (CDISASM_CPU_GROUP_CRIS | UINT32_C(1)) /* "cris:common_v10_v32" */
#define CDISASM_CRIS_CPU_V32 (CDISASM_CPU_GROUP_CRIS | UINT32_C(2))           /* "crisv32" */
#define CDISASM_CRIS_CPU_COUNT 3u

/* mode bits (reserved: pass 0) */

/* cdisasm_cris_form.cpus bits */
#define CDISASM_CRIS_CPUBIT_V0_V10 0x1u
#define CDISASM_CRIS_CPUBIT_COMMON_V10_V32 0x2u
#define CDISASM_CRIS_CPUBIT_V32 0x4u

/* Operand kinds of the form table (see cris_forms.txt). */
#define CDISASM_CRIS_OPK_NONE 0u
#define CDISASM_CRIS_OPK_R0 1u
#define CDISASM_CRIS_OPK_R12 2u
#define CDISASM_CRIS_OPK_RS12 3u
#define CDISASM_CRIS_OPK_P12 4u
#define CDISASM_CRIS_OPK_S12 5u
#define CDISASM_CRIS_OPK_ACR 6u
#define CDISASM_CRIS_OPK_M 7u
#define CDISASM_CRIS_OPK_MI 8u
#define CDISASM_CRIS_OPK_O8 9u
#define CDISASM_CRIS_OPK_U6 10u
#define CDISASM_CRIS_OPK_S6 11u
#define CDISASM_CRIS_OPK_U5 12u
#define CDISASM_CRIS_OPK_U4 13u
#define CDISASM_CRIS_OPK_BR8 14u
#define CDISASM_CRIS_OPK_BR16 15u
#define CDISASM_CRIS_OPK_BR32 16u
#define CDISASM_CRIS_OPK_LAPCQ 17u
#define CDISASM_CRIS_OPK_FLAGS 18u

/* Form flags. */
#define CDISASM_CRIS_FORM_BRANCH 0x0001u
#define CDISASM_CRIS_FORM_CONDITIONAL 0x0002u
#define CDISASM_CRIS_FORM_CALL 0x0004u
#define CDISASM_CRIS_FORM_JUMP 0x0008u
#define CDISASM_CRIS_FORM_RETURN 0x0010u
#define CDISASM_CRIS_FORM_TRAP 0x0020u
#define CDISASM_CRIS_FORM_SIGNED 0x0040u /* immediates print as signed decimal */
#define CDISASM_CRIS_FORM_STORE 0x0080u  /* an immediate M is printed, not consumed (objdump) */
#define CDISASM_CRIS_FORM_BUG 0x0100u    /* an immediate M prints "bug0x2a" (objdump) */
#define CDISASM_CRIS_FORM_PREFIX_Q 0x0200u    /* bdap OFFSET,Rd */
#define CDISASM_CRIS_FORM_PREFIX_BDAP 0x0400u /* bdap.S M,Rd */
#define CDISASM_CRIS_FORM_PREFIX_BIAP 0x0800u /* biap.S Rs,Rd */
#define CDISASM_CRIS_FORM_PREFIX_DIP 0x1000u  /* dip M */
#define CDISASM_CRIS_FORM_PREFIX 0x1E00u
#define CDISASM_CRIS_FORM_ALIAS 0x4000u /* an alias not used after a prefix (pop) */
#define CDISASM_CRIS_FORM_PAIR 0x8000u  /* only the instruction of a prefix pair (push) */
#define CDISASM_CRIS_FORM_THREE 0x2000u /* after a prefix, mode [Rs]: Rs is a third operand (the destination) */

/* Decoded operand types. */
#define CDISASM_CRIS_OP_NONE 0u
#define CDISASM_CRIS_OP_REG 1u    /* reg 0..15; size: suffix (RS12: "$r0.b") or 0 */
#define CDISASM_CRIS_OP_SREG 2u   /* special register 0..15 */
#define CDISASM_CRIS_OP_SUPREG 3u /* v32 support register $s0..$s15 */
#define CDISASM_CRIS_OP_IMM 4u    /* value, hexadecimal */
#define CDISASM_CRIS_OP_SIMM 5u   /* value, signed decimal */
#define CDISASM_CRIS_OP_MEM 6u    /* see mem */
#define CDISASM_CRIS_OP_TARGET 7u /* value: absolute address */
#define CDISASM_CRIS_OP_FLAGS 8u  /* value: flag bits (bit 0 c, v, z, n, x, i, b/u, m/p) */
#define CDISASM_CRIS_OP_BUG 9u    /* objdump's "bug0x2a" (immediate with no meaning) */
#define CDISASM_CRIS_OP_DOT 10u   /* value: offset printed as "." / ".+N" */

/* mem (OP_MEM): "[R]" / "[R+]" (R: reg) or, after a prefix, the prefix's
 * address, B being register `index` and X register `value`:
 * assign: the "[reg=...]" form (the instruction's own mode was [reg+]). */
#define CDISASM_CRIS_MEM_IND 0u     /* [reg] */
#define CDISASM_CRIS_MEM_POSTINC 1u /* [reg+] */
#define CDISASM_CRIS_MEM_OFFSET 2u  /* [B+value] (bdap offset; hex: hexadecimal) */
#define CDISASM_CRIS_MEM_INDEX 3u   /* [B+X.size] (biap) */
#define CDISASM_CRIS_MEM_MEMOFF 4u  /* [B+[X].size], [B+[X+].size] (postinc) (bdap) */
#define CDISASM_CRIS_MEM_DIP_IND 5u /* [[B]], [[B+]] (postinc) (dip) */
#define CDISASM_CRIS_MEM_ABS 6u     /* [value] (dip immediate) */

#define CDISASM_CRIS_MAX_OPERANDS 3u

typedef struct cdisasm_cris_operand {
    uint8_t type;    /* CDISASM_CRIS_OP_* */
    uint8_t reg;     /* register, or memory base / the [Rs=...] register */
    uint8_t size;    /* 1, 2, 4: register suffix, index or immediate size */
    uint8_t mem;     /* OP_MEM: CDISASM_CRIS_MEM_* */
    uint8_t index;   /* OP_MEM: index register */
    uint8_t assign;  /* OP_MEM: print "[reg=...]" */
    uint8_t postinc; /* OP_MEM MEMOFF/DIP_IND: the inner operand is [index+] */
    uint8_t hex;     /* OP_MEM OFFSET: value prints hexadecimal (else signed decimal) */
    int64_t value;   /* immediate, offset or target */
} cdisasm_cris_operand;

typedef struct cdisasm_cris_instruction {
    uint64_t address;
    uint64_t branch_target; /* direct branches */
    uint32_t flags;         /* the form's CDISASM_CRIS_FORM_* */
    uint16_t opcode;        /* the opcode word */
    uint16_t prefix;        /* the prefix's opcode word (prefix_size != 0) */
    uint16_t form_id;
    uint16_t name_id;
    uint16_t prefix_form_id; /* 0xFFFF when none */
    uint8_t size;            /* bytes, prefix included */
    uint8_t prefix_size;     /* bytes of the prefix (0 when none) */
    uint8_t operand_count;
    uint8_t cpu;             /* 0 v0..v10, 1 common, 2 v32 */
    uint8_t reserved[2];
    cdisasm_cris_operand operand[CDISASM_CRIS_MAX_OPERANDS];
} cdisasm_cris_instruction;

typedef struct cdisasm_cris_form {
    uint16_t mask;
    uint16_t match;
    uint16_t name_id;
    uint8_t cpus;  /* CDISASM_CRIS_CPUBIT_* */
    uint8_t size;  /* 0, 1, 2, 4; 0xFF: the size of special register P12 */
    uint16_t form_flags; /* CDISASM_CRIS_FORM_* */
    uint8_t operand_count;
    uint8_t operand_kind[CDISASM_CRIS_MAX_OPERANDS]; /* CDISASM_CRIS_OPK_* */
} cdisasm_cris_form;

/* "cris", "cris:common_v10_v32", "crisv32"; from_name also takes "v0_v10",
 * "v10", "crisv10", "common_v10_v32", "v32". */
CDISASM_API const char *CDISASM_CALL cdisasm_cris_cpu_name(cdisasm_cris_cpu_id cpu_id);
CDISASM_API cdisasm_cris_cpu_id CDISASM_CALL cdisasm_cris_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_cris_cpu_decode_flag_mask(cdisasm_cris_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);
/* CDISASM_CRIS_CPUBIT_* of a CPU; 0 when unknown. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_cris_cpu_bit(cdisasm_cris_cpu_id cpu_id);

/* Decodes one instruction (a prefix and the instruction it modifies, when
 * objdump prints them together); returns its size, or 0 when truncated or
 * invalid (objdump prints "??0x..." for the opcode word). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_cris_decode(cdisasm_cris_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                     const cdisasm_decode_flags *flags, cdisasm_cris_instruction *instruction);
/* Form of an opcode word on a CPU; 0xFFFFFFFF when none. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_cris_find_form(cdisasm_cris_cpu_id cpu_id, uint32_t opcode);
CDISASM_API uint32_t CDISASM_CALL cdisasm_cris_form_count(void);
CDISASM_API const cdisasm_cris_form *CDISASM_CALL cdisasm_cris_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_cris_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_cris_name_count(void);
/* Bytes of the special register's immediate on a CPU (1, 2, 4). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_cris_special_register_size(cdisasm_cris_cpu_id cpu_id, uint32_t reg);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it. Options are
 * reserved (pass 0). */
CDISASM_API size_t CDISASM_CALL cdisasm_cris_format(const cdisasm_cris_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_cris_format_operand(const cdisasm_cris_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                           size_t capacity);
/* Names without the "$" (also without USE_DISASM_FORMAT): general
 * "r0".."r13", "sp", "pc" (v32: "acr"); special registers of the CPU
 * ("p0", "vr", ..., "dcr1/mof", ..., "usp"; v32 "bz", "vr", "pid", ...). */
CDISASM_API const char *CDISASM_CALL cdisasm_cris_register_name(cdisasm_cris_cpu_id cpu_id, uint32_t reg);
CDISASM_API const char *CDISASM_CALL cdisasm_cris_special_register_name(cdisasm_cris_cpu_id cpu_id, uint32_t reg);

#ifdef __cplusplus
}
#endif

#endif
