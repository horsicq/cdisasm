/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_TIC6X_H
#define CDISASM_CDISASM_TIC6X_H

/* Texas Instruments TMS320C6000 DSPs (C62x, C64x, C64x+, C67x, C67x+, C674x):
 * every instruction GNU objdump 2.47 (-m tic6x) decodes, printed as objdump
 * prints it.
 *
 * What one decode is. Code is a sequence of 32-bit words, grouped in fetch
 * packets of eight words (32 bytes, aligned to 32). One decode reads one word:
 *   - a 32-bit instruction (one slot);
 *   - on C64x+/C674x, when the last word of the fetch packet is a header
 *     (bits 31..28 = 1110) whose layout field marks the word, two compact
 *     16-bit instructions (two slots: the low half of the word first, at the
 *     word's address, then the high half at address + 2, in either byte
 *     order, as objdump lists them);
 *   - the fetch packet header itself (no slot, CDISASM_TIC6X_INSN_HEADER).
 * Execute packets ("a || b || c": instructions that run in the same cycle)
 * are not merged: each slot has CDISASM_TIC6X_SLOT_PARALLEL when the next
 * instruction runs in parallel with it (its p-bit: bit 0 of a 32-bit
 * instruction, the header's p-bit of a compact one) and
 * CDISASM_TIC6X_SLOT_PARALLEL_PREV when it runs in parallel with the
 * previous one, which objdump prints as a leading "|| ".
 *
 * Context. Three things outside the word change its decoding:
 *   - the header of its fetch packet (compact layout, the expansion bits
 *     PROT/RS/DSZ/BR/SAT, the compact p-bits);
 *   - the p-bit of the instruction before it (the "|| " prefix);
 *   - the iteration interval of the last SPLOOP/SPLOOPD/SPLOOPW, which gives
 *     the widths of SPKERNEL's fstg and fcyc fields. objdump decodes SPKERNEL
 *     only after it has seen an SPLOOP, and so does cdisasm.
 * cdisasm_tic6x_decode_buffer() takes all of it from a buffer, as objdump
 * takes it from the section: the SPLOOP is searched backwards from the
 * SPKERNEL, at most CDISASM_TIC6X_SPLOOP_LOOKBACK instructions (headers not
 * counted; a compact SPLOOP with interval 15 or 16 is passed over). cdisasm_tic6x_decode() looks ahead for the header when code_size
 * reaches the end of the fetch packet, and takes the other two from the
 * mode; cdisasm_tic6x_next_mode() carries them from one decode to the next
 * in a linear sweep, with the same span of instructions.
 *
 * Byte order: little-endian by default; CDISASM_TIC6X_MODE_BIG reads the
 * words big-endian (objdump -EB).
 *
 * The form table (tools/data/tic6x/) was derived by probing objdump and gas
 * as black boxes and checked against them (tools/validation/
 * tic6x_objdump_diff.py); the names and fields are those of TI's SPRU732 and
 * SPRUFE8. objdump decodes every form whatever the CPU; so does cdisasm,
 * unless CDISASM_TIC6X_MODE_STRICT asks for only the forms the CPU's
 * assembler (gas -march=) accepts (cdisasm_tic6x_form.cpus). */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_tic6x_cpu_id;

#ifndef CDISASM_CPU_GROUP_TIC6X
#define CDISASM_CPU_GROUP_TIC6X UINT32_C(0x002A0000)
#endif

#define CDISASM_TIC6X_CPU_C62X (CDISASM_CPU_GROUP_TIC6X | UINT32_C(0))  /* "c62x" */
#define CDISASM_TIC6X_CPU_C64X (CDISASM_CPU_GROUP_TIC6X | UINT32_C(1))  /* "c64x" */
#define CDISASM_TIC6X_CPU_C64XP (CDISASM_CPU_GROUP_TIC6X | UINT32_C(2)) /* "c64x+" */
#define CDISASM_TIC6X_CPU_C67X (CDISASM_CPU_GROUP_TIC6X | UINT32_C(3))  /* "c67x" */
#define CDISASM_TIC6X_CPU_C67XP (CDISASM_CPU_GROUP_TIC6X | UINT32_C(4)) /* "c67x+" */
#define CDISASM_TIC6X_CPU_C674X (CDISASM_CPU_GROUP_TIC6X | UINT32_C(5)) /* "c674x" */
#define CDISASM_TIC6X_CPU_COUNT 6u

/* mode bits */
#define CDISASM_TIC6X_MODE_BIG 0x1u      /* big-endian words */
#define CDISASM_TIC6X_MODE_STRICT 0x2u   /* only the forms of the CPU; headers only on C64x+/C674x */
#define CDISASM_TIC6X_MODE_PARALLEL 0x4u /* cdisasm_tic6x_decode: the previous instruction's p-bit was set */
#define CDISASM_TIC6X_MODE_II_SHIFT 8u   /* bits 8..11: iteration interval (1..14) of the last SPLOOP, 0 = none seen */
#define CDISASM_TIC6X_MODE_II_MASK 0xF00u
#define CDISASM_TIC6X_MODE_II(ii) (((uint32_t)(ii) << 8) & 0xF00u)
#define CDISASM_TIC6X_MODE_SPAN_SHIFT 12u /* bits 12..20: instructions left in which that SPLOOP counts (0 with an interval: no end) */
#define CDISASM_TIC6X_MODE_SPAN_MASK 0x1FF000u

#define CDISASM_TIC6X_SPLOOP_LOOKBACK 384u

/* cdisasm_tic6x_form.cpus: bit n = CPU id n */
#define CDISASM_TIC6X_CPUBIT(cpu_id) (1u << ((cpu_id) & 0xFFFFu))

/* Fetch packet header fields. */
#define CDISASM_TIC6X_IS_HEADER(word) (((word) & UINT32_C(0xF0000000)) == UINT32_C(0xE0000000))
#define CDISASM_TIC6X_HEADER_LAYOUT(h) (((h) >> 21) & 0x7Fu) /* bit n: word n holds two compact instructions */
#define CDISASM_TIC6X_HEADER_PROT(h) (((h) >> 20) & 1u)
#define CDISASM_TIC6X_HEADER_RS(h) (((h) >> 19) & 1u)
#define CDISASM_TIC6X_HEADER_DSZ(h) (((h) >> 16) & 7u)
#define CDISASM_TIC6X_HEADER_BR(h) (((h) >> 15) & 1u)
#define CDISASM_TIC6X_HEADER_SAT(h) (((h) >> 14) & 1u)
#define CDISASM_TIC6X_HEADER_PBITS(h) ((h) & 0x3FFFu) /* bit n: p-bit of the compact instruction at offset 2n */

/* Functional units. */
#define CDISASM_TIC6X_UNIT_NONE 0u
#define CDISASM_TIC6X_UNIT_L 1u
#define CDISASM_TIC6X_UNIT_S 2u
#define CDISASM_TIC6X_UNIT_M 3u
#define CDISASM_TIC6X_UNIT_D 4u

/* Conditions: creg << 1 | z, as in bits 31..28; 0 = unconditional. */
#define CDISASM_TIC6X_COND_NONE 0u
#define CDISASM_TIC6X_COND_B0 2u
#define CDISASM_TIC6X_COND_NB0 3u
#define CDISASM_TIC6X_COND_B1 4u
#define CDISASM_TIC6X_COND_NB1 5u
#define CDISASM_TIC6X_COND_B2 6u
#define CDISASM_TIC6X_COND_NB2 7u
#define CDISASM_TIC6X_COND_A1 8u
#define CDISASM_TIC6X_COND_NA1 9u
#define CDISASM_TIC6X_COND_A2 10u
#define CDISASM_TIC6X_COND_NA2 11u
#define CDISASM_TIC6X_COND_A0 12u
#define CDISASM_TIC6X_COND_NA0 13u

/* Decoded operand types. */
#define CDISASM_TIC6X_OP_NONE 0u
#define CDISASM_TIC6X_OP_REG 1u    /* reg, side */
#define CDISASM_TIC6X_OP_PAIR 2u   /* reg (the even, low one), side: "a5:a4" */
#define CDISASM_TIC6X_OP_IMM 3u    /* value, printed in decimal */
#define CDISASM_TIC6X_OP_TARGET 4u /* value: absolute branch target, printed 0x... */
#define CDISASM_TIC6X_OP_MEM 5u    /* mem_mode, reg/side (base), value or index/index_side, flags */
#define CDISASM_TIC6X_OP_CTRL 6u   /* value: control register index (cdisasm_tic6x_control_register_name) */
#define CDISASM_TIC6X_OP_UNITS 7u  /* value: SPMASK unit set, CDISASM_TIC6X_UNITS_* */

/* mem_mode: the 4-bit addressing mode of the load/store forms, and PLAIN. */
#define CDISASM_TIC6X_MEM_NEG 0u          /* *-R(c) */
#define CDISASM_TIC6X_MEM_POS 1u          /* *+R(c) */
#define CDISASM_TIC6X_MEM_NEG_REG 4u      /* *-R[r] */
#define CDISASM_TIC6X_MEM_POS_REG 5u      /* *+R[r] */
#define CDISASM_TIC6X_MEM_PREDEC 8u       /* *--R(c) */
#define CDISASM_TIC6X_MEM_PREINC 9u       /* *++R(c) */
#define CDISASM_TIC6X_MEM_POSTDEC 10u     /* *R--(c) */
#define CDISASM_TIC6X_MEM_POSTINC 11u     /* *R++(c) */
#define CDISASM_TIC6X_MEM_PREDEC_REG 12u  /* *--R[r] */
#define CDISASM_TIC6X_MEM_PREINC_REG 13u  /* *++R[r] */
#define CDISASM_TIC6X_MEM_POSTDEC_REG 14u /* *R--[r] */
#define CDISASM_TIC6X_MEM_POSTINC_REG 15u /* *R++[r] */
#define CDISASM_TIC6X_MEM_PLAIN 16u       /* *R (ll, sl, cmtl) */

/* operand flags (MEM) */
#define CDISASM_TIC6X_OPF_INDEX 0x1u    /* register offset (index, index_side) */
#define CDISASM_TIC6X_OPF_BRACKETS 0x2u /* offset printed in [] (scaled by the access size), else in () (bytes) */

/* SPMASK unit set */
#define CDISASM_TIC6X_UNITS_L1 0x01u
#define CDISASM_TIC6X_UNITS_L2 0x02u
#define CDISASM_TIC6X_UNITS_S1 0x04u
#define CDISASM_TIC6X_UNITS_S2 0x08u
#define CDISASM_TIC6X_UNITS_D1 0x10u
#define CDISASM_TIC6X_UNITS_D2 0x20u
#define CDISASM_TIC6X_UNITS_M1 0x40u
#define CDISASM_TIC6X_UNITS_M2 0x80u

/* Operand kinds of the form table (tools/isa_codegen/generate_tic6x.py). */
#define CDISASM_TIC6X_OPK_NONE 0u
#define CDISASM_TIC6X_OPK_REG 1u
#define CDISASM_TIC6X_OPK_PAIR 2u
#define CDISASM_TIC6X_OPK_IMM 3u
#define CDISASM_TIC6X_OPK_TARGET 4u
#define CDISASM_TIC6X_OPK_UNITS 5u
#define CDISASM_TIC6X_OPK_NAME 6u
#define CDISASM_TIC6X_OPK_MEMC 7u
#define CDISASM_TIC6X_OPK_MEMR 8u
#define CDISASM_TIC6X_OPK_MEM32 9u
#define CDISASM_TIC6X_OPK_MEMN 10u
#define CDISASM_TIC6X_OPK_MEM15 11u
#define CDISASM_TIC6X_OPK_ATOM 12u
#define CDISASM_TIC6X_OPK_CTRLR 13u
#define CDISASM_TIC6X_OPK_CTRLW 14u
#define CDISASM_TIC6X_OPK_FSTG 15u
#define CDISASM_TIC6X_OPK_FCYC 16u
#define CDISASM_TIC6X_OPK_TARGETH 17u /* TARGET whose offset counts halfwords in a fetch packet with a header */

/* Form flags. */
#define CDISASM_TIC6X_FORM_BRANCH 0x01u
#define CDISASM_TIC6X_FORM_CALL 0x02u
#define CDISASM_TIC6X_FORM_INDIRECT 0x04u
#define CDISASM_TIC6X_FORM_LOAD 0x08u
#define CDISASM_TIC6X_FORM_STORE 0x10u
#define CDISASM_TIC6X_FORM_SPLOOP 0x20u
#define CDISASM_TIC6X_FORM_COMPACT 0x40u
#define CDISASM_TIC6X_FORM_CONDITIONAL 0x80u /* bdec, bpos: taken or not by the value of the register operand */

/* Slot flags: the form flags, plus */
#define CDISASM_TIC6X_SLOT_PARALLEL 0x100u      /* p-bit: the next instruction runs in parallel with this one */
#define CDISASM_TIC6X_SLOT_PARALLEL_PREV 0x200u /* runs in parallel with the previous instruction ("|| ") */
#define CDISASM_TIC6X_SLOT_PROTECTED 0x400u     /* the packet's header has PROT set (objdump appends " || nop 5") */
#define CDISASM_TIC6X_SLOT_CONDITIONAL 0x800u   /* has a condition, or the form is CDISASM_TIC6X_FORM_CONDITIONAL */
#define CDISASM_TIC6X_SLOT_RETURN 0x1000u       /* b b3, b irp, b nrp (without a condition) */

/* Instruction flags. */
#define CDISASM_TIC6X_INSN_PAIR 0x1u   /* two compact slots */
#define CDISASM_TIC6X_INSN_HEADER 0x2u /* the word is the fetch packet header */

#define CDISASM_TIC6X_MAX_OPERANDS 4u

typedef struct cdisasm_tic6x_operand {
    uint8_t type;       /* CDISASM_TIC6X_OP_* */
    uint8_t reg;        /* register number, or memory base */
    uint8_t side;       /* 0: A, 1: B */
    uint8_t mem_mode;   /* MEM: CDISASM_TIC6X_MEM_* */
    uint8_t index;      /* MEM with CDISASM_TIC6X_OPF_INDEX: offset register */
    uint8_t index_side;
    uint8_t flags;      /* CDISASM_TIC6X_OPF_* */
    uint8_t reserved;
    int64_t value;      /* immediate, target, constant offset as printed, unit set, control register */
} cdisasm_tic6x_operand;

typedef struct cdisasm_tic6x_slot {
    uint64_t address;       /* of the slot (word address, +2 for the second compact slot) */
    uint64_t branch_target; /* direct branches */
    uint32_t bits;          /* the instruction: 32 bits, or the 16-bit compact opcode */
    uint32_t flags;         /* CDISASM_TIC6X_FORM_* | CDISASM_TIC6X_SLOT_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t size;           /* 4 or 2; 0: the slot is not a valid instruction */
    uint8_t operand_count;
    uint8_t unit;           /* CDISASM_TIC6X_UNIT_* */
    uint8_t unit_side;      /* 1 or 2; 0 with no unit */
    uint8_t data_side;      /* load/store: side of the data register (the T in .D1T2), else 0 */
    uint8_t cross;          /* cross path used (the X in .L1X) */
    uint8_t condition;      /* CDISASM_TIC6X_COND_* */
    uint8_t reserved;
    cdisasm_tic6x_operand operand[CDISASM_TIC6X_MAX_OPERANDS];
} cdisasm_tic6x_slot;

typedef struct cdisasm_tic6x_instruction {
    uint64_t address;
    uint32_t word;   /* the 32-bit word */
    uint32_t header; /* the header of its fetch packet, 0 when the packet has none */
    uint32_t flags;  /* CDISASM_TIC6X_INSN_* */
    uint8_t slot_count; /* 1, 2 (pair) or 0 (header) */
    uint8_t reserved[3];
    cdisasm_tic6x_slot slot[2];
} cdisasm_tic6x_instruction;

typedef struct cdisasm_tic6x_side_desc {
    uint8_t kind; /* 0: A, 1: B, 2: bit b1, 3: not bit b1, 4: bit b1 xor bit b2 */
    uint8_t b1, b2;
} cdisasm_tic6x_side_desc;

typedef struct cdisasm_tic6x_operand_desc {
    uint8_t kind; /* CDISASM_TIC6X_OPK_* */
    uint8_t attr; /* MEMC/MEMR: mode | flag << 4; MEM32/MEM15: log2 of the scale; NAME: control register */
    cdisasm_tic6x_side_desc side, side2;
    uint16_t slot, slot2; /* value extractors (cdisasm_tic6x_slot_value) */
} cdisasm_tic6x_operand_desc;

typedef struct cdisasm_tic6x_form {
    uint32_t mask;  /* compact forms: opcode in bits 0..15, SAT 16, BR 17, DSZ 18..20, RS 21 */
    uint32_t match;
    uint16_t name_id;
    uint16_t operand_first; /* index into cdisasm_tic6x_operand_descs() */
    uint8_t form_flags;     /* CDISASM_TIC6X_FORM_* */
    uint8_t cpus;           /* CDISASM_TIC6X_CPUBIT() of the CPUs whose assembler accepts it */
    uint8_t condition;      /* 0: none, 1: the creg/z field, else a fixed CDISASM_TIC6X_COND_* */
    uint8_t operand_count;
    uint8_t unit;           /* CDISASM_TIC6X_UNIT_* */
    uint8_t has_cross;      /* the unit prints X when `cross` is 1 */
    uint8_t has_data_side;  /* .DnTm */
    cdisasm_tic6x_side_desc unit_side, cross, data_side;
} cdisasm_tic6x_form;

/* "c62x", "c64x", "c64x+", "c67x", "c67x+", "c674x" (gas -march names). */
CDISASM_API const char *CDISASM_CALL cdisasm_tic6x_cpu_name(cdisasm_tic6x_cpu_id cpu_id);
CDISASM_API cdisasm_tic6x_cpu_id CDISASM_CALL cdisasm_tic6x_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_tic6x_cpu_decode_flag_mask(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes the word at `address` (a multiple of 4). Returns 4, or 0 when the
 * word is truncated or a slot is not a valid instruction (objdump prints
 * "<undefined instruction 0x...>" for it); also then the instruction holds
 * the address, word, header, flags and, per slot, the address, bits and the
 * PARALLEL flags (size 0 for the invalid slot). The header is looked for when
 * code_size reaches the end of the fetch packet. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_decode(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                      const cdisasm_decode_flags *flags, cdisasm_tic6x_instruction *instruction);
/* The same for the word at buffer + offset, the buffer starting at
 * base_address: the header and the previous p-bit are taken from the buffer
 * (a fetch packet that is not completely inside it has no header). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_decode_buffer(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, const uint8_t *buffer, size_t buffer_size,
                                                             uint64_t base_address, size_t offset, cdisasm_tic6x_instruction *instruction);
/* The same for a word value and an explicit header (0: none). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_decode_word(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, uint32_t word, uint32_t header, uint64_t address,
                                                           cdisasm_tic6x_instruction *instruction);
/* One instruction: a 32-bit one (compact 0) or a compact one (bits < 0x10000,
 * header: its fetch packet's). Returns its size (4 or 2), 0 when invalid. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_decode_slot(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, uint32_t bits, int compact, uint32_t header,
                                                           uint64_t address, cdisasm_tic6x_slot *slot);
/* The mode for the word after `instruction` in a linear sweep: MODE_PARALLEL
 * from its last p-bit, MODE_II and the span from an SPLOOP in it (the span
 * counted down by every other instruction, the interval cleared at its end). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_next_mode(uint32_t mode, const cdisasm_tic6x_instruction *instruction);

/* Form of a 32-bit word, or of a compact opcode under a header; 0xFFFFFFFF when none. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_find_form(uint32_t bits, int compact, uint32_t header);
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_form_count(void);
CDISASM_API const cdisasm_tic6x_form *CDISASM_CALL cdisasm_tic6x_forms(void);
CDISASM_API const cdisasm_tic6x_operand_desc *CDISASM_CALL cdisasm_tic6x_operand_descs(void);
CDISASM_API const char *CDISASM_CALL cdisasm_tic6x_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_name_count(void);
/* The value a form's extractor gives for the input bits (compact: opcode | expansion << 16). */
CDISASM_API int64_t CDISASM_CALL cdisasm_tic6x_slot_value(uint32_t slot, uint32_t input);
/* The inverse: sets the input bits that give `value`; 0 when the extractor cannot give it. */
CDISASM_API int CDISASM_CALL cdisasm_tic6x_slot_encode(uint32_t slot, int64_t value, uint32_t *input);
/* The input bits an extractor reads. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_slot_bits(uint32_t slot);
/* 0 or 1 for a side descriptor. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_side_value(const cdisasm_tic6x_side_desc *side, uint32_t input);
/* CDISASM_TIC6X_CPUBIT of a CPU; 0 when unknown. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_cpu_bit(cdisasm_tic6x_cpu_id cpu_id);

/* Control registers. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_control_register_count(void);
CDISASM_API const char *CDISASM_CALL cdisasm_tic6x_control_register_name(uint32_t index);
/* the CPUs whose assembler knows the register: bit n = CPU id n */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_control_register_cpus(uint32_t index);
/* crlo of the register and the crhi values objdump accepts (masks, bit n: crhi == n). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_control_register_info(uint32_t index, uint32_t *read_crhi, uint32_t *write_crhi);
/* SPKERNEL: bits of the fcyc field for an iteration interval 1..14; the fstg field has the other 6 - n, reversed. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic6x_fcyc_bits(uint32_t ii);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it:
 *   "add .L1 a0,a4,a1", "|| [!b0] ldw .D2T2 *+b15(4),b4", "mvk .S1 -24635,a13",
 *   "<fetch packet header 0xe8003000>"; a pair is "first -> second", or
 *   "first || second" when they run in parallel (objdump: two lines, the
 *   second with the "|| " prefix).
 * Options: CDISASM_TIC6X_FORMAT_NO_PARALLEL leaves out the "|| " prefix. */
#define CDISASM_TIC6X_FORMAT_NO_PARALLEL 0x1u
CDISASM_API size_t CDISASM_CALL cdisasm_tic6x_format(const cdisasm_tic6x_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_tic6x_format_slot(const cdisasm_tic6x_slot *slot, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_tic6x_format_operand(const cdisasm_tic6x_slot *slot, uint32_t index, uint32_t options, char *text, size_t capacity);
/* "b0", "!b0", ... for a CDISASM_TIC6X_COND_*; NULL for none. */
CDISASM_API const char *CDISASM_CALL cdisasm_tic6x_condition_name(uint32_t condition);

#ifdef __cplusplus
}
#endif

#endif
