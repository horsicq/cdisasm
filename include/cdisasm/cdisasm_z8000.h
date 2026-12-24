/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_Z8000_H
#define CDISASM_CDISASM_Z8000_H

/* Zilog Z8000: the Z8001 (segmented) and Z8002 (non-segmented) CPU
 * instruction set, printed as GNU objdump 2.47 prints it (-m z8001 /
 * -m z8002), including the names objdump gives to the reserved opcodes
 * (rsvd36, rsvd38, rsvd78, rsvd7e, rsvd9d, rsvd9f, rsvdb9, rsvdbf) and the
 * extended-instruction (EPU) traps (ext0e, ext0f, ext8e, ext8f).
 *
 * An instruction is a big-endian first word, an optional second opcode
 * word, then address words (one on the Z8002; on the Z8001 one for a short
 * address, two for a long one: bit 15 of the first set) and immediate
 * words. The form table (tools/data/z8000/z8000_opcodes.txt) holds the
 * encodings of Zilog's Z8000 CPU technical manual; the text was found by
 * probing objdump as a black box, and tools/validation/
 * z8000_objdump_diff.py checks every first word against it. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_z8000_cpu_id;

#ifndef CDISASM_CPU_GROUP_Z8000
#define CDISASM_CPU_GROUP_Z8000 UINT32_C(0x00210000)
#endif

#define CDISASM_Z8000_CPU_Z8001 (CDISASM_CPU_GROUP_Z8000 | UINT32_C(0)) /* "z8001": segmented (objdump -m z8001) */
#define CDISASM_Z8000_CPU_Z8002 (CDISASM_CPU_GROUP_Z8000 | UINT32_C(1)) /* "z8002" (also "z8000", "z8k"): non-segmented */
#define CDISASM_Z8000_CPU_COUNT 2u

/* Operand kinds. */
#define CDISASM_Z8000_OP_NONE 0u
#define CDISASM_Z8000_OP_R8 1u    /* rh0-rh7 (0-7), rl0-rl7 (8-15) */
#define CDISASM_Z8000_OP_R16 2u   /* rN */
#define CDISASM_Z8000_OP_R32 3u   /* rrN (N as encoded) */
#define CDISASM_Z8000_OP_R64 4u   /* rqN */
#define CDISASM_Z8000_OP_RA 5u    /* address register: rN (Z8002), rrN (Z8001) */
#define CDISASM_Z8000_OP_IR 6u    /* @RA */
#define CDISASM_Z8000_OP_IO 7u    /* @rN (I/O port register) */
#define CDISASM_Z8000_OP_DA 8u    /* direct address: value */
#define CDISASM_Z8000_OP_X 9u     /* indexed: value(rN), reg = index */
#define CDISASM_Z8000_OP_BA 10u   /* based: RA(#value) */
#define CDISASM_Z8000_OP_BX 11u   /* based indexed: RA(rN), reg = base, index */
#define CDISASM_Z8000_OP_IM8 12u  /* #value, from the low byte of an immediate word */
#define CDISASM_Z8000_OP_IM16 13u /* #value */
#define CDISASM_Z8000_OP_IM32 14u /* #value */
#define CDISASM_Z8000_OP_IMF 15u  /* #value from a field of the opcode */
#define CDISASM_Z8000_OP_IMF1 16u /* #value: a field + 1 */
#define CDISASM_Z8000_OP_SHL 17u  /* left shift count (second word: low nibble for bytes, low byte for words) */
#define CDISASM_Z8000_OP_SHR 18u  /* right shift (negative count): value = minus the count field, modulo its size */
#define CDISASM_Z8000_OP_CC 19u   /* condition code, value 0-15 */
#define CDISASM_Z8000_OP_FLAGS 20u /* setflg/resflg/comflg flags: value = bits C Z S P/V (8, 4, 2, 1) */
#define CDISASM_Z8000_OP_INT 21u  /* di/ei: value bit 1 = VI unaffected, bit 0 = NVI unaffected */
#define CDISASM_Z8000_OP_CTL 22u  /* ldctl control register 0-7 */
#define CDISASM_Z8000_OP_CTLB 23u /* ldctlb FLAGS */
#define CDISASM_Z8000_OP_REL7 24u /* djnz/dbjnz: target = address + 2 - 2 * field */
#define CDISASM_Z8000_OP_REL8 25u /* jr: target = address + 2 + 2 * signed field */
#define CDISASM_Z8000_OP_REL12 26u /* calr: target = address + 2 - 2 * signed field */
#define CDISASM_Z8000_OP_REL16 27u /* ldr/ldar: target = address + 4 + signed displacement word */
#define CDISASM_Z8000_OP_COUNT 28u

/* Operand flags. */
#define CDISASM_Z8000_OPF_LONG 0x01u /* Z8001 DA/X: a long (two-word) address */

/* Instruction flags. */
#define CDISASM_Z8000_FLAG_BRANCH 0x01u      /* transfers control: jp, jr, call, calr, ret, iret, djnz, dbjnz, sc */
#define CDISASM_Z8000_FLAG_CONDITIONAL 0x02u /* may fall through: jp/jr/ret with a condition other than t, djnz, dbjnz */
#define CDISASM_Z8000_FLAG_CALL 0x04u        /* call, calr, sc */
#define CDISASM_Z8000_FLAG_RETURN 0x08u      /* ret, iret */
#define CDISASM_Z8000_FLAG_INDIRECT 0x10u    /* jp/call through a register (IR, X) */

#define CDISASM_Z8000_MAX_OPERANDS 4u
#define CDISASM_Z8000_MAX_WORDS 5u

typedef struct cdisasm_z8000_operand {
    uint8_t type;  /* CDISASM_Z8000_OP_* */
    uint8_t reg;   /* register; base register (BA, BX) */
    uint8_t index; /* index register (X, BX) */
    uint8_t flags; /* CDISASM_Z8000_OPF_* */
    uint32_t value; /* immediate, field value, displacement; DA/X: the address
                     * (Z8001: segment << 24 | offset, as objdump prints it) */
    uint64_t target; /* REL* */
} cdisasm_z8000_operand;

typedef struct cdisasm_z8000_instruction {
    uint64_t address;
    uint64_t branch_target; /* REL* target */
    uint16_t word[CDISASM_Z8000_MAX_WORDS];
    uint16_t form_id;
    uint16_t name_id;
    uint8_t length; /* bytes: 2 to 8 */
    uint8_t operand_count;
    uint8_t segmented; /* decoded for the Z8001 */
    uint8_t reserved[3];
    uint32_t flags; /* CDISASM_Z8000_FLAG_* */
    cdisasm_z8000_operand operand[CDISASM_Z8000_MAX_OPERANDS];
} cdisasm_z8000_instruction;

/* An operand field: bits pos .. pos + width - 1 of word (0 first, 1 second). */
typedef struct cdisasm_z8000_field {
    uint8_t word;
    uint8_t pos;
    uint8_t width;
    uint8_t reserved;
} cdisasm_z8000_field;

typedef struct cdisasm_z8000_form_operand {
    uint8_t kind; /* CDISASM_Z8000_OP_* */
    uint8_t reserved[3];
    cdisasm_z8000_field field;  /* register / value field (width 0: none) */
    cdisasm_z8000_field field2; /* BX: index register field */
} cdisasm_z8000_form_operand;

/* (word & mask) == match for both opcode words (the second only when
 * has_word1), and every nonzero[] mask selects at least one set bit. */
typedef struct cdisasm_z8000_form {
    uint16_t mask0, match0;
    uint16_t mask1, match1;
    uint16_t nonzero0[2]; /* first-word fields that must not be 0 (0: none) */
    uint16_t nonzero1[2]; /* second-word fields */
    uint16_t name_id;
    uint8_t has_word1;
    uint8_t operand_count;
    uint8_t flags; /* CDISASM_Z8000_FLAG_* (CONDITIONAL is refined by the condition) */
    uint8_t reserved[3];
    uint16_t operand_id[CDISASM_Z8000_MAX_OPERANDS]; /* into cdisasm_z8000_form_operands() */
} cdisasm_z8000_form;

/* "z8001", "z8002" (also "z8000", "z8k"). */
CDISASM_API const char *CDISASM_CALL cdisasm_z8000_cpu_name(cdisasm_z8000_cpu_id cpu_id);
CDISASM_API cdisasm_z8000_cpu_id CDISASM_CALL cdisasm_z8000_cpu_from_name(const char *name);
/* 1 for the segmented Z8001. */
CDISASM_API int CDISASM_CALL cdisasm_z8000_cpu_is_segmented(cdisasm_z8000_cpu_id cpu_id);

CDISASM_API cdisasm_status CDISASM_CALL cdisasm_z8000_cpu_decode_flag_mask(cdisasm_z8000_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length in bytes, or 0 when it is
 * invalid (objdump prints ".word"), truncated, or the CPU is not a Z8000. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_z8000_decode(cdisasm_z8000_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                      uint64_t address, const cdisasm_decode_flags *flags, cdisasm_z8000_instruction *instruction);
/* Form of the opcode words (0xFFFFFFFF when none); word1 is ignored by
 * one-word forms. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_z8000_find_form(uint32_t word0, uint32_t word1, int has_word1);

CDISASM_API uint32_t CDISASM_CALL cdisasm_z8000_form_count(void);
CDISASM_API const cdisasm_z8000_form *CDISASM_CALL cdisasm_z8000_forms(void);
CDISASM_API const cdisasm_z8000_form_operand *CDISASM_CALL cdisasm_z8000_form_operands(void);
CDISASM_API const char *CDISASM_CALL cdisasm_z8000_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_z8000_name_count(void);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it:
 * "ld r0,0x1234(r1)", "ldb rh0,#0x34", "jr eq,0x1234", "ldl rr2,@rr4",
 * "lda rr0,0x12000034". Operands are separated by "," with no space. */
#define CDISASM_Z8000_FORMAT_SPACE 0x01u /* ", " between operands */
CDISASM_API size_t CDISASM_CALL cdisasm_z8000_format(const cdisasm_z8000_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_z8000_format_operand(const cdisasm_z8000_instruction *instruction, uint32_t index, uint32_t options,
                                                            char *text, size_t capacity);
/* Condition code names: "f", "lt", ..., "nc/uge"; NULL when out of range. */
CDISASM_API const char *CDISASM_CALL cdisasm_z8000_condition_name(uint32_t cc);
/* ldctl control register names: "<invld>", "flags", "fcw", "refresh", "psapseg", "psapoff", "nspseg", "nspoff". */
CDISASM_API const char *CDISASM_CALL cdisasm_z8000_control_name(uint32_t reg);

#ifdef __cplusplus
}
#endif

#endif
