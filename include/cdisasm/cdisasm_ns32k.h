/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_NS32K_H
#define CDISASM_CDISASM_NS32K_H

/* National Semiconductor Series 32000: the NS32032, NS32332 and NS32532
 * CPU instruction set with the NS32081/NS32381 floating-point and
 * NS32082/NS32382 memory-management instructions, printed as GNU objdump
 * 2.47 prints it (-m ns32k, ns32k:32032, ns32k:32532), including its
 * quirks ("$<undefined>" for an immediate in a written or address operand,
 * "reserved" for addressing mode 10011, absolute addresses written as the
 * decimal displacement read as hexadecimal, "cxp" printed as a PC-relative
 * target, ...; see tools/validation/ns32k_objdump_diff.py).
 *
 * An instruction is a little-endian opcode of 1, 2 or 3 bytes, the index
 * bytes of scaled-index general operands, the displacements and immediates
 * of the general operands (gen1 first), then the implied operands
 * (displacements, register lists, ...). Displacements are 1, 2 or 4 bytes,
 * big-endian, 7, 14 or 30 bits signed; immediates are big-endian.
 * The form table (tools/data/ns32k/ns32k_opcodes.txt) was found by
 * probing objdump as a black box, on the encodings of National's Series
 * 32000 programmer's reference manual. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_ns32k_cpu_id;

#ifndef CDISASM_CPU_GROUP_NS32K
#define CDISASM_CPU_GROUP_NS32K UINT32_C(0x00200000)
#endif

/* Every CPU id decodes the whole table, as objdump does for every ns32k machine. */
#define CDISASM_NS32K_CPU_NS32032 (CDISASM_CPU_GROUP_NS32K | UINT32_C(0)) /* "ns32032" (also "ns32k", "ns32000", "ns32016"): objdump -m ns32k:32032 */
#define CDISASM_NS32K_CPU_NS32332 (CDISASM_CPU_GROUP_NS32K | UINT32_C(1)) /* "ns32332" */
#define CDISASM_NS32K_CPU_NS32532 (CDISASM_CPU_GROUP_NS32K | UINT32_C(2)) /* "ns32532": objdump -m ns32k:32532 */
#define CDISASM_NS32K_CPU_COUNT 3u

/* Operand kinds. */
#define CDISASM_NS32K_OP_NONE 0u
#define CDISASM_NS32K_OP_GEN 1u      /* general operand: mode, reg, disp1/disp2, value */
#define CDISASM_NS32K_OP_QUICK 2u    /* signed 4-bit value */
#define CDISASM_NS32K_OP_PROCREG 3u  /* lpr/spr register 0-15: value */
#define CDISASM_NS32K_OP_MMUREG 4u   /* lmr/smr register 0-15: value */
#define CDISASM_NS32K_OP_REG 5u      /* rN from a register field: reg */
#define CDISASM_NS32K_OP_STROPT 6u   /* movs/cmps/skps options: value (b = 1, w = 2, u = 6) */
#define CDISASM_NS32K_OP_CFGOPT 7u   /* setcfg options: value (i = 1, f = 2, m = 4, c = 8) */
#define CDISASM_NS32K_OP_CINVOPT 8u  /* cinv options: value (d = 1, i = 2, a = 4) */
#define CDISASM_NS32K_OP_DISP 9u     /* displacement: disp1 */
#define CDISASM_NS32K_OP_PCREL 10u   /* PC-relative displacement: disp1, target */
#define CDISASM_NS32K_OP_REGLIST 11u /* save/enter register list byte: value (bit N = rN) */
#define CDISASM_NS32K_OP_REGLIST_REV 12u /* restore/exit register list byte: value (bit N = r(7-N)) */
#define CDISASM_NS32K_OP_MOVMLEN 13u /* movm/cmpm: disp1; value = disp1 / size + 1 */
#define CDISASM_NS32K_OP_INSS 14u    /* inss/exts byte: value = offset << 5 | (length - 1) */
#define CDISASM_NS32K_OP_COUNT 15u

/* General addressing modes (operand.mode, the 5-bit field; scaled index
 * operands keep the mode of their base and set index_mode). */
#define CDISASM_NS32K_MODE_REG 0x00u     /* 0x00-0x07: rN / fN */
#define CDISASM_NS32K_MODE_REGREL 0x08u  /* 0x08-0x0F: disp(rN) */
#define CDISASM_NS32K_MODE_MEMREL 0x10u  /* 0x10-0x12: disp2(disp1(fp|sp|sb)) */
#define CDISASM_NS32K_MODE_RESERVED 0x13u
#define CDISASM_NS32K_MODE_IMM 0x14u
#define CDISASM_NS32K_MODE_ABS 0x15u     /* @disp */
#define CDISASM_NS32K_MODE_EXT 0x16u     /* EXT(disp1) + disp2 */
#define CDISASM_NS32K_MODE_TOS 0x17u
#define CDISASM_NS32K_MODE_MEM 0x18u     /* 0x18-0x1A: disp(fp|sp|sb) */
#define CDISASM_NS32K_MODE_PC 0x1Bu      /* disp(pc): target */
#define CDISASM_NS32K_MODE_INDEX 0x1Cu   /* 0x1C-0x1F: base[rN:b|w|d|q] */

/* Operand data types (operand.type). */
#define CDISASM_NS32K_TYPE_B 0u
#define CDISASM_NS32K_TYPE_W 1u
#define CDISASM_NS32K_TYPE_D 2u
#define CDISASM_NS32K_TYPE_Q 3u
#define CDISASM_NS32K_TYPE_F 4u /* 32-bit float (fN registers) */
#define CDISASM_NS32K_TYPE_L 5u /* 64-bit float (fN registers) */

/* Operand access (operand.access): whether an immediate is read. */
#define CDISASM_NS32K_ACCESS_READ 0u
#define CDISASM_NS32K_ACCESS_OTHER 1u /* written, read-modified-written or an address: no immediate */
/* Form operands only (cdisasm_ns32k_form_operand.access): ACCESS_OTHER, and
 * objdump takes the base mode of a scaled index as (index byte & 7) << 2 |
 * opcode bits 22-23 (sfsr). */
#define CDISASM_NS32K_ACCESS_SHIFTED_INDEX 0x81u

/* Operand flags. */
#define CDISASM_NS32K_OPF_UNDEFINED 0x01u /* immediate in a non-read operand: "$<undefined>", no bytes */
#define CDISASM_NS32K_OPF_NESTED 0x02u    /* scaled index whose base is a scaled index again: objdump prints r0[r0:s] */
#define CDISASM_NS32K_OPF_BAD_FLOAT 0x04u /* float immediate that is a NaN, infinity or denormal */

/* Instruction flags. */
#define CDISASM_NS32K_FLAG_BRANCH 0x01u      /* transfers control: b<cond>, bsr, jump, jsr, cxp, cxpd, acb, case, ret, rett, reti, rxp */
#define CDISASM_NS32K_FLAG_CONDITIONAL 0x02u /* may fall through: b<cond> other than but, acb */
#define CDISASM_NS32K_FLAG_CALL 0x04u        /* bsr, jsr, cxp, cxpd */
#define CDISASM_NS32K_FLAG_RETURN 0x08u      /* ret, rett, reti, rxp */
#define CDISASM_NS32K_FLAG_INDIRECT 0x10u    /* jump, jsr, cxp, cxpd, case: target from an operand */

#define CDISASM_NS32K_MAX_OPERANDS 4u
#define CDISASM_NS32K_MAX_LENGTH 32u

typedef struct cdisasm_ns32k_operand {
    uint8_t kind;       /* CDISASM_NS32K_OP_* */
    uint8_t mode;       /* GEN: CDISASM_NS32K_MODE_* (of the base when indexed) */
    uint8_t reg;        /* GEN: register of modes 0x00-0x0F; REG */
    uint8_t type;       /* GEN: CDISASM_NS32K_TYPE_* */
    uint8_t access;     /* GEN: CDISASM_NS32K_ACCESS_* */
    uint8_t index_mode; /* GEN: 0, or 0x1C-0x1F (scale b, w, d, q) */
    uint8_t index_reg;  /* GEN: index register */
    uint8_t flags;      /* CDISASM_NS32K_OPF_* */
    uint8_t size;       /* GEN immediate: bytes */
    uint8_t reserved[3];
    int32_t disp1, disp2; /* displacements (MEMREL, EXT: disp1 inner, disp2 outer) */
    uint64_t value;       /* immediate bits (big-endian value), field values */
    uint64_t target;      /* PCREL and MODE_PC: the address */
} cdisasm_ns32k_operand;

typedef struct cdisasm_ns32k_instruction {
    uint64_t address;
    uint64_t branch_target; /* PC-relative target of branches (0 when none) */
    uint32_t opcode;        /* the opcode bytes, little-endian */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t opcode_length; /* 1-3 */
    uint8_t length;        /* bytes */
    uint8_t operand_count;
    uint8_t reserved;
    uint32_t flags; /* CDISASM_NS32K_FLAG_* */
    cdisasm_ns32k_operand operand[CDISASM_NS32K_MAX_OPERANDS];
} cdisasm_ns32k_instruction;

typedef struct cdisasm_ns32k_form_operand {
    uint8_t kind;   /* CDISASM_NS32K_OP_* */
    uint8_t pos;    /* GEN: bit of the mode field in the opcode */
    uint8_t access; /* GEN: CDISASM_NS32K_ACCESS_* */
    uint8_t type;   /* GEN: CDISASM_NS32K_TYPE_*; MOVMLEN: the element size type */
} cdisasm_ns32k_form_operand;

/* (opcode & mask) == match on the opcode bytes read as one little-endian number. */
typedef struct cdisasm_ns32k_form {
    uint32_t mask, match;
    uint16_t name_id;
    uint8_t length; /* opcode bytes */
    uint8_t operand_count;
    uint8_t flags; /* CDISASM_NS32K_FLAG_* */
    uint8_t reserved[3];
    cdisasm_ns32k_form_operand operand[CDISASM_NS32K_MAX_OPERANDS];
} cdisasm_ns32k_form;

/* "ns32032", "ns32332", "ns32532" (also "ns32k", "ns32000", "ns32016", "ns32k:32032", "ns32k:32532"). */
CDISASM_API const char *CDISASM_CALL cdisasm_ns32k_cpu_name(cdisasm_ns32k_cpu_id cpu_id);
CDISASM_API cdisasm_ns32k_cpu_id CDISASM_CALL cdisasm_ns32k_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_ns32k_cpu_decode_flag_mask(cdisasm_ns32k_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length in bytes, or 0 when it is
 * invalid (objdump prints the first byte in octal), truncated, or the CPU is
 * not an NS32000. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ns32k_decode(cdisasm_ns32k_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                      uint64_t address, const cdisasm_decode_flags *flags, cdisasm_ns32k_instruction *instruction);
/* Form of the opcode bytes (up to 3, fewer when code_size is smaller); 0xFFFFFFFF when none. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ns32k_find_form(const uint8_t *code, size_t code_size);

CDISASM_API uint32_t CDISASM_CALL cdisasm_ns32k_form_count(void);
CDISASM_API const cdisasm_ns32k_form *CDISASM_CALL cdisasm_ns32k_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_ns32k_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ns32k_name_count(void);

/* Displacement encoding: returns the bytes read (1, 2, 4), 0 when truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ns32k_read_disp(const uint8_t *code, size_t code_size, int32_t *value);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it:
 * "movd 4(r1), r0", "addqd -1, tos", "movf $1.5, f0", "bne 0x1234",
 * "movd 8(12(fp))[r2:d], r0", "save [r0,r6]". */
CDISASM_API size_t CDISASM_CALL cdisasm_ns32k_format(const cdisasm_ns32k_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_ns32k_format_operand(const cdisasm_ns32k_instruction *instruction, uint32_t index, uint32_t options,
                                                            char *text, size_t capacity);
/* Text of an invalid opcode, as objdump prints it: the first byte in octal ("06", "0174"). */
CDISASM_API size_t CDISASM_CALL cdisasm_ns32k_format_invalid(uint8_t first_byte, char *text, size_t capacity);
/* lpr/spr register names: "us", "dcr", "bpc", "dsr", "car", "fp", "sp", "sb", "usp", "cfg", "psr", "intbase", "mod" ("undefined" for 5-7). */
CDISASM_API const char *CDISASM_CALL cdisasm_ns32k_procreg_name(uint32_t reg);
/* lmr/smr register names: "mcr" (9), "msr", "tear", "ptb0", "ptb1", "ivar0", "ivar1" (15); "undefined" for 0-8. */
CDISASM_API const char *CDISASM_CALL cdisasm_ns32k_mmureg_name(uint32_t reg);

#ifdef __cplusplus
}
#endif

#endif
