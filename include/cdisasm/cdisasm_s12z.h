/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_S12Z_H
#define CDISASM_CDISASM_S12Z_H

/* NXP/Freescale S12Z (CPU12Z, MC9S12Z families): variable-length instructions
 * of 1 to 11 bytes; page 2 follows the 0x1B prefix. Text is GNU objdump's
 * (binutils 2.47, -m s12z): "ld d0, #18", "mov.w #4660, (6,y)",
 * "lsr.b d2, [18,x], #3", "brclr.l 1193046, #24, *+291", "psh cch, ccl, d0".
 *
 * The opcode map (tools/data/s12z/s12z_opcodes.txt) and the postbyte
 * decoders follow the S12Z CPU reference manual; objdump and gas were run as
 * black boxes (tools/s12z/, tools/validation/s12z_objdump_diff.py). The
 * decoder is stricter than objdump where objdump's output is not usable
 * (see xxasm/docs/s12z_coverage.md).
 *
 * Multi-byte values are big-endian. Addresses are 24-bit: branch targets
 * wrap at 16 MB. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_s12z_cpu_id;

#ifndef CDISASM_CPU_GROUP_S12Z
#define CDISASM_CPU_GROUP_S12Z UINT32_C(0x002E0000)
#endif

#define CDISASM_S12Z_CPU_S12Z (CDISASM_CPU_GROUP_S12Z | UINT32_C(0)) /* "s12z" (also "cpu12z", "generic") */
#define CDISASM_S12Z_CPU_COUNT 1u

#define CDISASM_S12Z_MAX_LENGTH 11u
#define CDISASM_S12Z_MAX_OPERANDS 4u

/* Registers, in the order of the register codes of TFR/EXG/CLB (0-14);
 * 0-7 are also the D register codes of opcodes and postbytes. */
#define CDISASM_S12Z_REG_D2 0u
#define CDISASM_S12Z_REG_D3 1u
#define CDISASM_S12Z_REG_D4 2u
#define CDISASM_S12Z_REG_D5 3u
#define CDISASM_S12Z_REG_D0 4u
#define CDISASM_S12Z_REG_D1 5u
#define CDISASM_S12Z_REG_D6 6u
#define CDISASM_S12Z_REG_D7 7u
#define CDISASM_S12Z_REG_X 8u
#define CDISASM_S12Z_REG_Y 9u
#define CDISASM_S12Z_REG_S 10u
#define CDISASM_S12Z_REG_P 11u /* the program counter */
#define CDISASM_S12Z_REG_CCH 12u
#define CDISASM_S12Z_REG_CCL 13u
#define CDISASM_S12Z_REG_CCW 14u
#define CDISASM_S12Z_REG_COUNT 15u

/* Operand kinds. */
#define CDISASM_S12Z_KIND_NONE 0u
#define CDISASM_S12Z_KIND_REG 1u         /* reg */
#define CDISASM_S12Z_KIND_IMM 2u         /* #value */
#define CDISASM_S12Z_KIND_IDX 3u         /* (value,reg): reg is x, y, s, p or a D register */
#define CDISASM_S12Z_KIND_IDX_IND 4u     /* [value,reg] */
#define CDISASM_S12Z_KIND_REGIDX 5u      /* (index,reg): index is a D register, reg is x, y or s */
#define CDISASM_S12Z_KIND_REGIDX_IND 6u  /* [index,reg]: reg is x or y */
#define CDISASM_S12Z_KIND_PREDEC 7u      /* (-reg) */
#define CDISASM_S12Z_KIND_PREINC 8u      /* (+reg) */
#define CDISASM_S12Z_KIND_POSTDEC 9u     /* (reg-) */
#define CDISASM_S12Z_KIND_POSTINC 10u    /* (reg+) */
#define CDISASM_S12Z_KIND_EXT 11u        /* value: an address */
#define CDISASM_S12Z_KIND_EXT_IND 12u    /* [value] */
#define CDISASM_S12Z_KIND_REL 13u        /* value = target, offset = target - instruction address */
#define CDISASM_S12Z_KIND_BITFIELD 14u   /* #width:offset */
#define CDISASM_S12Z_KIND_REGLIST 15u    /* PSH/PUL: value = CDISASM_S12Z_LIST_* bits; 0: ALL (group 0) or ALL16b (group 1) */
#define CDISASM_S12Z_KIND_COUNT 16u

/* PSH/PUL register lists: operand.value bits 5..0 are, in text order,
 * group 0: cch ccl d0 d1 d2 d3; group 1: d4 d5 d6 d7 x y. */

/* Size suffixes (instruction.size[]): 0 none, else b, w, p (24-bit), l. */
#define CDISASM_S12Z_SIZE_NONE 0u
#define CDISASM_S12Z_SIZE_B 1u
#define CDISASM_S12Z_SIZE_W 2u
#define CDISASM_S12Z_SIZE_P 3u
#define CDISASM_S12Z_SIZE_L 4u

/* Instruction flags. */
#define CDISASM_S12Z_FLAG_BRANCH 0x01u      /* transfers control */
#define CDISASM_S12Z_FLAG_CONDITIONAL 0x02u /* Bcc, BRCLR/BRSET, TBcc/DBcc */
#define CDISASM_S12Z_FLAG_CALL 0x04u        /* BSR, JSR */
#define CDISASM_S12Z_FLAG_RETURN 0x08u      /* RTS, RTI */
#define CDISASM_S12Z_FLAG_INDIRECT 0x10u    /* JMP/JSR through a general operand */
#define CDISASM_S12Z_FLAG_TRAP 0x20u        /* SWI, SYS, TRAP */

/* Form operand tokens (cdisasm_s12z_form.token[]). */
#define CDISASM_S12Z_TOKEN_NONE 0u
#define CDISASM_S12Z_TOKEN_DI 1u
#define CDISASM_S12Z_TOKEN_XY 2u
#define CDISASM_S12Z_TOKEN_X 3u
#define CDISASM_S12Z_TOKEN_Y 4u
#define CDISASM_S12Z_TOKEN_S 5u
#define CDISASM_S12Z_TOKEN_D6 6u
#define CDISASM_S12Z_TOKEN_IMMR 7u
#define CDISASM_S12Z_TOKEN_IMM8 8u
#define CDISASM_S12Z_TOKEN_IMM16 9u
#define CDISASM_S12Z_TOKEN_IMM24 10u
#define CDISASM_S12Z_TOKEN_IMM32 11u
#define CDISASM_S12Z_TOKEN_IMM8U 12u
#define CDISASM_S12Z_TOKEN_IMM18 13u
#define CDISASM_S12Z_TOKEN_OPR 14u
#define CDISASM_S12Z_TOKEN_EXT24 15u
#define CDISASM_S12Z_TOKEN_REL 16u
#define CDISASM_S12Z_TOKEN_IDX8 17u
#define CDISASM_S12Z_TOKEN_TRAP 18u
#define CDISASM_S12Z_TOKEN_SHIFT 19u  /* postbyte families from here on */
#define CDISASM_S12Z_TOKEN_MUL 20u
#define CDISASM_S12Z_TOKEN_BIT 21u
#define CDISASM_S12Z_TOKEN_BRBIT 22u
#define CDISASM_S12Z_TOKEN_BF 23u
#define CDISASM_S12Z_TOKEN_LOOP 24u
#define CDISASM_S12Z_TOKEN_PSHPUL 25u
#define CDISASM_S12Z_TOKEN_TFR 26u
#define CDISASM_S12Z_TOKEN_EXG 27u
#define CDISASM_S12Z_TOKEN_CLB 28u
#define CDISASM_S12Z_TOKEN_COUNT 29u

typedef struct cdisasm_s12z_operand {
    uint8_t kind;   /* CDISASM_S12Z_KIND_* */
    uint8_t reg;    /* CDISASM_S12Z_REG_* (REG, IDX*, REGIDX*, PRE*, POST*) */
    uint8_t index;  /* REGIDX*: the D register */
    uint8_t group;  /* REGLIST: 0 or 1 */
    uint8_t width;  /* BITFIELD: 0-31 */
    uint8_t offset; /* BITFIELD: 0-31 */
    uint8_t xb;     /* operand from a general-operand postbyte: 1 + the number of its bytes (0: not from a postbyte) */
    uint8_t reserved;
    int32_t rel;    /* REL: target - instruction address */
    int64_t value;  /* IMM, IDX*, EXT*, REL (target), REGLIST (mask) */
} cdisasm_s12z_operand;

typedef struct cdisasm_s12z_instruction {
    uint64_t address;
    uint64_t branch_target; /* REL or EXT target of a branch (0 when none) */
    cdisasm_s12z_cpu_id cpu_id;
    uint32_t flags; /* CDISASM_S12Z_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t bytes[CDISASM_S12Z_MAX_LENGTH];
    uint8_t length; /* 1-11 */
    uint8_t operand_count;
    uint8_t size[2]; /* CDISASM_S12Z_SIZE_*: suffix letters (".b", ".bw") */
    uint8_t reserved;
    cdisasm_s12z_operand operand[CDISASM_S12Z_MAX_OPERANDS];
} cdisasm_s12z_instruction;

typedef struct cdisasm_s12z_form {
    uint8_t page;   /* 1 or 2 */
    uint8_t first;  /* first opcode of the form's lowest run (see cdisasm_s12z_find_form) */
    uint16_t name_id;
    uint8_t size;   /* CDISASM_S12Z_SIZE_* fixed suffix */
    uint8_t flags;  /* CDISASM_S12Z_FLAG_* */
    uint8_t token_count;
    uint8_t token[3]; /* CDISASM_S12Z_TOKEN_* */
} cdisasm_s12z_form;

CDISASM_API const char *CDISASM_CALL cdisasm_s12z_cpu_name(cdisasm_s12z_cpu_id cpu_id);
CDISASM_API cdisasm_s12z_cpu_id CDISASM_CALL cdisasm_s12z_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_s12z_cpu_decode_flag_mask(cdisasm_s12z_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length (1-11), or 0 when the bytes
 * are not an instruction, are truncated, or the CPU is not an S12Z CPU.
 * mode is reserved (0). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_s12z_decode(cdisasm_s12z_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                     uint64_t address, const cdisasm_decode_flags *flags, cdisasm_s12z_instruction *instruction);

/* Form of an opcode (page 1 or 2); 0xFFFFFFFF when the opcode has none. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_s12z_find_form(uint32_t page, uint32_t opcode);
CDISASM_API uint32_t CDISASM_CALL cdisasm_s12z_form_count(void);
CDISASM_API const cdisasm_s12z_form *CDISASM_CALL cdisasm_s12z_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_s12z_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_s12z_name_count(void);
/* Name id of a mnemonic (lower case, without a size suffix); 0xFFFFFFFF when unknown. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_s12z_name_id(const char *name);
/* "d2" ... "ccw"; NULL when reg >= CDISASM_S12Z_REG_COUNT. */
CDISASM_API const char *CDISASM_CALL cdisasm_s12z_register_name(uint32_t reg);
/* Size in bytes of a register (d0/d1/cch/ccl 1, d2-d5/ccw 2, x/y/s/p 3, d6/d7 4); 0 when unknown. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_s12z_register_size(uint32_t reg);
/* Decodes a general operand (xb postbyte ...) alone; returns its length (1-4) or 0 when truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_s12z_decode_operand(const uint8_t *code, size_t code_size, cdisasm_s12z_operand *operand);

/* Formatting (USE_DISASM_FORMAT). Default: objdump's text; numbers in
 * decimal, branch operands as "*+N" / "*-N" from the instruction address. */
#define CDISASM_S12Z_FORMAT_HEX 0x01u      /* numbers of two or more digits as 0x-prefixed hexadecimal ("#0x12", "(-0x10,x)") */
#define CDISASM_S12Z_FORMAT_ABSOLUTE 0x02u /* branch operands as the 24-bit target address (always 0x-prefixed) */
CDISASM_API size_t CDISASM_CALL cdisasm_s12z_format(const cdisasm_s12z_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_s12z_format_operand(const cdisasm_s12z_instruction *instruction, uint32_t index, uint32_t options,
                                                           char *text, size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
