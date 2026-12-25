/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_CSKY_H
#define CDISASM_CDISASM_CSKY_H

/* C-SKY (T-Head): the V1 instruction set (CK510, CK610; 16-bit
 * instructions) and the V2 set (CK801, CK802, CK803, CK807, CK810, CK860;
 * 16- and 32-bit instructions), with the DSP, FPU and vector extensions,
 * decoded and printed as GNU objdump 2.47 does.
 *
 * Which instructions exist is a set of ISA flags (the 64 bits that an ELF
 * object carries in .csky.attributes: Tag_CSKY_ISA_FLAGS in the low 32 bits,
 * Tag_CSKY_ISA_EXT_FLAGS in the high 32). objdump takes the flags from the
 * object; for an object without the attribute section it turns every low
 * flag on and every high flag off. The CPU of the ELF header only selects
 * V1 or V2 and the general registers that exist (CK801: r0-r8, r13-r15 and
 * r23-r25; CK802: r0-r15, r23-r25 and r30; an absent register prints as
 * "unkown register", objdump's spelling).
 *
 *   mode 0                        the object without attributes (every low flag)
 *   CDISASM_CSKY_MODE_CPU_ISA     the flags csky-elf-as -march=<cpu> records
 *   cdisasm_csky_decode_isa()     any flag set
 *
 * The table (tools/data/csky/csky_forms.txt) is a list of decode cells that
 * was derived from objdump's output alone (tools/csky/): mask, match, the
 * ISA flags that enable the cell, and its operands as bit fields. Where
 * cells of different flags overlap the lowest "level" that is enabled wins.
 *
 * An instruction is 2 bytes, or 4 when the first halfword of a V2
 * instruction starts with two set bits. Halfwords are little-endian by
 * default and big-endian with CDISASM_CSKY_MODE_BIG; a 32-bit instruction
 * is two halfwords, the high one first, in either byte order. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_csky_cpu_id;

#ifndef CDISASM_CPU_GROUP_CSKY
#define CDISASM_CPU_GROUP_CSKY UINT32_C(0x00270000)
#endif

#define CDISASM_CSKY_CPU_CK510 (CDISASM_CPU_GROUP_CSKY | UINT32_C(0)) /* "ck510" (V1) */
#define CDISASM_CSKY_CPU_CK610 (CDISASM_CPU_GROUP_CSKY | UINT32_C(1)) /* "ck610" (V1) */
#define CDISASM_CSKY_CPU_CK801 (CDISASM_CPU_GROUP_CSKY | UINT32_C(2)) /* "ck801" */
#define CDISASM_CSKY_CPU_CK802 (CDISASM_CPU_GROUP_CSKY | UINT32_C(3)) /* "ck802" */
#define CDISASM_CSKY_CPU_CK803 (CDISASM_CPU_GROUP_CSKY | UINT32_C(4)) /* "ck803" */
#define CDISASM_CSKY_CPU_CK807 (CDISASM_CPU_GROUP_CSKY | UINT32_C(5)) /* "ck807" */
#define CDISASM_CSKY_CPU_CK810 (CDISASM_CPU_GROUP_CSKY | UINT32_C(6)) /* "ck810" */
#define CDISASM_CSKY_CPU_CK860 (CDISASM_CPU_GROUP_CSKY | UINT32_C(7)) /* "ck860" */
#define CDISASM_CSKY_CPU_COUNT 8u

/* mode bits */
#define CDISASM_CSKY_MODE_BIG 0x1u     /* big-endian halfwords */
#define CDISASM_CSKY_MODE_CPU_ISA 0x2u /* only the ISA flags of the CPU (csky-elf-as -march=<cpu>) */

/* The ISA flags objdump uses for an object without .csky.attributes. */
#define CDISASM_CSKY_ISA_DEFAULT UINT64_C(0x00000000FFFFFFFF)
/* Every flag (also the ones of the high word: the FPU v3 instructions). */
#define CDISASM_CSKY_ISA_ALL UINT64_C(0xFFFFFFFFFFFFFFFF)

/* Operand kinds of the table (cdisasm_csky_spec.kind). */
#define CDISASM_CSKY_OPK_REG 1u   /* register of class reg_class */
#define CDISASM_CSKY_OPK_DEC 2u   /* number printed in decimal */
#define CDISASM_CSKY_OPK_HEX 3u   /* number printed as 0x... */
#define CDISASM_CSKY_OPK_POOL 4u  /* lrw: address of a 32-bit literal */
#define CDISASM_CSKY_OPK_LIT 5u   /* jmpi, jsri: address of a 32-bit literal (a code address) */
#define CDISASM_CSKY_OPK_FPOOL 6u /* flrw: address of a float (32 bits) or double literal */
#define CDISASM_CSKY_OPK_FMANT 7u /* float immediate: the mantissa (the next two specs are its exponent and sign) */
#define CDISASM_CSKY_OPK_FEXP 8u
#define CDISASM_CSKY_OPK_FSIGN 9u

/* cdisasm_csky_spec.flags */
#define CDISASM_CSKY_SPEC_NEGATE 0x01u /* value = add - fields */
#define CDISASM_CSKY_SPEC_PC 0x02u     /* + address */
#define CDISASM_CSKY_SPEC_PC4 0x04u    /* + (address & ~3) */
#define CDISASM_CSKY_SPEC_PC2_4 0x08u  /* + ((address + 2) & ~3) */
#define CDISASM_CSKY_SPEC_MINUS 0x10u  /* the printed value may be negative */
#define CDISASM_CSKY_SPEC_PCREL (CDISASM_CSKY_SPEC_PC | CDISASM_CSKY_SPEC_PC4 | CDISASM_CSKY_SPEC_PC2_4)

/* Decoded operand types. */
#define CDISASM_CSKY_OP_NONE 0u
#define CDISASM_CSKY_OP_REG 1u    /* reg_class, value: the register number */
#define CDISASM_CSKY_OP_IMM 2u    /* value; CDISASM_CSKY_OPF_HEX: printed 0x... */
#define CDISASM_CSKY_OP_TARGET 3u /* value: absolute address (a PC-relative field) */
#define CDISASM_CSKY_OP_POOL 4u   /* value: address of the literal; offset: the "[pc, N]" N */
#define CDISASM_CSKY_OP_LIT 5u    /* the same for jmpi/jsri */
#define CDISASM_CSKY_OP_FPOOL 6u  /* the same for flrw */
#define CDISASM_CSKY_OP_FIMM 7u   /* float immediate: value / 2^exponent (value: signed mantissa) */

/* operand flags */
#define CDISASM_CSKY_OPF_HEX 0x01u            /* IMM printed in hexadecimal */
#define CDISASM_CSKY_OPF_UNKNOWN_REGISTER 0x02u /* REG: a general register the CPU does not have */

/* Form flags (cdisasm_csky_form.form_flags, cdisasm_csky_instruction.flags). */
#define CDISASM_CSKY_FORM_BRANCH 0x01u
#define CDISASM_CSKY_FORM_CONDITIONAL 0x02u
#define CDISASM_CSKY_FORM_CALL 0x04u
#define CDISASM_CSKY_FORM_RETURN 0x08u
#define CDISASM_CSKY_FORM_INDIRECT 0x10u
#define CDISASM_CSKY_FORM_TRAP 0x20u
/* Instruction flags beyond the form flags. */
#define CDISASM_CSKY_INSN_POOL 0x100u    /* pool_address is valid: the instruction reads a literal */
#define CDISASM_CSKY_INSN_LITERAL 0x200u /* literal is valid (set by the caller, see cdisasm_csky_set_literal) */

#define CDISASM_CSKY_MAX_OPERANDS 6u
#define CDISASM_CSKY_MAX_SPECS 6u
#define CDISASM_CSKY_MAX_PIECES 3u

typedef struct cdisasm_csky_operand {
    uint8_t type;      /* CDISASM_CSKY_OP_* */
    uint8_t reg_class; /* REG: index for cdisasm_csky_register_class() */
    uint8_t flags;     /* CDISASM_CSKY_OPF_* */
    uint8_t exponent;  /* FIMM */
    int32_t offset;    /* POOL, LIT, FPOOL: the field value (the N of "[pc, N]") */
    int64_t value;     /* register number, immediate, address, FIMM mantissa */
} cdisasm_csky_operand;

typedef struct cdisasm_csky_instruction {
    uint64_t address;
    uint64_t branch_target; /* direct branches (the last TARGET operand) */
    uint64_t pool_address;  /* CDISASM_CSKY_INSN_POOL */
    uint64_t literal;       /* CDISASM_CSKY_INSN_LITERAL: the literal at pool_address (32 or 64 bits) */
    uint32_t bits;          /* the instruction: 16 bits, or 32 (first halfword high) */
    uint32_t flags;         /* CDISASM_CSKY_FORM_* | CDISASM_CSKY_INSN_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t size;          /* 2 or 4 */
    uint8_t operand_count; /* the % of the template */
    uint8_t literal_size;  /* 0, 4 or 8: bytes the instruction reads at pool_address */
    uint8_t version;       /* 1 or 2 */
    cdisasm_csky_operand operand[CDISASM_CSKY_MAX_OPERANDS];
} cdisasm_csky_instruction;

typedef struct cdisasm_csky_piece {
    uint8_t lsb, width, shift;
} cdisasm_csky_piece;

/* An operand of the table: value = add + sum of (field << shift), see
 * tools/isa_codegen/generate_csky.py. */
typedef struct cdisasm_csky_spec {
    int32_t add;
    uint8_t kind;      /* CDISASM_CSKY_OPK_* */
    uint8_t reg_class; /* REG */
    uint8_t flags;     /* CDISASM_CSKY_SPEC_* */
    uint8_t sign_bits; /* not 0: the field sum is a two's complement number of that many bits */
    uint8_t piece_count;
    cdisasm_csky_piece piece[CDISASM_CSKY_MAX_PIECES];
} cdisasm_csky_spec;

typedef struct cdisasm_csky_form {
    uint32_t mask; /* in the low 16 bits for a 16-bit form */
    uint32_t match;
    uint32_t ignored; /* bits the decoder ignores (neither opcode nor operand) */
    uint64_t isa;     /* enabled when one of these ISA flags is on ... */
    uint64_t req;     /* ... or, when not 0, when all of these are */
    uint16_t name_id;
    uint16_t template_id;
    uint8_t version; /* 1 or 2 */
    uint8_t size;    /* 2 or 4 */
    uint8_t level;   /* among overlapping enabled forms the lowest level wins */
    uint8_t form_flags;
    uint8_t spec_count;
    uint16_t spec[CDISASM_CSKY_MAX_SPECS];
} cdisasm_csky_form;

/* "ck510" ... "ck860". */
CDISASM_API const char *CDISASM_CALL cdisasm_csky_cpu_name(cdisasm_csky_cpu_id cpu_id);
CDISASM_API cdisasm_csky_cpu_id CDISASM_CALL cdisasm_csky_cpu_from_name(const char *name);
/* 1 or 2; 0 when the CPU is unknown. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_csky_cpu_version(cdisasm_csky_cpu_id cpu_id);
/* The ISA flags csky-elf-as -march=<cpu> writes into the object; 0 when unknown. */
CDISASM_API uint64_t CDISASM_CALL cdisasm_csky_cpu_isa(cdisasm_csky_cpu_id cpu_id);
/* Bit n set: the CPU has general register rn. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_csky_cpu_registers(cdisasm_csky_cpu_id cpu_id);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_csky_cpu_decode_flag_mask(cdisasm_csky_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Length (2 or 4) of the instruction that starts at code; 0 when truncated
 * or the CPU is unknown. An invalid instruction has this length too
 * (objdump prints it as ".short" or ".long"). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_csky_length(cdisasm_csky_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size);
/* Decodes one instruction; returns its size (2 or 4), 0 when it is invalid
 * or truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_csky_decode(cdisasm_csky_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                     const cdisasm_decode_flags *flags, cdisasm_csky_instruction *instruction);
/* The same with explicit ISA flags (CDISASM_CSKY_MODE_CPU_ISA is ignored). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_csky_decode_isa(cdisasm_csky_cpu_id cpu_id, uint32_t mode, uint64_t isa, const uint8_t *code, size_t code_size,
                                                         uint64_t address, cdisasm_csky_instruction *instruction);
/* The same for the instruction value: 16 bits, or 32 with the first halfword high. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_csky_decode_bits(cdisasm_csky_cpu_id cpu_id, uint64_t isa, uint32_t bits, uint32_t size, uint64_t address,
                                                          cdisasm_csky_instruction *instruction);
/* Form of an instruction value under the ISA flags; 0xFFFFFFFF when none. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_csky_find_form(uint32_t version, uint32_t size, uint32_t bits, uint64_t isa);
/* Gives the instruction the literal it reads (literal_size bytes at
 * pool_address, in the byte order of mode); the text then shows it, as
 * objdump does when the literal lies in the section. Returns 0 when the
 * instruction reads none or data is NULL. */
CDISASM_API int CDISASM_CALL cdisasm_csky_set_literal(cdisasm_csky_instruction *instruction, uint32_t mode, const uint8_t *data);

CDISASM_API uint32_t CDISASM_CALL cdisasm_csky_form_count(void);
CDISASM_API const cdisasm_csky_form *CDISASM_CALL cdisasm_csky_forms(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_csky_spec_count(void);
CDISASM_API const cdisasm_csky_spec *CDISASM_CALL cdisasm_csky_specs(void);
CDISASM_API const char *CDISASM_CALL cdisasm_csky_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_csky_name_count(void);
/* Operand text of a form with one % per operand, e.g. "%, (%, % << %)". */
CDISASM_API const char *CDISASM_CALL cdisasm_csky_template(uint32_t template_id);
/* Register class prefix: "r", "cr", "fr", "vr", "cpr", "cpcr", "cp". */
CDISASM_API const char *CDISASM_CALL cdisasm_csky_register_class(uint32_t reg_class);
CDISASM_API uint32_t CDISASM_CALL cdisasm_csky_register_class_count(void);
/* Value of a table operand for an instruction value at address (the
 * decoder's arithmetic; POOL/LIT/FPOOL and PC-relative values are absolute). */
CDISASM_API int64_t CDISASM_CALL cdisasm_csky_spec_value(const cdisasm_csky_spec *spec, uint32_t bits, uint64_t address);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it without the tab and
 * the comment: "addu r0, r1, r2", "ld.w r5, (r1, 0x5c)", "bt 0x1234",
 * "lrw r1, [pc, 64]" (with a literal: "lrw r1, 0x12345678"). Options are
 * reserved (pass 0). */
CDISASM_API size_t CDISASM_CALL cdisasm_csky_format(const cdisasm_csky_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_csky_format_operand(const cdisasm_csky_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                           size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
