/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_H8300_H
#define CDISASM_CDISASM_H8300_H

/* Renesas (Hitachi) H8/300 family: H8/300, H8/300H, H8S and H8SX, in
 * advanced and normal mode: every instruction GNU objdump 2.47 decodes for
 * -m h8300 / h8300h / h8300hn / h8300s / h8300sn / h8300sx / h8300sxn,
 * printed the way it prints them ("mov.w @(0x1234:16,er0),r1",
 * "bra .+2 (0x1004)", "bset #0x3,@er2").
 *
 * Instructions are 2 to 16 bytes, big-endian 16-bit words. The form table
 * (tools/data/h8300/h8300_forms.txt) was derived by running objdump as a
 * black box (the scripts in tools/h8300/: every first word, prefixes byte by byte,
 * bit flips for the field layout); no binutils source or table was used.
 * objdump decodes the whole H8SX set for every machine (only the h8300
 * machine prints address registers differently); so does cdisasm, and
 * reports in instruction.level which CPU first has the instruction
 * (CDISASM_H8300_MODE_STRICT rejects it on an older CPU).
 *
 * Operands are the template's tokens: a register, a number or a branch
 * target ("@(0x1234:16,er0)" is the number 0x1234 and the register er0). */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_h8300_cpu_id;

#ifndef CDISASM_CPU_GROUP_H8300
#define CDISASM_CPU_GROUP_H8300 UINT32_C(0x001D0000)
#endif

/* CPU ids: objdump's machines and h8300-elf-as's -mach values. */
#define CDISASM_H8300_CPU_H8300 (CDISASM_CPU_GROUP_H8300 | UINT32_C(0))    /* "h8300" */
#define CDISASM_H8300_CPU_H8300H (CDISASM_CPU_GROUP_H8300 | UINT32_C(1))   /* "h8300h": H8/300H advanced mode */
#define CDISASM_H8300_CPU_H8300HN (CDISASM_CPU_GROUP_H8300 | UINT32_C(2))  /* "h8300hn": H8/300H normal mode */
#define CDISASM_H8300_CPU_H8300S (CDISASM_CPU_GROUP_H8300 | UINT32_C(3))   /* "h8300s": H8S advanced mode */
#define CDISASM_H8300_CPU_H8300SN (CDISASM_CPU_GROUP_H8300 | UINT32_C(4))  /* "h8300sn": H8S normal mode */
#define CDISASM_H8300_CPU_H8300SX (CDISASM_CPU_GROUP_H8300 | UINT32_C(5))  /* "h8300sx": H8SX advanced mode */
#define CDISASM_H8300_CPU_H8300SXN (CDISASM_CPU_GROUP_H8300 | UINT32_C(6)) /* "h8300sxn": H8SX normal mode */
#define CDISASM_H8300_CPU_COUNT 7u

/* Decode modes. */
#define CDISASM_H8300_MODE_STRICT 0x02u /* reject instructions the CPU does not have (objdump never does) */

/* ISA levels (cdisasm_h8300_form.level, instruction.level). */
#define CDISASM_H8300_LEVEL_H8300 0u
#define CDISASM_H8300_LEVEL_H8300H 1u
#define CDISASM_H8300_LEVEL_H8300S 2u
#define CDISASM_H8300_LEVEL_H8300SX 3u

/* Operand (token) kinds. */
#define CDISASM_H8300_OP_NONE 0u
#define CDISASM_H8300_OP_REG 1u    /* reg: field value (the register table's index), text: its name */
#define CDISASM_H8300_OP_NUMBER 2u /* value */
#define CDISASM_H8300_OP_TARGET 3u /* value: branch target; displacement: target - address as objdump prints ".+N" */

/* Number styles (cdisasm_h8300_opspec.style). */
#define CDISASM_H8300_STYLE_TABLE 0u /* a text table */
#define CDISASM_H8300_STYLE_HEX 1u   /* 0x%x */
#define CDISASM_H8300_STYLE_DEC 2u   /* %d */

/* Form / instruction flags. */
#define CDISASM_H8300_FLAG_BRANCH 0x01u /* any control transfer */
#define CDISASM_H8300_FLAG_CONDITIONAL 0x02u
#define CDISASM_H8300_FLAG_CALL 0x04u
#define CDISASM_H8300_FLAG_RETURN 0x08u
#define CDISASM_H8300_FLAG_JUMP 0x10u
#define CDISASM_H8300_FLAG_INDIRECT 0x20u /* target in a register or memory */
#define CDISASM_H8300_FLAG_ALTERNATIVE 0x40u /* another encoding of a text a canonical form has (assemblers use it last) */

#define CDISASM_H8300_MAX_OPERANDS 6u
#define CDISASM_H8300_MAX_LENGTH 16u

/* One operand token's field: bit segments (bit offsets from the most
 * significant bit of byte 0, most significant segment first) and how the
 * value is made from the field: REG and STYLE_TABLE look the field up in
 * a table (entries NULL are invalid encodings); numbers are
 * scale * field (sign-extended when sign) + add; a target is
 * address + pc_add + scale * field (sign-extended when sign) + add. */
typedef struct cdisasm_h8300_opspec {
    uint8_t kind;  /* CDISASM_H8300_OP_* */
    uint8_t style; /* CDISASM_H8300_STYLE_* (numbers) */
    uint8_t sign;
    int8_t scale;
    uint8_t segments;
    uint8_t pc_add;
    uint8_t start[6];
    uint8_t width[6];
    int32_t add;
    uint16_t table;  /* first entry in the table array */
    uint16_t table_size;
    uint16_t table3; /* names on the h8300 machine */
    uint16_t table3_size;
} cdisasm_h8300_opspec;

typedef struct cdisasm_h8300_form {
    uint8_t mask[CDISASM_H8300_MAX_LENGTH]; /* (byte & mask) == match */
    uint8_t match[CDISASM_H8300_MAX_LENGTH];
    uint8_t length;
    uint8_t level; /* CDISASM_H8300_LEVEL_* */
    uint8_t flags; /* CDISASM_H8300_FLAG_* */
    uint8_t operand_count;
    uint16_t name_id;
    uint16_t template_id;  /* print template: '\1' marks operand tokens */
    uint16_t template3_id; /* the same on the h8300 machine */
    uint16_t op[CDISASM_H8300_MAX_OPERANDS]; /* cdisasm_h8300_opspecs() index */
} cdisasm_h8300_form;

typedef struct cdisasm_h8300_operand {
    uint8_t type; /* CDISASM_H8300_OP_* */
    uint8_t reg;  /* REG: register table index */
    uint8_t reserved[2];
    uint32_t field; /* the raw field */
    int64_t value;  /* NUMBER: value; TARGET: target */
    int64_t displacement; /* TARGET: target - address */
    const char *text;     /* REG / table numbers: the printed text */
} cdisasm_h8300_operand;

typedef struct cdisasm_h8300_instruction {
    uint64_t address;
    uint64_t branch_target; /* direct branches and calls */
    uint8_t bytes[CDISASM_H8300_MAX_LENGTH];
    uint8_t length;
    uint8_t level; /* CDISASM_H8300_LEVEL_*: the first CPU with the instruction */
    uint8_t operand_count;
    uint8_t h8300_names; /* decoded for the h8300 machine (its register names) */
    uint32_t flags;      /* CDISASM_H8300_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    cdisasm_h8300_operand operand[CDISASM_H8300_MAX_OPERANDS];
} cdisasm_h8300_instruction;

/* "h8300", "h8300h", "h8300hn", "h8300s", "h8300sn", "h8300sx", "h8300sxn"
 * (cdisasm_h8300_cpu_from_name also takes "h8/300", "h8/300h", "h8s", "h8sx"). */
CDISASM_API const char *CDISASM_CALL cdisasm_h8300_cpu_name(cdisasm_h8300_cpu_id cpu_id);
CDISASM_API cdisasm_h8300_cpu_id CDISASM_CALL cdisasm_h8300_cpu_from_name(const char *name);
/* The CPU's ISA level (CDISASM_H8300_LEVEL_*), 0xFFFFFFFF for an unknown id. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_h8300_cpu_level(cdisasm_h8300_cpu_id cpu_id);
/* 1 for the normal-mode CPUs (h8300hn, h8300sn, h8300sxn). */
CDISASM_API int CDISASM_CALL cdisasm_h8300_cpu_normal_mode(cdisasm_h8300_cpu_id cpu_id);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_h8300_cpu_decode_flag_mask(cdisasm_h8300_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length (2..16), or 0 when invalid or truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_h8300_decode(cdisasm_h8300_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                       uint64_t address, const cdisasm_decode_flags *flags, cdisasm_h8300_instruction *instruction);
/* Form of the bytes (0xFFFFFFFF when none). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_h8300_find_form(const uint8_t *code, size_t code_size);
/* Decodes the bytes as an instance of form_id (0 when they are not one); h8300_names selects the h8300 machine's names. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_h8300_decode_form(uint32_t form_id, const uint8_t *code, size_t code_size, uint64_t address,
                                                            int h8300_names, cdisasm_h8300_instruction *instruction);

CDISASM_API uint32_t CDISASM_CALL cdisasm_h8300_form_count(void);
CDISASM_API const cdisasm_h8300_form *CDISASM_CALL cdisasm_h8300_forms(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_h8300_opspec_count(void);
CDISASM_API const cdisasm_h8300_opspec *CDISASM_CALL cdisasm_h8300_opspecs(void);
/* Text of table entry index (NULL when none). */
CDISASM_API const char *CDISASM_CALL cdisasm_h8300_table_entry(uint32_t index);
CDISASM_API const char *CDISASM_CALL cdisasm_h8300_template(uint32_t template_id);
CDISASM_API const char *CDISASM_CALL cdisasm_h8300_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_h8300_name_count(void);
/* Reads / writes an opspec's field in an instruction byte string. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_h8300_field_get(const cdisasm_h8300_opspec *spec, const uint8_t *bytes);
CDISASM_API void CDISASM_CALL cdisasm_h8300_field_put(const cdisasm_h8300_opspec *spec, uint8_t *bytes, uint32_t value);
CDISASM_API uint32_t CDISASM_CALL cdisasm_h8300_field_width(const cdisasm_h8300_opspec *spec);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it. */
CDISASM_API size_t CDISASM_CALL cdisasm_h8300_format(const cdisasm_h8300_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_h8300_format_operand(const cdisasm_h8300_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                             size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
