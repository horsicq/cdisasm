/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_TRICORE_H
#define CDISASM_CDISASM_TRICORE_H

/* Infineon TriCore (TriCore 1.1 to 1.6.2, AURIX): every 16-bit and 32-bit
 * instruction Capstone 5 decodes, per ISA version, in Capstone's text
 * ("ld.w d2, [a4]#0x10", "call #0x80001234", "madd.q d0, d1, d2, d3l, #1").
 *
 * The form table (tools/data/tricore/tricore_forms.txt) was derived by
 * probing Capstone 5.0.9 as a black box; tools/validation/
 * tricore_capstone_diff.py checks this decoder against it. A decode unit
 * is one instruction: 2 bytes when bit 0 of the first byte is 0, else 4.
 * TriCore 1.1 has its own 16-bit opcode map and different 32-bit forms,
 * so each form lists the ISA versions it decodes on. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_tricore_cpu_id;

#ifndef CDISASM_CPU_GROUP_TRICORE
#define CDISASM_CPU_GROUP_TRICORE UINT32_C(0x00250000)
#endif

#define CDISASM_TRICORE_CPU_TC162 (CDISASM_CPU_GROUP_TRICORE | UINT32_C(0)) /* "tc1.6.2" (also "tricore"): TriCore 1.6.2 (AURIX TC3xx) */
#define CDISASM_TRICORE_CPU_TC11 (CDISASM_CPU_GROUP_TRICORE | UINT32_C(1))  /* "tc1.1" */
#define CDISASM_TRICORE_CPU_TC12 (CDISASM_CPU_GROUP_TRICORE | UINT32_C(2))  /* "tc1.2" */
#define CDISASM_TRICORE_CPU_TC13 (CDISASM_CPU_GROUP_TRICORE | UINT32_C(3))  /* "tc1.3" */
#define CDISASM_TRICORE_CPU_TC131 (CDISASM_CPU_GROUP_TRICORE | UINT32_C(4)) /* "tc1.3.1" */
#define CDISASM_TRICORE_CPU_TC16 (CDISASM_CPU_GROUP_TRICORE | UINT32_C(5))  /* "tc1.6" */
#define CDISASM_TRICORE_CPU_TC161 (CDISASM_CPU_GROUP_TRICORE | UINT32_C(6)) /* "tc1.6.1" (AURIX TC2xx) */
#define CDISASM_TRICORE_CPU_COUNT 7u

/* Operand kinds. */
#define CDISASM_TRICORE_OP_NONE 0u
#define CDISASM_TRICORE_OP_D 1u    /* d0-d15 */
#define CDISASM_TRICORE_OP_A 2u    /* a0-a15 (a10 prints as sp) */
#define CDISASM_TRICORE_OP_E 3u    /* e0-e14: the pair d(n+1):d(n) */
#define CDISASM_TRICORE_OP_P 4u    /* p0-p14: the pair a(n+1):a(n) */
#define CDISASM_TRICORE_OP_SIMM 5u /* number, printed signed */
#define CDISASM_TRICORE_OP_UIMM 6u /* number, printed as a 32-bit unsigned value */
#define CDISASM_TRICORE_OP_REL 7u  /* value = byte displacement, target = address + value (32-bit) */

/* Form operand flags. */
#define CDISASM_TRICORE_OPERAND_NO_HASH 0x01u /* printed without '#' */

/* Form flags. */
#define CDISASM_TRICORE_FORM_BRANCH 0x01u      /* transfers control */
#define CDISASM_TRICORE_FORM_CONDITIONAL 0x02u /* may fall through */
#define CDISASM_TRICORE_FORM_CALL 0x04u        /* call, calla, calli, fcall*, jl, jla, jli */
#define CDISASM_TRICORE_FORM_INDIRECT 0x08u    /* ji, jli, calli, fcalli */
#define CDISASM_TRICORE_FORM_RETURN 0x10u      /* ret, rfe, rfm, fret */

/* Instruction flags (the form's). */
#define CDISASM_TRICORE_FLAG_BRANCH CDISASM_TRICORE_FORM_BRANCH
#define CDISASM_TRICORE_FLAG_CONDITIONAL CDISASM_TRICORE_FORM_CONDITIONAL
#define CDISASM_TRICORE_FLAG_CALL CDISASM_TRICORE_FORM_CALL
#define CDISASM_TRICORE_FLAG_INDIRECT CDISASM_TRICORE_FORM_INDIRECT
#define CDISASM_TRICORE_FLAG_RETURN CDISASM_TRICORE_FORM_RETURN

#define CDISASM_TRICORE_MAX_OPERANDS 5u
#define CDISASM_TRICORE_MAX_SEGMENTS 4u

typedef struct cdisasm_tricore_operand {
    uint8_t type;    /* CDISASM_TRICORE_OP_* */
    uint8_t reg;     /* register number */
    uint8_t reserved[2];
    int64_t value;   /* number; REL: byte displacement */
    uint64_t target; /* REL: (address + value) & 0xFFFFFFFF */
} cdisasm_tricore_operand;

typedef struct cdisasm_tricore_instruction {
    uint64_t address;
    uint64_t branch_target; /* REL target of a direct branch */
    uint32_t word;          /* the halfword or word (little-endian in memory) */
    uint32_t flags;         /* CDISASM_TRICORE_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t size;           /* 2 or 4 */
    uint8_t operand_count;
    uint8_t reserved[2];
    cdisasm_tricore_operand operand[CDISASM_TRICORE_MAX_OPERANDS];
} cdisasm_tricore_instruction;

/* A field's value is the concatenation of its segments, most significant
 * first, each shifted left by its shift; signed fields are sign-extended
 * at the first segment's shift + width; then bias is added. Bit positions
 * count from bit 0 (least significant) of the halfword or word. */
typedef struct cdisasm_tricore_segment {
    uint8_t pos;
    uint8_t width;
    uint8_t shift;
} cdisasm_tricore_segment;

typedef struct cdisasm_tricore_field {
    uint8_t segment_count;
    uint8_t is_signed;
    uint8_t reserved[2];
    int32_t bias;
    cdisasm_tricore_segment segment[CDISASM_TRICORE_MAX_SEGMENTS];
} cdisasm_tricore_field;

typedef struct cdisasm_tricore_form_operand {
    uint8_t kind;  /* CDISASM_TRICORE_OP_* */
    uint8_t flags; /* CDISASM_TRICORE_OPERAND_* */
    uint8_t reserved[2];
    cdisasm_tricore_field field;
} cdisasm_tricore_form_operand;

typedef struct cdisasm_tricore_form {
    uint32_t mask;
    uint32_t match;
    uint16_t name_id;
    uint16_t template_id; /* cdisasm_tricore_template(): operand text, '%' = next operand */
    uint8_t size;         /* 2 or 4 */
    uint8_t cpus;         /* bit n: CPU ordinal n (CDISASM_TRICORE_CPU_* & 0xFFFF) */
    uint8_t operand_count;
    uint8_t form_flags;   /* CDISASM_TRICORE_FORM_* */
    uint16_t operand_id[CDISASM_TRICORE_MAX_OPERANDS]; /* into cdisasm_tricore_form_operands() */
} cdisasm_tricore_form;

/* "tc1.6.2" (also "tricore", "tc162", "tc1.6.2"), "tc1.1" ("tc11"), "tc1.2", "tc1.3", "tc1.3.1", "tc1.6", "tc1.6.1". */
CDISASM_API const char *CDISASM_CALL cdisasm_tricore_cpu_name(cdisasm_tricore_cpu_id cpu_id);
CDISASM_API cdisasm_tricore_cpu_id CDISASM_CALL cdisasm_tricore_cpu_from_name(const char *name);
/* Bit of a CPU in cdisasm_tricore_form.cpus; 0 when the ID is not a TriCore CPU. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tricore_cpu_bit(cdisasm_tricore_cpu_id cpu_id);

CDISASM_API cdisasm_status CDISASM_CALL cdisasm_tricore_cpu_decode_flag_mask(cdisasm_tricore_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one 2- or 4-byte instruction; returns its size, or 0 when
 * invalid, truncated or not available on the CPU. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tricore_decode(cdisasm_tricore_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                        uint64_t address, const cdisasm_decode_flags *flags, cdisasm_tricore_instruction *instruction);
/* Form of a halfword (size 2) or word (size 4) on a CPU (0xFFFFFFFF when none). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tricore_find_form(cdisasm_tricore_cpu_id cpu_id, uint32_t word, uint32_t size);

CDISASM_API uint32_t CDISASM_CALL cdisasm_tricore_form_count(void);
CDISASM_API const cdisasm_tricore_form *CDISASM_CALL cdisasm_tricore_forms(void);
CDISASM_API const cdisasm_tricore_form_operand *CDISASM_CALL cdisasm_tricore_form_operands(void);
CDISASM_API const char *CDISASM_CALL cdisasm_tricore_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_tricore_name_count(void);
CDISASM_API const char *CDISASM_CALL cdisasm_tricore_template(uint32_t template_id);
CDISASM_API int64_t CDISASM_CALL cdisasm_tricore_field_value(const cdisasm_tricore_field *field, uint32_t word);

/* Formatting (USE_DISASM_FORMAT), as Capstone prints it: lower-case
 * mnemonic, registers d0/a1/sp/e2/p4, numbers "#9", "#0xa", "#-0x10",
 * branch targets as absolute 32-bit addresses ("j #0x80001000"). */
#define CDISASM_TRICORE_FORMAT_A10 0x01u /* "a10" instead of "sp" */
CDISASM_API size_t CDISASM_CALL cdisasm_tricore_format(const cdisasm_tricore_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_tricore_format_operand(const cdisasm_tricore_instruction *instruction, uint32_t index, uint32_t options,
                                                              char *text, size_t capacity);
/* Register names: kind CDISASM_TRICORE_OP_D/A/E/P; NULL when out of range (E/P: odd numbers). */
CDISASM_API const char *CDISASM_CALL cdisasm_tricore_register_name(uint32_t kind, uint32_t reg, uint32_t options);

#ifdef __cplusplus
}
#endif

#endif
