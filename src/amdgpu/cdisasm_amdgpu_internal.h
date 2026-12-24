/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * AMDGPU decoder internals shared by the decoder and the formatter. */
#ifndef CDISASM_AMDGPU_INTERNAL_H
#define CDISASM_AMDGPU_INTERNAL_H

#include "cdisasm/cdisasm_amdgpu.h"

#include <stddef.h>
#include <stdint.h>

/* Operand classes (generated table amdgpu_classes[]). */
enum {
    AMDGPU_CK_SRC = 1, /* 8-bit scalar or 9-bit vector source: registers, inline constants, literal */
    AMDGPU_CK_SREG,    /* scalar register field (7-bit sdst, or shifted sbase/srsrc/ssamp) */
    AMDGPU_CK_VREG,    /* 8-bit VGPR field */
    AMDGPU_CK_AREG,    /* 8-bit AGPR field */
    AMDGPU_CK_AVREG,   /* VGPR or AGPR by an acc bit */
    AMDGPU_CK_IMM,     /* immediate field printed by a format (see amdgpu_imm_*) */
    AMDGPU_CK_SPECIAL, /* encoding-specific printer */
    AMDGPU_CK_LITK,    /* the literal as an operand */
    AMDGPU_CK_SADDR,   /* flat saddr: a scalar pair, or "off" */
    AMDGPU_CK_SDWA     /* SDWA source: 8-bit register + s bit (set: scalar/constant code); as SRC with bit 8 inverted */
};
/* AMDGPU_CK_IMM formats (in optype). */
enum { AMDGPU_IMM_DEC = 0, AMDGPU_IMM_HEX, AMDGPU_IMM_HEXDEC };

/* Literal/inline printing types. */
enum {
    AMDGPU_OT_NONE = 0, /* no immediates accepted ("Invalid immediate") */
    AMDGPU_OT_B32,
    AMDGPU_OT_B64,
    AMDGPU_OT_F64,
    AMDGPU_OT_B16,
    AMDGPU_OT_F16,
    AMDGPU_OT_V2B16,
    AMDGPU_OT_V2F16,
    AMDGPU_OT_BF16,
    AMDGPU_OT_V2BF16,
    AMDGPU_OT_COUNT
};

typedef struct amdgpu_class {
    uint8_t kind;     /* AMDGPU_CK_* */
    uint8_t width;    /* registers (dwords) */
    uint8_t optype;   /* AMDGPU_OT_* */
    uint8_t shift;    /* SREG: field value << shift is the register */
    uint16_t invalid; /* bitmap index + 1 of values that make the instruction invalid (0 = none) */
    uint16_t annot;   /* bitmap index + 1 of register values annotated as not in the class */
    uint16_t name;    /* index into amdgpu_class_names: the class name of the annotation */
    uint16_t immnote; /* bitmap index + 1 of values annotated "Invalid immediate" */
    uint16_t accf;    /* vector registers are AGPRs: field + 1 whose bit accb selects them, 0xFFFF always, 0 never */
    uint8_t accb;
} amdgpu_class;

/* Inline-constant and literal text for a type: returns chars written (to out, NUL-terminated). */
size_t amdgpu_print_inline(uint32_t code, uint32_t optype, int gen, char *out, size_t cap);
size_t amdgpu_print_literal(uint32_t literal, uint32_t optype, char *out, size_t cap);

#endif

/* ---- generated tables (generated/amdgpu_forms.inc) ---- */

/* A field: up to 3 bit ranges, concatenated low part first. */
typedef struct amdgpu_field {
    uint8_t pos[3];
    uint8_t width[3];
} amdgpu_field;

/* An encoding (or a SDWA/DPP/DPP8 variant) of one CPU. */
typedef struct amdgpu_encinfo {
    uint8_t cpu;
    uint8_t encoding;
    uint8_t variant;
    uint8_t dwords;       /* fixed dwords (literal not counted) */
    uint32_t mask, match; /* on dword 0 */
    uint8_t mask_bits;
    uint8_t opcode_field; /* global field index + 1 (0 = none) */
    uint16_t src0_field;  /* VOP1/VOP2/VOPC: field index + 1 of src0 (selects the variant) */
} amdgpu_encinfo;

/* Template items (uint16 sequences ending in AMDGPU_T_END). */
enum {
    AMDGPU_T_END = 0,
    AMDGPU_T_TEXT,    /* string id */
    AMDGPU_T_OPND,    /* field, class, srcmod id (0 = none) */
    AMDGPU_T_MOD,     /* field, map id: text per value (NULL = invalid), or a numeric format */
    AMDGPU_T_ZERO,    /* field: the instruction is invalid when it is not 0 */
    AMDGPU_T_SPECIAL, /* printer id, field */
    AMDGPU_T_LITK,    /* class: the literal constant as an operand (v_madmk/v_madak K) */
    AMDGPU_T_ZBIT     /* field, bit: invalid when the bit is set */
};

/* Modifier maps: kind MAP (text per value), or numeric formats. */
enum { AMDGPU_MAP_TABLE = 0, AMDGPU_MAP_DEC, AMDGPU_MAP_HEX, AMDGPU_MAP_SDEC };
typedef struct amdgpu_map {
    uint8_t kind;
    uint8_t omit_zero; /* numeric: print nothing when 0 */
    uint8_t bits;      /* numeric SDEC: sign bit position + 1 */
    uint8_t reserved;
    uint16_t first;    /* TABLE: first string id in amdgpu_map_strings (count = 1 << field width); numeric: prefix string id */
    uint16_t count;
} amdgpu_map;

/* Source modifiers of an operand: field + 1 and bit for neg, abs, sext. */
typedef struct amdgpu_srcmod {
    uint16_t neg_field, abs_field, sext_field;
    uint8_t neg_bit, abs_bit, sext_bit, reserved;
} amdgpu_srcmod;

/* Tables (cdisasm_amdgpu_tables.c, from generated/amdgpu_forms.inc). */
extern const char *const amdgpu_names[];
extern const cdisasm_amdgpu_form amdgpu_forms[];
extern const uint32_t amdgpu_cpu_first[];
extern const uint16_t *const amdgpu_templates[];
extern const amdgpu_class amdgpu_classes[];
extern const uint32_t amdgpu_bitmaps[][16];
extern const char *const amdgpu_class_names[];
extern const char *const amdgpu_reg32[][256];
extern const char *const amdgpu_reg64[][256];
extern const amdgpu_field amdgpu_field_table[];
extern const amdgpu_encinfo amdgpu_encinfos[];
extern const amdgpu_map amdgpu_maps[];
extern const char *const amdgpu_map_strings[];
extern const char *const amdgpu_strings[];
extern const amdgpu_srcmod amdgpu_srcmods[];
extern const uint32_t amdgpu_samples[];
extern const uint32_t amdgpu_sample_first[];
extern const uint8_t amdgpu_cpu_has_sdwa[];
extern const char *const amdgpu_hwreg_names[][64];
extern const char *const amdgpu_msg_names[][16];
extern const char *const amdgpu_msg_ops[][16][8];
extern const uint8_t amdgpu_msg_rule[][1024];
extern const uint64_t amdgpu_mimg_widths[][2];
extern const uint8_t amdgpu_ttmp_first[];
extern const uint8_t amdgpu_ttmp_count[];
extern const uint8_t amdgpu_null_code[];
extern const uint8_t amdgpu_saddr_off[];
extern const uint32_t AMDGPU_FORM_COUNT_V, AMDGPU_NAME_COUNT_V, AMDGPU_TEMPLATE_COUNT_V, AMDGPU_CLASS_COUNT_V, AMDGPU_CLASS_NAME_COUNT_V,
    AMDGPU_ENCINFO_COUNT_V, AMDGPU_SRCMOD_COUNT_V, AMDGPU_MAP_COUNT_V, AMDGPU_FIELD_COUNT_V;
#define AMDGPU_FIELD_COUNT AMDGPU_FIELD_COUNT_V
/* special-printer field roles (generator ROLES order) */
enum { AMDGPU_R_OFFEN, AMDGPU_R_IDXEN, AMDGPU_R_TFE, AMDGPU_R_LDS, AMDGPU_R_GLC, AMDGPU_R_NV, AMDGPU_R_DMASK, AMDGPU_R_D16, AMDGPU_R_SADDR, AMDGPU_R_SOE,
       AMDGPU_R_IMM, AMDGPU_R_SOFFSET, AMDGPU_R_OFFSET, AMDGPU_R_COMPR, AMDGPU_R_SVE, AMDGPU_R_EN, AMDGPU_R_LWE, AMDGPU_R_R128, AMDGPU_R_A16, AMDGPU_R_NSA,
       AMDGPU_R_VADDR, AMDGPU_R_VDATA, AMDGPU_R_DIM, AMDGPU_R_COUNT };
extern const uint16_t amdgpu_roles[][CDISASM_AMDGPU_ENC_COUNT][AMDGPU_R_COUNT];
#define AMDGPU_FORM_COUNT AMDGPU_FORM_COUNT_V
#define AMDGPU_NAME_COUNT AMDGPU_NAME_COUNT_V
#define AMDGPU_TEMPLATE_COUNT AMDGPU_TEMPLATE_COUNT_V
#define AMDGPU_CLASS_COUNT AMDGPU_CLASS_COUNT_V
#define AMDGPU_CLASS_NAME_COUNT AMDGPU_CLASS_NAME_COUNT_V
#define AMDGPU_ENCINFO_COUNT AMDGPU_ENCINFO_COUNT_V
#define AMDGPU_SRCMOD_COUNT AMDGPU_SRCMOD_COUNT_V
#define AMDGPU_MAP_COUNT AMDGPU_MAP_COUNT_V

/* Special printers (AMDGPU_T_SPECIAL). */
int amdgpu_special_valid(const cdisasm_amdgpu_instruction *in, uint32_t printer, uint32_t field, uint32_t ndw);
size_t amdgpu_special_text(const cdisasm_amdgpu_instruction *in, uint32_t printer, uint32_t field, char *out, size_t cap);
void amdgpu_set_flags(cdisasm_amdgpu_instruction *in);

uint32_t amdgpu_field_get(const uint32_t *dw, uint32_t ndw, uint32_t field);
int amdgpu_bitmap_has(uint32_t bitmap_plus_one, uint32_t value);
const amdgpu_class *amdgpu_class_at(uint32_t id);
const char *amdgpu_class_name(uint32_t id);
const char *amdgpu_reg_name(uint32_t cpu, uint32_t code, uint32_t width);
const amdgpu_encinfo *amdgpu_encinfo_at(uint32_t cpu, uint32_t enc, uint32_t variant);
/* Checks the fields of the decoded instruction against its form's template, fills
 * the operands; returns the length in bytes (with the literal) or 0 when invalid. */
uint32_t amdgpu_operands(cdisasm_amdgpu_instruction *in, uint32_t ndw, const uint8_t *code, size_t code_size);
/* The dword-0 mask of the encoding pattern dword 0 matches (0 when none). */
uint32_t amdgpu_dword0_mask(uint32_t cpu, uint32_t d0);
/* Text of one template operand (the register, constant or immediate as LLVM prints it). */
size_t amdgpu_operand_text(const cdisasm_amdgpu_instruction *in, uint32_t field, uint32_t class_id, uint32_t srcmod, char *out, size_t cap);
