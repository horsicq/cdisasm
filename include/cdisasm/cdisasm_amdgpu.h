/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_AMDGPU_H
#define CDISASM_CDISASM_AMDGPU_H

/* AMDGPU: the GCN, CDNA and RDNA shader instruction sets as LLVM 21's
 * AMDGPU back end decodes and prints them: scalar ALU (SOP1/SOP2/SOPK/
 * SOPC/SOPP), scalar memory (SMRD/SMEM), vector ALU (VOP1/VOP2/VOPC/VOP3/
 * VOP3P, with the SDWA, DPP and DPP8 forms), MFMA (CDNA),
 * interpolation, LDS (DS), flat/global/scratch, buffer (MUBUF/MTBUF),
 * image (MIMG) and export instructions.
 *
 * One CPU ID per ISA generation (the LLVM processor it was probed with):
 *   gfx6 (gfx600), gfx7 (gfx700), gfx8 (gfx803), gfx9 (gfx900),
 *   gfx90a (gfx90a), gfx942 (gfx942), gfx10.1 (gfx1010), gfx10.3 (gfx1030),
 *   gfx11 (gfx1100), gfx12 (gfx1200).
 *
 * The form tables (tools/data/amdgpu/) were derived by probing LLVM 21 as a
 * black box; tools/validation/amdgpu_llvm_diff.py checks this decoder
 * against it. Tables ship for gfx8, gfx9, gfx90a, gfx942, gfx10.1 and
 * gfx10.3. gfx6, gfx7, gfx11 and gfx12 are valid CPU IDs without tables
 * (every word decodes as invalid): LLVM 21 has no disassembler for gfx6/gfx7,
 * and the gfx11/gfx12 tables are not finished (tools/amdgpu/README.md).
 *
 * A decode unit is one instruction: a 32- or 64-bit encoding (DPP/SDWA
 * forms of the 32-bit ALU encodings take 64 bits), plus a 32-bit literal
 * constant when a source operand selects it. gfx10 MIMG NSA (the address
 * dwords after the instruction) is not decoded. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_amdgpu_cpu_id;

#ifndef CDISASM_CPU_GROUP_AMDGPU
#define CDISASM_CPU_GROUP_AMDGPU UINT32_C(0x00190000)
#endif

#define CDISASM_AMDGPU_CPU_GFX6 (CDISASM_CPU_GROUP_AMDGPU | UINT32_C(0))    /* "gfx6": Southern Islands (gfx600) */
#define CDISASM_AMDGPU_CPU_GFX7 (CDISASM_CPU_GROUP_AMDGPU | UINT32_C(1))    /* "gfx7": Sea Islands (gfx700) */
#define CDISASM_AMDGPU_CPU_GFX8 (CDISASM_CPU_GROUP_AMDGPU | UINT32_C(2))    /* "gfx8": Volcanic Islands (gfx803) */
#define CDISASM_AMDGPU_CPU_GFX9 (CDISASM_CPU_GROUP_AMDGPU | UINT32_C(3))    /* "gfx9": Vega (gfx900) */
#define CDISASM_AMDGPU_CPU_GFX90A (CDISASM_CPU_GROUP_AMDGPU | UINT32_C(4))  /* "gfx90a": CDNA2 (MI200) */
#define CDISASM_AMDGPU_CPU_GFX942 (CDISASM_CPU_GROUP_AMDGPU | UINT32_C(5))  /* "gfx942": CDNA3 (MI300) */
#define CDISASM_AMDGPU_CPU_GFX10_1 (CDISASM_CPU_GROUP_AMDGPU | UINT32_C(6)) /* "gfx10.1": RDNA1 (gfx1010) */
#define CDISASM_AMDGPU_CPU_GFX10_3 (CDISASM_CPU_GROUP_AMDGPU | UINT32_C(7)) /* "gfx10.3": RDNA2 (gfx1030) */
#define CDISASM_AMDGPU_CPU_GFX11 (CDISASM_CPU_GROUP_AMDGPU | UINT32_C(8))   /* "gfx11": RDNA3 (gfx1100) */
#define CDISASM_AMDGPU_CPU_GFX12 (CDISASM_CPU_GROUP_AMDGPU | UINT32_C(9))   /* "gfx12": RDNA4 (gfx1200) */
#define CDISASM_AMDGPU_CPU_COUNT 10u

/* Encodings (cdisasm_amdgpu_form.encoding). */
#define CDISASM_AMDGPU_ENC_SOP2 0u
#define CDISASM_AMDGPU_ENC_SOPK 1u
#define CDISASM_AMDGPU_ENC_SOP1 2u
#define CDISASM_AMDGPU_ENC_SOPC 3u
#define CDISASM_AMDGPU_ENC_SOPP 4u
#define CDISASM_AMDGPU_ENC_SMRD 5u
#define CDISASM_AMDGPU_ENC_SMEM 6u
#define CDISASM_AMDGPU_ENC_VOP2 7u
#define CDISASM_AMDGPU_ENC_VOP1 8u
#define CDISASM_AMDGPU_ENC_VOPC 9u
#define CDISASM_AMDGPU_ENC_VOP3 10u
#define CDISASM_AMDGPU_ENC_VOP3P 11u
#define CDISASM_AMDGPU_ENC_VINTRP 12u
#define CDISASM_AMDGPU_ENC_DS 13u
#define CDISASM_AMDGPU_ENC_FLAT 14u
#define CDISASM_AMDGPU_ENC_SCRATCH 15u
#define CDISASM_AMDGPU_ENC_GLOBAL 16u
#define CDISASM_AMDGPU_ENC_MUBUF 17u
#define CDISASM_AMDGPU_ENC_MTBUF 18u
#define CDISASM_AMDGPU_ENC_MIMG 19u
#define CDISASM_AMDGPU_ENC_EXP 20u
#define CDISASM_AMDGPU_ENC_VOPD 21u
#define CDISASM_AMDGPU_ENC_VINTERP 22u
#define CDISASM_AMDGPU_ENC_LDSDIR 23u
#define CDISASM_AMDGPU_ENC_VSAMPLE 24u
#define CDISASM_AMDGPU_ENC_COUNT 25u

/* Variants of a vector ALU form (cdisasm_amdgpu_instruction.variant). */
#define CDISASM_AMDGPU_VARIANT_NONE 0u
#define CDISASM_AMDGPU_VARIANT_SDWA 1u
#define CDISASM_AMDGPU_VARIANT_DPP 2u
#define CDISASM_AMDGPU_VARIANT_DPP8 3u

/* Operand kinds. */
#define CDISASM_AMDGPU_OP_NONE 0u
#define CDISASM_AMDGPU_OP_VGPR 1u    /* v<reg>, v[reg:reg+count-1] */
#define CDISASM_AMDGPU_OP_SGPR 2u    /* s<reg>, s[...] */
#define CDISASM_AMDGPU_OP_AGPR 3u    /* a<reg>, a[...] (gfx90a, gfx942) */
#define CDISASM_AMDGPU_OP_TTMP 4u    /* ttmp<reg> */
#define CDISASM_AMDGPU_OP_SPECIAL 5u /* vcc, exec, m0, null, src_*: reg = the 8/9-bit operand code */
#define CDISASM_AMDGPU_OP_INLINE 6u  /* inline constant: reg = operand code, value = integer (or float bits) */
#define CDISASM_AMDGPU_OP_LITERAL 7u /* 32-bit literal constant in value */
#define CDISASM_AMDGPU_OP_IMM 8u     /* an immediate field (offsets, simm16, ...) */
#define CDISASM_AMDGPU_OP_LABEL 9u   /* branch: value = byte offset from the next instruction, target = address */

/* Operand modifiers. */
#define CDISASM_AMDGPU_MOD_NEG 0x01u
#define CDISASM_AMDGPU_MOD_ABS 0x02u
#define CDISASM_AMDGPU_MOD_SEXT 0x04u

/* Instruction flags. */
#define CDISASM_AMDGPU_FLAG_BRANCH 0x01u      /* s_branch, s_cbranch_*, s_setpc, s_swappc, s_call */
#define CDISASM_AMDGPU_FLAG_CONDITIONAL 0x02u /* may fall through */
#define CDISASM_AMDGPU_FLAG_CALL 0x04u        /* s_call_b64, s_swappc_b64 */
#define CDISASM_AMDGPU_FLAG_INDIRECT 0x08u    /* s_setpc_b64, s_swappc_b64, s_cbranch_join, s_cbranch_g_fork */
#define CDISASM_AMDGPU_FLAG_RETURN 0x10u      /* s_endpgm* */
#define CDISASM_AMDGPU_FLAG_LITERAL 0x20u     /* a 32-bit literal follows the encoding */

#define CDISASM_AMDGPU_MAX_OPERANDS 8u
#define CDISASM_AMDGPU_MAX_DWORDS 6u

typedef struct cdisasm_amdgpu_operand {
    uint8_t type;      /* CDISASM_AMDGPU_OP_* */
    uint8_t count;     /* registers in a range (1 for a single register) */
    uint8_t modifiers; /* CDISASM_AMDGPU_MOD_* */
    uint8_t field;     /* encoding field it came from (generator-specific index) */
    uint16_t reg;      /* register number, or operand code for SPECIAL/INLINE */
    uint16_t reserved;
    int64_t value;     /* immediate, literal, branch offset */
    uint64_t target;   /* LABEL: branch target */
} cdisasm_amdgpu_operand;

typedef struct cdisasm_amdgpu_instruction {
    uint64_t address;
    uint64_t branch_target;
    uint32_t dword[CDISASM_AMDGPU_MAX_DWORDS]; /* the instruction (little-endian dwords) incl. the literal */
    uint32_t literal;
    uint32_t flags;    /* CDISASM_AMDGPU_FLAG_* */
    uint16_t form_id;  /* index into cdisasm_amdgpu_forms() */
    uint16_t name_id;
    uint8_t length;    /* bytes */
    uint8_t encoding;  /* CDISASM_AMDGPU_ENC_* */
    uint8_t variant;   /* CDISASM_AMDGPU_VARIANT_* */
    uint8_t cpu;       /* CPU ordinal (CDISASM_AMDGPU_CPU_* & 0xFFFF) */
    uint8_t operand_count;
    uint8_t reserved[3];
    cdisasm_amdgpu_operand operand[CDISASM_AMDGPU_MAX_OPERANDS];
} cdisasm_amdgpu_instruction;

/* A form: one opcode of one encoding on one CPU. The template drives the
 * text and the operand list (see tools/data/amdgpu/README.md). */
typedef struct cdisasm_amdgpu_form {
    uint16_t name_id;
    uint16_t opcode;
    uint8_t encoding; /* CDISASM_AMDGPU_ENC_* */
    uint8_t cpu;      /* CPU ordinal */
    uint16_t template_id;
    uint32_t flags;   /* generator flags (variants allowed, modifiers) */
} cdisasm_amdgpu_form;

CDISASM_API const char *CDISASM_CALL cdisasm_amdgpu_cpu_name(cdisasm_amdgpu_cpu_id cpu_id);
/* The CPU names above, and the LLVM processor names: gfx600-gfx602 -> gfx6, gfx700-gfx705 -> gfx7,
 * gfx801-gfx810 -> gfx8, gfx900-gfx90c (not gfx908, gfx90a) -> gfx9, gfx90a, gfx940/gfx942 -> gfx942,
 * gfx1010-gfx1013 -> gfx10.1, gfx1030-gfx1036 -> gfx10.3, gfx1100-gfx1153 -> gfx11, gfx1200/gfx1201 -> gfx12. */
CDISASM_API cdisasm_amdgpu_cpu_id CDISASM_CALL cdisasm_amdgpu_cpu_from_name(const char *name);
/* The LLVM processor the CPU's tables were probed with ("gfx900"). */
CDISASM_API const char *CDISASM_CALL cdisasm_amdgpu_cpu_llvm_name(cdisasm_amdgpu_cpu_id cpu_id);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_amdgpu_cpu_decode_flag_mask(cdisasm_amdgpu_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length in bytes (4 to 24), or 0 when
 * invalid or truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_amdgpu_decode(cdisasm_amdgpu_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                       const cdisasm_decode_flags *flags, cdisasm_amdgpu_instruction *instruction);

CDISASM_API uint32_t CDISASM_CALL cdisasm_amdgpu_form_count(void);
CDISASM_API const cdisasm_amdgpu_form *CDISASM_CALL cdisasm_amdgpu_forms(void);
/* First form of a CPU and the number of its forms (sorted by encoding, opcode). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_amdgpu_cpu_forms(cdisasm_amdgpu_cpu_id cpu_id, uint32_t *first);
CDISASM_API const char *CDISASM_CALL cdisasm_amdgpu_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_amdgpu_name_count(void);
CDISASM_API const char *CDISASM_CALL cdisasm_amdgpu_encoding_name(uint32_t encoding);
/* The operand template of a form: uint16 items ending in 0 (see tools/data/amdgpu/README.md). */
CDISASM_API const uint16_t *CDISASM_CALL cdisasm_amdgpu_template(uint32_t template_id);
/* A sample encoding of the form (its probe baseline): dwords, returns the dword count. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_amdgpu_form_sample(uint32_t form_id, uint32_t *dwords, uint32_t capacity);

/* Template items (uint16 words): an item id, then its arguments; field ids are
 * 1-based (0 = none). */
#define CDISASM_AMDGPU_T_END 0u     /* end */
#define CDISASM_AMDGPU_T_TEXT 1u    /* string id: literal text */
#define CDISASM_AMDGPU_T_OPND 2u    /* field, class, source-modifier set: an operand */
#define CDISASM_AMDGPU_T_MOD 3u     /* field, map: a modifier (table or prefixed number) */
#define CDISASM_AMDGPU_T_ZERO 4u    /* field: must be zero */
#define CDISASM_AMDGPU_T_SPECIAL 5u /* printer, field: an encoding-specific operand */
#define CDISASM_AMDGPU_T_LITK 6u    /* class: the literal constant as an operand */
#define CDISASM_AMDGPU_T_ZBIT 7u    /* field, bit: the bit must be zero */
/* Number of uint16 words of the item (0 for T_END). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_amdgpu_item_size(const uint16_t *item);
/* Text the item prints for the instruction (instruction->dword[], literal, cpu, form). */
CDISASM_API size_t CDISASM_CALL cdisasm_amdgpu_item_text(const cdisasm_amdgpu_instruction *instruction, const uint16_t *item, char *text, size_t capacity);
/* Fields: width in bits (0 for an unknown id), and setting a value into dwords. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_amdgpu_field_width(uint32_t field);
CDISASM_API void CDISASM_CALL cdisasm_amdgpu_field_set(uint32_t *dwords, uint32_t dword_count, uint32_t field, uint32_t value);
CDISASM_API uint32_t CDISASM_CALL cdisasm_amdgpu_field_get(const uint32_t *dwords, uint32_t dword_count, uint32_t field);
/* The field (1-based, 0 = none) an encoding of a CPU (ordinal) uses for a role: "offset", "soffset",
 * "imm", "soe", "glc", "lds", "tfe", "dmask", "dim", "a16", ... (the fields the special printers read). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_amdgpu_role_field(uint32_t cpu, uint32_t encoding, const char *role);
/* Source-modifier set of a T_OPND item: neg/abs/sext as (field, bit); field 0 = absent. */
typedef struct cdisasm_amdgpu_srcmod_info {
    uint16_t neg_field, abs_field, sext_field;
    uint8_t neg_bit, abs_bit, sext_bit;
} cdisasm_amdgpu_srcmod_info;
CDISASM_API int CDISASM_CALL cdisasm_amdgpu_srcmod(uint32_t srcmod, cdisasm_amdgpu_srcmod_info *info);
/* Operand class: 1 when it accepts a trailing 32-bit literal (a source field). */
CDISASM_API int CDISASM_CALL cdisasm_amdgpu_class_takes_literal(uint32_t class_id);
/* AGPR selection of an operand class: 0 never (VGPRs), 1 when bit *bit of field *field
 * (1-based) is set, 2 always (the class's vector registers are AGPRs). */
CDISASM_API int CDISASM_CALL cdisasm_amdgpu_class_acc(uint32_t class_id, uint32_t *field, uint32_t *bit);
/* CDNA (gfx90a, gfx942) memory encodings: bit position + 1 of the acc bit that makes the data
 * registers of the special printers AGPRs (55 + 1 MUBUF/MTBUF/FLAT/GLOBAL/SCRATCH, 16 + 1 MIMG);
 * 0 for other CPUs and encodings. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_amdgpu_memory_acc_bit(uint32_t cpu, uint32_t encoding);
/* Modifier map: 1 table (value -> text), 2 prefixed number; *prefix and *bits for numbers. */
CDISASM_API int CDISASM_CALL cdisasm_amdgpu_map_info(uint32_t map_id, const char **prefix, uint32_t *bits, int *is_signed, int *is_hex, int *omit_zero);

/* Formatting (USE_DISASM_FORMAT), as llvm-objdump prints it:
 * "v_add_f32_e32 v1, v2, v3", "s_load_dwordx2 s[0:1], s[4:5], 0x0",
 * "s_waitcnt vmcnt(0) lgkmcnt(0)". Branch operands are the word offset
 * (simm16) LLVM prints, unless FORMAT_TARGET is given. */
#define CDISASM_AMDGPU_FORMAT_TARGET 0x01u /* branch operands as absolute hexadecimal targets */
CDISASM_API size_t CDISASM_CALL cdisasm_amdgpu_format(const cdisasm_amdgpu_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_amdgpu_format_operand(const cdisasm_amdgpu_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                             size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
