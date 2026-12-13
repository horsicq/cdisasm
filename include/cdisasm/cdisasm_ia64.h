/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_IA64_H
#define CDISASM_CDISASM_IA64_H
#include "cdisasm_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Experimental, partial SDM Rev2.3 catalog. Unsupported encodings fail closed.
 * Instruction bytes are always little endian, independently of data endianness.
 * The generic decoder returns a complete bundle, not a single slot. */
#define CDISASM_IA64_CPU_SDM23 (CDISASM_CPU_GROUP_IA64 | 0u)
#define CDISASM_IA64_CPU_ITANIUM (CDISASM_CPU_GROUP_IA64 | 1u)
#define CDISASM_IA64_CPU_ITANIUM2 (CDISASM_CPU_GROUP_IA64 | 2u)
#define CDISASM_IA64_CPU_ITANIUM9300 (CDISASM_CPU_GROUP_IA64 | 3u)
#define CDISASM_IA64_CPU_ITANIUM9500 (CDISASM_CPU_GROUP_IA64 | 4u)
#define CDISASM_IA64_CPU_COUNT 5u
#define CDISASM_IA64_MODE_64 64u
#define CDISASM_IA64_MAX_OPERANDS 6u
#define CDISASM_IA64_MAX_FIELDS 6u
#define CDISASM_IA64_UNIT_M 1u
#define CDISASM_IA64_UNIT_I 2u
#define CDISASM_IA64_UNIT_F 4u
#define CDISASM_IA64_UNIT_B 8u
#define CDISASM_IA64_UNIT_L 16u
#define CDISASM_IA64_UNIT_X 32u
#define CDISASM_IA64_OP_GR 1u
#define CDISASM_IA64_OP_FR 2u
#define CDISASM_IA64_OP_PR 3u
#define CDISASM_IA64_OP_BR 4u
#define CDISASM_IA64_OP_IMMEDIATE 5u
#define CDISASM_IA64_OP_TARGET 6u
#define CDISASM_IA64_OP_DAHR 7u
#define CDISASM_IA64_STATUS_CONTINUATION 7u

typedef struct cdisasm_ia64_profile {
    uint32_t cpu_id, profile_mask;
    const char *name;
} cdisasm_ia64_profile;
/* Stops: bit n denotes a stop after physical slot n. Reserved templates have
 * valid=0, no units, and no inferred instruction count. */
typedef struct cdisasm_ia64_template {
    const char *name;
    uint8_t valid, stop_mask, logical_count, unit[3];
} cdisasm_ia64_template;
/* word=0 selects the operation slot (X for MLX); word=1 selects L.
 * Raw field = OR(((word >> lsb) & mask(width)) << value_lsb). */
typedef struct cdisasm_ia64_field {
    uint8_t word, lsb, width, value_lsb;
} cdisasm_ia64_field;
typedef struct cdisasm_ia64_form_operand {
    uint8_t kind, bits, is_signed, shift, field_count;
    int8_t bias;
    cdisasm_ia64_field field[CDISASM_IA64_MAX_FIELDS];
} cdisasm_ia64_form_operand;
typedef struct cdisasm_ia64_form {
    uint64_t mask, match, extension_mask, extension_match;
    uint32_t id, semantic_id, profile_mask, native_profile_mask;
    const char *name, *format, *source;
    uint8_t units, predicated, operand_count, destinations;
    cdisasm_ia64_form_operand operand[CDISASM_IA64_MAX_OPERANDS];
} cdisasm_ia64_form;
typedef struct cdisasm_ia64_operand {
    uint64_t raw, value, target; /* value is a modulo-2^64 bit pattern */
    uint8_t kind, bits, is_signed, shift;
} cdisasm_ia64_operand;
typedef struct cdisasm_ia64_instruction {
    uint64_t bundle_address, address, word, extension;
    uint32_t cpu_id, form_id, semantic_id, status, profile_mask, native_profile_mask;
    uint8_t unit, qp, slot_index, slot_span, stop_after, operand_count;
    cdisasm_ia64_operand operand[CDISASM_IA64_MAX_OPERANDS];
} cdisasm_ia64_instruction;
typedef struct cdisasm_ia64_bundle {
    uint64_t address;
    uint32_t cpu_id, status;
    uint8_t bytes[16], template_value, stop_mask, logical_count;
    cdisasm_ia64_instruction instruction[3];
} cdisasm_ia64_bundle;
typedef struct cdisasm_ia64_cursor {
    size_t bundle_offset;
    uint8_t slot;
} cdisasm_ia64_cursor;

CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_profile_count(void);
CDISASM_API const cdisasm_ia64_profile *CDISASM_CALL cdisasm_ia64_profiles(void);
CDISASM_API const char *CDISASM_CALL cdisasm_ia64_cpu_name(cdisasm_cpu_id cpu);
CDISASM_API cdisasm_cpu_id CDISASM_CALL cdisasm_ia64_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_ia64_cpu_decode_flag_mask(cdisasm_cpu_id cpu, uint32_t mode, cdisasm_decode_flags *flags);
CDISASM_API const cdisasm_ia64_template *CDISASM_CALL cdisasm_ia64_templates(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_form_count(void);
CDISASM_API const cdisasm_ia64_form *CDISASM_CALL cdisasm_ia64_forms(void);
/* Full containing bundle required. Mode0/64 only, no flags, address aligned16.
 * Truncation/bad arguments clear a non-NULL result. Invalid/unsupported bundles
 * retain raw bytes and individual diagnostic records, but return zero.
 * The return value on complete success is16 physical bytes. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_decode_bundle(cdisasm_cpu_id cpu, uint32_t mode, const uint8_t *code, size_t size, uint64_t address,
                                                             const cdisasm_decode_flags *flags, cdisasm_ia64_bundle *result);
/* cursor indexes the provided buffer, never a pointer before it. The buffer's
 * base address must be aligned. Advances only on success; overflow is rejected.
 * MLX slot2 returns CONTINUATION; logical instruction starts at slot1. */
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_ia64_decode_slot(cdisasm_cpu_id cpu, uint32_t mode, const uint8_t *code, size_t size, uint64_t address,
                                                                 const cdisasm_decode_flags *flags, cdisasm_ia64_cursor *cursor, cdisasm_ia64_instruction *result);
CDISASM_API uint64_t CDISASM_CALL cdisasm_ia64_field_get(uint64_t word, uint64_t extension, const cdisasm_ia64_form_operand *operand);
/* Checked raw field insertion; leaves both words unchanged on failure. */
CDISASM_API int CDISASM_CALL cdisasm_ia64_field_set(uint64_t *word, uint64_t *extension, const cdisasm_ia64_form_operand *operand, uint64_t raw);
#if USE_DISASM_FORMAT
/* Returns required length excluding NUL; always terminates when capacity>0.
 * Canonical text may omit ignored bits; this is not yet a lossless format. */
CDISASM_API size_t CDISASM_CALL cdisasm_ia64_format_instruction(const cdisasm_ia64_instruction *instruction, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_ia64_format_bundle(const cdisasm_ia64_bundle *bundle, char *text, size_t capacity);
#endif
#ifdef __cplusplus
}
#endif
#endif
