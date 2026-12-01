/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_EBPF_H
#define CDISASM_CDISASM_EBPF_H

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_ebpf_cpu_id;
#define CDISASM_EBPF_CPU_EBPF CDISASM_CPU_GROUP_EBPF
#define CDISASM_EBPF_CPU_COUNT 1u
#define CDISASM_EBPF_MODE_64 64u
#define CDISASM_EBPF_MODE_MASK_64 1u
#define CDISASM_EBPF_SLOT_SIZE 8u
#define CDISASM_EBPF_MAX_LENGTH 16u
#define CDISASM_EBPF_MAX_OPERANDS 8u

/* Flag word 0. Zero selects little-endian eBPF. Big endian also swaps the
 * source and destination register nibbles in the encoding. */
#define CDISASM_EBPF_DECODE_BIG_ENDIAN UINT64_C(1)

#define CDISASM_EBPF_OP_REGISTER CDISASM_OPERAND_REGISTER
#define CDISASM_EBPF_OP_IMMEDIATE CDISASM_OPERAND_IMMEDIATE
#define CDISASM_EBPF_OP_MEMORY CDISASM_OPERAND_MEMORY
#define CDISASM_EBPF_OP_BRANCH 4u
#define CDISASM_EBPF_OP_INDEX 5u

#define CDISASM_EBPF_OPERAND_SIGNED   1u
#define CDISASM_EBPF_OPERAND_IMPLICIT 2u
#define CDISASM_EBPF_OPERAND_WIDE     8u

/* Index namespaces used by calls and pseudo-immediate loads. */
#define CDISASM_EBPF_INDEX_HELPER     128u
#define CDISASM_EBPF_INDEX_KFUNC      129u
#define CDISASM_EBPF_INDEX_MAP_FD     130u
#define CDISASM_EBPF_INDEX_MAP_IDX    131u
#define CDISASM_EBPF_INDEX_VARIABLE   132u
#define CDISASM_EBPF_INDEX_BTF_OBJECT 133u

#define CDISASM_EBPF_FLAG_STOP          1u /* No fall-through. */
#define CDISASM_EBPF_FLAG_BRANCH_TARGET 2u /* branch_target is a known byte address. */

typedef struct cdisasm_ebpf_profile {
    cdisasm_ebpf_cpu_id cpu_id;
    uint32_t mode, max_length;
    const char *name;
} cdisasm_ebpf_profile;

/* REGISTER: value is the register number, extra is its width in bits.
 * MEMORY: kind is the base register, value is the signed byte offset.
 * BRANCH: (uint64_t)value is the absolute target byte address; (int64_t)extra
 * is the encoded displacement in slots. INDEX: kind selects INDEX_* above.
 * size is the number of encoded bytes, or the memory access size for MEMORY.
 * Implicit registers have size zero. */
typedef struct cdisasm_ebpf_operand {
    uint8_t type, kind;
    uint16_t flags;
    uint32_t size;
    int64_t value;
    uint64_t extra;
} cdisasm_ebpf_operand;

typedef struct cdisasm_ebpf_instruction {
    uint64_t address, state, branch_target;
    cdisasm_ebpf_cpu_id cpu_id;
    uint32_t mode, length, opcode;
    uint32_t id; /* xxbyte Linux eBPF operation ID; zero on error. */
    cdisasm_group group; /* CDISASM_GROUP_* control-flow classification. */
    uint32_t flags, operand_count;
    cdisasm_status status;
    const char *mnemonic; /* Static storage; e.g. "add", "ldxw", "exit". */
    cdisasm_ebpf_operand operand[CDISASM_EBPF_MAX_OPERANDS];
    uint8_t bytes[CDISASM_EBPF_MAX_LENGTH];
} cdisasm_ebpf_instruction;

CDISASM_API const char *CDISASM_CALL cdisasm_ebpf_cpu_name(cdisasm_ebpf_cpu_id cpu);
CDISASM_API cdisasm_ebpf_cpu_id CDISASM_CALL cdisasm_ebpf_cpu_from_name(const char *name);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ebpf_cpu_mode_mask(cdisasm_ebpf_cpu_id cpu);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ebpf_profile_count(void);
CDISASM_API const cdisasm_ebpf_profile *CDISASM_CALL cdisasm_ebpf_profiles(void);
CDISASM_API const cdisasm_ebpf_profile *CDISASM_CALL cdisasm_ebpf_profile_at(uint32_t index);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_ebpf_cpu_decode_flag_mask(
    cdisasm_ebpf_cpu_id cpu, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one raw Linux eBPF instruction (8 or 16 bytes). Mode 0 selects 64.
 * Address and branch targets are byte addresses. A zero return leaves length
 * zero and supplies the cause in status when instruction is non-NULL. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ebpf_decode(
    cdisasm_ebpf_cpu_id cpu, uint32_t mode, const uint8_t *code, size_t code_size,
    uint64_t address, const cdisasm_decode_flags *flags, cdisasm_ebpf_instruction *instruction);

#define CDISASM_EBPF_FORMAT_UPPERCASE 1u
/* Formats the saved bytes in xxbyte's LLVM-style pseudo-C notation. The
 * full length excludes the NUL; a short buffer receives a terminated prefix.
 * Pass NULL, 0 to measure. Returns zero on error or when formatting is disabled. */
CDISASM_API size_t CDISASM_CALL cdisasm_ebpf_format(
    const cdisasm_ebpf_instruction *instruction, uint32_t options, char *text, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
