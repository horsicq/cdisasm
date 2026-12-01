/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#include "cdisasm/cdisasm_ebpf.h"
#include "cdisasm_xxbyte.h"

#include <string.h>

static const cdisasm_ebpf_profile ebpf_profile = {
    CDISASM_EBPF_CPU_EBPF, CDISASM_EBPF_MODE_64, CDISASM_EBPF_MAX_LENGTH, "ebpf"
};

/* Preserve the decoder's index namespaces and operand attributes in the
 * public operand without making xxbyte headers part of the installed API. */
_Static_assert(CDISASM_EBPF_INDEX_HELPER == XXBYTE_EBPF_INDEX_HELPER &&
               CDISASM_EBPF_INDEX_KFUNC == XXBYTE_EBPF_INDEX_KFUNC &&
               CDISASM_EBPF_INDEX_MAP_FD == XXBYTE_EBPF_INDEX_MAP_FD &&
               CDISASM_EBPF_INDEX_MAP_IDX == XXBYTE_EBPF_INDEX_MAP_IDX &&
               CDISASM_EBPF_INDEX_VARIABLE == XXBYTE_EBPF_INDEX_VARIABLE &&
               CDISASM_EBPF_INDEX_BTF_OBJECT == XXBYTE_EBPF_INDEX_BTF_OBJECT,
               "eBPF index kinds must match the decoder");
_Static_assert(CDISASM_EBPF_OPERAND_SIGNED == XXBYTE_OPERAND_FLAG_SIGNED &&
               CDISASM_EBPF_OPERAND_IMPLICIT == XXBYTE_OPERAND_FLAG_IMPLICIT &&
               CDISASM_EBPF_OPERAND_WIDE == XXBYTE_OPERAND_FLAG_WIDE,
               "eBPF operand flags must match the decoder");

const char *CDISASM_CALL cdisasm_ebpf_cpu_name(cdisasm_ebpf_cpu_id cpu)
{
    return cpu == ebpf_profile.cpu_id ? ebpf_profile.name : NULL;
}

cdisasm_ebpf_cpu_id CDISASM_CALL cdisasm_ebpf_cpu_from_name(const char *name)
{
    const char *expected = ebpf_profile.name;
    if (!name) return CDISASM_CPU_UNKNOWN;
    while (*expected) {
        int ch = (unsigned char)*name++;
        if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
        if (ch != *expected++) return CDISASM_CPU_UNKNOWN;
    }
    return *name ? CDISASM_CPU_UNKNOWN : ebpf_profile.cpu_id;
}

uint32_t CDISASM_CALL cdisasm_ebpf_cpu_mode_mask(cdisasm_ebpf_cpu_id cpu)
{
    return cpu == ebpf_profile.cpu_id ? CDISASM_EBPF_MODE_MASK_64 : 0;
}

uint32_t CDISASM_CALL cdisasm_ebpf_profile_count(void)
{
    return CDISASM_EBPF_CPU_COUNT;
}

const cdisasm_ebpf_profile *CDISASM_CALL cdisasm_ebpf_profiles(void)
{
    return &ebpf_profile;
}

const cdisasm_ebpf_profile *CDISASM_CALL cdisasm_ebpf_profile_at(uint32_t index)
{
    return index == 0 ? &ebpf_profile : NULL;
}

static int ebpf_valid_cpu_mode(cdisasm_ebpf_cpu_id cpu, uint32_t mode)
{
    return cpu == ebpf_profile.cpu_id && (mode == 0 || mode == ebpf_profile.mode);
}

cdisasm_status CDISASM_CALL cdisasm_ebpf_cpu_decode_flag_mask(
    cdisasm_ebpf_cpu_id cpu, uint32_t mode, cdisasm_decode_flags *flags)
{
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (!ebpf_valid_cpu_mode(cpu, mode)) return CDISASM_STATUS_INVALID_ARGUMENT;
    flags->bitmap[0] = CDISASM_EBPF_DECODE_BIG_ENDIAN;
    return CDISASM_STATUS_OK;
}

static int ebpf_valid_flags(const cdisasm_decode_flags *flags)
{
    size_t i;
    if (!flags) return 1;
    if (flags->bitmap[0] & ~CDISASM_EBPF_DECODE_BIG_ENDIAN) return 0;
    for (i = 1; i < CDISASM_DECODE_FLAGS_BITMAP_COUNT; ++i)
        if (flags->bitmap[i]) return 0;
    return 1;
}

static uint32_t ebpf_byte_order(uint64_t state)
{
    return (state & CDISASM_EBPF_DECODE_BIG_ENDIAN) ? XXBYTE_EBPF_MODE_BIG_ENDIAN : XXBYTE_EBPF_MODE_LITTLE_ENDIAN;
}

static cdisasm_status ebpf_status(xxbyte_status status)
{
    switch (status) {
    case XXBYTE_STATUS_OK: return CDISASM_STATUS_OK;
    case XXBYTE_STATUS_INVALID_ARGUMENT:
    case XXBYTE_STATUS_UNSUPPORTED_MODE: return CDISASM_STATUS_INVALID_ARGUMENT;
    case XXBYTE_STATUS_END_OF_INPUT: return CDISASM_STATUS_END_OF_INPUT;
    case XXBYTE_STATUS_TRUNCATED: return CDISASM_STATUS_TRUNCATED;
    case XXBYTE_STATUS_INVALID_INSTRUCTION: return CDISASM_STATUS_INVALID_INSTRUCTION;
    default: return CDISASM_STATUS_INTERNAL_ERROR;
    }
}

static uint8_t ebpf_operand_type(uint8_t type)
{
    switch (type) {
    case XXBYTE_OPERAND_REGISTER: return CDISASM_EBPF_OP_REGISTER;
    case XXBYTE_OPERAND_IMMEDIATE: return CDISASM_EBPF_OP_IMMEDIATE;
    case XXBYTE_OPERAND_MEMORY: return CDISASM_EBPF_OP_MEMORY;
    case XXBYTE_OPERAND_BRANCH: return CDISASM_EBPF_OP_BRANCH;
    case XXBYTE_OPERAND_INDEX: return CDISASM_EBPF_OP_INDEX;
    default: return CDISASM_OPERAND_NONE;
    }
}

static cdisasm_group ebpf_group(uint32_t group)
{
    cdisasm_group result = CDISASM_GROUP_NONE;
    if (group & XXBYTE_GROUP_JUMP) result |= CDISASM_GROUP_JUMP;
    if (group & XXBYTE_GROUP_CONDITIONAL) result |= CDISASM_GROUP_JUMP | CDISASM_GROUP_CONDITIONAL;
    if (group & XXBYTE_GROUP_CALL) result |= CDISASM_GROUP_CALL;
    if (group & XXBYTE_GROUP_RETURN) result |= CDISASM_GROUP_RETURN;
    return result;
}

uint32_t CDISASM_CALL cdisasm_ebpf_decode(
    cdisasm_ebpf_cpu_id cpu, uint32_t mode, const uint8_t *code, size_t code_size,
    uint64_t address, const cdisasm_decode_flags *flags, cdisasm_ebpf_instruction *ins)
{
    xxbyte_instruction decoded;
    uint32_t i;
    if (!ins) return 0;
    memset(ins, 0, sizeof(*ins));
    ins->cpu_id = cpu;
    ins->address = address;
    ins->mode = mode ? mode : ebpf_profile.mode;
    ins->status = CDISASM_STATUS_INVALID_ARGUMENT;
    if (!ebpf_valid_cpu_mode(cpu, mode) || !ebpf_valid_flags(flags) || (!code && code_size)) return 0;
    ins->state = flags ? flags->bitmap[0] : 0;
    ins->status = ebpf_status(cdisasm_xxbyte_decode(ebpf_byte_order(ins->state), code, code_size, address, &decoded));
    if (ins->status != CDISASM_STATUS_OK) return 0;
    if ((decoded.size != CDISASM_EBPF_SLOT_SIZE && decoded.size != CDISASM_EBPF_MAX_LENGTH) ||
        decoded.size > code_size || decoded.operand_count > CDISASM_EBPF_MAX_OPERANDS) {
        ins->status = CDISASM_STATUS_INTERNAL_ERROR;
        return 0;
    }

    ins->group = ebpf_group(decoded.group);
    if (decoded.group & XXBYTE_GROUP_STOP) ins->flags |= CDISASM_EBPF_FLAG_STOP;
    for (i = 0; i < decoded.operand_count; ++i) {
        const xxbyte_operand *source = &decoded.operands[i];
        cdisasm_ebpf_operand *op = &ins->operand[i];
        op->type = ebpf_operand_type(source->type);
        op->kind = source->kind;
        op->flags = source->flags;
        op->size = source->size;
        op->value = source->value;
        op->extra = source->extra;
        if (op->type == CDISASM_EBPF_OP_BRANCH && (ins->group & (CDISASM_GROUP_CALL | CDISASM_GROUP_JUMP))) {
            ins->branch_target = (uint64_t)op->value;
            ins->flags |= CDISASM_EBPF_FLAG_BRANCH_TARGET;
            ins->group |= CDISASM_GROUP_RELATIVE_BRANCH;
        }
    }
    ins->operand_count = decoded.operand_count;
    ins->opcode = decoded.opcode;
    ins->id = decoded.id;
    ins->mnemonic = decoded.mnemonic;
    ins->length = decoded.size;
    memcpy(ins->bytes, code, ins->length);
    return ins->length;
}

size_t CDISASM_CALL cdisasm_ebpf_format(const cdisasm_ebpf_instruction *ins, uint32_t options, char *text, size_t capacity)
{
    if (text && capacity) text[0] = '\0';
#if USE_DISASM_FORMAT
    xxbyte_instruction decoded;
    if (!ins || ins->status != CDISASM_STATUS_OK || !ebpf_valid_cpu_mode(ins->cpu_id, ins->mode) ||
        (ins->state & ~CDISASM_EBPF_DECODE_BIG_ENDIAN) || (options & ~CDISASM_EBPF_FORMAT_UPPERCASE) ||
        (ins->length != CDISASM_EBPF_SLOT_SIZE && ins->length != CDISASM_EBPF_MAX_LENGTH))
        return 0;
    /* Rebind the underlying decoder to the result's owned bytes. The caller
     * may have copied the result or released the original input buffer. */
    if (cdisasm_xxbyte_decode(ebpf_byte_order(ins->state), ins->bytes, ins->length, ins->address, &decoded) != XXBYTE_STATUS_OK ||
        decoded.size != ins->length || decoded.id != ins->id)
        return 0;
    return cdisasm_xxbyte_format(&decoded, options ? XXBYTE_FORMAT_UPPERCASE : 0, text, capacity);
#else
    (void)ins;
    (void)options;
    return 0;
#endif
}
