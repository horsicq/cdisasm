/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * NS32000 decoder: a table of forms (tools/data/ns32k/), looked up per first
 * opcode byte, first match in table order; then the index bytes of the
 * general operands, their displacements and immediates (gen1 first), and
 * the implied operands. */
#include "cdisasm/cdisasm_ns32k.h"

#include <string.h>

#include "generated/ns32k_forms.inc"

static const char *const ns32k_cpu_names[CDISASM_NS32K_CPU_COUNT] = {"ns32032", "ns32332", "ns32532"};

static int ns32k_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_ns32k_cpu_name(cdisasm_ns32k_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_NS32K || ordinal >= CDISASM_NS32K_CPU_COUNT) return NULL;
    return ns32k_cpu_names[ordinal];
}

cdisasm_ns32k_cpu_id CDISASM_CALL cdisasm_ns32k_cpu_from_name(const char *name)
{
    static const char *const aliases[] = {"ns32k", "ns32000", "ns32016", "ns32k:32032", "32032"};
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_NS32K_CPU_COUNT; ++i)
        if (ns32k_lower_equal(name, ns32k_cpu_names[i])) return CDISASM_CPU_GROUP_NS32K | i;
    for (i = 0; i < sizeof(aliases) / sizeof(aliases[0]); ++i)
        if (ns32k_lower_equal(name, aliases[i])) return CDISASM_NS32K_CPU_NS32032;
    if (ns32k_lower_equal(name, "ns32k:32532") || ns32k_lower_equal(name, "32532")) return CDISASM_NS32K_CPU_NS32532;
    if (ns32k_lower_equal(name, "32332")) return CDISASM_NS32K_CPU_NS32332;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_ns32k_cpu_decode_flag_mask(cdisasm_ns32k_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_ns32k_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_ns32k_form_count(void)
{
    return CDISASM_NS32K_FORM_COUNT;
}

const cdisasm_ns32k_form *CDISASM_CALL cdisasm_ns32k_forms(void)
{
    return ns32k_forms;
}

const char *CDISASM_CALL cdisasm_ns32k_name(uint32_t name_id)
{
    return name_id < CDISASM_NS32K_NAME_COUNT ? ns32k_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_ns32k_name_count(void)
{
    return CDISASM_NS32K_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_ns32k_find_form(const uint8_t *code, size_t code_size)
{
    uint32_t i;
    if (!code || !code_size) return 0xFFFFFFFFu;
    for (i = ns32k_lookup_first[code[0]]; i < ns32k_lookup_first[code[0] + 1u]; ++i) {
        const cdisasm_ns32k_form *f = &ns32k_forms[ns32k_lookup_form[i]];
        uint32_t op = 0, k;
        if (code_size < f->length) continue;
        for (k = 0; k < f->length; ++k) op |= (uint32_t)code[k] << (8 * k);
        if ((op & f->mask) == f->match) return ns32k_lookup_form[i];
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_ns32k_read_disp(const uint8_t *code, size_t code_size, int32_t *value)
{
    uint32_t v;
    if (!code || !code_size) return 0;
    if (!(code[0] & 0x80u)) {
        if (value) *value = (int32_t)(code[0] & 0x7Fu) - ((code[0] & 0x40u) ? 0x80 : 0);
        return 1;
    }
    if (!(code[0] & 0x40u)) {
        if (code_size < 2) return 0;
        v = (uint32_t)(code[0] & 0x3Fu) << 8 | code[1];
        if (value) *value = (int32_t)v - ((v & 0x2000u) ? 0x4000 : 0);
        return 2;
    }
    if (code_size < 4) return 0;
    v = (uint32_t)(code[0] & 0x3Fu) << 24 | (uint32_t)code[1] << 16 | (uint32_t)code[2] << 8 | code[3];
    if (value) *value = (int32_t)(v & 0x1FFFFFFFu) - ((v & 0x20000000u) ? 0x20000000 : 0);
    return 4;
}

static const uint8_t ns32k_type_size[6] = {1, 2, 4, 8, 4, 8};

uint32_t CDISASM_CALL cdisasm_ns32k_decode(cdisasm_ns32k_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                          const cdisasm_decode_flags *flags, cdisasm_ns32k_instruction *instruction)
{
    cdisasm_ns32k_instruction *in = instruction;
    const cdisasm_ns32k_form *form;
    uint32_t id, i, k, n;
    size_t at;
    (void)mode;
    (void)flags;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!cdisasm_ns32k_cpu_name(cpu_id) || !code || !code_size) return 0;
    id = cdisasm_ns32k_find_form(code, code_size);
    if (id == 0xFFFFFFFFu) return 0;
    form = &ns32k_forms[id];
    for (k = 0; k < form->length; ++k) in->opcode |= (uint32_t)code[k] << (8 * k);
    in->address = address;
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->opcode_length = form->length;
    in->flags = form->flags;
    in->operand_count = form->operand_count;
    at = form->length;
    /* index bytes of the general operands */
    for (i = 0; i < form->operand_count; ++i) {
        const cdisasm_ns32k_form_operand *spec = &form->operand[i];
        cdisasm_ns32k_operand *op = &in->operand[i];
        op->kind = spec->kind;
        if (spec->kind != CDISASM_NS32K_OP_GEN) continue;
        op->type = spec->type;
        op->access = (uint8_t)(spec->access & 1u);
        op->mode = (uint8_t)((in->opcode >> spec->pos) & 0x1Fu);
        if (op->mode >= CDISASM_NS32K_MODE_INDEX) {
            if (at >= code_size) goto truncated;
            op->index_mode = op->mode;
            op->index_reg = code[at] & 7u;
            op->mode = (uint8_t)(code[at] >> 3);
            if (spec->access == CDISASM_NS32K_ACCESS_SHIFTED_INDEX) op->mode = (uint8_t)((code[at] & 7u) << 2 | (in->opcode >> 22 & 3u));
            ++at;
            if (op->mode >= CDISASM_NS32K_MODE_INDEX) op->flags |= CDISASM_NS32K_OPF_NESTED; /* objdump reads no further index byte */
        }
        if (op->mode < 0x10u) op->reg = op->mode & 7u;
    }
    /* displacements and immediates, in operand order */
    for (i = 0; i < form->operand_count; ++i) {
        cdisasm_ns32k_operand *op = &in->operand[i];
        uint32_t m = op->mode;
        if (op->kind != CDISASM_NS32K_OP_GEN || (op->flags & CDISASM_NS32K_OPF_NESTED)) continue;
        if (m >= 0x08u && m <= 0x12u) {
            if (!(n = cdisasm_ns32k_read_disp(code + at, code_size - at, &op->disp1))) goto truncated;
            at += n;
            if (m >= 0x10u) {
                if (!(n = cdisasm_ns32k_read_disp(code + at, code_size - at, &op->disp2))) goto truncated;
                at += n;
            }
        } else if (m == CDISASM_NS32K_MODE_IMM) {
            if (op->access != CDISASM_NS32K_ACCESS_READ) {
                op->flags |= CDISASM_NS32K_OPF_UNDEFINED;
                continue;
            }
            op->size = ns32k_type_size[op->type];
            if (code_size - at < op->size) goto truncated;
            for (k = 0; k < op->size; ++k) op->value = op->value << 8 | code[at + k];
            at += op->size;
            if (op->type == CDISASM_NS32K_TYPE_F) {
                uint32_t e = (uint32_t)(op->value >> 23) & 0xFFu;
                if (e == 0xFFu || (e == 0 && (op->value & 0x7FFFFFu))) op->flags |= CDISASM_NS32K_OPF_BAD_FLOAT;
            } else if (op->type == CDISASM_NS32K_TYPE_L) {
                uint32_t e = (uint32_t)(op->value >> 52) & 0x7FFu;
                if (e == 0x7FFu || (e == 0 && (op->value & UINT64_C(0xFFFFFFFFFFFFF)))) op->flags |= CDISASM_NS32K_OPF_BAD_FLOAT;
            }
        } else if (m == CDISASM_NS32K_MODE_ABS || (m >= CDISASM_NS32K_MODE_MEM && m <= CDISASM_NS32K_MODE_PC) || m == CDISASM_NS32K_MODE_EXT) {
            if (!(n = cdisasm_ns32k_read_disp(code + at, code_size - at, &op->disp1))) goto truncated;
            at += n;
            if (m == CDISASM_NS32K_MODE_EXT) {
                if (!(n = cdisasm_ns32k_read_disp(code + at, code_size - at, &op->disp2))) goto truncated;
                at += n;
            }
            if (m == CDISASM_NS32K_MODE_PC) op->target = (address + (uint64_t)(int64_t)op->disp1) & 0xFFFFFFFFu;
        }
    }
    /* implied operands */
    for (i = 0; i < form->operand_count; ++i) {
        const cdisasm_ns32k_form_operand *spec = &form->operand[i];
        cdisasm_ns32k_operand *op = &in->operand[i];
        switch (spec->kind) {
            case CDISASM_NS32K_OP_QUICK: {
                uint32_t q = (in->opcode >> 7) & 15u;
                op->value = q;
                op->disp1 = (int32_t)q - (q & 8u ? 16 : 0);
                break;
            }
            case CDISASM_NS32K_OP_PROCREG: op->value = (in->opcode >> 7) & 15u; break;
            case CDISASM_NS32K_OP_MMUREG: op->value = (in->opcode >> 15) & 15u; break;
            case CDISASM_NS32K_OP_CINVOPT: op->value = (in->opcode >> 15) & 15u; break;
            case CDISASM_NS32K_OP_REG: op->reg = (uint8_t)((in->opcode >> 11) & 7u); break;
            case CDISASM_NS32K_OP_STROPT: op->value = (in->opcode >> 16) & 0xFFu; break;
            case CDISASM_NS32K_OP_CFGOPT: op->value = (in->opcode >> 15) & 0x1FFu; break;
            case CDISASM_NS32K_OP_DISP:
            case CDISASM_NS32K_OP_PCREL:
            case CDISASM_NS32K_OP_MOVMLEN:
                if (!(n = cdisasm_ns32k_read_disp(code + at, code_size - at, &op->disp1))) goto truncated;
                at += n;
                if (spec->kind == CDISASM_NS32K_OP_PCREL) {
                    op->target = (address + (uint64_t)(int64_t)op->disp1) & 0xFFFFFFFFu;
                    in->branch_target = op->target;
                } else if (spec->kind == CDISASM_NS32K_OP_MOVMLEN) {
                    op->type = spec->type;
                    op->value = (uint64_t)(int64_t)(op->disp1 / (int32_t)ns32k_type_size[spec->type] + 1);
                }
                break;
            case CDISASM_NS32K_OP_REGLIST:
            case CDISASM_NS32K_OP_REGLIST_REV:
            case CDISASM_NS32K_OP_INSS:
                if (at >= code_size) goto truncated;
                op->value = code[at++];
                break;
            default: break;
        }
    }
    if (at > CDISASM_NS32K_MAX_LENGTH) goto truncated;
    in->length = (uint8_t)at;
    return in->length;
truncated:
    memset(in, 0, sizeof(*in));
    return 0;
}

/* Register names (used by xxasm too, so built without USE_DISASM_FORMAT). */
static const char *const ns32k_procregs[16] = {"us", "dcr", "bpc", "dsr", "car", "undefined", "undefined", "undefined",
                                               "fp", "sp", "sb", "usp", "cfg", "psr", "intbase", "mod"};
static const char *const ns32k_mmuregs[16] = {"undefined", "undefined", "undefined", "undefined", "undefined", "undefined", "undefined", "undefined",
                                              "undefined", "mcr", "msr", "tear", "ptb0", "ptb1", "ivar0", "ivar1"};

const char *CDISASM_CALL cdisasm_ns32k_procreg_name(uint32_t reg)
{
    return reg < 16 ? ns32k_procregs[reg] : NULL;
}

const char *CDISASM_CALL cdisasm_ns32k_mmureg_name(uint32_t reg)
{
    return reg < 16 ? ns32k_mmuregs[reg] : NULL;
}
