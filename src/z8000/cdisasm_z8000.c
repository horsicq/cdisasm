/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Zilog Z8000 decoder: a table of forms (tools/data/z8000/), looked up per
 * high byte of the first word, first match in table order; the operand
 * kinds of the form say which address and immediate words follow. */
#include "cdisasm/cdisasm_z8000.h"

#include <string.h>

#include "generated/z8000_forms.inc"

static const char *const z8000_cpu_names[CDISASM_Z8000_CPU_COUNT] = {"z8001", "z8002"};

static int z8000_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_z8000_cpu_name(cdisasm_z8000_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_Z8000 || ordinal >= CDISASM_Z8000_CPU_COUNT) return NULL;
    return z8000_cpu_names[ordinal];
}

cdisasm_z8000_cpu_id CDISASM_CALL cdisasm_z8000_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_Z8000_CPU_COUNT; ++i)
        if (z8000_lower_equal(name, z8000_cpu_names[i])) return CDISASM_CPU_GROUP_Z8000 | i;
    if (z8000_lower_equal(name, "z8000") || z8000_lower_equal(name, "z8k")) return CDISASM_Z8000_CPU_Z8002;
    return 0;
}

int CDISASM_CALL cdisasm_z8000_cpu_is_segmented(cdisasm_z8000_cpu_id cpu_id)
{
    return cpu_id == CDISASM_Z8000_CPU_Z8001;
}

cdisasm_status CDISASM_CALL cdisasm_z8000_cpu_decode_flag_mask(cdisasm_z8000_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_z8000_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_z8000_form_count(void)
{
    return CDISASM_Z8000_FORM_COUNT;
}

const cdisasm_z8000_form *CDISASM_CALL cdisasm_z8000_forms(void)
{
    return z8000_forms;
}

const cdisasm_z8000_form_operand *CDISASM_CALL cdisasm_z8000_form_operands(void)
{
    return z8000_operands;
}

const char *CDISASM_CALL cdisasm_z8000_name(uint32_t name_id)
{
    return name_id < CDISASM_Z8000_NAME_COUNT ? z8000_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_z8000_name_count(void)
{
    return CDISASM_Z8000_NAME_COUNT;
}

static int z8000_nonzero(const uint16_t *masks, uint32_t word)
{
    return (!masks[0] || (word & masks[0])) && (!masks[1] || (word & masks[1]));
}

uint32_t CDISASM_CALL cdisasm_z8000_find_form(uint32_t word0, uint32_t word1, int has_word1)
{
    uint32_t hb = (word0 >> 8) & 0xFFu, i;
    for (i = z8000_lookup_first[hb]; i < z8000_lookup_first[hb + 1]; ++i) {
        const cdisasm_z8000_form *f = &z8000_forms[z8000_lookup_form[i]];
        if ((word0 & f->mask0) != f->match0 || !z8000_nonzero(f->nonzero0, word0)) continue;
        if (f->has_word1 && (!has_word1 || (word1 & f->mask1) != f->match1 || !z8000_nonzero(f->nonzero1, word1))) continue;
        return z8000_lookup_form[i];
    }
    return 0xFFFFFFFFu;
}

static uint32_t z8000_field(const cdisasm_z8000_field *f, const uint16_t *words)
{
    if (!f->width) return 0;
    return ((uint32_t)words[f->word] >> f->pos) & ((1u << f->width) - 1u);
}

static int z8000_is_address(uint32_t kind)
{
    return kind == CDISASM_Z8000_OP_DA || kind == CDISASM_Z8000_OP_X || kind == CDISASM_Z8000_OP_BA || kind == CDISASM_Z8000_OP_REL16;
}

static int z8000_ext_words(uint32_t kind)
{
    switch (kind) {
        case CDISASM_Z8000_OP_BA:
        case CDISASM_Z8000_OP_REL16:
        case CDISASM_Z8000_OP_IM8:
        case CDISASM_Z8000_OP_IM16: return 1;
        case CDISASM_Z8000_OP_IM32: return 2;
        default: return 0;
    }
}

uint32_t CDISASM_CALL cdisasm_z8000_decode(cdisasm_z8000_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                          const cdisasm_decode_flags *flags, cdisasm_z8000_instruction *instruction)
{
    uint32_t id, i, pass, at, w1;
    int segmented;
    const cdisasm_z8000_form *form;
    cdisasm_z8000_instruction *in = instruction;
    (void)mode;
    (void)flags;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!cdisasm_z8000_cpu_name(cpu_id) || !code || code_size < 2) return 0;
    segmented = cdisasm_z8000_cpu_is_segmented(cpu_id);
    in->word[0] = (uint16_t)(code[0] << 8 | code[1]);
    w1 = code_size >= 4 ? (uint32_t)(code[2] << 8 | code[3]) : 0;
    id = cdisasm_z8000_find_form(in->word[0], w1, code_size >= 4);
    if (id == 0xFFFFFFFFu) return 0;
    form = &z8000_forms[id];
    at = 1;
    if (form->has_word1) in->word[at++] = (uint16_t)w1;
    in->address = address;
    in->segmented = (uint8_t)segmented;
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->flags = form->flags;
    in->operand_count = form->operand_count;
    /* fields first; then the address words, then the immediate words */
    for (pass = 0; pass < 3; ++pass) {
        for (i = 0; i < form->operand_count; ++i) {
            const cdisasm_z8000_form_operand *spec = &z8000_operands[form->operand_id[i]];
            cdisasm_z8000_operand *op = &in->operand[i];
            uint32_t k = spec->kind, n, v;
            if (pass == 0) {
                uint32_t f = z8000_field(&spec->field, in->word);
                op->type = (uint8_t)k;
                switch (k) {
                    case CDISASM_Z8000_OP_R8:
                    case CDISASM_Z8000_OP_R16:
                    case CDISASM_Z8000_OP_R32:
                    case CDISASM_Z8000_OP_R64:
                    case CDISASM_Z8000_OP_RA:
                    case CDISASM_Z8000_OP_IR:
                    case CDISASM_Z8000_OP_IO:
                    case CDISASM_Z8000_OP_BA: op->reg = (uint8_t)f; break;
                    case CDISASM_Z8000_OP_X: op->index = (uint8_t)f; break;
                    case CDISASM_Z8000_OP_BX:
                        op->reg = (uint8_t)f;
                        op->index = (uint8_t)z8000_field(&spec->field2, in->word);
                        break;
                    case CDISASM_Z8000_OP_IMF1: op->value = f + 1u; break;
                    case CDISASM_Z8000_OP_SHR: op->value = (0u - f) & ((1u << spec->field.width) - 1u); break;
                    case CDISASM_Z8000_OP_REL7:
                        op->target = address + 2u - 2u * (uint64_t)f;
                        break;
                    case CDISASM_Z8000_OP_REL8:
                        op->target = address + 2u + (uint64_t)(int64_t)(2 * (int32_t)(int8_t)f);
                        break;
                    case CDISASM_Z8000_OP_REL12: {
                        int32_t d = (int32_t)(f & 0xFFFu);
                        if (d & 0x800) d -= 0x1000;
                        op->target = address + 2u - (uint64_t)(int64_t)(2 * d);
                        break;
                    }
                    default: op->value = f; break;
                }
                if (k >= CDISASM_Z8000_OP_REL7) {
                    op->value = f;
                    in->branch_target = op->target;
                }
                continue;
            }
            if ((pass == 1) != (z8000_is_address(k) != 0)) continue;
            if (k == CDISASM_Z8000_OP_DA || k == CDISASM_Z8000_OP_X) {
                if (code_size < 2u * at + 2u) goto truncated;
                v = (uint32_t)(code[2 * at] << 8 | code[2 * at + 1]);
                in->word[at++] = (uint16_t)v;
                if (!segmented) {
                    op->value = v;
                } else if (v & 0x8000u) {
                    uint32_t off;
                    if (code_size < 2u * at + 2u) goto truncated;
                    off = (uint32_t)(code[2 * at] << 8 | code[2 * at + 1]);
                    in->word[at++] = (uint16_t)off;
                    op->value = (v & 0x7F00u) << 16 | off;
                    op->flags |= CDISASM_Z8000_OPF_LONG;
                } else {
                    op->value = (v & 0x7F00u) << 16 | (v & 0xFFu);
                }
                continue;
            }
            n = (uint32_t)z8000_ext_words(k);
            if (!n) continue;
            if (code_size < 2u * (at + n)) goto truncated;
            v = 0;
            while (n--) {
                uint32_t w = (uint32_t)(code[2 * at] << 8 | code[2 * at + 1]);
                in->word[at++] = (uint16_t)w;
                v = v << 16 | w;
            }
            if (k == CDISASM_Z8000_OP_IM8) v &= 0xFFu;
            op->value = v;
            if (k == CDISASM_Z8000_OP_REL16) {
                op->target = address + 4u + (uint64_t)(int64_t)(int16_t)v;
                in->branch_target = op->target;
            }
        }
    }
    in->length = (uint8_t)(2 * at);
    /* the condition refines the flags: "t" always, "f" never */
    for (i = 0; i < form->operand_count; ++i) {
        if (in->operand[i].type == CDISASM_Z8000_OP_CC && (in->flags & CDISASM_Z8000_FLAG_BRANCH)) {
            if (in->operand[i].value != 8u) in->flags |= CDISASM_Z8000_FLAG_CONDITIONAL;
            else in->flags &= ~(uint32_t)CDISASM_Z8000_FLAG_CONDITIONAL;
        }
        if ((in->flags & CDISASM_Z8000_FLAG_BRANCH) && in->operand[i].type == CDISASM_Z8000_OP_DA) {
            in->flags &= ~(uint32_t)CDISASM_Z8000_FLAG_INDIRECT;
            in->branch_target = in->operand[i].value;
        }
    }
    return in->length;
truncated:
    memset(in, 0, sizeof(*in));
    return 0;
}
