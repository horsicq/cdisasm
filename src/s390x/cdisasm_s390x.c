/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * IBM z/Architecture decoder: a table of forms (tools/data/s390x/), looked
 * up by opcode, the form with the most fixed bits first. */
#include "cdisasm/cdisasm_s390x.h"

#include <string.h>

#include "generated/s390x_forms.inc"

static const char *const s390x_cpu_names[CDISASM_S390X_CPU_COUNT] = {"s390x", "z10", "z196", "zec12", "z13", "z14", "z15", "z16", "z17"};

static int s390x_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_s390x_cpu_name(cdisasm_s390x_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_S390X || ordinal >= CDISASM_S390X_CPU_COUNT) return NULL;
    return s390x_cpu_names[ordinal];
}

cdisasm_s390x_cpu_id CDISASM_CALL cdisasm_s390x_cpu_from_name(const char *name)
{
    static const char *const archs[] = {"arch8", "arch9", "arch10", "arch11", "arch12", "arch13", "arch14", "arch15"};
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_S390X_CPU_COUNT; ++i)
        if (s390x_lower_equal(name, s390x_cpu_names[i])) return CDISASM_CPU_GROUP_S390X | i;
    for (i = 0; i < 8; ++i)
        if (s390x_lower_equal(name, archs[i])) return CDISASM_CPU_GROUP_S390X | (i + 1);
    if (s390x_lower_equal(name, "zarch") || s390x_lower_equal(name, "systemz")) return CDISASM_S390X_CPU_ALL;
    return 0;
}

int CDISASM_CALL cdisasm_s390x_cpu_level(cdisasm_s390x_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (!cdisasm_s390x_cpu_name(cpu_id)) return -1;
    return ordinal == 0 ? (int)CDISASM_S390X_LEVEL_Z17 : (int)ordinal - 1;
}

cdisasm_status CDISASM_CALL cdisasm_s390x_cpu_decode_flag_mask(cdisasm_s390x_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_s390x_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_s390x_form_count(void)
{
    return CDISASM_S390X_FORM_COUNT;
}

const cdisasm_s390x_form *CDISASM_CALL cdisasm_s390x_forms(void)
{
    return s390x_forms;
}

const cdisasm_s390x_rule *CDISASM_CALL cdisasm_s390x_rules(void)
{
    return s390x_rules;
}

const cdisasm_s390x_form_operand *CDISASM_CALL cdisasm_s390x_form_operands(void)
{
    return s390x_operands;
}

const char *CDISASM_CALL cdisasm_s390x_name(uint32_t name_id)
{
    return name_id < CDISASM_S390X_NAME_COUNT ? s390x_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_s390x_name_count(void)
{
    return CDISASM_S390X_NAME_COUNT;
}

int64_t CDISASM_CALL cdisasm_s390x_field_value(const cdisasm_s390x_field *field, uint64_t bits, uint32_t length)
{
    uint64_t value = 0;
    uint32_t i, width = 8u * length;
    if (!field) return 0;
    for (i = 0; i < field->segment_count; ++i) {
        const cdisasm_s390x_segment *s = &field->segment[i];
        uint64_t part = (bits >> (width - s->pos - s->width)) & ((UINT64_C(1) << s->width) - 1u);
        value |= part << s->shift;
    }
    if (field->is_signed && field->segment_count) {
        uint32_t top = field->segment[0].shift + field->segment[0].width;
        if (top < 64 && (value >> (top - 1)) & 1u) value |= ~UINT64_C(0) << top;
    }
    return (int64_t)value + field->bias;
}

static int s390x_rule_hits(const cdisasm_s390x_form *form, const cdisasm_s390x_rule *rule, uint64_t bits)
{
    uint32_t i;
    for (i = 0; i < rule->count; ++i) {
        const cdisasm_s390x_form_operand *op = &s390x_operands[form->operand_id[rule->operand[i]]];
        int64_t v = cdisasm_s390x_field_value(&op->field[0], bits, form->length);
        if (v < 0 || v > 15 || !((rule->values[i] >> v) & 1u)) return 0;
    }
    return 1;
}

uint32_t CDISASM_CALL cdisasm_s390x_form_level(uint32_t form_id, uint64_t bits)
{
    const cdisasm_s390x_form *form;
    uint32_t level, i;
    if (form_id >= CDISASM_S390X_FORM_COUNT) return 0xFFu;
    form = &s390x_forms[form_id];
    level = form->level;
    for (i = 0; i < form->rule_count; ++i) {
        const cdisasm_s390x_rule *rule = &s390x_rules[form->rule_first + i];
        if (rule->level > level && s390x_rule_hits(form, rule, bits)) level = rule->level;
    }
    return level;
}

static int s390x_bucket(uint32_t key, uint32_t *first, uint32_t *last)
{
    uint32_t lo = 0, hi = S390X_BUCKET_COUNT;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        if (s390x_bucket_keys[mid] < key) lo = mid + 1;
        else hi = mid;
    }
    if (lo >= S390X_BUCKET_COUNT || s390x_bucket_keys[lo] != key) return 0;
    *first = s390x_bucket_first[lo];
    *last = s390x_bucket_first[lo + 1];
    return 1;
}

static int s390x_zero(const cdisasm_s390x_operand *op)
{
    switch (op->type) {
        case CDISASM_S390X_OP_MEM_X:
        case CDISASM_S390X_OP_MEM_V: return op->value == 0 && op->index == 0 && op->base == 0;
        case CDISASM_S390X_OP_MEM_B: return op->value == 0 && op->base == 0;
        case CDISASM_S390X_OP_MEM_L: return op->value == 0 && op->length == 0 && op->base == 0;
        case CDISASM_S390X_OP_MEM_R: return op->value == 0 && op->reg == 0 && op->base == 0;
        case CDISASM_S390X_OP_REL: return 0;
        case CDISASM_S390X_OP_UIMM:
        case CDISASM_S390X_OP_SIMM: return op->value == 0;
        default: return op->reg == 0;
    }
}

static void s390x_fill(const cdisasm_s390x_form *form, uint64_t bits, uint64_t address, cdisasm_s390x_instruction *in)
{
    uint32_t i;
    in->operand_count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i) {
        const cdisasm_s390x_form_operand *spec = &s390x_operands[form->operand_id[i]];
        cdisasm_s390x_operand *op = &in->operand[i];
        int64_t v = cdisasm_s390x_field_value(&spec->field[0], bits, form->length);
        op->type = spec->kind;
        switch (spec->kind) {
            case CDISASM_S390X_OP_UIMM:
            case CDISASM_S390X_OP_SIMM: op->value = v; break;
            case CDISASM_S390X_OP_REL:
                op->value = v;
                op->target = address + (uint64_t)v;
                if (form->flags & (CDISASM_S390X_FLAG_BRANCH | CDISASM_S390X_FLAG_CALL)) in->branch_target = op->target;
                break;
            case CDISASM_S390X_OP_MEM_X:
            case CDISASM_S390X_OP_MEM_B:
            case CDISASM_S390X_OP_MEM_L:
            case CDISASM_S390X_OP_MEM_R:
            case CDISASM_S390X_OP_MEM_V: {
                int64_t p1 = cdisasm_s390x_field_value(&spec->field[1], bits, form->length);
                op->value = v;
                op->base = (uint8_t)cdisasm_s390x_field_value(&spec->field[2], bits, form->length);
                if (spec->kind == CDISASM_S390X_OP_MEM_L) op->length = (uint32_t)p1;
                else if (spec->kind == CDISASM_S390X_OP_MEM_R) op->reg = (uint8_t)p1;
                else if (spec->kind != CDISASM_S390X_OP_MEM_B) op->index = (uint8_t)p1;
                break;
            }
            default: op->reg = (uint8_t)v; break;
        }
    }
    in->printed_count = form->operand_count;
    while (in->printed_count > form->min_operands && s390x_zero(&in->operand[in->printed_count - 1])) --in->printed_count;
}

uint32_t CDISASM_CALL cdisasm_s390x_decode_level(uint32_t level, const uint8_t *code, size_t code_size, uint64_t address,
                                               cdisasm_s390x_instruction *instruction)
{
    uint32_t length, first, last, i, key;
    uint64_t bits = 0;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!code || code_size < 2) return 0;
    length = code[0] < 0x40 ? 2u : code[0] < 0xC0 ? 4u : 6u;
    if (code_size < length) return 0;
    for (i = 0; i < length; ++i) bits = bits << 8 | code[i];
    switch (s390x_secondary[code[0]]) {
        case 1: key = (uint32_t)code[0] << 8 | code[1]; break;
        case 2: key = (uint32_t)code[0] << 8 | (code[1] & 0x0Fu); break;
        case 3: key = (uint32_t)code[0] << 8 | code[5]; break;
        default: key = (uint32_t)code[0] << 8; break;
    }
    if (!s390x_bucket(key, &first, &last)) return 0;
    for (i = first; i < last; ++i) {
        uint32_t id = s390x_bucket_forms[i];
        const cdisasm_s390x_form *form = &s390x_forms[id];
        uint32_t need;
        if ((bits & form->mask) != form->match) continue;
        need = cdisasm_s390x_form_level(id, bits);
        if (need > level) continue;
        instruction->address = address;
        instruction->length = length;
        instruction->flags = form->flags;
        instruction->form_id = (uint16_t)id;
        instruction->name_id = form->name_id;
        instruction->level = (uint8_t)need;
        memcpy(instruction->bytes, code, length);
        s390x_fill(form, bits, address, instruction);
        return length;
    }
    return 0;
}

uint32_t CDISASM_CALL cdisasm_s390x_decode(cdisasm_s390x_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                         const cdisasm_decode_flags *flags, cdisasm_s390x_instruction *instruction)
{
    int level = cdisasm_s390x_cpu_level(cpu_id);
    (void)mode;
    (void)flags;
    if (level < 0) {
        if (instruction) memset(instruction, 0, sizeof(*instruction));
        return 0;
    }
    return cdisasm_s390x_decode_level((uint32_t)level, code, code_size, address, instruction);
}
