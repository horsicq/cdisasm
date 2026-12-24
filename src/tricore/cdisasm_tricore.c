/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * TriCore decoder: a table of forms (tools/data/tricore/), bucketed by the
 * primary opcode (bits 0-7), the forms with the most fixed bits first. */
#include "cdisasm/cdisasm_tricore.h"

#include <string.h>

#include "generated/tricore_forms.inc"

static const char *const tricore_cpu_names[CDISASM_TRICORE_CPU_COUNT] = {"tc1.6.2", "tc1.1", "tc1.2", "tc1.3", "tc1.3.1", "tc1.6", "tc1.6.1"};
static const char *const tricore_cpu_short[CDISASM_TRICORE_CPU_COUNT] = {"tc162", "tc11", "tc12", "tc13", "tc131", "tc16", "tc161"};

static int tricore_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_tricore_cpu_name(cdisasm_tricore_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_TRICORE || ordinal >= CDISASM_TRICORE_CPU_COUNT) return NULL;
    return tricore_cpu_names[ordinal];
}

cdisasm_tricore_cpu_id CDISASM_CALL cdisasm_tricore_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_TRICORE_CPU_COUNT; ++i)
        if (tricore_lower_equal(name, tricore_cpu_names[i]) || tricore_lower_equal(name, tricore_cpu_short[i]) ||
            tricore_lower_equal(name, tricore_cpu_names[i] + 2))
            return CDISASM_CPU_GROUP_TRICORE | i;
    if (tricore_lower_equal(name, "tricore") || tricore_lower_equal(name, "aurix")) return CDISASM_TRICORE_CPU_TC162;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_tricore_cpu_bit(cdisasm_tricore_cpu_id cpu_id)
{
    if (!cdisasm_tricore_cpu_name(cpu_id)) return 0;
    return UINT32_C(1) << (cpu_id & 0xFFFFu);
}

cdisasm_status CDISASM_CALL cdisasm_tricore_cpu_decode_flag_mask(cdisasm_tricore_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_tricore_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_tricore_form_count(void)
{
    return CDISASM_TRICORE_FORM_COUNT;
}

const cdisasm_tricore_form *CDISASM_CALL cdisasm_tricore_forms(void)
{
    return tricore_forms;
}

const cdisasm_tricore_form_operand *CDISASM_CALL cdisasm_tricore_form_operands(void)
{
    return tricore_operands;
}

const char *CDISASM_CALL cdisasm_tricore_name(uint32_t name_id)
{
    return name_id < CDISASM_TRICORE_NAME_COUNT ? tricore_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_tricore_name_count(void)
{
    return CDISASM_TRICORE_NAME_COUNT;
}

const char *CDISASM_CALL cdisasm_tricore_template(uint32_t template_id)
{
    return template_id < CDISASM_TRICORE_TEMPLATE_COUNT ? tricore_templates[template_id] : NULL;
}

int64_t CDISASM_CALL cdisasm_tricore_field_value(const cdisasm_tricore_field *field, uint32_t word)
{
    uint64_t value = 0;
    uint32_t i;
    if (!field) return 0;
    for (i = 0; i < field->segment_count; ++i) {
        const cdisasm_tricore_segment *s = &field->segment[i];
        uint64_t part = (word >> s->pos) & ((UINT64_C(1) << s->width) - 1u);
        value |= part << s->shift;
    }
    if (field->is_signed && field->segment_count) {
        uint32_t top = field->segment[0].shift + field->segment[0].width;
        if (top < 64 && (value >> (top - 1)) & 1u) value |= ~UINT64_C(0) << top;
    }
    return (int64_t)value + field->bias;
}

uint32_t CDISASM_CALL cdisasm_tricore_find_form(cdisasm_tricore_cpu_id cpu_id, uint32_t word, uint32_t size)
{
    uint32_t bit = cdisasm_tricore_cpu_bit(cpu_id), op1, i;
    if (!bit || (size != 2 && size != 4) || (word & 1u) != (size == 4)) return 0xFFFFFFFFu;
    if (size == 2) word &= 0xFFFFu;
    op1 = word & 0xFFu;
    for (i = tricore_bucket_first[op1]; i < tricore_bucket_first[op1 + 1]; ++i) {
        const cdisasm_tricore_form *f = &tricore_forms[tricore_bucket_forms[i]];
        if ((word & f->mask) == f->match && (f->cpus & bit)) return tricore_bucket_forms[i];
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_tricore_decode(cdisasm_tricore_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                            const cdisasm_decode_flags *flags, cdisasm_tricore_instruction *instruction)
{
    uint32_t word, size, id, i;
    const cdisasm_tricore_form *form;
    (void)mode;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!code || code_size < 2) return 0;
    word = (uint32_t)code[0] | (uint32_t)code[1] << 8;
    size = (word & 1u) ? 4u : 2u;
    if (size == 4) {
        if (code_size < 4) return 0;
        word |= (uint32_t)code[2] << 16 | (uint32_t)code[3] << 24;
    }
    id = cdisasm_tricore_find_form(cpu_id, word, size);
    if (id == 0xFFFFFFFFu) return 0;
    form = &tricore_forms[id];
    instruction->address = address;
    instruction->word = word;
    instruction->size = (uint8_t)size;
    instruction->form_id = (uint16_t)id;
    instruction->name_id = form->name_id;
    instruction->flags = form->form_flags;
    instruction->operand_count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i) {
        const cdisasm_tricore_form_operand *spec = &tricore_operands[form->operand_id[i]];
        cdisasm_tricore_operand *op = &instruction->operand[i];
        int64_t v = cdisasm_tricore_field_value(&spec->field, word);
        op->type = spec->kind;
        if (spec->kind >= CDISASM_TRICORE_OP_SIMM) {
            op->value = v;
            if (spec->kind == CDISASM_TRICORE_OP_REL) {
                op->target = (address + (uint64_t)v) & 0xFFFFFFFFu;
                instruction->branch_target = op->target;
            }
        } else {
            op->reg = (uint8_t)v;
        }
    }
    return size;
}
