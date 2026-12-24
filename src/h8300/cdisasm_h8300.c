/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * H8/300 family decoder: a table of byte-mask forms (tools/data/h8300/),
 * tried per first byte, the form with the most fixed bits first. */
#include "cdisasm/cdisasm_h8300.h"

#include <string.h>

#include "generated/h8300_forms.inc"

static const char *const h8300_cpu_names[CDISASM_H8300_CPU_COUNT] = {"h8300", "h8300h", "h8300hn", "h8300s", "h8300sn", "h8300sx", "h8300sxn"};
static const uint8_t h8300_cpu_levels[CDISASM_H8300_CPU_COUNT] = {0, 1, 1, 2, 2, 3, 3};

static int h8300_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_h8300_cpu_name(cdisasm_h8300_cpu_id cpu_id)
{
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_H8300) return NULL;
    return (cpu_id & 0xFFFFu) < CDISASM_H8300_CPU_COUNT ? h8300_cpu_names[cpu_id & 0xFFFFu] : NULL;
}

cdisasm_h8300_cpu_id CDISASM_CALL cdisasm_h8300_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    if (h8300_lower_equal(name, "h8/300")) return CDISASM_H8300_CPU_H8300;
    if (h8300_lower_equal(name, "h8/300h")) return CDISASM_H8300_CPU_H8300H;
    if (h8300_lower_equal(name, "h8s")) return CDISASM_H8300_CPU_H8300S;
    if (h8300_lower_equal(name, "h8sx")) return CDISASM_H8300_CPU_H8300SX;
    for (i = 0; i < CDISASM_H8300_CPU_COUNT; ++i)
        if (h8300_lower_equal(name, h8300_cpu_names[i])) return CDISASM_CPU_GROUP_H8300 | i;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_h8300_cpu_level(cdisasm_h8300_cpu_id cpu_id)
{
    return cdisasm_h8300_cpu_name(cpu_id) ? h8300_cpu_levels[cpu_id & 0xFFFFu] : 0xFFFFFFFFu;
}

int CDISASM_CALL cdisasm_h8300_cpu_normal_mode(cdisasm_h8300_cpu_id cpu_id)
{
    uint32_t i = cpu_id & 0xFFFFu;
    return cdisasm_h8300_cpu_name(cpu_id) && (i == 2u || i == 4u || i == 6u);
}

cdisasm_status CDISASM_CALL cdisasm_h8300_cpu_decode_flag_mask(cdisasm_h8300_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_h8300_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_h8300_form_count(void)
{
    return CDISASM_H8300_FORM_COUNT;
}

const cdisasm_h8300_form *CDISASM_CALL cdisasm_h8300_forms(void)
{
    return h8300_forms;
}

uint32_t CDISASM_CALL cdisasm_h8300_opspec_count(void)
{
    return CDISASM_H8300_OPSPEC_COUNT;
}

const cdisasm_h8300_opspec *CDISASM_CALL cdisasm_h8300_opspecs(void)
{
    return h8300_opspecs;
}

const char *CDISASM_CALL cdisasm_h8300_table_entry(uint32_t index)
{
    uint32_t n = (uint32_t)(sizeof(h8300_table_entries) / sizeof(h8300_table_entries[0]));
    if (index >= n || h8300_table_entries[index] == 0xFFFFu) return NULL;
    return h8300_strings[h8300_table_entries[index]];
}

const char *CDISASM_CALL cdisasm_h8300_template(uint32_t template_id)
{
    return template_id < (uint32_t)(sizeof(h8300_templates) / sizeof(h8300_templates[0])) ? h8300_templates[template_id] : NULL;
}

const char *CDISASM_CALL cdisasm_h8300_name(uint32_t name_id)
{
    return name_id < CDISASM_H8300_NAME_COUNT ? h8300_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_h8300_name_count(void)
{
    return CDISASM_H8300_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_h8300_field_width(const cdisasm_h8300_opspec *spec)
{
    uint32_t i, w = 0;
    if (!spec) return 0;
    for (i = 0; i < spec->segments && i < 4u; ++i) w += spec->width[i];
    return w;
}

uint32_t CDISASM_CALL cdisasm_h8300_field_get(const cdisasm_h8300_opspec *spec, const uint8_t *bytes)
{
    uint32_t v = 0, i, j;
    if (!spec || !bytes) return 0;
    for (i = 0; i < spec->segments && i < 4u; ++i)
        for (j = 0; j < spec->width[i]; ++j) {
            uint32_t bit = (uint32_t)spec->start[i] + j;
            v = v << 1 | ((bytes[bit / 8u] >> (7u - bit % 8u)) & 1u);
        }
    return v;
}

void CDISASM_CALL cdisasm_h8300_field_put(const cdisasm_h8300_opspec *spec, uint8_t *bytes, uint32_t value)
{
    uint32_t i, j;
    if (!spec || !bytes) return;
    for (i = spec->segments < 4u ? spec->segments : 4u; i-- > 0;)
        for (j = spec->width[i]; j-- > 0;) {
            uint32_t bit = (uint32_t)spec->start[i] + j;
            uint8_t m = (uint8_t)(1u << (7u - bit % 8u));
            if (value & 1u) bytes[bit / 8u] |= m;
            else bytes[bit / 8u] &= (uint8_t)~m;
            value >>= 1;
        }
}

/* 1 match, 0 no match, -1 the opcode matches but the code is shorter than the form */
static int h8300_matches(const cdisasm_h8300_form *form, const uint8_t *code, size_t code_size)
{
    uint32_t i;
    for (i = 0; i < form->length; ++i) {
        if (!form->mask[i]) continue;
        if (i >= code_size) return -1;
        if ((code[i] & form->mask[i]) != form->match[i]) return 0;
    }
    return code_size < form->length ? -1 : 1;
}

/* the field's value as a signed number, scaled */
static int64_t h8300_value(const cdisasm_h8300_opspec *s, uint32_t f)
{
    uint32_t w = cdisasm_h8300_field_width(s);
    int64_t v = (int64_t)f;
    if (s->sign && w && w < 64u && (f >> (w - 1u)) & 1u) v -= (int64_t)1 << w;
    return v * (int64_t)s->scale + (int64_t)s->add;
}

/* fills one token; 0 when the field value has no text (an invalid encoding) */
static int h8300_operand(const cdisasm_h8300_opspec *s, const uint8_t *code, uint64_t address, int h8300_names, cdisasm_h8300_operand *op)
{
    uint32_t f = cdisasm_h8300_field_get(s, code);
    memset(op, 0, sizeof(*op));
    op->field = f;
    switch (s->kind) {
        case CDISASM_H8300_OP_REG: {
            uint16_t t = h8300_names ? s->table3 : s->table, n = h8300_names ? s->table3_size : s->table_size;
            if (f >= n || !cdisasm_h8300_table_entry(t + f)) return 0;
            op->type = CDISASM_H8300_OP_REG, op->reg = (uint8_t)f, op->text = cdisasm_h8300_table_entry(t + f);
            return 1;
        }
        case CDISASM_H8300_OP_NUMBER:
            op->type = CDISASM_H8300_OP_NUMBER;
            if (s->style == CDISASM_H8300_STYLE_TABLE) {
                if (f >= s->table_size || !cdisasm_h8300_table_entry(s->table + f)) return 0;
                op->text = cdisasm_h8300_table_entry(s->table + f);
                {
                    const char *p = op->text;
                    int64_t v = 0;
                    int neg = *p == '-';
                    if (neg) ++p;
                    if (p[0] == '0' && p[1] == 'x')
                        for (p += 2; *p; ++p) v = v * 16 + (*p <= '9' ? *p - '0' : *p - 'a' + 10);
                    else
                        for (; *p >= '0' && *p <= '9'; ++p) v = v * 10 + (*p - '0');
                    op->value = neg ? -v : v;
                }
                return 1;
            }
            op->value = h8300_value(s, f);
            return 1;
        case CDISASM_H8300_OP_TARGET:
            op->type = CDISASM_H8300_OP_TARGET;
            op->displacement = h8300_value(s, f);
            /* objdump adds in 64 bits: no wrap at 32 bits (".-128 (0xffffffffffffff92)" near 0) */
            op->value = (int64_t)(address + s->pc_add + (uint64_t)op->displacement);
            return 1;
        default: return 0;
    }
}

uint32_t CDISASM_CALL cdisasm_h8300_find_form(const uint8_t *code, size_t code_size)
{
    uint32_t k;
    if (!code || !code_size) return 0xFFFFFFFFu;
    for (k = h8300_bucket_first[code[0]]; k < h8300_bucket_first[code[0] + 1u]; ++k) {
        int r = h8300_matches(&h8300_forms[h8300_bucket_forms[k]], code, code_size);
        if (r > 0) return h8300_bucket_forms[k];
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_h8300_decode_form(uint32_t form_id, const uint8_t *code, size_t code_size, uint64_t address, int h8300_names,
                                                cdisasm_h8300_instruction *in)
{
    const cdisasm_h8300_form *form;
    uint32_t i;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!code || form_id >= CDISASM_H8300_FORM_COUNT) return 0;
    form = &h8300_forms[form_id];
    if (h8300_matches(form, code, code_size) <= 0) return 0;
    in->address = address;
    in->length = form->length;
    memcpy(in->bytes, code, form->length);
    in->form_id = (uint16_t)form_id;
    in->name_id = form->name_id;
    in->level = form->level;
    in->h8300_names = (uint8_t)(h8300_names ? 1 : 0);
    in->operand_count = form->operand_count;
    in->flags = form->flags;
    for (i = 0; i < form->operand_count && i < CDISASM_H8300_MAX_OPERANDS; ++i) {
        if (!h8300_operand(&h8300_opspecs[form->op[i]], code, address, h8300_names, &in->operand[i])) {
            memset(in, 0, sizeof(*in));
            return 0;
        }
        if (in->operand[i].type == CDISASM_H8300_OP_TARGET && !in->branch_target) in->branch_target = (uint64_t)in->operand[i].value;
    }
    return form->length;
}

uint32_t CDISASM_CALL cdisasm_h8300_decode(cdisasm_h8300_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                           const cdisasm_decode_flags *flags, cdisasm_h8300_instruction *instruction)
{
    uint32_t k;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cdisasm_h8300_cpu_name(cpu_id) || !code || code_size < 2u) return 0;
    for (k = h8300_bucket_first[code[0]]; k < h8300_bucket_first[code[0] + 1u]; ++k) {
        uint32_t id = h8300_bucket_forms[k];
        int r = h8300_matches(&h8300_forms[id], code, code_size);
        if (r < 0) return 0; /* truncated */
        if (!r) continue;
        if ((mode & CDISASM_H8300_MODE_STRICT) && h8300_forms[id].level > cdisasm_h8300_cpu_level(cpu_id)) return 0;
        /* a field value without text (a hole in a table) is no instance of the form: try the next one */
        if (cdisasm_h8300_decode_form(id, code, code_size, address, (cpu_id & 0xFFFFu) == 0u, instruction)) return instruction->length;
    }
    return 0;
}
