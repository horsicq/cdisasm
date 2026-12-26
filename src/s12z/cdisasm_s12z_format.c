/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * S12Z text in GNU objdump's style (see cdisasm_s12z.h). */
#include "cdisasm/cdisasm_s12z.h"

#include <stdio.h>
#include <string.h>

typedef struct s12z_text {
    char buffer[160];
    size_t pos;
} s12z_text;

static void s12z_put(s12z_text *t, const char *s)
{
    size_t n = strlen(s);
    if (t->pos + n >= sizeof(t->buffer)) n = sizeof(t->buffer) - 1u - t->pos;
    memcpy(t->buffer + t->pos, s, n);
    t->pos += n;
    t->buffer[t->pos] = 0;
}

static void s12z_number(s12z_text *t, int64_t value, uint32_t options)
{
    char b[32];
    uint64_t mag = value < 0 ? UINT64_C(0) - (uint64_t)value : (uint64_t)value; /* no overflow for INT64_MIN */
    if ((options & CDISASM_S12Z_FORMAT_HEX) && mag >= 10u) snprintf(b, sizeof(b), "%s0x%llx", value < 0 ? "-" : "", (unsigned long long)mag);
    else snprintf(b, sizeof(b), "%lld", (long long)value);
    s12z_put(t, b);
}

static void s12z_register(s12z_text *t, uint32_t reg)
{
    const char *name = cdisasm_s12z_register_name(reg);
    s12z_put(t, name ? name : "?");
}

static void s12z_operand(s12z_text *t, const cdisasm_s12z_instruction *in, const cdisasm_s12z_operand *op, uint32_t options)
{
    static const char *const lists[2][6] = {{"cch", "ccl", "d0", "d1", "d2", "d3"}, {"d4", "d5", "d6", "d7", "x", "y"}};
    char b[32];
    uint32_t i, n = 0;
    (void)in;
    switch (op->kind) {
        case CDISASM_S12Z_KIND_REG: s12z_register(t, op->reg); break;
        case CDISASM_S12Z_KIND_IMM:
            s12z_put(t, "#");
            s12z_number(t, op->value, options);
            break;
        case CDISASM_S12Z_KIND_IDX:
        case CDISASM_S12Z_KIND_IDX_IND:
            s12z_put(t, op->kind == CDISASM_S12Z_KIND_IDX ? "(" : "[");
            s12z_number(t, op->value, options);
            s12z_put(t, ",");
            s12z_register(t, op->reg);
            s12z_put(t, op->kind == CDISASM_S12Z_KIND_IDX ? ")" : "]");
            break;
        case CDISASM_S12Z_KIND_REGIDX:
        case CDISASM_S12Z_KIND_REGIDX_IND:
            s12z_put(t, op->kind == CDISASM_S12Z_KIND_REGIDX ? "(" : "[");
            s12z_register(t, op->index);
            s12z_put(t, ",");
            s12z_register(t, op->reg);
            s12z_put(t, op->kind == CDISASM_S12Z_KIND_REGIDX ? ")" : "]");
            break;
        case CDISASM_S12Z_KIND_PREDEC:
        case CDISASM_S12Z_KIND_PREINC:
            s12z_put(t, op->kind == CDISASM_S12Z_KIND_PREDEC ? "(-" : "(+");
            s12z_register(t, op->reg);
            s12z_put(t, ")");
            break;
        case CDISASM_S12Z_KIND_POSTDEC:
        case CDISASM_S12Z_KIND_POSTINC:
            s12z_put(t, "(");
            s12z_register(t, op->reg);
            s12z_put(t, op->kind == CDISASM_S12Z_KIND_POSTDEC ? "-)" : "+)");
            break;
        case CDISASM_S12Z_KIND_EXT: s12z_number(t, op->value, options); break;
        case CDISASM_S12Z_KIND_EXT_IND:
            s12z_put(t, "[");
            s12z_number(t, op->value, options);
            s12z_put(t, "]");
            break;
        case CDISASM_S12Z_KIND_REL:
            if (options & CDISASM_S12Z_FORMAT_ABSOLUTE) snprintf(b, sizeof(b), "0x%06llx", (unsigned long long)op->value);
            else {
                s12z_put(t, op->rel < 0 ? "*-" : "*+");
                s12z_number(t, op->rel < 0 ? -(int64_t)op->rel : (int64_t)op->rel, options);
                break;
            }
            s12z_put(t, b);
            break;
        case CDISASM_S12Z_KIND_BITFIELD:
            snprintf(b, sizeof(b), "#%u:%u", (unsigned)op->width, (unsigned)op->offset);
            s12z_put(t, b);
            break;
        case CDISASM_S12Z_KIND_REGLIST:
            if (!(op->value & 0x3F)) {
                s12z_put(t, op->group ? "ALL16b" : "ALL");
                break;
            }
            for (i = 0; i < 6u; ++i)
                if (op->value & (0x20 >> i)) {
                    if (n++) s12z_put(t, ", ");
                    s12z_put(t, lists[op->group & 1u][i]);
                }
            break;
        default: s12z_put(t, "?"); break;
    }
}

static size_t s12z_finish(const s12z_text *t, char *text, size_t capacity)
{
    if (text && capacity) {
        size_t n = t->pos < capacity ? t->pos : capacity - 1u;
        memcpy(text, t->buffer, n);
        text[n] = 0;
    }
    return t->pos;
}

size_t CDISASM_CALL cdisasm_s12z_format_operand(const cdisasm_s12z_instruction *instruction, uint32_t index, uint32_t options,
                                               char *text, size_t capacity)
{
    s12z_text t;
    /* a damaged structure must not make the formatter read past operand[] */
    if (!instruction || !instruction->length || index >= instruction->operand_count || index >= CDISASM_S12Z_MAX_OPERANDS) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    t.pos = 0;
    t.buffer[0] = 0;
    s12z_operand(&t, instruction, &instruction->operand[index], options);
    return s12z_finish(&t, text, capacity);
}

size_t CDISASM_CALL cdisasm_s12z_format(const cdisasm_s12z_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    static const char suffix[5][2] = {"", "b", "w", "p", "l"};
    s12z_text t;
    const char *name;
    uint32_t i;
    if (!instruction || !instruction->length) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    t.pos = 0;
    t.buffer[0] = 0;
    name = cdisasm_s12z_name(instruction->name_id);
    s12z_put(&t, name ? name : "?");
    if (instruction->size[0] && instruction->size[0] <= CDISASM_S12Z_SIZE_L) {
        s12z_put(&t, ".");
        s12z_put(&t, suffix[instruction->size[0]]);
        if (instruction->size[1] && instruction->size[1] <= CDISASM_S12Z_SIZE_L) s12z_put(&t, suffix[instruction->size[1]]);
    }
    for (i = 0; i < instruction->operand_count && i < CDISASM_S12Z_MAX_OPERANDS; ++i) {
        s12z_put(&t, i ? ", " : " ");
        s12z_operand(&t, instruction, &instruction->operand[i], options);
    }
    return s12z_finish(&t, text, capacity);
}
