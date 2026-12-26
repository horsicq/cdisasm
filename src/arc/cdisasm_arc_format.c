/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * ARC formatter: the text GNU objdump prints. */
#include "cdisasm/cdisasm_arc.h"

#include <stdio.h>
#include <string.h>

static size_t arc_put(char *text, size_t capacity, size_t at, const char *s)
{
    size_t n = strlen(s);
    if (text && capacity) {
        size_t room = at < capacity ? capacity - at - 1u : 0u;
        size_t k = n < room ? n : room;
        if (at < capacity) {
            memcpy(text + at, s, k);
            text[at + k] = 0;
        }
    }
    return at + n;
}

static void arc_hex(char *buf, size_t size, uint32_t v)
{
    if (v) snprintf(buf, size, "0x%x", (unsigned)v);
    else snprintf(buf, size, "0");
}

static size_t arc_operand_text(const cdisasm_arc_instruction *ins, const cdisasm_arc_operand *op, uint32_t options, char *buf, size_t size)
{
    const char *n;
    buf[0] = 0;
    switch (op->type) {
        case CDISASM_ARC_OP_TEXT:
            n = cdisasm_arc_string(op->text);
            snprintf(buf, size, "%s", n ? n : "?");
            break;
        case CDISASM_ARC_OP_REG:
            n = cdisasm_arc_reg_name(ins->column, (uint32_t)op->value);
            if (n) snprintf(buf, size, "%s", n);
            else snprintf(buf, size, "r%u", (unsigned)op->value);
            break;
        case CDISASM_ARC_OP_PAIR: {
            /* the two register names in a row: "r2r3", "gpfp", "r30blink" */
            const char *m = cdisasm_arc_reg_name(ins->column, (uint32_t)op->value + 1u);
            n = cdisasm_arc_reg_name(ins->column, (uint32_t)op->value);
            if (n && m) snprintf(buf, size, "%s%s", n, m);
            else snprintf(buf, size, "r%ur%u", (unsigned)op->value, (unsigned)op->value + 1u);
            break;
        }
        case CDISASM_ARC_OP_ZERO: snprintf(buf, size, "0"); break;
        case CDISASM_ARC_OP_LIMM:
            n = op->text ? cdisasm_arc_string(op->text) : NULL;
            if (n) snprintf(buf, size, "%s", n);
            else arc_hex(buf, size, (uint32_t)op->value);
            break;
        case CDISASM_ARC_OP_IMM:
            n = op->text ? cdisasm_arc_string(op->text) : NULL;
            if (n) snprintf(buf, size, "%s", n);
            else if ((op->flags & CDISASM_ARC_OPF_DECIMAL) && !(options & CDISASM_ARC_FORMAT_HEX)) snprintf(buf, size, "%d", (int)op->value);
            else arc_hex(buf, size, (uint32_t)(uint64_t)op->value);
            break;
        default: return 0;
    }
    return strlen(buf);
}

size_t CDISASM_CALL cdisasm_arc_format_operand(const cdisasm_arc_instruction *instruction, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    char buf[64];
    if (text && capacity) text[0] = 0;
    if (!instruction || index >= instruction->operand_count || index >= CDISASM_ARC_MAX_OPERANDS) return 0;
    if (!arc_operand_text(instruction, &instruction->operand[index], options, buf, sizeof(buf))) return 0;
    return arc_put(text, capacity, 0, buf);
}

size_t CDISASM_CALL cdisasm_arc_format(const cdisasm_arc_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    const char *name, *shape;
    size_t at = 0;
    uint32_t i, next = 0;
    char buf[64];
    if (text && capacity) text[0] = 0;
    if (!instruction || !instruction->length) return 0;
    name = cdisasm_arc_string(instruction->name_id);
    shape = cdisasm_arc_string(instruction->shape_id);
    if (!name || !name[0] || !shape) return 0;
    at = arc_put(text, capacity, at, name);
    for (i = 0; i < instruction->suffix_count && i < CDISASM_ARC_MAX_SUFFIXES; ++i) {
        const char *s = cdisasm_arc_string(instruction->suffix[i]);
        if (!s) return 0;
        at = arc_put(text, capacity, at, ".");
        at = arc_put(text, capacity, at, s);
    }
    if (shape[0]) at = arc_put(text, capacity, at, " ");
    for (; *shape; ++shape) {
        if (*shape == '#') {
            if (next >= instruction->operand_count || !arc_operand_text(instruction, &instruction->operand[next], options, buf, sizeof(buf))) return 0;
            ++next;
        } else {
            buf[0] = *shape;
            buf[1] = 0;
        }
        at = arc_put(text, capacity, at, buf);
    }
    if (instruction->has_comment && !(options & CDISASM_ARC_FORMAT_NO_COMMENT)) {
        snprintf(buf, sizeof(buf), " ;0x%x", (unsigned)instruction->comment);
        at = arc_put(text, capacity, at, buf);
    }
    return at;
}
