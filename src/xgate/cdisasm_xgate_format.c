/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * XGATE text in GNU objdump's style (see cdisasm_xgate.h). */
#include "cdisasm/cdisasm_xgate.h"

#include <stdio.h>
#include <string.h>

static size_t xgate_operand(const cdisasm_xgate_instruction *in, const cdisasm_xgate_operand *op, uint32_t options, char *b, size_t cap)
{
    /* form_id and operand_count are checked: a damaged structure must not make the formatter read out of bounds */
    const cdisasm_xgate_form *form = in->form_id < cdisasm_xgate_form_count() ? &cdisasm_xgate_forms()[in->form_id] : NULL;
    uint32_t i, token = 0;
    int n;
    for (i = 0; form && i < in->operand_count && i < CDISASM_XGATE_MAX_OPERANDS; ++i)
        if (op == &in->operand[i]) token = form->token[i];
    switch (op->kind) {
        case CDISASM_XGATE_KIND_REG: n = snprintf(b, cap, "R%u", (unsigned)op->reg); break;
        case CDISASM_XGATE_KIND_CCR: n = snprintf(b, cap, "CCR"); break;
        case CDISASM_XGATE_KIND_PC: n = snprintf(b, cap, "PC"); break;
        case CDISASM_XGATE_KIND_IMM:
            /* 8-bit immediates and (objdump -m xgate) shift counts have two digits */
            if (token == CDISASM_XGATE_TOKEN_IMM8 || (token == CDISASM_XGATE_TOKEN_IMM4 && !(options & CDISASM_XGATE_FORMAT_M9S12XG)))
                n = snprintf(b, cap, "#0x%02x", (unsigned)op->value);
            else n = snprintf(b, cap, "#0x%x", (unsigned)op->value);
            break;
        case CDISASM_XGATE_KIND_MEM_OFF: n = snprintf(b, cap, "(R%u, #0x%x)", (unsigned)op->reg, (unsigned)op->value); break;
        case CDISASM_XGATE_KIND_MEM_IDX: n = snprintf(b, cap, "(R%u, R%u)", (unsigned)op->reg, (unsigned)op->index); break;
        case CDISASM_XGATE_KIND_MEM_INC: n = snprintf(b, cap, "(R%u, R%u+)", (unsigned)op->reg, (unsigned)op->index); break;
        case CDISASM_XGATE_KIND_MEM_DEC: n = snprintf(b, cap, "(R%u, -R%u)", (unsigned)op->reg, (unsigned)op->index); break;
        case CDISASM_XGATE_KIND_REL:
            if (options & CDISASM_XGATE_FORMAT_M9S12XG) n = snprintf(b, cap, "0x%x", (unsigned)op->value);
            else n = snprintf(b, cap, "*%d", (int)op->offset);
            break;
        default: n = snprintf(b, cap, "?"); break;
    }
    return n < 0 ? 0 : (size_t)n;
}

static size_t xgate_finish(const char *buffer, size_t length, char *text, size_t capacity)
{
    if (text && capacity) {
        size_t n = length < capacity ? length : capacity - 1u;
        memcpy(text, buffer, n);
        text[n] = 0;
    }
    return length;
}

size_t CDISASM_CALL cdisasm_xgate_format_operand(const cdisasm_xgate_instruction *instruction, uint32_t index, uint32_t options,
                                                char *text, size_t capacity)
{
    char buffer[32];
    if (!instruction || !instruction->length || index >= instruction->operand_count || index >= CDISASM_XGATE_MAX_OPERANDS) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    return xgate_finish(buffer, xgate_operand(instruction, &instruction->operand[index], options, buffer, sizeof(buffer)), text, capacity);
}

/* The manual's alias of a three-register instruction, or 0. */
static int xgate_alias(const cdisasm_xgate_instruction *in, char *b, size_t cap)
{
    const char *name = cdisasm_xgate_name(in->name_id);
    unsigned rd, rs, rt;
    if (!name || in->operand_count != 3 || (in->word & 0xF000u) != 0x1000u) return 0;
    rd = in->operand[0].reg, rs = in->operand[1].reg, rt = in->operand[2].reg;
    if (!strcmp(name, "sub") && rd == 0) return rt == 0 ? snprintf(b, cap, "tst R%u", rs) : snprintf(b, cap, "cmp R%u, R%u", rs, rt);
    if (!strcmp(name, "sbc") && rd == 0) return snprintf(b, cap, "cpc R%u, R%u", rs, rt);
    if (rs != 0) return 0;
    if (!strcmp(name, "or")) return snprintf(b, cap, "mov R%u, R%u", rd, rt);
    if (!strcmp(name, "xnor") || !strcmp(name, "sub")) {
        const char *alias = name[0] == 'x' ? "com" : "neg";
        return rd == rt ? snprintf(b, cap, "%s R%u", alias, rd) : snprintf(b, cap, "%s R%u, R%u", alias, rd, rt);
    }
    return 0;
}

size_t CDISASM_CALL cdisasm_xgate_format(const cdisasm_xgate_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[96];
    size_t pos;
    uint32_t i;
    const char *name;
    int n;
    if (!instruction || !instruction->length) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    if ((options & CDISASM_XGATE_FORMAT_ALIASES) && (n = xgate_alias(instruction, buffer, sizeof(buffer))) > 0)
        return xgate_finish(buffer, (size_t)n, text, capacity);
    name = cdisasm_xgate_name(instruction->name_id);
    n = snprintf(buffer, sizeof(buffer), "%s", name ? name : "?");
    pos = n < 0 ? 0 : (size_t)n;
    for (i = 0; i < instruction->operand_count && i < CDISASM_XGATE_MAX_OPERANDS && pos + 3u < sizeof(buffer); ++i) {
        buffer[pos++] = i ? ',' : ' ';
        if (i) buffer[pos++] = ' ';
        pos += xgate_operand(instruction, &instruction->operand[i], options, buffer + pos, sizeof(buffer) - pos);
    }
    if (pos >= sizeof(buffer)) pos = sizeof(buffer) - 1u;
    buffer[pos] = 0;
    return xgate_finish(buffer, pos, text, capacity);
}
