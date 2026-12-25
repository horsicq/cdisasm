/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * TMS320C54x text, as GNU objdump prints it. */
#include "cdisasm/cdisasm_tic54x.h"

#include <stdio.h>
#include <string.h>

static size_t tic54x_operand_text(const cdisasm_tic54x_operand *op, char *text, size_t capacity)
{
    int n = 0;
    unsigned ar = op->reg & 7u;
    unsigned lk = (unsigned)op->value & 0xFFFFu;
    const char *name;
    switch (op->type) {
        case CDISASM_TIC54X_OP_ACC: n = snprintf(text, capacity, "%c", op->reg ? 'b' : 'a'); break;
        case CDISASM_TIC54X_OP_REG:
            name = cdisasm_tic54x_register_name(op->reg);
            n = snprintf(text, capacity, "%s", name ? name : "?");
            break;
        case CDISASM_TIC54X_OP_AR: n = snprintf(text, capacity, "ar%u", ar); break;
        case CDISASM_TIC54X_OP_MMR:
            name = cdisasm_tic54x_mmr_name((uint32_t)op->value);
            if (name) n = snprintf(text, capacity, "%s", name);
            else n = snprintf(text, capacity, "MMR(%d)", (int)op->value);
            break;
        case CDISASM_TIC54X_OP_DIRECT: n = snprintf(text, capacity, "DP+0x%02x", (unsigned)op->value & 0x7Fu); break;
        case CDISASM_TIC54X_OP_ABSOLUTE: n = snprintf(text, capacity, "*(0x%x)", lk); break;
        case CDISASM_TIC54X_OP_INDIRECT:
            switch (op->mode) {
                case CDISASM_TIC54X_MOD_PLAIN: n = snprintf(text, capacity, "*ar%u", ar); break;
                case CDISASM_TIC54X_MOD_DEC: n = snprintf(text, capacity, "*ar%u-", ar); break;
                case CDISASM_TIC54X_MOD_INC: n = snprintf(text, capacity, "*ar%u+", ar); break;
                case CDISASM_TIC54X_MOD_PREINC: n = snprintf(text, capacity, "*+ar%u", ar); break;
                case CDISASM_TIC54X_MOD_SUB0B: n = snprintf(text, capacity, "*ar%u-0B", ar); break;
                case CDISASM_TIC54X_MOD_SUB0: n = snprintf(text, capacity, "*ar%u-0", ar); break;
                case CDISASM_TIC54X_MOD_ADD0: n = snprintf(text, capacity, "*ar%u+0", ar); break;
                case CDISASM_TIC54X_MOD_ADD0B: n = snprintf(text, capacity, "*ar%u+0B", ar); break;
                case CDISASM_TIC54X_MOD_DEC_CIRC: n = snprintf(text, capacity, "*ar%u-%%", ar); break;
                case CDISASM_TIC54X_MOD_SUB0_CIRC: n = snprintf(text, capacity, "*ar%u-0%%", ar); break;
                case CDISASM_TIC54X_MOD_INC_CIRC: n = snprintf(text, capacity, "*ar%u+%%", ar); break;
                case CDISASM_TIC54X_MOD_ADD0_CIRC: n = snprintf(text, capacity, "*ar%u+0%%", ar); break;
                case CDISASM_TIC54X_MOD_OFFSET: n = snprintf(text, capacity, "*ar%u(0x%x)", ar, lk); break;
                case CDISASM_TIC54X_MOD_PREOFFSET: n = snprintf(text, capacity, "*+ar%u(0x%x)", ar, lk); break;
                case CDISASM_TIC54X_MOD_PREOFFSET_CIRC: n = snprintf(text, capacity, "*+ar%u(0x%x)%%", ar, lk); break;
                default: n = snprintf(text, capacity, "?"); break;
            }
            break;
        case CDISASM_TIC54X_OP_IMM: n = snprintf(text, capacity, "#%d", (int)op->value); break;
        case CDISASM_TIC54X_OP_NUMBER: n = snprintf(text, capacity, "%d", (int)op->value); break;
        case CDISASM_TIC54X_OP_ADDRESS: n = snprintf(text, capacity, "0x%x", (unsigned)op->value); break;
        case CDISASM_TIC54X_OP_PORT: n = snprintf(text, capacity, "pa%u", (unsigned)op->value & 0xFFFFu); break;
        case CDISASM_TIC54X_OP_COND: return cdisasm_tic54x_condition_text((uint32_t)op->value, text, capacity);
        case CDISASM_TIC54X_OP_CC:
            name = cdisasm_tic54x_cc_name((uint32_t)op->value);
            n = snprintf(text, capacity, "%s", name ? name : "??");
            break;
        case CDISASM_TIC54X_OP_CMPCC: {
            static const char *const cc[4] = {"eq", "lt", "gt", "neq"};
            n = snprintf(text, capacity, "%s", cc[(unsigned)op->value & 3u]);
            break;
        }
        case CDISASM_TIC54X_OP_SBIT:
            name = cdisasm_tic54x_status_bit_name(op->reg, (uint32_t)op->value);
            if (name) n = snprintf(text, capacity, "st%u,%s", (unsigned)op->reg & 1u, name);
            else n = snprintf(text, capacity, "st%u,%d", (unsigned)op->reg & 1u, (int)op->value);
            break;
        default: n = snprintf(text, capacity, "?"); break;
    }
    if (n < 0) return 0;
    return (size_t)n < capacity ? (size_t)n : capacity - 1;
}

size_t CDISASM_CALL cdisasm_tic54x_format_operand(const cdisasm_tic54x_instruction *instruction, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    char tmp[48];
    size_t n;
    (void)options;
    if (!instruction || index >= instruction->operand_count || index >= CDISASM_TIC54X_MAX_OPERANDS) return 0;
    n = tic54x_operand_text(&instruction->operand[index], tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

static size_t tic54x_part(const cdisasm_tic54x_instruction *in, uint32_t name_id, uint32_t first, uint32_t last, char *buffer, size_t capacity)
{
    const char *name = cdisasm_tic54x_name(name_id);
    size_t at = (size_t)snprintf(buffer, capacity, "%-6s ", name ? name : "?");
    uint32_t i;
    for (i = first; i < last && at + 2 < capacity; ++i) {
        if (i > first) buffer[at++] = ',';
        at += tic54x_operand_text(&in->operand[i], buffer + at, capacity - at);
    }
    buffer[at] = 0;
    return at;
}

size_t CDISASM_CALL cdisasm_tic54x_format(const cdisasm_tic54x_instruction *in, uint32_t options, char *text, size_t capacity)
{
    char buffer[160];
    size_t at;
    uint32_t split;
    (void)options;
    if (!in || !in->word_count || in->form_id >= cdisasm_tic54x_form_count() || in->operand_count > CDISASM_TIC54X_MAX_OPERANDS) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    split = in->name2_id == CDISASM_TIC54X_NO_NAME || in->parallel_split > in->operand_count ? in->operand_count : in->parallel_split;
    at = tic54x_part(in, in->name_id, 0, split, buffer, sizeof(buffer));
    if (in->name2_id != CDISASM_TIC54X_NO_NAME) {
        at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, " || ");
        at += tic54x_part(in, in->name2_id, split, in->operand_count, buffer + at, sizeof(buffer) - at);
    }
    while (at && buffer[at - 1] == ' ') buffer[--at] = 0;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
