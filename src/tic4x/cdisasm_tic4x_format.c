/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * TMS320C3x/C4x text, as GNU objdump prints it (-m tms320c3x, -m tms320c4x
 * and, for CDISASM_TIC4X_CPU_C30, -m tms320c30). */
#include "cdisasm_tic4x_internal.h"

#include <stdio.h>
#include <string.h>

static cdisasm_tic4x_cpu_id tic4x_cpu_id(const cdisasm_tic4x_instruction *in)
{
    return CDISASM_CPU_GROUP_TIC4X | (uint32_t)in->cpu;
}

static int tic4x_indirect_text(const cdisasm_tic4x_operand *op, char *text, size_t capacity)
{
    static const char *const pattern[8] = {"*+ar%u(%s)", "*-ar%u(%s)", "*++ar%u(%s)", "*--ar%u(%s)", "*ar%u++(%s)", "*ar%u--(%s)", "*ar%u++(%s)%%", "*ar%u--(%s)%%"};
    char disp[16];
    unsigned ar = op->reg & 7u;
    if (op->mode == CDISASM_TIC4X_MOD_PLAIN) return snprintf(text, capacity, "*ar%u", ar);
    if (op->mode == CDISASM_TIC4X_MOD_BITREV) return snprintf(text, capacity, "*ar%u++(ir0)b", ar);
    if (op->mode >= CDISASM_TIC4X_MOD_COUNT) return snprintf(text, capacity, "?");
    if (op->mode >= CDISASM_TIC4X_MOD_IR1) snprintf(disp, sizeof(disp), "ir1");
    else if (op->mode >= CDISASM_TIC4X_MOD_IR0) snprintf(disp, sizeof(disp), "ir0");
    else snprintf(disp, sizeof(disp), "%d", (int)op->value);
    return snprintf(text, capacity, pattern[op->mode & 7u], ar, disp);
}

static size_t tic4x_operand_text(const cdisasm_tic4x_instruction *in, const cdisasm_tic4x_operand *op, char *text, size_t capacity)
{
    int n = 0;
    const char *name;
    if (in->cpu == 2) return cdisasm_tic4x_c30_operand_text(op, text, capacity);
    switch (op->type) {
        case CDISASM_TIC4X_OP_REG:
            name = cdisasm_tic4x_register_name(tic4x_cpu_id(in), op->reg);
            n = snprintf(text, capacity, "%s", name ? name : "?");
            break;
        case CDISASM_TIC4X_OP_DIRECT: n = snprintf(text, capacity, "@0x%x", (unsigned)in->data_page << 16 | ((unsigned)op->value & 0xFFFFu)); break;
        case CDISASM_TIC4X_OP_INDIRECT: n = tic4x_indirect_text(op, text, capacity); break;
        case CDISASM_TIC4X_OP_IMM: n = snprintf(text, capacity, "%d", (int)op->value); break;
        case CDISASM_TIC4X_OP_FLOAT: n = snprintf(text, capacity, "%f", cdisasm_tic4x_short_float((uint32_t)op->value)); break;
        case CDISASM_TIC4X_OP_ADDRESS: n = snprintf(text, capacity, "0x%x", (unsigned)op->value); break;
        default: n = snprintf(text, capacity, "?"); break;
    }
    if (n < 0) return 0;
    return (size_t)n < capacity ? (size_t)n : capacity - 1;
}

size_t CDISASM_CALL cdisasm_tic4x_format_operand(const cdisasm_tic4x_instruction *instruction, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    char tmp[48];
    size_t n;
    (void)options;
    if (!instruction || index >= instruction->operand_count || index >= CDISASM_TIC4X_MAX_OPERANDS) return 0;
    n = tic4x_operand_text(instruction, &instruction->operand[index], tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

static size_t tic4x_part(const cdisasm_tic4x_instruction *in, int second, uint32_t first, uint32_t last, char *buffer, size_t capacity)
{
    const char *name = cdisasm_tic4x_instruction_name(in, second);
    size_t at = (size_t)snprintf(buffer, capacity, "%s%s", name ? name : "?", first < last ? " " : "");
    uint32_t i;
    if (in->cpu == 2 && in->name2_id == CDISASM_TIC4X_NO_NAME) {
        /* objdump -m tms320c30: a blank last operand goes with its comma; nothing but blanks: the name alone */
        if (last > first && in->operand[last - 1u].type == CDISASM_TIC4X_OP_EMPTY) --last;
        if (last == first + 1u && in->operand[first].type == CDISASM_TIC4X_OP_EMPTY) last = first;
        if (last == first) at = (size_t)snprintf(buffer, capacity, "%s", name ? name : "?");
    }
    for (i = first; i < last && at + 2 < capacity; ++i) {
        if (i > first) buffer[at++] = ',';
        at += tic4x_operand_text(in, &in->operand[i], buffer + at, capacity - at);
    }
    buffer[at] = 0;
    return at;
}

size_t CDISASM_CALL cdisasm_tic4x_format(const cdisasm_tic4x_instruction *in, uint32_t options, char *text, size_t capacity)
{
    char buffer[200];
    size_t at;
    uint32_t split;
    (void)options;
    if (!in || in->size != 4 || in->cpu >= CDISASM_TIC4X_CPU_COUNT || in->operand_count > CDISASM_TIC4X_MAX_OPERANDS || !cdisasm_tic4x_instruction_name(in, 0)) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    split = in->name2_id == CDISASM_TIC4X_NO_NAME || in->parallel_split > in->operand_count ? in->operand_count : in->parallel_split;
    at = tic4x_part(in, 0, 0, split, buffer, sizeof(buffer));
    if (in->name2_id != CDISASM_TIC4X_NO_NAME) {
        at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, " || ");
        at += tic4x_part(in, 1, split, in->operand_count, buffer + at, sizeof(buffer) - at);
    }
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
