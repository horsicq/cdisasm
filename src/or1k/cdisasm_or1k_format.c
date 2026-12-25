/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * OpenRISC 1000 text, as GNU objdump prints it. */
#include "cdisasm/cdisasm_or1k.h"

#include <stdio.h>
#include <string.h>

static size_t or1k_operand_text(const cdisasm_or1k_operand *op, char *text, size_t capacity)
{
    int n = 0;
    switch (op->type) {
        case CDISASM_OR1K_OP_REG: n = snprintf(text, capacity, "r%u", (unsigned)op->reg); break;
        case CDISASM_OR1K_OP_REGPAIR: n = snprintf(text, capacity, "r%u,r%u", (unsigned)op->reg, (unsigned)op->reg2); break;
        case CDISASM_OR1K_OP_IMM:
        case CDISASM_OR1K_OP_TARGET:
        case CDISASM_OR1K_OP_ADDRESS: n = snprintf(text, capacity, "0x%llx", (unsigned long long)(uint64_t)op->value); break;
        case CDISASM_OR1K_OP_SIMM: n = snprintf(text, capacity, "%lld", (long long)op->value); break;
        case CDISASM_OR1K_OP_MEM: n = snprintf(text, capacity, "%lld(r%u)", (long long)op->value, (unsigned)op->reg); break;
        default: n = snprintf(text, capacity, "?"); break;
    }
    if (n < 0) return 0;
    return (size_t)n < capacity ? (size_t)n : (capacity ? capacity - 1 : 0);
}

size_t CDISASM_CALL cdisasm_or1k_format_operand(const cdisasm_or1k_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                               size_t capacity)
{
    char tmp[64];
    size_t n;
    (void)options;
    if (!instruction || index >= instruction->operand_count || index >= CDISASM_OR1K_MAX_OPERANDS) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    n = or1k_operand_text(&instruction->operand[index], tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_or1k_format(const cdisasm_or1k_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[160];
    size_t at;
    uint32_t i;
    const char *name;
    (void)options;
    if (!instruction || instruction->size != 4 || instruction->operand_count > CDISASM_OR1K_MAX_OPERANDS ||
        !(name = cdisasm_or1k_name(instruction->name_id))) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s", name);
    for (i = 0; i < instruction->operand_count; ++i) {
        buffer[at++] = i ? ',' : ' ';
        at += or1k_operand_text(&instruction->operand[i], buffer + at, sizeof(buffer) - at);
    }
    buffer[at] = 0;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
