/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * XCore text, as llvm-objdump prints it: the mnemonic and the form's
 * operand template with %0..%5 replaced. */
#include "cdisasm/cdisasm_xcore.h"

#include <stdio.h>
#include <string.h>

static const char *const xcore_registers[16] = {"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "cp", "dp", "sp", "lr"};

const char *CDISASM_CALL cdisasm_xcore_register_name(uint32_t reg)
{
    return reg < 16u ? xcore_registers[reg] : NULL;
}

static size_t xcore_operand_text(const cdisasm_xcore_operand *op, char *text, size_t capacity)
{
    int n;
    if (op->type == CDISASM_XCORE_OP_REG) n = snprintf(text, capacity, "%s", op->reg < 16u ? xcore_registers[op->reg] : "?");
    else if (op->type == CDISASM_XCORE_OP_IMM) n = snprintf(text, capacity, "%lld", (long long)op->value);
    else n = snprintf(text, capacity, "?");
    return n < 0 ? 0 : (size_t)n;
}

size_t CDISASM_CALL cdisasm_xcore_format_operand(const cdisasm_xcore_instruction *instruction, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    char tmp[32];
    size_t n;
    (void)options;
    if (!instruction || index >= instruction->operand_count) return 0;
    n = xcore_operand_text(&instruction->operand[index], tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_xcore_format(const cdisasm_xcore_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[160];
    size_t at;
    const char *name, *t;
    (void)options;
    if (!instruction || instruction->form_id >= cdisasm_xcore_form_count()) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    name = cdisasm_xcore_name(instruction->name_id);
    t = cdisasm_xcore_form_template(instruction->form_id);
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s%s", name ? name : "?", t && *t ? " " : "");
    for (; t && *t && at + 1 < sizeof(buffer); ++t) {
        if (t[0] == '%' && t[1] >= '0' && t[1] <= '5' && (uint32_t)(t[1] - '0') < instruction->operand_count) {
            at += xcore_operand_text(&instruction->operand[t[1] - '0'], buffer + at, sizeof(buffer) - at);
            ++t;
        } else buffer[at++] = *t;
    }
    if (at >= sizeof(buffer)) at = sizeof(buffer) - 1;
    buffer[at] = 0;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
