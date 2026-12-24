/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * MSP430 text, as llvm-objdump prints it. */
#include "cdisasm/cdisasm_msp430.h"

#include <stdio.h>
#include <string.h>

static const char *const msp430_reg_names[16] = {"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
                                                 "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
static const char *const msp430_reg_special[4] = {"pc", "sp", "sr", "cg"};

const char *CDISASM_CALL cdisasm_msp430_register_name(uint32_t reg, uint32_t options)
{
    if (reg >= 16) return NULL;
    if ((options & CDISASM_MSP430_FORMAT_REGNAMES) && reg < 4) return msp430_reg_special[reg];
    return msp430_reg_names[reg];
}

static size_t msp430_operand(const cdisasm_msp430_operand *op, uint32_t options, char *text, size_t capacity)
{
    const char *r = cdisasm_msp430_register_name(op->reg, options);
    int n;
    switch (op->mode) {
        case CDISASM_MSP430_MODE_REGISTER: n = snprintf(text, capacity, "%s", r); break;
        case CDISASM_MSP430_MODE_INDEXED: n = snprintf(text, capacity, "%lld(%s)", (long long)op->value, r); break;
        case CDISASM_MSP430_MODE_SYMBOLIC: n = snprintf(text, capacity, "%lld", (long long)op->value); break;
        case CDISASM_MSP430_MODE_ABSOLUTE: n = snprintf(text, capacity, "&%lld", (long long)op->value); break;
        case CDISASM_MSP430_MODE_INDIRECT: n = snprintf(text, capacity, "@%s", r); break;
        case CDISASM_MSP430_MODE_POSTINC: n = snprintf(text, capacity, "@%s+", r); break;
        case CDISASM_MSP430_MODE_IMMEDIATE:
        case CDISASM_MSP430_MODE_CONSTANT: n = snprintf(text, capacity, "#%lld", (long long)op->value); break;
        case CDISASM_MSP430_MODE_JUMP:
            if (options & CDISASM_MSP430_FORMAT_TARGET) n = snprintf(text, capacity, "0x%llx", (unsigned long long)op->target);
            else if (op->value < 0) n = snprintf(text, capacity, "$-%lld", -(long long)op->value);
            else n = snprintf(text, capacity, "$+%lld", (long long)op->value);
            break;
        default: n = snprintf(text, capacity, "?"); break;
    }
    return n < 0 ? 0 : (size_t)n;
}

size_t CDISASM_CALL cdisasm_msp430_format_operand(const cdisasm_msp430_instruction *instruction, uint32_t index, uint32_t options,
                                                 char *text, size_t capacity)
{
    char tmp[48];
    size_t n;
    if (!instruction || !instruction->length || index >= instruction->operand_count) return 0;
    /* through a local buffer: text may be NULL with any capacity (length query), as in format() */
    n = msp430_operand(&instruction->operand[index], options, tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_msp430_format(const cdisasm_msp430_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[96];
    size_t pos;
    uint32_t i, count;
    const uint8_t *order = NULL;
    const char *name;
    static const uint8_t identity[2] = {0, 1};
    if (!instruction || !instruction->length) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    name = cdisasm_msp430_name(instruction->name_id);
    count = instruction->operand_count;
    order = identity;
    if (instruction->alias_id && !(options & CDISASM_MSP430_FORMAT_NO_ALIASES)) {
        const cdisasm_msp430_alias *a = &cdisasm_msp430_aliases()[instruction->alias_id - 1u];
        name = cdisasm_msp430_name(a->name_id);
        count = a->operand_count;
        order = a->operand;
    }
    pos = (size_t)snprintf(buffer, sizeof(buffer), "%s", name ? name : "?");
    for (i = 0; i < count; ++i) {
        if (pos < sizeof(buffer)) pos += (size_t)snprintf(buffer + pos, sizeof(buffer) - pos, i ? ", " : " ");
        if (pos < sizeof(buffer)) pos += msp430_operand(&instruction->operand[order[i]], options, buffer + pos, sizeof(buffer) - pos);
    }
    if (pos >= sizeof(buffer)) pos = sizeof(buffer) - 1u;
    if (text && capacity) {
        size_t n = pos < capacity ? pos : capacity - 1u;
        memcpy(text, buffer, n);
        text[n] = 0;
    }
    return pos;
}
