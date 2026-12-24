/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * AVR text, as llvm-objdump prints it. */
#include "cdisasm/cdisasm_avr.h"

#include <stdio.h>
#include <string.h>

static const char *const avr_ptr_names[10] = {NULL, "X", "X+", "-X", "Y", "Y+", "-Y", "Z", "Z+", "-Z"};

const char *CDISASM_CALL cdisasm_avr_pointer_name(uint32_t ptr)
{
    return ptr >= 1 && ptr <= 9 ? avr_ptr_names[ptr] : NULL;
}

static size_t avr_operand(const cdisasm_avr_operand *op, uint32_t options, char *text, size_t capacity)
{
    int n;
    switch (op->type) {
        case CDISASM_AVR_OP_REG: n = snprintf(text, capacity, "r%u", (unsigned)op->reg); break;
        case CDISASM_AVR_OP_PTR: n = snprintf(text, capacity, "%s", op->ptr >= 1 && op->ptr <= 9 ? avr_ptr_names[op->ptr] : "?"); break;
        case CDISASM_AVR_OP_DISP: n = snprintf(text, capacity, "%s+%lld", op->ptr == CDISASM_AVR_PTR_Y ? "Y" : "Z", (long long)op->value); break;
        case CDISASM_AVR_OP_REL:
            if (options & CDISASM_AVR_FORMAT_TARGET) n = snprintf(text, capacity, "0x%llx", (unsigned long long)op->target);
            else if (op->value < 0) n = snprintf(text, capacity, ".-%lld", -(long long)op->value);
            else n = snprintf(text, capacity, ".+%lld", (long long)op->value);
            break;
        default: n = snprintf(text, capacity, "0x%llx", (unsigned long long)op->value); break;
    }
    return n < 0 ? 0 : (size_t)n;
}

size_t CDISASM_CALL cdisasm_avr_format_operand(const cdisasm_avr_instruction *instruction, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    char tmp[48];
    size_t n;
    if (!instruction || index >= instruction->operand_count) return 0;
    n = avr_operand(&instruction->operand[index], options, tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_avr_format(const cdisasm_avr_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    static const uint8_t identity[CDISASM_AVR_MAX_OPERANDS] = {0, 1};
    char buffer[96];
    size_t at;
    uint32_t i, count;
    const uint8_t *order = identity;
    const char *name;
    if (!instruction || !instruction->length || instruction->form_id >= cdisasm_avr_form_count()) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    name = cdisasm_avr_name(instruction->name_id);
    count = instruction->operand_count;
    if (instruction->alias_id && !(options & CDISASM_AVR_FORMAT_NO_ALIASES)) {
        const cdisasm_avr_alias *a = &cdisasm_avr_aliases()[instruction->alias_id - 1];
        name = cdisasm_avr_name(a->name_id);
        count = a->operand_count;
        order = a->operand;
    }
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s", name ? name : "?");
    for (i = 0; i < count && at < sizeof(buffer); ++i) {
        at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, i ? ", " : " ");
        if (at < sizeof(buffer)) at += avr_operand(&instruction->operand[order[i]], options, buffer + at, sizeof(buffer) - at);
    }
    if (at >= sizeof(buffer)) at = sizeof(buffer) - 1;
    buffer[at] = 0;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
