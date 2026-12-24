/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * M32R text, as GNU objdump prints it. */
#include "cdisasm/cdisasm_m32r.h"

#include <stdio.h>
#include <string.h>

static size_t m32r_operand_text(const cdisasm_m32r_operand *op, char *text, size_t capacity)
{
    int n = 0;
    const char *reg = cdisasm_m32r_register_name(op->reg & 15u);
    switch (op->type) {
        case CDISASM_M32R_OP_REG: n = snprintf(text, capacity, "%s", reg); break;
        case CDISASM_M32R_OP_CREG: n = snprintf(text, capacity, "%s", cdisasm_m32r_control_register_name(op->reg & 15u)); break;
        case CDISASM_M32R_OP_ACC: n = snprintf(text, capacity, "%s", cdisasm_m32r_accumulator_name(op->reg & 3u)); break;
        case CDISASM_M32R_OP_IMM: n = snprintf(text, capacity, "#0x%llx", (unsigned long long)(uint64_t)op->value); break;
        case CDISASM_M32R_OP_SIMM: n = snprintf(text, capacity, "#%lld", (long long)op->value); break;
        case CDISASM_M32R_OP_CONST:
        case CDISASM_M32R_OP_TARGET: n = snprintf(text, capacity, "0x%llx", (unsigned long long)(uint64_t)op->value); break;
        case CDISASM_M32R_OP_MEM:
            switch (op->mem_mode) {
                case CDISASM_M32R_MEM_POSTINC: n = snprintf(text, capacity, "@%s+", reg); break;
                case CDISASM_M32R_MEM_PREINC: n = snprintf(text, capacity, "@+%s", reg); break;
                case CDISASM_M32R_MEM_PREDEC: n = snprintf(text, capacity, "@-%s", reg); break;
                case CDISASM_M32R_MEM_DISP: n = snprintf(text, capacity, "@(%lld,%s)", (long long)op->value, reg); break;
                default: n = snprintf(text, capacity, "@%s", reg); break;
            }
            break;
        default: n = snprintf(text, capacity, "?"); break;
    }
    return n < 0 ? 0 : (size_t)n;
}

size_t CDISASM_CALL cdisasm_m32r_format_operand(const cdisasm_m32r_slot *slot, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    char tmp[64];
    size_t n;
    (void)options;
    if (!slot || index >= slot->operand_count) return 0;
    n = m32r_operand_text(&slot->operand[index], tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

static size_t m32r_slot_text(const cdisasm_m32r_slot *slot, char *buffer, size_t capacity)
{
    size_t at;
    uint32_t i;
    const char *name = cdisasm_m32r_name(slot->name_id);
    at = (size_t)snprintf(buffer, capacity, "%s", name ? name : "?");
    for (i = 0; i < slot->operand_count && at < capacity; ++i) {
        at += (size_t)snprintf(buffer + at, capacity - at, i ? "," : " ");
        if (at < capacity) at += m32r_operand_text(&slot->operand[i], buffer + at, capacity - at);
    }
    if (at >= capacity) at = capacity - 1;
    buffer[at] = 0;
    return at;
}

size_t CDISASM_CALL cdisasm_m32r_format_slot(const cdisasm_m32r_slot *slot, uint32_t options, char *text, size_t capacity)
{
    char buffer[96];
    size_t n;
    (void)options;
    if (!slot || slot->form_id >= cdisasm_m32r_form_count() || !slot->size) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    n = m32r_slot_text(slot, buffer, sizeof(buffer));
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return n;
}

size_t CDISASM_CALL cdisasm_m32r_format(const cdisasm_m32r_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[200];
    size_t at;
    (void)options;
    if (!instruction || !instruction->slot_count || !instruction->slot[0].size ||
        (instruction->slot_count == 2 && !instruction->slot[1].size)) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    at = m32r_slot_text(&instruction->slot[0], buffer, sizeof(buffer));
    if (instruction->slot_count == 2) {
        at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, (instruction->flags & CDISASM_M32R_INSN_PARALLEL) ? " || " : " -> ");
        if (at < sizeof(buffer)) at += m32r_slot_text(&instruction->slot[1], buffer + at, sizeof(buffer) - at);
        if (at >= sizeof(buffer)) at = sizeof(buffer) - 1;
    }
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
