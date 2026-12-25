/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * TMS320C6000 text, as GNU objdump prints it. */
#include "cdisasm/cdisasm_tic6x.h"

#include <stdio.h>
#include <string.h>

static const char *const tic6x_conditions[16] = {NULL, NULL, "b0", "!b0", "b1", "!b1", "b2", "!b2", "a1", "!a1", "a2", "!a2", "a0", "!a0", NULL, NULL};
static const char *const tic6x_unit_set[8] = {"L1", "L2", "S1", "S2", "D1", "D2", "M1", "M2"};

const char *CDISASM_CALL cdisasm_tic6x_condition_name(uint32_t condition)
{
    return condition < 16u ? tic6x_conditions[condition] : NULL;
}

static size_t tic6x_put(char *text, size_t capacity, size_t at, const char *s)
{
    size_t n = strlen(s);
    if (at < capacity) {
        size_t room = capacity - at - 1u;
        memcpy(text + at, s, n < room ? n : room);
        text[at + (n < room ? n : room)] = 0;
    }
    return at + n;
}

static size_t tic6x_operand_text(const cdisasm_tic6x_operand *op, char *text, size_t capacity)
{
    char offset[32];
    int n = 0;
    char side = op->side ? 'b' : 'a';
    switch (op->type) {
        case CDISASM_TIC6X_OP_REG: n = snprintf(text, capacity, "%c%u", side, (unsigned)op->reg); break;
        case CDISASM_TIC6X_OP_PAIR: n = snprintf(text, capacity, "%c%u:%c%u", side, (unsigned)op->reg + 1u, side, (unsigned)op->reg); break;
        case CDISASM_TIC6X_OP_IMM: n = snprintf(text, capacity, "%lld", (long long)op->value); break;
        case CDISASM_TIC6X_OP_TARGET: n = snprintf(text, capacity, "0x%llx", (unsigned long long)(uint64_t)op->value); break;
        case CDISASM_TIC6X_OP_CTRL: {
            const char *name = cdisasm_tic6x_control_register_name((uint32_t)op->value);
            n = snprintf(text, capacity, "%s", name ? name : "?");
            break;
        }
        case CDISASM_TIC6X_OP_UNITS: {
            size_t at = 0;
            uint32_t i;
            if (capacity) text[0] = 0;
            for (i = 0; i < 8u; ++i)
                if ((op->value >> i) & 1) {
                    if (at) at = tic6x_put(text, capacity, at, ",");
                    at = tic6x_put(text, capacity, at, tic6x_unit_set[i]);
                }
            return at;
        }
        case CDISASM_TIC6X_OP_MEM: {
            const char *open = (op->flags & CDISASM_TIC6X_OPF_BRACKETS) ? "[" : "(", *close = (op->flags & CDISASM_TIC6X_OPF_BRACKETS) ? "]" : ")";
            const char *before = "", *after = "";
            if (op->mem_mode == CDISASM_TIC6X_MEM_PLAIN) {
                n = snprintf(text, capacity, "*%c%u", side, (unsigned)op->reg);
                break;
            }
            switch (op->mem_mode & 11u) {
                case 0: before = "-"; break;
                case 1: before = "+"; break;
                case 8: before = "--"; break;
                case 9: before = "++"; break;
                case 10: after = "--"; break;
                default: after = "++"; break;
            }
            if (op->flags & CDISASM_TIC6X_OPF_INDEX) snprintf(offset, sizeof(offset), "%c%u", op->index_side ? 'b' : 'a', (unsigned)op->index);
            else snprintf(offset, sizeof(offset), "%lld", (long long)op->value);
            n = snprintf(text, capacity, "*%s%c%u%s%s%s%s", before, side, (unsigned)op->reg, after, open, offset, close);
            break;
        }
        default: n = snprintf(text, capacity, "?"); break;
    }
    return n < 0 ? 0 : (size_t)n;
}

size_t CDISASM_CALL cdisasm_tic6x_format_operand(const cdisasm_tic6x_slot *slot, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    char tmp[64];
    size_t n;
    (void)options;
    if (!slot || !slot->size || index >= slot->operand_count || index >= CDISASM_TIC6X_MAX_OPERANDS) return 0;
    n = tic6x_operand_text(&slot->operand[index], tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

static size_t tic6x_slot_text(const cdisasm_tic6x_slot *slot, uint32_t options, char *buffer, size_t capacity)
{
    static const char units[] = "?LSMD";
    char tmp[64];
    size_t at = 0;
    uint32_t i;
    const char *name = cdisasm_tic6x_name(slot->name_id), *condition = cdisasm_tic6x_condition_name(slot->condition);
    buffer[0] = 0;
    if ((slot->flags & CDISASM_TIC6X_SLOT_PARALLEL_PREV) && !(options & CDISASM_TIC6X_FORMAT_NO_PARALLEL)) at = tic6x_put(buffer, capacity, at, "|| ");
    if (condition) {
        snprintf(tmp, sizeof(tmp), "[%s] ", condition);
        at = tic6x_put(buffer, capacity, at, tmp);
    }
    at = tic6x_put(buffer, capacity, at, name ? name : "?");
    if (slot->unit && slot->unit <= 4u) {
        if (slot->data_side) snprintf(tmp, sizeof(tmp), " .%c%uT%u", units[slot->unit], (unsigned)slot->unit_side, (unsigned)slot->data_side);
        else snprintf(tmp, sizeof(tmp), " .%c%u%s", units[slot->unit], (unsigned)slot->unit_side, slot->cross ? "X" : "");
        at = tic6x_put(buffer, capacity, at, tmp);
    }
    for (i = 0; i < slot->operand_count && i < CDISASM_TIC6X_MAX_OPERANDS; ++i) {
        tic6x_operand_text(&slot->operand[i], tmp, sizeof(tmp));
        if (!tmp[0]) continue; /* SPMASK with no unit */
        at = tic6x_put(buffer, capacity, at, i ? "," : " ");
        at = tic6x_put(buffer, capacity, at, tmp);
    }
    if (slot->flags & CDISASM_TIC6X_SLOT_PROTECTED) at = tic6x_put(buffer, capacity, at, " || nop 5");
    return at < capacity ? at : capacity - 1u;
}

size_t CDISASM_CALL cdisasm_tic6x_format_slot(const cdisasm_tic6x_slot *slot, uint32_t options, char *text, size_t capacity)
{
    char buffer[160];
    size_t n;
    if (!slot || !slot->size || slot->form_id >= cdisasm_tic6x_form_count()) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    n = tic6x_slot_text(slot, options, buffer, sizeof(buffer));
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return n;
}

size_t CDISASM_CALL cdisasm_tic6x_format(const cdisasm_tic6x_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[360];
    size_t at;
    if (text && capacity) text[0] = 0;
    if (!instruction) return 0;
    if (instruction->flags & CDISASM_TIC6X_INSN_HEADER) {
        at = (size_t)snprintf(buffer, sizeof(buffer), "<fetch packet header 0x%08x>", (unsigned)instruction->word);
    } else {
        if (!instruction->slot_count || !instruction->slot[0].size || (instruction->slot_count == 2 && !instruction->slot[1].size)) return 0;
        at = tic6x_slot_text(&instruction->slot[0], options, buffer, sizeof(buffer));
        if (instruction->slot_count == 2) {
            at = tic6x_put(buffer, sizeof(buffer), at, (instruction->slot[1].flags & CDISASM_TIC6X_SLOT_PARALLEL_PREV) ? " || " : " -> ");
            if (at < sizeof(buffer)) at += tic6x_slot_text(&instruction->slot[1], options | CDISASM_TIC6X_FORMAT_NO_PARALLEL, buffer + at, sizeof(buffer) - at);
        }
    }
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
