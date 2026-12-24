/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Lanai text, as llvm-objdump prints it. */
#include "cdisasm/cdisasm_lanai.h"

#include <stdio.h>
#include <string.h>

static const char *const lanai_registers[32] = {"r0",  "r1",  "pc",  "r3",  "sp",  "fp",  "r6",  "r7",  "rv",  "r9",  "rr1",
                                                "rr2", "r12", "r13", "r14", "rca", "r16", "r17", "r18", "r19", "r20", "r21",
                                                "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31"};

const char *CDISASM_CALL cdisasm_lanai_register_name(uint32_t reg)
{
    static char names[32][6];
    static int ready;
    uint32_t i;
    if (reg >= 32u) return NULL;
    if (!ready) {
        for (i = 0; i < 32u; ++i) snprintf(names[i], sizeof(names[i]), "%%%s", lanai_registers[i]);
        ready = 1;
    }
    return names[reg];
}

static size_t lanai_operand_text(const cdisasm_lanai_operand *op, char *text, size_t capacity)
{
    int n = 0;
    const char *base = cdisasm_lanai_register_name(op->reg);
    switch (op->type) {
        case CDISASM_LANAI_OP_REG: n = snprintf(text, capacity, "%s", base); break;
        case CDISASM_LANAI_OP_IMM:
        case CDISASM_LANAI_OP_TARGET:
        case CDISASM_LANAI_OP_ROFF: n = snprintf(text, capacity, "0x%llx", (unsigned long long)(uint64_t)op->value); break;
        case CDISASM_LANAI_OP_SIMM:
            n = op->value < 0 ? snprintf(text, capacity, "-0x%llx", (unsigned long long)(-op->value))
                              : snprintf(text, capacity, "0x%llx", (unsigned long long)op->value);
            break;
        case CDISASM_LANAI_OP_JR: n = snprintf(text, capacity, "%s add %s", base, cdisasm_lanai_register_name(op->index)); break;
        case CDISASM_LANAI_OP_ADDR: n = snprintf(text, capacity, "[0x%llx]", (unsigned long long)(uint64_t)op->value); break;
        case CDISASM_LANAI_OP_MEM:
            if (op->alu != 0xFF) {
                const char *alu = cdisasm_lanai_alu_name(op->alu);
                const char *index = cdisasm_lanai_register_name(op->mem_mode == CDISASM_LANAI_MEM_BASE ? 0u : op->index);
                switch (op->mem_mode) {
                    case CDISASM_LANAI_MEM_POST: n = snprintf(text, capacity, "[%s* %s %s]", base, alu, index); break;
                    case CDISASM_LANAI_MEM_PRE: n = snprintf(text, capacity, "[*%s %s %s]", base, alu, index); break;
                    default: n = snprintf(text, capacity, "[%s %s %s]", base, alu, index); break;
                }
                break;
            }
            switch (op->mem_mode) {
                case CDISASM_LANAI_MEM_BASE: n = snprintf(text, capacity, "0[%s]", base); break;
                case CDISASM_LANAI_MEM_OFFSET: n = snprintf(text, capacity, "%lld[%s]", (long long)op->value, base); break;
                case CDISASM_LANAI_MEM_POST:
                    if (op->value == op->size) n = snprintf(text, capacity, "[%s++]", base);
                    else if (op->value == -(int64_t)op->size) n = snprintf(text, capacity, "[%s--]", base);
                    else n = snprintf(text, capacity, "%lld[%s*]", (long long)op->value, base);
                    break;
                default:
                    if (op->value == op->size) n = snprintf(text, capacity, "[++%s]", base);
                    else if (op->value == -(int64_t)op->size) n = snprintf(text, capacity, "[--%s]", base);
                    else n = snprintf(text, capacity, "%lld[*%s]", (long long)op->value, base);
                    break;
            }
            break;
        default: n = snprintf(text, capacity, "?"); break;
    }
    return n < 0 ? 0 : (size_t)n;
}

size_t CDISASM_CALL cdisasm_lanai_format_operand(const cdisasm_lanai_instruction *instruction, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    char tmp[64];
    size_t n;
    (void)options;
    if (!instruction || index >= instruction->operand_count) return 0;
    n = lanai_operand_text(&instruction->operand[index], tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_lanai_format(const cdisasm_lanai_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[160];
    size_t at;
    uint32_t i;
    const char *name;
    (void)options;
    if (!instruction || instruction->form_id >= cdisasm_lanai_form_count()) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    name = cdisasm_lanai_name(instruction->name_id);
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s", name ? name : "?");
    for (i = 0; i < instruction->operand_count && at < sizeof(buffer); ++i) {
        at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, i ? ", " : " ");
        if (at < sizeof(buffer)) at += lanai_operand_text(&instruction->operand[i], buffer + at, sizeof(buffer) - at);
    }
    if (at >= sizeof(buffer)) at = sizeof(buffer) - 1;
    buffer[at] = 0;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
