/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * MicroBlaze text, as GNU objdump prints it (its tabs as single blanks). */
#include "cdisasm/cdisasm_microblaze.h"

#include <stdio.h>
#include <string.h>

static size_t microblaze_operand_text(const cdisasm_microblaze_instruction *in, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    const cdisasm_microblaze_operand *op = &in->operand[index];
    const cdisasm_microblaze_form *form = &cdisasm_microblaze_forms()[in->form_id];
    uint32_t kind = form->operand_kind[index];
    int n = 0;
    switch (op->type) {
        case CDISASM_MICROBLAZE_OP_REG: n = snprintf(text, capacity, "r%u", (unsigned)(op->reg & 31u)); break;
        case CDISASM_MICROBLAZE_OP_IMM:
        case CDISASM_MICROBLAZE_OP_REL:
            if ((options & CDISASM_MICROBLAZE_FORMAT_IMM32) && (in->flags & CDISASM_MICROBLAZE_FLAG_HAS_IMM) &&
                (kind == CDISASM_MICROBLAZE_OPK_IMM || kind == CDISASM_MICROBLAZE_OPK_REL))
                n = snprintf(text, capacity, "%lld", (long long)in->imm32);
            else
                n = snprintf(text, capacity, "%lld", (long long)op->value);
            break;
        case CDISASM_MICROBLAZE_OP_FSL: n = snprintf(text, capacity, "rfsl%u", (unsigned)(op->value & 15)); break;
        case CDISASM_MICROBLAZE_OP_SPR:
            n = (int)cdisasm_microblaze_special_register_name((uint32_t)op->value, kind == CDISASM_MICROBLAZE_OPK_SPRT, text, capacity, NULL);
            if (!n) n = snprintf(text, capacity, "?");
            break;
        default: n = snprintf(text, capacity, "?"); break;
    }
    return n < 0 ? 0 : (size_t)n;
}

static int microblaze_valid(const cdisasm_microblaze_instruction *in)
{
    return in && in->size == 4 && in->form_id < cdisasm_microblaze_form_count() && in->operand_count <= CDISASM_MICROBLAZE_MAX_OPERANDS &&
           in->operand_count == cdisasm_microblaze_forms()[in->form_id].operand_count;
}

size_t CDISASM_CALL cdisasm_microblaze_format_operand(const cdisasm_microblaze_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                     size_t capacity)
{
    char tmp[32];
    size_t n;
    if (text && capacity) text[0] = 0;
    if (!microblaze_valid(instruction) || index >= instruction->operand_count) return 0;
    n = microblaze_operand_text(instruction, index, options, tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_microblaze_format(const cdisasm_microblaze_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[128];
    size_t at;
    uint32_t i;
    int comment = 0;
    const char *name;
    if (text && capacity) text[0] = 0;
    if (!microblaze_valid(instruction)) return 0;
    name = cdisasm_microblaze_name(instruction->name_id);
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s", name ? name : "?");
    for (i = 0; i < instruction->operand_count; ++i) {
        at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, i ? ", " : " ");
        at += microblaze_operand_text(instruction, i, options, buffer + at, sizeof(buffer) - at);
        if (instruction->operand[i].type == CDISASM_MICROBLAZE_OP_REL) comment = 1;
    }
    if (comment && !(options & CDISASM_MICROBLAZE_FORMAT_NO_COMMENT) && (instruction->flags & CDISASM_MICROBLAZE_FLAG_HAS_TARGET))
        at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, " // %llx", (unsigned long long)instruction->branch_target);
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
