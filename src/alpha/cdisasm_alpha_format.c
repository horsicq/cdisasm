/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * DEC Alpha text, as GNU objdump prints it ("ldq t0,8(sp)"). */
#include "cdisasm/cdisasm_alpha.h"

#include <stdio.h>
#include <string.h>

static const char *const alpha_gpr_names[32] = {"v0", "t0", "t1", "t2", "t3", "t4", "t5", "t6",  "t7",  "s0", "s1", "s2", "s3", "s4", "s5", "fp",
                                                "a0", "a1", "a2", "a3", "a4", "a5", "t8", "t9", "t10", "t11", "ra", "t12", "at", "gp", "sp", "zero"};
static const char *const alpha_gpr_numeric[32] = {"$0",  "$1",  "$2",  "$3",  "$4",  "$5",  "$6",  "$7",  "$8",  "$9",  "$10",
                                                  "$11", "$12", "$13", "$14", "$15", "$16", "$17", "$18", "$19", "$20", "$21",
                                                  "$22", "$23", "$24", "$25", "$26", "$27", "$28", "$29", "$30", "$31"};
static const char *const alpha_fpr_names[32] = {"$f0",  "$f1",  "$f2",  "$f3",  "$f4",  "$f5",  "$f6",  "$f7",  "$f8",  "$f9",  "$f10",
                                                "$f11", "$f12", "$f13", "$f14", "$f15", "$f16", "$f17", "$f18", "$f19", "$f20", "$f21",
                                                "$f22", "$f23", "$f24", "$f25", "$f26", "$f27", "$f28", "$f29", "$f30", "$f31"};

const char *CDISASM_CALL cdisasm_alpha_register_name(uint32_t kind, uint32_t reg, uint32_t options)
{
    if (reg >= 32) return NULL;
    if (kind == CDISASM_ALPHA_OP_GPR || kind == CDISASM_ALPHA_OP_BASE)
        return (options & CDISASM_ALPHA_FORMAT_NUMERIC) ? alpha_gpr_numeric[reg] : alpha_gpr_names[reg];
    if (kind == CDISASM_ALPHA_OP_FPR) return alpha_fpr_names[reg];
    return NULL;
}

static size_t alpha_operand_text(const cdisasm_alpha_operand *op, uint32_t options, char *text, size_t capacity)
{
    int n;
    const char *name;
    switch (op->type) {
        case CDISASM_ALPHA_OP_GPR:
        case CDISASM_ALPHA_OP_FPR:
            name = cdisasm_alpha_register_name(op->type, op->reg, options);
            n = snprintf(text, capacity, "%s", name ? name : "?");
            break;
        case CDISASM_ALPHA_OP_BASE:
            name = cdisasm_alpha_register_name(op->type, op->reg, options);
            n = snprintf(text, capacity, "(%s)", name ? name : "?");
            break;
        case CDISASM_ALPHA_OP_DISP: n = snprintf(text, capacity, "%lld", (long long)op->value); break;
        case CDISASM_ALPHA_OP_UIMM:
            n = op->value ? snprintf(text, capacity, "0x%llx", (unsigned long long)op->value) : snprintf(text, capacity, "0");
            break;
        case CDISASM_ALPHA_OP_REL: n = snprintf(text, capacity, "0x%llx", (unsigned long long)op->target); break;
        default: n = snprintf(text, capacity, "?"); break;
    }
    return n < 0 ? 0 : (size_t)n;
}

/* The operands of form id for the instruction's word (the base form of an alias). */
static void alpha_operands_of(const cdisasm_alpha_instruction *in, uint32_t id, cdisasm_alpha_operand *ops, uint32_t *count)
{
    const cdisasm_alpha_form *form = &cdisasm_alpha_forms()[id];
    uint32_t i;
    *count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i) {
        const cdisasm_alpha_form_operand *spec = &cdisasm_alpha_form_operands()[form->operand_id[i]];
        int64_t v = cdisasm_alpha_field_value(spec, in->word);
        memset(&ops[i], 0, sizeof(ops[i]));
        ops[i].type = spec->kind;
        if (spec->kind == CDISASM_ALPHA_OP_GPR || spec->kind == CDISASM_ALPHA_OP_FPR || spec->kind == CDISASM_ALPHA_OP_BASE) {
            ops[i].reg = (uint8_t)v;
        } else {
            ops[i].value = v;
            if (spec->kind == CDISASM_ALPHA_OP_REL) ops[i].target = in->address + 4u + ((uint64_t)v << 2);
        }
    }
}

static int alpha_valid(const cdisasm_alpha_instruction *in)
{
    return in && in->form_id < cdisasm_alpha_form_count() && in->base_form_id < cdisasm_alpha_form_count();
}

size_t CDISASM_CALL cdisasm_alpha_format_operand(const cdisasm_alpha_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                size_t capacity)
{
    cdisasm_alpha_operand ops[CDISASM_ALPHA_MAX_OPERANDS];
    const cdisasm_alpha_operand *list = NULL;
    uint32_t count = 0;
    char tmp[48];
    size_t n;
    if (text && capacity) text[0] = 0;
    if (!alpha_valid(instruction)) return 0;
    if (options & CDISASM_ALPHA_FORMAT_NO_ALIASES) {
        alpha_operands_of(instruction, instruction->base_form_id, ops, &count);
        list = ops;
    } else {
        count = instruction->operand_count;
        list = instruction->operand;
    }
    if (index >= count) return 0;
    n = alpha_operand_text(&list[index], options, tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_alpha_format(const cdisasm_alpha_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    cdisasm_alpha_operand ops[CDISASM_ALPHA_MAX_OPERANDS];
    const cdisasm_alpha_operand *list;
    char buffer[128];
    size_t at;
    uint32_t i, count, id;
    const char *name;
    if (!alpha_valid(instruction)) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    if (options & CDISASM_ALPHA_FORMAT_NO_ALIASES) {
        id = instruction->base_form_id;
        alpha_operands_of(instruction, id, ops, &count);
        list = ops;
    } else {
        id = instruction->form_id;
        count = instruction->operand_count;
        list = instruction->operand;
    }
    name = cdisasm_alpha_name(cdisasm_alpha_forms()[id].name_id);
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s", name ? name : "?");
    for (i = 0; i < count && at < sizeof(buffer); ++i) {
        if (!i) buffer[at++] = ' ';
        else if (!(list[i].type == CDISASM_ALPHA_OP_BASE && list[i - 1].type == CDISASM_ALPHA_OP_DISP)) buffer[at++] = ',';
        if (at < sizeof(buffer)) at += alpha_operand_text(&list[i], options, buffer + at, sizeof(buffer) - at);
    }
    if (at >= sizeof(buffer)) at = sizeof(buffer) - 1;
    buffer[at] = 0;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
