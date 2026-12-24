/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * LoongArch text, as llvm-objdump prints it. */
#include "cdisasm/cdisasm_loongarch.h"

#include <stdio.h>
#include <string.h>

static const char *const la_gpr_abi[32] = {"zero", "ra", "tp", "sp", "a0", "a1", "a2", "a3", "a4", "a5", "a6",
                                           "a7",   "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "r21",
                                           "fp",   "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8"};
static const char *const la_fpr_abi[32] = {"fa0", "fa1", "fa2",  "fa3",  "fa4",  "fa5",  "fa6",  "fa7",  "ft0", "ft1", "ft2",
                                           "ft3", "ft4", "ft5",  "ft6",  "ft7",  "ft8",  "ft9",  "ft10", "ft11", "ft12", "ft13",
                                           "ft14", "ft15", "fs0", "fs1", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7"};

/* Numeric names, constant (a lazily filled table raced between threads). */
#define LA_R(p, t, u) p #t #u
#define LA_R10(p, t) LA_R(p, t, 0), LA_R(p, t, 1), LA_R(p, t, 2), LA_R(p, t, 3), LA_R(p, t, 4), LA_R(p, t, 5), LA_R(p, t, 6), LA_R(p, t, 7), \
    LA_R(p, t, 8), LA_R(p, t, 9)
#define LA_R32(p) {LA_R10(p, ), LA_R10(p, 1), LA_R10(p, 2), LA_R(p, 3, 0), LA_R(p, 3, 1)}
static const char *const la_numeric[8][32] = {{NULL}, LA_R32("r"), LA_R32("f"), LA_R32("vr"), LA_R32("xr"), LA_R32("fcc"), LA_R32("fcsr"), LA_R32("scr")};

const char *CDISASM_CALL cdisasm_loongarch_register_name(uint32_t kind, uint32_t reg, uint32_t options)
{
    uint32_t limit = kind == CDISASM_LOONGARCH_OP_FCC ? 8u : kind == CDISASM_LOONGARCH_OP_SCR ? 4u : 32u;
    if (kind < CDISASM_LOONGARCH_OP_GPR || kind > CDISASM_LOONGARCH_OP_SCR || reg >= limit) return NULL;
    if (!(options & CDISASM_LOONGARCH_FORMAT_NUMERIC)) {
        if (kind == CDISASM_LOONGARCH_OP_GPR) return la_gpr_abi[reg];
        if (kind == CDISASM_LOONGARCH_OP_FPR) return la_fpr_abi[reg];
    }
    return la_numeric[kind][reg];
}

static size_t la_operand(const cdisasm_loongarch_operand *op, uint32_t options, char *text, size_t capacity)
{
    int n;
    if (op->type >= CDISASM_LOONGARCH_OP_GPR && op->type <= CDISASM_LOONGARCH_OP_SCR) {
        const char *name = cdisasm_loongarch_register_name(op->type, op->reg, options);
        n = snprintf(text, capacity, "$%s", name ? name : "?");
    } else if (op->type == CDISASM_LOONGARCH_OP_REL && (options & CDISASM_LOONGARCH_FORMAT_TARGET)) {
        n = snprintf(text, capacity, "0x%llx", (unsigned long long)op->target);
    } else if (op->type == CDISASM_LOONGARCH_OP_UIMM) {
        n = snprintf(text, capacity, "%llu", (unsigned long long)op->value);
    } else {
        n = snprintf(text, capacity, "%lld", (long long)op->value);
    }
    return n < 0 ? 0 : (size_t)n;
}

size_t CDISASM_CALL cdisasm_loongarch_format_operand(const cdisasm_loongarch_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                    size_t capacity)
{
    char tmp[48];
    size_t n;
    if (!instruction || index >= instruction->operand_count || index >= CDISASM_LOONGARCH_MAX_OPERANDS) return 0;
    n = la_operand(&instruction->operand[index], options, tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_loongarch_format(const cdisasm_loongarch_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[160];
    size_t at;
    uint32_t i, count;
    const uint8_t *order;
    static const uint8_t identity[CDISASM_LOONGARCH_MAX_OPERANDS] = {0, 1, 2, 3};
    const char *name;
    if (!instruction || instruction->form_id >= cdisasm_loongarch_form_count() || instruction->operand_count > CDISASM_LOONGARCH_MAX_OPERANDS ||
        instruction->alias_id > cdisasm_loongarch_alias_count()) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    name = cdisasm_loongarch_name(instruction->name_id);
    count = instruction->operand_count;
    order = identity;
    if (instruction->alias_id && !(options & CDISASM_LOONGARCH_FORMAT_NO_ALIASES)) {
        const cdisasm_loongarch_alias *a = &cdisasm_loongarch_aliases()[instruction->alias_id - 1];
        name = cdisasm_loongarch_name(a->name_id);
        count = a->operand_count;
        order = a->operand;
    }
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s", name ? name : "?");
    for (i = 0; i < count && at < sizeof(buffer); ++i) {
        at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, i ? ", " : " ");
        if (at < sizeof(buffer)) at += la_operand(&instruction->operand[order[i]], options, buffer + at, sizeof(buffer) - at);
    }
    if (at >= sizeof(buffer)) at = sizeof(buffer) - 1;
    buffer[at] = 0;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
