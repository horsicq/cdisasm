/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Xtensa text, as llvm-objdump prints it. */
#include "cdisasm/cdisasm_xtensa.h"

#include <stdio.h>
#include <string.h>

const char *CDISASM_CALL cdisasm_xtensa_register_name(uint32_t type, uint32_t reg)
{
    /* constant tables: no lazily filled static buffer (a data race between threads) */
#define XT_REGS(p) {p "0", p "1", p "2", p "3", p "4", p "5", p "6", p "7", p "8", p "9", p "10", p "11", p "12", p "13", p "14", p "15"}
    static const char *const names[5][16] = {{NULL}, XT_REGS("a"), XT_REGS("f"), XT_REGS("b"), XT_REGS("m")};
#undef XT_REGS
    if (type < CDISASM_XTENSA_OP_AR || type > CDISASM_XTENSA_OP_MR || reg >= (type == CDISASM_XTENSA_OP_MR ? 4u : 16u)) return NULL;
    return names[type][reg];
}

static uint64_t xt_llvm21_l32r(const cdisasm_xtensa_instruction *in)
{
    /* LLVM 21: offset = SignExtend64<17>(imm16 << 2) */
    int64_t off = (int64_t)(((in->word >> 8) & 0xFFFFu) << 2) & 0x1FFFF;
    if (off & 0x10000) off -= 0x20000;
    return ((in->address + 3u) & ~UINT64_C(3)) + (uint64_t)off;
}

static size_t xt_operand(const cdisasm_xtensa_instruction *in, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    const cdisasm_xtensa_operand *op = &in->operand[index];
    const char *name = cdisasm_xtensa_name(in->name_id);
    int n;
    if (op->type >= CDISASM_XTENSA_OP_AR && op->type <= CDISASM_XTENSA_OP_MR) {
        const char *r = cdisasm_xtensa_register_name(op->type, op->reg);
        n = snprintf(text, capacity, "%s", r ? r : "?");
    } else if (op->type == CDISASM_XTENSA_OP_SR || op->type == CDISASM_XTENSA_OP_UR) {
        const cdisasm_xtensa_register *r = cdisasm_xtensa_find_register(in->form_id, op->reg);
        if (r && !(options & CDISASM_XTENSA_FORMAT_NUMERIC_SR)) n = snprintf(text, capacity, "%s", r->name);
        else n = snprintf(text, capacity, "%u", (unsigned)op->reg);
    } else if (op->type == CDISASM_XTENSA_OP_REL) {
        uint64_t target = op->target;
        int llvm21 = (options & CDISASM_XTENSA_FORMAT_LLVM21) != 0;
        if (llvm21 && name && !strcmp(name, "l32r")) target = xt_llvm21_l32r(in);
        if (options & CDISASM_XTENSA_FORMAT_RELATIVE) {
            int64_t d = op->value;
            if (llvm21 && name && !strcmp(name, "l32r")) d = (int64_t)(target - in->address);
            /* llvm-mc adds the call's address modulo 4 where it should subtract it */
            if (llvm21 && name && !strncmp(name, "call", 4)) d += (int64_t)(2u * (in->address & 3u));
            if (d > 0) n = snprintf(text, capacity, ". +%lld", (long long)d);
            else if (d < 0) n = snprintf(text, capacity, ". -%llu", (unsigned long long)(0 - (uint64_t)d));
            else n = snprintf(text, capacity, ". 0");
        } else {
            n = snprintf(text, capacity, "0x%llx", (unsigned long long)target);
        }
    } else {
        int64_t v = op->value;
        if ((options & CDISASM_XTENSA_FORMAT_LLVM21) && name && !strcmp(name, "addmi")) v = 0;
        n = snprintf(text, capacity, "%lld", (long long)v);
    }
    return n < 0 ? 0 : (size_t)n;
}

size_t CDISASM_CALL cdisasm_xtensa_format_operand(const cdisasm_xtensa_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                 size_t capacity)
{
    char tmp[48];
    size_t n;
    if (!instruction || index >= instruction->operand_count) return 0;
    n = xt_operand(instruction, index, options, tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_xtensa_format(const cdisasm_xtensa_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[160];
    size_t at;
    uint32_t i;
    const char *name;
    if (!instruction || !instruction->size || instruction->form_id >= cdisasm_xtensa_form_count()) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    name = cdisasm_xtensa_name(instruction->name_id);
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s", name ? name : "?");
    for (i = 0; i < instruction->operand_count && at < sizeof(buffer); ++i) {
        at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, i ? ", " : " ");
        if (at < sizeof(buffer)) at += xt_operand(instruction, i, options, buffer + at, sizeof(buffer) - at);
    }
    if (at >= sizeof(buffer)) at = sizeof(buffer) - 1;
    buffer[at] = 0;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
