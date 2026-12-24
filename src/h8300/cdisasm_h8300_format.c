/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * H8/300 family formatter: the text GNU objdump prints (the form's
 * template with its tokens filled in). */
#include "cdisasm/cdisasm_h8300.h"

#include <stdio.h>
#include <string.h>

static size_t h8300_put(char *text, size_t capacity, size_t at, const char *s)
{
    size_t n = strlen(s);
    if (text && capacity) {
        size_t room = at < capacity ? capacity - at - 1u : 0u;
        size_t k = n < room ? n : room;
        if (at < capacity) {
            memcpy(text + at, s, k);
            text[at + k] = 0;
        }
    }
    return at + n;
}

static size_t h8300_token(const cdisasm_h8300_instruction *in, uint32_t index, char *buf, size_t size)
{
    const cdisasm_h8300_operand *op = &in->operand[index];
    const cdisasm_h8300_opspec *spec = &cdisasm_h8300_opspecs()[cdisasm_h8300_forms()[in->form_id].op[index]];
    buf[0] = 0;
    switch (op->type) {
        case CDISASM_H8300_OP_REG: snprintf(buf, size, "%s", op->text ? op->text : "?"); break;
        case CDISASM_H8300_OP_NUMBER:
            if (spec->style == CDISASM_H8300_STYLE_TABLE) snprintf(buf, size, "%s", op->text ? op->text : "?");
            else if (spec->style == CDISASM_H8300_STYLE_DEC) snprintf(buf, size, "%lld", (long long)op->value);
            else snprintf(buf, size, "0x%llx", (unsigned long long)(op->value < 0 ? (uint64_t)op->value & 0xFFFFFFFFu : (uint64_t)op->value));
            break;
        case CDISASM_H8300_OP_TARGET:
            if (op->displacement) snprintf(buf, size, ".%+lld (0x%llx)", (long long)op->displacement, (unsigned long long)(uint64_t)op->value);
            else snprintf(buf, size, ".0 (0x%llx)", (unsigned long long)(uint64_t)op->value);
            break;
        default: return 0;
    }
    return strlen(buf);
}

size_t CDISASM_CALL cdisasm_h8300_format_operand(const cdisasm_h8300_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                 size_t capacity)
{
    char buf[64];
    (void)options;
    if (!instruction || !instruction->length || index >= instruction->operand_count || index >= CDISASM_H8300_MAX_OPERANDS) return 0;
    if (!h8300_token(instruction, index, buf, sizeof(buf))) return 0;
    return h8300_put(text, capacity, 0, buf);
}

size_t CDISASM_CALL cdisasm_h8300_format(const cdisasm_h8300_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    const cdisasm_h8300_form *form;
    const char *t;
    size_t at = 0;
    uint32_t i = 0;
    char buf[64], one[2] = {0, 0};
    (void)options;
    if (text && capacity) text[0] = 0;
    if (!instruction || !instruction->length || instruction->form_id >= cdisasm_h8300_form_count()) return 0;
    form = &cdisasm_h8300_forms()[instruction->form_id];
    t = cdisasm_h8300_template(instruction->h8300_names ? form->template3_id : form->template_id);
    if (!t) return 0;
    for (; *t; ++t) {
        if (*t == '\1') {
            if (i >= instruction->operand_count || !h8300_token(instruction, i, buf, sizeof(buf))) return 0;
            at = h8300_put(text, capacity, at, buf);
            ++i;
        } else {
            one[0] = *t;
            at = h8300_put(text, capacity, at, one);
        }
    }
    return at;
}
