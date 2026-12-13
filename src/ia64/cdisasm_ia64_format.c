/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#include "cdisasm/cdisasm_ia64.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
typedef struct writer {
    char *text;
    size_t capacity, length;
} writer;
static void put(writer *w, const char *fmt, ...)
{
    va_list ap;
    int n;
    size_t room = w->length < w->capacity ? w->capacity - w->length : 0;
    va_start(ap, fmt);
    n = vsnprintf(room ? w->text + w->length : NULL, room, fmt, ap);
    va_end(ap);
    if (n > 0) w->length += (size_t)n;
}
size_t CDISASM_CALL cdisasm_ia64_format_instruction(const cdisasm_ia64_instruction *ins, char *text, size_t capacity)
{
    writer w = {text, text ? capacity : 0, 0};
    unsigned i;
    const cdisasm_ia64_form *f;
    if (text && capacity) text[0] = 0;
    if (!ins || ins->status != CDISASM_STATUS_OK || !ins->form_id || ins->form_id > cdisasm_ia64_form_count()) return 0;
    f = &cdisasm_ia64_forms()[ins->form_id - 1];
    if (ins->operand_count != f->operand_count) return 0;
    if (ins->qp) put(&w, "(p%u) ", (unsigned)ins->qp);
    put(&w, "%s", f->name);
    for (i = 0; i < ins->operand_count; i++) {
        const cdisasm_ia64_operand *o = &ins->operand[i];
        put(&w, "%s", i == 0 ? " " : i == f->destinations ? " = " : ", ");
        if (o->kind >= 1 && o->kind <= 4) put(&w, "%c%llu", "rfpb"[o->kind - 1], (unsigned long long)o->value);
        else if (o->kind == CDISASM_IA64_OP_DAHR) put(&w, "dahr%llu", (unsigned long long)o->value);
        else if (o->kind == CDISASM_IA64_OP_TARGET) put(&w, "0x%llx", (unsigned long long)o->target);
        else if (o->is_signed && (o->value >> 63)) put(&w, "-%llu", (unsigned long long)(UINT64_C(0) - o->value));
        else if (o->bits > 32) put(&w, "0x%llx", (unsigned long long)o->value);
        else put(&w, "%llu", (unsigned long long)o->value);
    }
    return w.length;
}
size_t CDISASM_CALL cdisasm_ia64_format_bundle(const cdisasm_ia64_bundle *b, char *text, size_t capacity)
{
    writer w = {text, text ? capacity : 0, 0};
    unsigned i;
    char tmp[512];
    if (text && capacity) text[0] = 0;
    if (!b || b->status != CDISASM_STATUS_OK || b->template_value >= 32 || b->logical_count > 3) return 0;
    put(&w, "{ .%s\n", cdisasm_ia64_templates()[b->template_value].name);
    for (i = 0; i < b->logical_count; i++) {
        cdisasm_ia64_format_instruction(&b->instruction[i], tmp, sizeof(tmp));
        put(&w, "  %s%s\n", tmp, b->instruction[i].stop_after ? ";;" : ";");
    }
    put(&w, "}");
    return w.length;
}
