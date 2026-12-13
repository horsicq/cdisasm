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
size_t CDISASM_CALL cdisasm_ia64_format_instruction_ex(const cdisasm_ia64_instruction *ins, uint32_t flags, char *text, size_t capacity)
{
    writer w = {text, text ? capacity : 0, 0};
    unsigned i;
    const cdisasm_ia64_form *f;
    if (text && capacity) text[0] = 0;
    if ((flags & ~CDISASM_IA64_FORMAT_EXACT) || !ins || ins->status != CDISASM_STATUS_OK || !ins->form_id || ins->form_id > cdisasm_ia64_form_count()) return 0;
    f = &cdisasm_ia64_forms()[ins->form_id - 1];
    if (ins->operand_count != f->operand_count) return 0;
    if (ins->qp) put(&w, "(p%u) ", (unsigned)ins->qp);
    put(&w, "%s", f->name);
    if (flags & CDISASM_IA64_FORMAT_EXACT)
        put(&w, ".enc%u.w%llx.l%llx", (unsigned)f->id,
            (unsigned long long)(ins->word & cdisasm_ia64_form_ignored_mask(f, 0)),
            (unsigned long long)(ins->extension & cdisasm_ia64_form_ignored_mask(f, 1)));
    for (i = 0; i < ins->operand_count; i++) {
        const cdisasm_ia64_operand *o = &ins->operand[i];
        put(&w, "%s", i == 0 ? " " : i == f->destinations ? " = " : ", ");
        if (o->kind >= 1 && o->kind <= 4) put(&w, "%c%llu", "rfpb"[o->kind - 1], (unsigned long long)o->value);
        else if (o->kind == CDISASM_IA64_OP_DAHR) put(&w, "dahr%llu", (unsigned long long)o->value);
        else if (o->kind == CDISASM_IA64_OP_AR) put(&w, "ar%llu", (unsigned long long)o->value);
        else if (o->kind == CDISASM_IA64_OP_PR_FILE) put(&w, "pr");
        else if (o->kind == CDISASM_IA64_OP_PR_ROT) put(&w, "pr.rot");
        else if (o->kind == CDISASM_IA64_OP_IP) put(&w, "ip");
        else if (o->kind == CDISASM_IA64_OP_MUX_TYPE) {
            const char *names[] = {"@brcst", "@mix", "@shuf", "@alt", "@rev"};
            unsigned n = o->value == 0 ? 0 : (unsigned)o->value - 7;
            if (n > 4) return 0;
            put(&w, "%s", names[n]);
        }
        else if (o->kind == CDISASM_IA64_OP_MEMORY) put(&w, "[r%llu]", (unsigned long long)o->value);
        else if (o->kind == CDISASM_IA64_OP_CR) put(&w, "cr%llu", (unsigned long long)o->value);
        else if (o->kind >= CDISASM_IA64_OP_PSR && o->kind <= CDISASM_IA64_OP_PSR_UM)
            put(&w, "%s", o->kind == CDISASM_IA64_OP_PSR ? "psr" : o->kind == CDISASM_IA64_OP_PSR_L ? "psr.l" : "psr.um");
        else if (o->kind >= CDISASM_IA64_OP_RR && o->kind <= CDISASM_IA64_OP_DAHR_INDIRECT) {
            static const char *names[] = {"rr","dbr","ibr","pkr","pmc","pmd","dtr","itr","cpuid","dahr"};
            put(&w, "%s[r%llu]", names[o->kind - CDISASM_IA64_OP_RR], (unsigned long long)o->value);
        }
        else if ((o->kind == CDISASM_IA64_OP_TARGET || o->kind == CDISASM_IA64_OP_TAG)) put(&w, "0x%llx", (unsigned long long)o->target);
        else if (o->is_signed && (o->value >> 63)) put(&w, "-%llu", (unsigned long long)(UINT64_C(0) - o->value));
        else if (o->bits > 32) put(&w, "0x%llx", (unsigned long long)o->value);
        else put(&w, "%llu", (unsigned long long)o->value);
    }
    return w.length;
}
size_t CDISASM_CALL cdisasm_ia64_format_bundle_ex(const cdisasm_ia64_bundle *b, uint32_t flags, char *text, size_t capacity)
{
    writer w = {text, text ? capacity : 0, 0};
    unsigned i;
    char tmp[512];
    if (text && capacity) text[0] = 0;
    if ((flags & ~CDISASM_IA64_FORMAT_EXACT) || !b || b->status != CDISASM_STATUS_OK || b->template_value >= 32 || b->logical_count > 3) return 0;
    put(&w, "{ .%s\n", cdisasm_ia64_templates()[b->template_value].name);
    for (i = 0; i < b->logical_count; i++) {
        cdisasm_ia64_format_instruction_ex(&b->instruction[i], flags, tmp, sizeof(tmp));
        put(&w, "  %s%s\n", tmp, b->instruction[i].stop_after ? ";;" : ";");
    }
    put(&w, "}");
    return w.length;
}

size_t CDISASM_CALL cdisasm_ia64_format_instruction(const cdisasm_ia64_instruction *ins, char *text, size_t capacity)
{
    return cdisasm_ia64_format_instruction_ex(ins, 0, text, capacity);
}
size_t CDISASM_CALL cdisasm_ia64_format_bundle(const cdisasm_ia64_bundle *bundle, char *text, size_t capacity)
{
    return cdisasm_ia64_format_bundle_ex(bundle, 0, text, capacity);
}
