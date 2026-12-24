/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SuperH text, as GNU objdump prints it (tabs collapsed to one space). */
#include "cdisasm/cdisasm_sh.h"

#include <stdio.h>
#include <string.h>

typedef struct sh_text {
    char *buffer;
    size_t capacity, length;
} sh_text;

static void sh_put(sh_text *t, const char *s)
{
    size_t n = strlen(s);
    if (t->length < t->capacity) {
        size_t room = t->capacity - t->length - 1;
        memcpy(t->buffer + t->length, s, n < room ? n : room);
        t->buffer[t->length + (n < room ? n : room)] = 0;
    }
    t->length += n;
}

static void sh_operand_text(const cdisasm_sh_operand_spec *spec, const cdisasm_sh_operand *op, char *out, size_t size)
{
    if (spec->kind == CDISASM_SH_OPK_TABLE) {
        const char *e = cdisasm_sh_table_entry(spec->table, op->index);
        snprintf(out, size, "%s", e ? e : "?");
    } else if (spec->kind >= CDISASM_SH_OPK_BRANCH) {
        snprintf(out, size, "0x%lx", (unsigned long)(uint32_t)op->value);
    } else if (spec->hex) {
        if (op->value < 0) snprintf(out, size, "-0x%llx", (unsigned long long)-op->value);
        else snprintf(out, size, "0x%llx", (unsigned long long)op->value);
    } else {
        snprintf(out, size, "%lld", (long long)op->value);
    }
}

/* Renders form_id's template with operands[0..] */
static void sh_render(sh_text *t, uint32_t form_id, const cdisasm_sh_operand *operands, uint32_t available)
{
    const cdisasm_sh_form *form = &cdisasm_sh_forms()[form_id];
    const char *p = cdisasm_sh_template(form->template_id);
    char piece[2] = {0, 0}, op[48];
    for (; p && *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c >= 1 && c <= CDISASM_SH_MAX_OPERANDS && c <= form->operand_count) {
            if (c > available) {
                sh_put(t, "?");
                continue;
            }
            sh_operand_text(&cdisasm_sh_operand_specs()[form->first_operand + c - 1], &operands[c - 1], op, sizeof(op));
            sh_put(t, op);
        } else {
            piece[0] = (char)c;
            sh_put(t, piece);
        }
    }
}

size_t CDISASM_CALL cdisasm_sh_format(const cdisasm_sh_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char scratch[1];
    sh_text t;
    char tmp[48];
    t.buffer = text && capacity ? text : scratch;
    t.capacity = text && capacity ? capacity : 1;
    t.length = 0;
    t.buffer[0] = 0;
    if (!instruction || !instruction->size) return 0;
    if (instruction->parallel) {
        uint32_t used = 0, first = instruction->word >> 16;
        if (instruction->form_id != CDISASM_SH_NO_FORM && instruction->form_id < cdisasm_sh_form_count()) {
            sh_render(&t, instruction->form_id, instruction->operand, instruction->operand_count);
            used = cdisasm_sh_forms()[instruction->form_id].operand_count;
        } else {
            snprintf(tmp, sizeof(tmp), ".word 0x%x", (unsigned)(instruction->word & 0xFFFFu));
            sh_put(&t, tmp);
        }
        if (first & 0x3FFu) {
            sh_put(&t, " ");
            if (instruction->move_form_id != CDISASM_SH_NO_FORM && instruction->move_form_id < cdisasm_sh_form_count()) {
                sh_render(&t, instruction->move_form_id, instruction->operand + used, instruction->operand_count > used ? instruction->operand_count - used : 0u);
            } else {
                snprintf(tmp, sizeof(tmp), ".word 0x%04x", (unsigned)first);
                sh_put(&t, tmp);
            }
        }
        return t.length;
    }
    if (instruction->form_id >= cdisasm_sh_form_count()) return 0;
    sh_render(&t, instruction->form_id, instruction->operand, instruction->operand_count);
    if ((instruction->flags & CDISASM_SH_FLAG_LITERAL) && !(options & CDISASM_SH_FORMAT_NO_LITERAL)) {
        snprintf(tmp, sizeof(tmp), " ! %x", (unsigned)instruction->literal);
        sh_put(&t, tmp);
    }
    return t.length;
}

size_t CDISASM_CALL cdisasm_sh_format_form(uint32_t form_id, uint32_t word, uint64_t address, char *text, size_t capacity)
{
    cdisasm_sh_instruction in;
    const cdisasm_sh_form *form;
    const cdisasm_sh_operand_spec *specs = cdisasm_sh_operand_specs();
    char scratch[1];
    sh_text t;
    uint32_t i;
    t.buffer = text && capacity ? text : scratch;
    t.capacity = text && capacity ? capacity : 1;
    t.length = 0;
    t.buffer[0] = 0;
    if (form_id >= cdisasm_sh_form_count()) return 0;
    form = &cdisasm_sh_forms()[form_id];
    memset(&in, 0, sizeof(in));
    for (i = 0; i < form->operand_count && i < CDISASM_SH_MAX_OPERANDS; ++i) {
        const cdisasm_sh_operand_spec *spec = &specs[form->first_operand + i];
        uint32_t u = cdisasm_sh_field_value(spec, word), width = 0, k;
        int64_t v = (int64_t)u;
        for (k = 0; k < spec->segment_count; ++k) width += spec->segment[k].width;
        if ((spec->kind == CDISASM_SH_OPK_SIGNED || spec->kind == CDISASM_SH_OPK_BRANCH) && width && width < 32 && (u >> (width - 1)) & 1u)
            v -= (int64_t)1 << width;
        in.operand[i].kind = spec->kind;
        in.operand[i].table = spec->table;
        in.operand[i].index = (uint16_t)u;
        if (spec->kind == CDISASM_SH_OPK_BRANCH || spec->kind == CDISASM_SH_OPK_PCREL)
            in.operand[i].value = (int64_t)(uint32_t)((uint32_t)address + 4u + (uint32_t)(spec->scale * v));
        else if (spec->kind == CDISASM_SH_OPK_PCREL4)
            in.operand[i].value = (int64_t)(uint32_t)(((uint32_t)address & ~3u) + 4u + (uint32_t)(spec->scale * v));
        else
            in.operand[i].value = spec->scale * v + spec->offset;
    }
    sh_render(&t, form_id, in.operand, CDISASM_SH_MAX_OPERANDS);
    return t.length;
}
