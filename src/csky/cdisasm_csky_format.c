/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * C-SKY text, as GNU objdump prints it (without the tab after the mnemonic
 * and without the "// ..." comment). */
#include "cdisasm/cdisasm_csky.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* "%.7g" as objdump prints it in the C locale, whatever the locale of the
 * process is (a host may have called setlocale(LC_ALL, "")): the digits and
 * the exponent are taken from "%.6e", where only the decimal point depends on
 * the locale, and the text is built from them. No locale is read or changed. */
static int csky_real(char *text, size_t capacity, double value)
{
    char raw[48], out[48];
    const char *p = raw;
    char digit[7];
    int i, exponent, last = 6, at = 0;
    snprintf(raw, sizeof(raw), "%.6e", value);
    if (*p == '-') out[at++] = *p++;
    if (*p < '0' || *p > '9') return snprintf(text, capacity, "%s", raw); /* inf, nan: letters in every locale */
    digit[0] = *p++;
    while (*p && (*p < '0' || *p > '9')) ++p; /* the decimal point of the locale, one or more bytes */
    for (i = 1; i < 7; ++i) digit[i] = *p >= '0' && *p <= '9' ? *p++ : '0';
    exponent = *p == 'e' || *p == 'E' ? atoi(p + 1) : 0;
    while (last > 0 && digit[last] == '0') --last;
    if (exponent < -4 || exponent >= 7) {
        out[at++] = digit[0];
        if (last > 0) out[at++] = '.';
        for (i = 1; i <= last; ++i) out[at++] = digit[i];
        at += snprintf(out + at, sizeof(out) - (size_t)at, "e%c%02d", exponent < 0 ? '-' : '+', exponent < 0 ? -exponent : exponent);
    } else if (exponent >= 0) {
        for (i = 0; i <= exponent; ++i) out[at++] = digit[i];
        if (last > exponent) out[at++] = '.';
        for (i = exponent + 1; i <= last; ++i) out[at++] = digit[i];
    } else {
        out[at++] = '0';
        out[at++] = '.';
        for (i = -1; i > exponent; --i) out[at++] = '0';
        for (i = 0; i <= last; ++i) out[at++] = digit[i];
    }
    out[at] = 0;
    return snprintf(text, capacity, "%s", out);
}

static size_t csky_operand_text(const cdisasm_csky_instruction *in, const cdisasm_csky_operand *op, char *text, size_t capacity)
{
    int n = 0;
    int literal = (in->flags & CDISASM_CSKY_INSN_LITERAL) != 0;
    switch (op->type) {
        case CDISASM_CSKY_OP_REG: {
            const char *prefix = cdisasm_csky_register_class(op->reg_class);
            if (op->flags & CDISASM_CSKY_OPF_UNKNOWN_REGISTER) n = snprintf(text, capacity, "unkown register");
            else n = snprintf(text, capacity, "%s%lld", prefix ? prefix : "?", (long long)op->value);
            break;
        }
        case CDISASM_CSKY_OP_IMM:
            if (!(op->flags & CDISASM_CSKY_OPF_HEX)) n = snprintf(text, capacity, "%lld", (long long)op->value);
            else if (op->value < 0) n = snprintf(text, capacity, "-0x%llx", (unsigned long long)(UINT64_C(0) - (uint64_t)op->value));
            else n = snprintf(text, capacity, "0x%llx", (unsigned long long)op->value);
            break;
        case CDISASM_CSKY_OP_TARGET: n = snprintf(text, capacity, "0x%x", (unsigned)(uint32_t)op->value); break;
        case CDISASM_CSKY_OP_POOL:
            if (literal) n = snprintf(text, capacity, "0x%x", (unsigned)(uint32_t)in->literal);
            else n = snprintf(text, capacity, "[pc, %d]", (int)op->offset);
            break;
        case CDISASM_CSKY_OP_LIT:
            if (literal) n = snprintf(text, capacity, "0x%X", (unsigned)(uint32_t)in->literal);
            else n = snprintf(text, capacity, "[pc, %d]", (int)op->offset);
            break;
        case CDISASM_CSKY_OP_FPOOL:
            if (literal && in->literal_size == 8) {
                double d;
                uint64_t raw = in->literal;
                memcpy(&d, &raw, sizeof(d));
                n = csky_real(text, capacity, d);
            } else if (literal) {
                float f;
                uint32_t raw = (uint32_t)in->literal;
                memcpy(&f, &raw, sizeof(f));
                n = csky_real(text, capacity, (double)f);
            } else {
                n = snprintf(text, capacity, "[pc, %d]", (int)op->offset);
            }
            break;
        case CDISASM_CSKY_OP_FIMM: n = csky_real(text, capacity, (double)op->value / (double)(UINT64_C(1) << (op->exponent & 63u))); break;
        default: n = snprintf(text, capacity, "?"); break;
    }
    return n < 0 ? 0 : (size_t)n;
}

size_t CDISASM_CALL cdisasm_csky_format_operand(const cdisasm_csky_instruction *in, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    char tmp[64];
    size_t n;
    (void)options;
    if (!in || !in->size || index >= in->operand_count || index >= CDISASM_CSKY_MAX_OPERANDS) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    n = csky_operand_text(in, &in->operand[index], tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_csky_format(const cdisasm_csky_instruction *in, uint32_t options, char *text, size_t capacity)
{
    char buffer[256];
    const char *name, *tpl;
    size_t at;
    uint32_t next = 0;
    (void)options;
    if (!in || !in->size || in->form_id >= cdisasm_csky_form_count()) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    name = cdisasm_csky_name(in->name_id);
    tpl = cdisasm_csky_template(cdisasm_csky_forms()[in->form_id].template_id);
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s", name ? name : "?");
    if (tpl && *tpl) {
        if (at < sizeof(buffer) - 1) buffer[at++] = ' ';
        for (; *tpl && at < sizeof(buffer) - 1; ++tpl) {
            if (*tpl != '%') {
                buffer[at++] = *tpl;
                continue;
            }
            if (next < in->operand_count && next < CDISASM_CSKY_MAX_OPERANDS) at += csky_operand_text(in, &in->operand[next], buffer + at, sizeof(buffer) - at);
            ++next;
            if (at >= sizeof(buffer)) at = sizeof(buffer) - 1;
        }
    }
    buffer[at] = 0;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
