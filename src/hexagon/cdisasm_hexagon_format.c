/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Hexagon text, as llvm-objdump prints it. */
#include "cdisasm/cdisasm_hexagon.h"

#include <stdio.h>
#include <string.h>

typedef struct hx_out {
    char *buf;
    size_t cap, len;
} hx_out;

static void hx_put(hx_out *o, const char *s, size_t n)
{
    if (o->len < o->cap) {
        size_t room = o->cap - o->len;
        memcpy(o->buf + o->len, s, n < room ? n : room);
    }
    o->len += n;
}

static void hx_puts(hx_out *o, const char *s)
{
    hx_put(o, s, strlen(s));
}

static void hx_number(hx_out *o, int64_t v, int decimal)
{
    char t[40];
    if (decimal) snprintf(t, sizeof(t), "%lld", (long long)v);
    else if (v < 0) snprintf(t, sizeof(t), "-0x%llx", (unsigned long long)(-(uint64_t)v));
    else snprintf(t, sizeof(t), "0x%llx", (unsigned long long)v);
    hx_puts(o, t);
}

static void hx_operand(hx_out *o, const cdisasm_hexagon_operand *op, uint32_t options)
{
    char t[40];
    int decimal = (options & CDISASM_HEXAGON_FORMAT_DECIMAL) != 0;
    switch (op->kind) {
        case CDISASM_HEXAGON_OP_R: snprintf(t, sizeof(t), "r%u", (unsigned)op->reg); break;
        case CDISASM_HEXAGON_OP_VTMP: snprintf(t, sizeof(t), "vtmp"); break;
        case CDISASM_HEXAGON_OP_RR: snprintf(t, sizeof(t), "r%u:%u", (unsigned)op->reg, (unsigned)op->reg2); break;
        case CDISASM_HEXAGON_OP_P: snprintf(t, sizeof(t), "p%u", (unsigned)op->reg); break;
        case CDISASM_HEXAGON_OP_Q: snprintf(t, sizeof(t), "q%u", (unsigned)op->reg); break;
        case CDISASM_HEXAGON_OP_V: snprintf(t, sizeof(t), "v%u", (unsigned)op->reg); break;
        case CDISASM_HEXAGON_OP_VV: snprintf(t, sizeof(t), "v%u:%u", (unsigned)op->reg, (unsigned)op->reg2); break;
        case CDISASM_HEXAGON_OP_CC: snprintf(t, sizeof(t), "c%u:%u", (unsigned)op->reg, (unsigned)op->reg2); break;
        case CDISASM_HEXAGON_OP_SS: snprintf(t, sizeof(t), "s%u:%u", (unsigned)op->reg, (unsigned)op->reg2); break;
        case CDISASM_HEXAGON_OP_GG: snprintf(t, sizeof(t), "g%u:%u", (unsigned)op->reg, (unsigned)op->reg2); break;
        case CDISASM_HEXAGON_OP_C:
        case CDISASM_HEXAGON_OP_S:
        case CDISASM_HEXAGON_OP_G: {
            const char *n = cdisasm_hexagon_register_name(op->kind, op->reg);
            snprintf(t, sizeof(t), "%s", n ? n : "?");
            break;
        }
        case CDISASM_HEXAGON_OP_IMM:
            hx_puts(o, "#");
            hx_number(o, op->value, decimal);
            return;
        case CDISASM_HEXAGON_OP_IMMD:
            hx_puts(o, "#");
            hx_number(o, op->value, 1);
            return;
        case CDISASM_HEXAGON_OP_ADDR: snprintf(t, sizeof(t), "0x%llx", (unsigned long long)op->target); break;
        default: snprintf(t, sizeof(t), "?"); break;
    }
    hx_puts(o, t);
}

static void hx_insn(hx_out *o, const cdisasm_hexagon_packet *p, const cdisasm_hexagon_insn *insn, uint32_t options)
{
    const cdisasm_hexagon_form *f;
    const char *t;
    int extended;
    if (insn->kind == CDISASM_HEXAGON_INSN_IMMEXT) {
        hx_puts(o, "immext(#");
        hx_number(o, (int64_t)insn->value, (options & CDISASM_HEXAGON_FORMAT_DECIMAL) != 0);
        hx_puts(o, ")");
        return;
    }
    f = &cdisasm_hexagon_forms()[insn->form_id];
    extended = (insn->flags & CDISASM_HEXAGON_FLAG_EXTENDED) && f->ext_text != 0xFFFF;
    t = cdisasm_hexagon_text(extended ? f->ext_text : f->text);
    for (; t && *t; ++t) {
        unsigned char c = (unsigned char)*t;
        if (c >= 1 && c <= 16) {
            if (c - 1u < insn->operand_count) hx_operand(o, &insn->operand[c - 1], options);
        } else if (c == 0x1f || c == 0x1e || c == 0x1d) {
            /* the extended value: signed, unsigned or an address */
            int64_t v = (int64_t)insn->value;
            uint64_t target = 0;
            int decimal = (options & CDISASM_HEXAGON_FORMAT_DECIMAL) != 0;
            if (f->ext < insn->operand_count) {
                v = insn->operand[f->ext].value;
                target = insn->operand[f->ext].target;
            } else {
                target = (p->address + (uint64_t)v) & 0xFFFFFFFFu;
            }
            if (c == 0x1d) {
                char a[24];
                snprintf(a, sizeof(a), "0x%llx", (unsigned long long)target);
                hx_puts(o, a);
            } else {
                hx_puts(o, "##");
                hx_number(o, c == 0x1e ? (int64_t)(uint32_t)v : (int64_t)(int32_t)v, decimal);
            }
        } else if (c == '#' && (options & CDISASM_HEXAGON_FORMAT_DECIMAL) &&
                   ((t[1] == '0' && t[2] == 'x') || (t[1] == '-' && t[2] == '0' && t[3] == 'x'))) {
            /* a fixed immediate of the template ("#-0x1") */
            int negative = t[1] == '-';
            const char *d = t + (negative ? 4 : 3);
            int64_t v = 0;
            while ((*d >= '0' && *d <= '9') || (*d >= 'a' && *d <= 'f')) {
                v = v * 16 + (*d <= '9' ? *d - '0' : *d - 'a' + 10);
                ++d;
            }
            hx_puts(o, "#");
            hx_number(o, negative ? -v : v, 1);
            t = d - 1;
        } else {
            hx_put(o, t, 1);
        }
    }
}

size_t CDISASM_CALL cdisasm_hexagon_format_insn(const cdisasm_hexagon_packet *packet, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    hx_out o;
    if (text && capacity) text[0] = 0;
    if (!packet || !packet->length || index >= packet->insn_count) return 0;
    o.buf = text;
    o.cap = text && capacity ? capacity - 1 : 0;
    o.len = 0;
    hx_insn(&o, packet, &packet->insn[index], options);
    if (text && capacity) text[o.len < o.cap ? o.len : o.cap] = 0;
    return o.len;
}

size_t CDISASM_CALL cdisasm_hexagon_format(const cdisasm_hexagon_packet *packet, uint32_t options, char *text, size_t capacity)
{
    hx_out o;
    uint32_t i;
    if (text && capacity) text[0] = 0;
    if (!packet || !packet->length) return 0;
    o.buf = text;
    o.cap = text && capacity ? capacity - 1 : 0;
    o.len = 0;
    hx_puts(&o, "{ ");
    for (i = 0; i < packet->insn_count; ++i) {
        if (i) hx_puts(&o, "; ");
        hx_insn(&o, packet, &packet->insn[i], options);
    }
    hx_puts(&o, " }");
    if ((packet->packet_flags & 3u) == 3u) hx_puts(&o, "  :endloop01");
    else if (packet->packet_flags & CDISASM_HEXAGON_PACKET_ENDLOOP0) hx_puts(&o, "  :endloop0");
    else if (packet->packet_flags & CDISASM_HEXAGON_PACKET_ENDLOOP1) hx_puts(&o, "  :endloop1");
    if (text && capacity) text[o.len < o.cap ? o.len : o.cap] = 0;
    return o.len;
}
