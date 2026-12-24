/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * AMDGPU text, as llvm-objdump prints it: the form's template, item by item. */
#include "cdisasm_amdgpu_internal.h"

#include <stdio.h>
#include <string.h>

static size_t amdgpu_append(char *buf, size_t cap, size_t at, const char *s)
{
    size_t n = strlen(s);
    if (at + 1 < cap) {
        size_t k = cap - at - 1 < n ? cap - at - 1 : n;
        memcpy(buf + at, s, k);
        buf[at + k] = 0;
    }
    return at + n;
}

/* GLOBAL/SCRATCH loads to LDS: LLVM's lds forms take any 64-bit SGPR pair as saddr (no annotation) */
static int amdgpu_lds_load(const cdisasm_amdgpu_instruction *in)
{
    uint32_t f;
    if ((in->encoding != CDISASM_AMDGPU_ENC_GLOBAL && in->encoding != CDISASM_AMDGPU_ENC_SCRATCH) || in->cpu >= CDISASM_AMDGPU_CPU_COUNT) return 0;
    f = amdgpu_roles[in->cpu][in->encoding][AMDGPU_R_LDS];
    return f && amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, f - 1u);
}

static size_t amdgpu_map_text(const cdisasm_amdgpu_instruction *in, uint32_t field, uint32_t map_id, char *out, size_t cap)
{
    const amdgpu_map *m = &amdgpu_maps[map_id];
    uint32_t v = amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, field - 1u);
    if (cap) out[0] = 0;
    if (m->kind == AMDGPU_MAP_TABLE) {
        const char *s = v < m->count ? amdgpu_map_strings[m->first + v] : NULL;
        const char *note = s ? strstr(s, "/*Invalid register") : NULL;
        if (note && amdgpu_lds_load(in)) return (size_t)snprintf(out, cap, "%.*s", (int)(note - s), s); /* lds forms: any SGPR pair */
        return s ? (size_t)snprintf(out, cap, "%s", s) : 0;
    }
    if (!v && m->omit_zero) return 0;
    if (m->kind == AMDGPU_MAP_HEX) return (size_t)snprintf(out, cap, " %s0x%x", amdgpu_strings[m->first], (unsigned)v);
    if (m->kind == AMDGPU_MAP_SDEC && m->bits && ((v >> (m->bits - 1u)) & 1u))
        return (size_t)snprintf(out, cap, " %s%lld", amdgpu_strings[m->first], (long long)v - (1LL << m->bits));
    return (size_t)snprintf(out, cap, " %s%u", amdgpu_strings[m->first], (unsigned)v);
}

/* FORMAT_TARGET: a direct branch's offset operand prints as the absolute target */
static int amdgpu_target_operand(const cdisasm_amdgpu_instruction *in, uint32_t options, uint32_t class_id)
{
    const amdgpu_class *c = amdgpu_class_at(class_id);
    return (options & CDISASM_AMDGPU_FORMAT_TARGET) && (in->flags & CDISASM_AMDGPU_FLAG_BRANCH) && !(in->flags & CDISASM_AMDGPU_FLAG_INDIRECT) && c &&
           c->kind == AMDGPU_CK_IMM;
}

size_t CDISASM_CALL cdisasm_amdgpu_item_text(const cdisasm_amdgpu_instruction *in, const uint16_t *t, char *text, size_t capacity)
{
    char tmp[200] = {0};
    size_t n = 0;
    tmp[0] = 0;
    if (in && t) switch (*t) {
            case AMDGPU_T_TEXT: n = (size_t)snprintf(tmp, sizeof(tmp), "%s", amdgpu_strings[t[1]]); break;
            case AMDGPU_T_OPND: n = amdgpu_operand_text(in, t[1], t[2], t[3], tmp, sizeof(tmp)); break;
            case AMDGPU_T_MOD: n = amdgpu_map_text(in, t[1], t[2], tmp, sizeof(tmp)); break;
            case AMDGPU_T_SPECIAL: n = amdgpu_special_text(in, t[1], t[2], tmp, sizeof(tmp)); break;
            case AMDGPU_T_LITK: n = amdgpu_operand_text(in, 0, t[1], 0, tmp, sizeof(tmp)); break;
            default: break;
        }
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_amdgpu_format(const cdisasm_amdgpu_instruction *in, uint32_t options, char *text, size_t capacity)
{
    char buf[512], tmp[200];
    size_t at;
    const uint16_t *t;
    if (!in || !in->length || in->form_id >= AMDGPU_FORM_COUNT) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    t = amdgpu_templates[amdgpu_forms[in->form_id].template_id];
    buf[0] = 0;
    at = amdgpu_append(buf, sizeof(buf), 0, amdgpu_names[in->name_id]);
    while (*t != AMDGPU_T_END) {
        switch (*t) {
            case AMDGPU_T_TEXT: at = amdgpu_append(buf, sizeof(buf), at, amdgpu_strings[t[1]]); t += 2; break;
            case AMDGPU_T_OPND:
                if (amdgpu_target_operand(in, options, t[2]))
                    snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)in->branch_target);
                else
                    amdgpu_operand_text(in, t[1], t[2], t[3], tmp, sizeof(tmp));
                at = amdgpu_append(buf, sizeof(buf), at, tmp);
                t += 4;
                break;
            case AMDGPU_T_MOD:
                amdgpu_map_text(in, t[1], t[2], tmp, sizeof(tmp));
                at = amdgpu_append(buf, sizeof(buf), at, tmp);
                t += 3;
                break;
            case AMDGPU_T_ZERO: t += 2; break;
            case AMDGPU_T_ZBIT: t += 3; break;
            case AMDGPU_T_SPECIAL:
                amdgpu_special_text(in, t[1], t[2], tmp, sizeof(tmp));
                at = amdgpu_append(buf, sizeof(buf), at, tmp);
                t += 3;
                break;
            case AMDGPU_T_LITK:
                amdgpu_operand_text(in, 0, t[1], 0, tmp, sizeof(tmp));
                at = amdgpu_append(buf, sizeof(buf), at, tmp);
                t += 2;
                break;
            default: t = NULL; break;
        }
        if (!t) break;
    }
    if (at >= sizeof(buf)) at = sizeof(buf) - 1;
    if (text && capacity) snprintf(text, capacity, "%s", buf);
    return at;
}

size_t CDISASM_CALL cdisasm_amdgpu_format_operand(const cdisasm_amdgpu_instruction *in, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    const uint16_t *t;
    uint32_t k = 0;
    char tmp[200] = {0};
    if (text && capacity) text[0] = 0;
    if (!in || !in->length || index >= in->operand_count) return 0;
    t = amdgpu_templates[amdgpu_forms[in->form_id].template_id];
    while (*t != AMDGPU_T_END) {
        size_t n = 0;
        int is_op = 0;
        switch (*t) {
            case AMDGPU_T_TEXT: t += 2; continue;
            case AMDGPU_T_OPND:
                if (amdgpu_target_operand(in, options, t[2])) n = (size_t)snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)in->branch_target);
                else n = amdgpu_operand_text(in, t[1], t[2], t[3], tmp, sizeof(tmp));
                is_op = 1;
                t += 4;
                break;
            case AMDGPU_T_MOD: t += 3; continue;
            case AMDGPU_T_ZERO: t += 2; continue;
            case AMDGPU_T_ZBIT: t += 3; continue;
            case AMDGPU_T_SPECIAL:
                is_op = t[2] != 0;
                n = amdgpu_special_text(in, t[1], t[2], tmp, sizeof(tmp));
                t += 3;
                break;
            case AMDGPU_T_LITK: n = amdgpu_operand_text(in, 0, t[1], 0, tmp, sizeof(tmp)); is_op = 1; t += 2; break;
            default: return 0;
        }
        if (!is_op) continue;
        if (k++ == index) {
            char *s = tmp;
            n = strlen(tmp);
            while (*s == ' ') ++s, --n;
            /* the data-register printers end in the ", " separator: the operand is the text before it */
            while (n && (s[n - 1] == ' ' || s[n - 1] == ',')) s[--n] = 0;
            if (text && capacity) snprintf(text, capacity, "%s", s);
            return n;
        }
    }
    return 0;
}
