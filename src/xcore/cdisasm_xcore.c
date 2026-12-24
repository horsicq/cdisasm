/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * XCore decoder: a table of forms (tools/data/xcore/), looked up per
 * distinct mask, the mask with the most fixed bits first; a form whose
 * register fields do not validate (a combined field out of range, a
 * register above r11) gives way to the next. */
#include "cdisasm/cdisasm_xcore.h"

#include <string.h>

#include "generated/xcore_forms.inc"

static const uint8_t xcore_bitp_values[12] = {32, 1, 2, 3, 4, 5, 6, 7, 8, 16, 24, 32};

static int xcore_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_xcore_cpu_name(cdisasm_xcore_cpu_id cpu_id)
{
    return cpu_id == CDISASM_XCORE_CPU_GENERIC ? "xs1b-generic" : NULL;
}

cdisasm_xcore_cpu_id CDISASM_CALL cdisasm_xcore_cpu_from_name(const char *name)
{
    if (!name) return 0;
    if (xcore_lower_equal(name, "xs1b-generic") || xcore_lower_equal(name, "xcore") || xcore_lower_equal(name, "generic")) return CDISASM_XCORE_CPU_GENERIC;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_xcore_cpu_decode_flag_mask(cdisasm_xcore_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_xcore_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_xcore_form_count(void)
{
    return CDISASM_XCORE_FORM_COUNT;
}

const cdisasm_xcore_form *CDISASM_CALL cdisasm_xcore_forms(void)
{
    return xcore_forms;
}

const char *CDISASM_CALL cdisasm_xcore_name(uint32_t name_id)
{
    return name_id < CDISASM_XCORE_NAME_COUNT ? xcore_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_xcore_name_count(void)
{
    return CDISASM_XCORE_NAME_COUNT;
}

const char *CDISASM_CALL cdisasm_xcore_form_template(uint32_t form_id)
{
    return form_id < CDISASM_XCORE_FORM_COUNT ? xcore_templates[xcore_forms[form_id].template_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_xcore_bitp(uint32_t field)
{
    return field < 12u ? xcore_bitp_values[field] : 0u;
}

/* Register fields of a halfword: 3R (combined bits 10..6 < 27), 2R
 * (combined >= 27, bit 5 adds 5; 31 with bit 5 is invalid). */
static int xcore_r3(uint32_t h, uint32_t *r)
{
    uint32_t c = (h >> 6) & 31u;
    if (c >= 27u) return 0;
    r[0] = (c % 3u) << 2 | ((h >> 4) & 3u);
    r[1] = ((c / 3u) % 3u) << 2 | ((h >> 2) & 3u);
    r[2] = (c / 9u) << 2 | (h & 3u);
    return 1;
}

static int xcore_r2(uint32_t h, uint32_t *r)
{
    uint32_t c = (h >> 6) & 31u;
    if (c < 27u) return 0;
    if ((h >> 5) & 1u) {
        if (c == 31u) return 0;
        c += 5u;
    }
    c -= 27u;
    r[0] = (c % 3u) << 2 | ((h >> 2) & 3u);
    r[1] = (c / 3u) << 2 | (h & 3u);
    return 1;
}

/* fields: f[0..5] = A..F, *imm = I; 0 when the format does not validate */
static int xcore_fields(uint32_t format, uint32_t word, uint32_t *f, uint32_t *imm)
{
    uint32_t lo = word & 0xFFFFu, hi = word >> 16, p = lo & 0x3FFu;
    switch (format) {
        case CDISASM_XCORE_FMT_R3: return xcore_r3(lo, f);
        case CDISASM_XCORE_FMT_R2: return xcore_r2(lo, f);
        case CDISASM_XCORE_FMT_R1: f[0] = lo & 15u; return f[0] < 12u;
        case CDISASM_XCORE_FMT_R0: return 1;
        case CDISASM_XCORE_FMT_RU6: f[0] = (lo >> 6) & 15u, *imm = lo & 63u; return 1;
        case CDISASM_XCORE_FMT_RU6L: f[0] = (lo >> 6) & 15u, *imm = lo & 63u; return f[0] < 12u;
        case CDISASM_XCORE_FMT_U6: *imm = lo & 63u; return 1;
        case CDISASM_XCORE_FMT_U10: *imm = lo & 0x3FFu; return 1;
        case CDISASM_XCORE_FMT_PRU6: f[0] = (hi >> 6) & 15u, *imm = p << 6 | (hi & 63u); return 1;
        case CDISASM_XCORE_FMT_PRU6L: f[0] = (hi >> 6) & 15u, *imm = p << 6 | (hi & 63u); return f[0] < 12u;
        case CDISASM_XCORE_FMT_PU6: *imm = p << 6 | (hi & 63u); return 1;
        case CDISASM_XCORE_FMT_PU10: *imm = p << 10 | (hi & 0x3FFu); return 1;
        case CDISASM_XCORE_FMT_L3R: return xcore_r3(lo, f);
        case CDISASM_XCORE_FMT_L2R: return xcore_r2(lo, f);
        case CDISASM_XCORE_FMT_L4R: f[3] = hi & 15u; return xcore_r3(lo, f) && f[3] < 12u;
        case CDISASM_XCORE_FMT_L5R: return xcore_r3(lo, f) && xcore_r2(hi, f + 3);
        case CDISASM_XCORE_FMT_L6R: return xcore_r3(lo, f) && xcore_r3(hi, f + 3);
        default: return 0;
    }
}

uint32_t CDISASM_CALL cdisasm_xcore_find_form(uint32_t word, uint32_t size)
{
    uint32_t m, first = size == 2u ? 0u : XCORE_SHORT_MASK_COUNT, last = size == 2u ? XCORE_SHORT_MASK_COUNT : XCORE_MASK_COUNT;
    uint32_t f[6], imm;
    if (size == 2u) word &= 0xFFFFu;
    else if (size != 4u) return 0xFFFFFFFFu;
    for (m = first; m < last; ++m) {
        uint32_t key = word & xcore_masks[m];
        uint32_t lo = xcore_mask_first[m], hi = xcore_mask_first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (xcore_lookup_match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        if (lo < xcore_mask_first[m + 1] && xcore_lookup_match[lo] == key && xcore_fields(xcore_forms[xcore_lookup_form[lo]].format, word, f, &imm))
            return xcore_lookup_form[lo];
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_xcore_decode_word(uint32_t word, uint32_t size, uint64_t address, cdisasm_xcore_instruction *in)
{
    uint32_t id, i, f[6] = {0}, imm = 0;
    const cdisasm_xcore_form *form;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (size == 4u && cdisasm_xcore_find_form(word, 2u) != 0xFFFFFFFFu) return 0;
    id = cdisasm_xcore_find_form(word, size);
    if (id == 0xFFFFFFFFu) return 0;
    if (size == 2u) word &= 0xFFFFu;
    form = &xcore_forms[id];
    xcore_fields(form->format, word, f, &imm);
    in->address = address;
    in->word = word;
    in->size = (uint8_t)size;
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->operand_count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i) {
        cdisasm_xcore_operand *op = &in->operand[i];
        uint32_t k = form->operand_kind[i];
        if (k >= CDISASM_XCORE_OPK_A && k <= CDISASM_XCORE_OPK_F) op->type = CDISASM_XCORE_OP_REG, op->reg = (uint8_t)f[k - CDISASM_XCORE_OPK_A];
        else if (k == CDISASM_XCORE_OPK_BU || k == CDISASM_XCORE_OPK_CU) op->type = CDISASM_XCORE_OP_IMM, op->value = f[k == CDISASM_XCORE_OPK_BU ? 1 : 2];
        else if (k == CDISASM_XCORE_OPK_BB || k == CDISASM_XCORE_OPK_CB)
            op->type = CDISASM_XCORE_OP_IMM, op->value = xcore_bitp_values[f[k == CDISASM_XCORE_OPK_BB ? 1 : 2]];
        else if (k == CDISASM_XCORE_OPK_I) op->type = CDISASM_XCORE_OP_IMM, op->value = imm;
        else if (k == CDISASM_XCORE_OPK_N) op->type = CDISASM_XCORE_OP_IMM, op->value = -(int64_t)imm;
    }
    in->flags = form->form_flags & (CDISASM_XCORE_FLAG_BRANCH | CDISASM_XCORE_FLAG_CALL | CDISASM_XCORE_FLAG_CONDITIONAL | CDISASM_XCORE_FLAG_INDIRECT |
                                    CDISASM_XCORE_FLAG_RETURN | CDISASM_XCORE_FLAG_LOAD | CDISASM_XCORE_FLAG_STORE);
    /* bt, bf, bu, bl: a displacement in halfwords from the next instruction */
    if ((form->form_flags & CDISASM_XCORE_FORM_BRANCH) && !(form->form_flags & (CDISASM_XCORE_FORM_INDIRECT | CDISASM_XCORE_FORM_RETURN)) &&
        form->operand_count && (form->operand_kind[form->operand_count - 1] == CDISASM_XCORE_OPK_I || form->operand_kind[form->operand_count - 1] == CDISASM_XCORE_OPK_N)) {
        in->flags |= CDISASM_XCORE_FLAG_RELATIVE;
        in->branch_target = address + size + (uint64_t)(in->operand[form->operand_count - 1].value * 2);
    }
    return size;
}

uint32_t CDISASM_CALL cdisasm_xcore_decode(cdisasm_xcore_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                          const cdisasm_decode_flags *flags, cdisasm_xcore_instruction *instruction)
{
    uint32_t word;
    (void)mode;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cdisasm_xcore_cpu_name(cpu_id) || !code || code_size < 2) return 0;
    word = (uint32_t)code[0] | (uint32_t)code[1] << 8;
    if (cdisasm_xcore_decode_word(word, 2u, address, instruction)) return 2;
    if (code_size < 4) return 0;
    word |= (uint32_t)code[2] << 16 | (uint32_t)code[3] << 24;
    return cdisasm_xcore_decode_word(word, 4u, address, instruction);
}
