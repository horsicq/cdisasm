/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Renesas RX decoder: a table of byte-pattern forms (tools/data/rx/),
 * tried per first byte, the form with the most fixed bits first. */
#include "cdisasm/cdisasm_rx.h"

#include <string.h>

#include "generated/rx_forms.inc"

static const char *const rx_cpu_names[CDISASM_RX_CPU_COUNT] = {"rx", "rxv2", "rxv3", "rxv3-dfpu", "rx100", "rx200", "rx600", "rx610"};
static const uint8_t rx_cpu_features[CDISASM_RX_CPU_COUNT] = {
    CDISASM_RX_FEATURE_FPU | CDISASM_RX_FEATURE_MVTIPL,
    CDISASM_RX_FEATURE_FPU | CDISASM_RX_FEATURE_MVTIPL | CDISASM_RX_FEATURE_V2,
    CDISASM_RX_FEATURE_FPU | CDISASM_RX_FEATURE_MVTIPL | CDISASM_RX_FEATURE_V2 | CDISASM_RX_FEATURE_V3,
    CDISASM_RX_FEATURE_FPU | CDISASM_RX_FEATURE_MVTIPL | CDISASM_RX_FEATURE_V2 | CDISASM_RX_FEATURE_V3 | CDISASM_RX_FEATURE_DFPU,
    CDISASM_RX_FEATURE_MVTIPL,
    CDISASM_RX_FEATURE_MVTIPL,
    CDISASM_RX_FEATURE_FPU | CDISASM_RX_FEATURE_MVTIPL,
    CDISASM_RX_FEATURE_FPU,
};
static const char *const rx_creg_names[16] = {"psw", "pc", "usp", "fpsw", NULL, NULL, NULL, NULL, "bpsw", "bpc", "isp", "fintv", "intb", "extb", NULL, NULL};
static const char *const rx_psw_names[16] = {"c", "z", "s", "o", NULL, NULL, NULL, NULL, "i", "u", NULL, NULL, NULL, NULL, NULL, NULL};
static const char *const rx_dcreg_names[4] = {"dpsw", "dcmr", "decnt", "depc"};

static int rx_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_rx_cpu_name(cdisasm_rx_cpu_id cpu_id)
{
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_RX) return NULL;
    return (cpu_id & 0xFFFFu) < CDISASM_RX_CPU_COUNT ? rx_cpu_names[cpu_id & 0xFFFFu] : NULL;
}

cdisasm_rx_cpu_id CDISASM_CALL cdisasm_rx_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    if (rx_lower_equal(name, "rxv1") || rx_lower_equal(name, "rx:v1")) return CDISASM_RX_CPU_RXV1;
    if (rx_lower_equal(name, "rx:v2")) return CDISASM_RX_CPU_RXV2;
    if (rx_lower_equal(name, "rx:v3")) return CDISASM_RX_CPU_RXV3;
    for (i = 0; i < CDISASM_RX_CPU_COUNT; ++i)
        if (rx_lower_equal(name, rx_cpu_names[i])) return CDISASM_CPU_GROUP_RX | i;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_rx_cpu_features(cdisasm_rx_cpu_id cpu_id)
{
    return cdisasm_rx_cpu_name(cpu_id) ? rx_cpu_features[cpu_id & 0xFFFFu] : 0;
}

cdisasm_status CDISASM_CALL cdisasm_rx_cpu_decode_flag_mask(cdisasm_rx_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_rx_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_rx_form_count(void)
{
    return CDISASM_RX_FORM_COUNT;
}

const cdisasm_rx_form *CDISASM_CALL cdisasm_rx_forms(void)
{
    return rx_forms;
}

uint32_t CDISASM_CALL cdisasm_rx_field_count(void)
{
    return CDISASM_RX_FIELD_COUNT;
}

const cdisasm_rx_field *CDISASM_CALL cdisasm_rx_fields(void)
{
    return rx_fields;
}

const char *CDISASM_CALL cdisasm_rx_name(uint32_t name_id)
{
    return name_id < CDISASM_RX_NAME_COUNT ? rx_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_rx_name_count(void)
{
    return CDISASM_RX_NAME_COUNT;
}

const char *CDISASM_CALL cdisasm_rx_creg_name(uint32_t reg)
{
    return reg < 16u ? rx_creg_names[reg] : NULL;
}

const char *CDISASM_CALL cdisasm_rx_psw_name(uint32_t flag)
{
    return flag < 16u ? rx_psw_names[flag] : NULL;
}

const char *CDISASM_CALL cdisasm_rx_dcreg_name(uint32_t reg)
{
    return reg < 4u ? rx_dcreg_names[reg] : NULL;
}

uint32_t CDISASM_CALL cdisasm_rx_field_width(const cdisasm_rx_field *field)
{
    uint32_t i, w = 0;
    if (!field || (field->flags & CDISASM_RX_FIELD_CONST)) return 0;
    if (field->flags & CDISASM_RX_FIELD_LE) return field->width[1] ? field->width[1] : field->width[0];
    for (i = 0; i < field->segments && i < 3u; ++i) w += field->width[i];
    return w;
}

uint32_t CDISASM_CALL cdisasm_rx_field_get(const cdisasm_rx_field *field, const uint8_t *bytes)
{
    uint32_t v = 0, i, j, w;
    if (!field) return 0;
    if (field->flags & CDISASM_RX_FIELD_CONST) return field->value;
    if (field->flags & CDISASM_RX_FIELD_LE) {
        uint32_t first = field->pos[0] / 8u, n = field->width[0] / 8u;
        for (i = n; i-- > 0;) v = v << 8 | bytes[first + i];
        if (field->width[1]) v = (v >> field->pos[1]) & ((UINT32_C(1) << field->width[1]) - 1u);
    } else {
        for (i = 0; i < field->segments && i < 3u; ++i)
            for (j = 0; j < field->width[i]; ++j) {
                uint32_t bit = field->pos[i] + j;
                v = v << 1 | ((bytes[bit / 8u] >> (7u - bit % 8u)) & 1u);
            }
    }
    w = cdisasm_rx_field_width(field);
    if ((field->flags & CDISASM_RX_FIELD_SIGNED) && w && w < 32u && (v >> (w - 1u)) & 1u) v |= ~((UINT32_C(1) << w) - 1u);
    return v;
}

void CDISASM_CALL cdisasm_rx_field_put(const cdisasm_rx_field *field, uint8_t *bytes, uint32_t value)
{
    uint32_t i, j, w;
    if (!field || (field->flags & CDISASM_RX_FIELD_CONST)) return;
    if (field->flags & CDISASM_RX_FIELD_LE) {
        uint32_t first = field->pos[0] / 8u, n = field->width[0] / 8u;
        if (field->width[1]) {
            uint32_t old = 0, m = ((UINT32_C(1) << field->width[1]) - 1u) << field->pos[1];
            for (i = n; i-- > 0;) old = old << 8 | bytes[first + i];
            value = (old & ~m) | ((value << field->pos[1]) & m);
        }
        for (i = 0; i < n; ++i) bytes[first + i] = (uint8_t)(value >> (8u * i));
        return;
    }
    w = cdisasm_rx_field_width(field);
    for (i = field->segments < 3u ? field->segments : 3u; i-- > 0;)
        for (j = field->width[i]; j-- > 0;) {
            uint32_t bit = field->pos[i] + j;
            uint8_t m = (uint8_t)(1u << (7u - bit % 8u));
            if (value & 1u) bytes[bit / 8u] |= m;
            else bytes[bit / 8u] &= (uint8_t)~m;
            value >>= 1;
        }
    (void)w;
}

/* 1 match, 0 no match, -1 the opcode matches but the code is shorter than the form */
static int rx_matches(const cdisasm_rx_form *form, const uint8_t *code, size_t code_size)
{
    uint32_t i;
    for (i = 0; i < 8u && i < form->length; ++i) {
        if (!form->mask[i]) continue;
        if (i >= code_size) return -1;
        if ((code[i] & form->mask[i]) != form->match[i]) return 0;
    }
    return code_size < form->length ? -1 : 1;
}

uint32_t CDISASM_CALL cdisasm_rx_find_form(const uint8_t *code, size_t code_size)
{
    uint32_t k;
    if (!code || !code_size) return 0xFFFFFFFFu;
    for (k = rx_bucket_first[code[0]]; k < rx_bucket_first[code[0] + 1u]; ++k) {
        int r = rx_matches(&rx_forms[rx_bucket_forms[k]], code, code_size);
        if (r > 0) return rx_bucket_forms[k];
        if (r < 0) break;
    }
    return 0xFFFFFFFFu;
}

static int64_t rx_sext32(uint32_t v)
{
    return (int64_t)(int32_t)v;
}

/* fills one operand; 0 when the field value is reserved (the encoding is invalid) */
static int rx_operand(const cdisasm_rx_form *form, uint32_t i, const uint8_t *code, uint64_t address, cdisasm_rx_operand *op)
{
    const cdisasm_rx_field *fa = &rx_fields[form->field_a[i]], *fb = &rx_fields[form->field_b[i]];
    uint32_t a = cdisasm_rx_field_get(fa, code), b = cdisasm_rx_field_get(fb, code);
    uint32_t param = form->param[i];
    memset(op, 0, sizeof(*op));
    switch (form->kind[i]) {
        case CDISASM_RX_OPK_REG: op->type = CDISASM_RX_OP_REG, op->reg = (uint8_t)a; break;
        case CDISASM_RX_OPK_MEMI:
            op->type = CDISASM_RX_OP_MEM, op->reg = (uint8_t)a, op->size = (uint8_t)(param & 15u), op->suffix = (uint8_t)(param >> 4);
            break;
        case CDISASM_RX_OPK_MEMD:
            op->type = CDISASM_RX_OP_MEM, op->reg = (uint8_t)a, op->size = (uint8_t)(param & 15u), op->suffix = (uint8_t)(param >> 4);
            op->has_disp = 1, op->value = (int64_t)b * (int64_t)(param & 15u);
            break;
        case CDISASM_RX_OPK_IMM:
            op->type = CDISASM_RX_OP_IMM;
            op->value = ((fa->flags & CDISASM_RX_FIELD_SIGNED) ? rx_sext32(a) : (int64_t)a) * (int64_t)(param ? param : 1u);
            break;
        case CDISASM_RX_OPK_PCREL:
            op->type = CDISASM_RX_OP_TARGET, op->value = (int64_t)(uint32_t)(address + (uint64_t)rx_sext32(a));
            break;
        case CDISASM_RX_OPK_PCREL3:
            op->type = CDISASM_RX_OP_TARGET, op->value = (int64_t)(uint32_t)(address + (a < 3u ? a + 8u : a));
            break;
        case CDISASM_RX_OPK_RANGE: op->type = CDISASM_RX_OP_RANGE, op->reg = (uint8_t)a, op->reg2 = (uint8_t)b; break;
        case CDISASM_RX_OPK_CREG:
        case CDISASM_RX_OPK_CREGD:
            if (!cdisasm_rx_creg_name(a)) return 0;
            op->type = CDISASM_RX_OP_CREG, op->reg = (uint8_t)a;
            break;
        case CDISASM_RX_OPK_PSW:
            if (!cdisasm_rx_psw_name(a)) return 0;
            op->type = CDISASM_RX_OP_PSW, op->reg = (uint8_t)a;
            break;
        case CDISASM_RX_OPK_ACC: op->type = CDISASM_RX_OP_ACC, op->reg = (uint8_t)a; break;
        case CDISASM_RX_OPK_INDEX: op->type = CDISASM_RX_OP_INDEX, op->reg = (uint8_t)b, op->reg2 = (uint8_t)a; break;
        case CDISASM_RX_OPK_POSTINC: op->type = CDISASM_RX_OP_POSTINC, op->reg = (uint8_t)a; break;
        case CDISASM_RX_OPK_PREDEC: op->type = CDISASM_RX_OP_PREDEC, op->reg = (uint8_t)a; break;
        case CDISASM_RX_OPK_IND: op->type = CDISASM_RX_OP_IND, op->reg = (uint8_t)a; break;
        case CDISASM_RX_OPK_DREG: op->type = CDISASM_RX_OP_DREG, op->reg = (uint8_t)a; break;
        case CDISASM_RX_OPK_DREGH: op->type = CDISASM_RX_OP_DREGH, op->reg = (uint8_t)a; break;
        case CDISASM_RX_OPK_DREGL: op->type = CDISASM_RX_OP_DREGL, op->reg = (uint8_t)a; break;
        case CDISASM_RX_OPK_DCREG:
            if (!cdisasm_rx_dcreg_name(a)) return 0;
            op->type = CDISASM_RX_OP_DCREG, op->reg = (uint8_t)a;
            break;
        case CDISASM_RX_OPK_MVFACIMM: op->type = CDISASM_RX_OP_IMM, op->value = (int64_t)((a + 2u) & 3u); break;
        case CDISASM_RX_OPK_RACIMM: op->type = CDISASM_RX_OP_IMM, op->value = (int64_t)a + 1; break;
        case CDISASM_RX_OPK_BFSUM: { /* objdump prints |dlsb - |sext5(a)||, a the encoded 5-bit field */
            int64_t s = (int64_t)(a & 31u) >= 16 ? 32 - (int64_t)(a & 31u) : (int64_t)(a & 31u);
            if ((a & 31u) == 16u) s = 16;
            op->type = CDISASM_RX_OP_IMM, op->value = (int64_t)b - s < 0 ? s - (int64_t)b : (int64_t)b - s;
            break;
        }
        case CDISASM_RX_OPK_BFDIFF: op->type = CDISASM_RX_OP_IMM, op->value = (int64_t)a - (int64_t)b; break;
        case CDISASM_RX_OPK_DRANGE: /* first register and count - 1 */
            if (a + b > 15u) return 0;
            op->type = CDISASM_RX_OP_DRANGE, op->reg = (uint8_t)a, op->reg2 = (uint8_t)(a + b);
            break;
        case CDISASM_RX_OPK_DCRANGE:
            if (a + b > 3u) return 0;
            op->type = CDISASM_RX_OP_DCRANGE, op->reg = (uint8_t)a, op->reg2 = (uint8_t)(a + b);
            break;
        default: return 0;
    }
    return 1;
}

uint32_t CDISASM_CALL cdisasm_rx_decode_form(uint32_t form_id, const uint8_t *code, size_t code_size, uint64_t address, cdisasm_rx_instruction *in)
{
    const cdisasm_rx_form *form;
    uint32_t i;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!code || form_id >= CDISASM_RX_FORM_COUNT) return 0;
    form = &rx_forms[form_id];
    if (rx_matches(form, code, code_size) <= 0) return 0;
    in->address = address;
    in->length = form->length;
    memcpy(in->bytes, code, form->length);
    in->form_id = (uint16_t)form_id;
    in->name_id = form->name_id;
    in->features = form->features;
    in->level = (uint8_t)(form->features & (CDISASM_RX_FEATURE_V3 | CDISASM_RX_FEATURE_DFPU) ? 3 : form->features & CDISASM_RX_FEATURE_V2 ? 2 : 1);
    in->operand_count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i)
        if (!rx_operand(form, i, code, address, &in->operand[i])) {
            memset(in, 0, sizeof(*in));
            return 0;
        }
    if (form->form_flags & (CDISASM_RX_FORM_BRANCH | CDISASM_RX_FORM_CALL | CDISASM_RX_FORM_JUMP | CDISASM_RX_FORM_RETURN)) {
        in->flags |= CDISASM_RX_FLAG_BRANCH;
        if (form->form_flags & CDISASM_RX_FORM_CONDITIONAL) in->flags |= CDISASM_RX_FLAG_CONDITIONAL;
        if (form->form_flags & CDISASM_RX_FORM_CALL) in->flags |= CDISASM_RX_FLAG_CALL;
        if (form->form_flags & CDISASM_RX_FORM_RETURN) in->flags |= CDISASM_RX_FLAG_RETURN;
        if (in->operand_count && in->operand[0].type == CDISASM_RX_OP_TARGET) in->branch_target = (uint64_t)in->operand[0].value;
        else if (in->operand_count && in->operand[0].type == CDISASM_RX_OP_REG) {
            in->flags |= CDISASM_RX_FLAG_INDIRECT;
            if (form->kind[0] == CDISASM_RX_OPK_REG && rx_names[form->name_id][1] == 'r') in->flags |= CDISASM_RX_FLAG_RELATIVE; /* bra.l / bsr.l */
            else if (rx_names[form->name_id][0] == 'b' && rx_names[form->name_id][1] == 's') in->flags |= CDISASM_RX_FLAG_RELATIVE;
        }
    }
    if (form->form_flags & CDISASM_RX_FORM_NOP_ALIAS) in->flags |= CDISASM_RX_FLAG_NOP_ALIAS;
    return form->length;
}

uint32_t CDISASM_CALL cdisasm_rx_decode(cdisasm_rx_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                       const cdisasm_decode_flags *flags, cdisasm_rx_instruction *instruction)
{
    uint32_t k;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cdisasm_rx_cpu_name(cpu_id) || !code || !code_size) return 0;
    for (k = rx_bucket_first[code[0]]; k < rx_bucket_first[code[0] + 1u]; ++k) {
        uint32_t id = rx_bucket_forms[k];
        int r = rx_matches(&rx_forms[id], code, code_size);
        if (r < 0) return 0; /* truncated */
        if (!r) continue;
        if ((mode & CDISASM_RX_MODE_STRICT) && (rx_forms[id].features & ~cdisasm_rx_cpu_features(cpu_id))) return 0;
        /* a reserved register/flag number makes the encoding invalid (objdump prints a placeholder there) */
        return cdisasm_rx_decode_form(id, code, code_size, address, instruction);
    }
    return 0;
}
