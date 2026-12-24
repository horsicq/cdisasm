/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * VE decoder: a table of forms per opcode byte (tools/data/ve/), tried in
 * order; a form whose operand fields do not validate (a register above 63,
 * a vector mask register above 15, ...) gives way to the next. */
#include "cdisasm/cdisasm_ve.h"

#include <string.h>

#include "generated/ve_forms.inc"

static int ve_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_ve_cpu_name(cdisasm_ve_cpu_id cpu_id)
{
    return cpu_id == CDISASM_VE_CPU_GENERIC ? "generic" : NULL;
}

cdisasm_ve_cpu_id CDISASM_CALL cdisasm_ve_cpu_from_name(const char *name)
{
    if (!name) return 0;
    if (ve_lower_equal(name, "generic") || ve_lower_equal(name, "ve") || ve_lower_equal(name, "sx-aurora")) return CDISASM_VE_CPU_GENERIC;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_ve_cpu_decode_flag_mask(cdisasm_ve_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_ve_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_ve_form_count(void)
{
    return CDISASM_VE_FORM_COUNT;
}

const cdisasm_ve_form *CDISASM_CALL cdisasm_ve_forms(void)
{
    return ve_forms;
}

const char *CDISASM_CALL cdisasm_ve_name(uint32_t name_id)
{
    return name_id < CDISASM_VE_NAME_COUNT ? ve_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_ve_name_count(void)
{
    return CDISASM_VE_NAME_COUNT;
}

const char *CDISASM_CALL cdisasm_ve_misc_register_name(uint32_t reg)
{
    static const char *const names[31] = {"usrcc", "psw", "sar", NULL, NULL, NULL, NULL, "pmmr", "pmcr0", "pmcr1", "pmcr2",
                                          "pmcr3", NULL, NULL, NULL, NULL, "pmc0", "pmc1", "pmc2", "pmc3", "pmc4", "pmc5",
                                          "pmc6", "pmc7", "pmc8", "pmc9", "pmc10", "pmc11", "pmc12", "pmc13", "pmc14"};
    return reg < 31u ? names[reg] : NULL;
}

const uint32_t *CDISASM_CALL cdisasm_ve_name_forms(uint32_t name_id, uint32_t *count)
{
    if (name_id >= CDISASM_VE_NAME_COUNT) {
        if (count) *count = 0;
        return NULL;
    }
    if (count) *count = ve_name_first[name_id + 1] - ve_name_first[name_id];
    return ve_by_name + ve_name_first[name_id];
}

static uint32_t ve_field(uint64_t w, uint32_t pos, uint32_t bits)
{
    return (uint32_t)(w >> pos) & ((1u << bits) - 1u);
}

static int64_t ve_sext7(uint32_t v)
{
    return (v & 0x40u) ? (int64_t)v - 128 : (int64_t)v;
}

/* bit position of the field a printer reads: x y z = 48 40 32, vx vy vz vw = 24 16 8 0 */
static const uint8_t ve_pos7[3] = {48, 40, 32};
static const uint8_t ve_pos8[4] = {24, 16, 8, 0};

uint64_t CDISASM_CALL cdisasm_ve_printer_mask(uint32_t pk)
{
    if (pk >= CDISASM_VE_PK_SX && pk <= CDISASM_VE_PK_MZ) return (uint64_t)0x7F << ve_pos7[(pk - CDISASM_VE_PK_SX) % 3u];
    if (pk >= CDISASM_VE_PK_VVX && pk <= CDISASM_VE_PK_MVW) return (uint64_t)0xFF << ve_pos8[(pk - CDISASM_VE_PK_VVX) % 4u];
    switch (pk) {
        case CDISASM_VE_PK_RX: return (uint64_t)0x7F << 48;
        case CDISASM_VE_PK_RY: return (uint64_t)0x7F << 40;
        case CDISASM_VE_PK_RZ: return (uint64_t)0x7F << 32;
        case CDISASM_VE_PK_OIY: return (uint64_t)0x7F << 40;
        case CDISASM_VE_PK_KVM:
        case CDISASM_VE_PK_OVM: return (uint64_t)0xF << 48;
        case CDISASM_VE_PK_I32:
        case CDISASM_VE_PK_U32: return 0xFFFFFFFFu;
        case CDISASM_VE_PK_MASX: return UINT64_C(0xFFFFFFFFFFFF);
        case CDISASM_VE_PK_MAS:
        case CDISASM_VE_PK_MRRM:
        case CDISASM_VE_PK_MHM: return UINT64_C(0xFFFFFFFFFF);
        case CDISASM_VE_PK_VIDX:
        case CDISASM_VE_PK_VIDXS: return UINT64_C(0xFF00FF000000);
        case CDISASM_VE_PK_VPYZ: return 0xFFFF00u;
        default: return 0;
    }
}

/* 1 valid, 2 valid and omitted from the text, 0 invalid */
static int ve_operand(uint32_t pk, uint64_t w, cdisasm_ve_operand *op)
{
    uint32_t v, cy = ve_field(w, 47, 1), cz = ve_field(w, 39, 1), sy = ve_field(w, 40, 7), sz = ve_field(w, 32, 7);
    int64_t disp = (int64_t)(int32_t)(uint32_t)w;
    memset(op, 0, sizeof(*op));
    op->printer = (uint8_t)pk;
    if (pk >= CDISASM_VE_PK_SX && pk <= CDISASM_VE_PK_MZ) {
        uint32_t k = (pk - CDISASM_VE_PK_SX) / 3u;
        v = ve_field(w, ve_pos7[(pk - CDISASM_VE_PK_SX) % 3u], 7);
        if (k == 0) {
            if (v >= 64u) return 0;
            op->type = CDISASM_VE_OP_SREG, op->reg = (uint8_t)v;
        } else if (k == 1) op->type = CDISASM_VE_OP_IMM, op->value = ve_sext7(v);
        else if (k == 2) op->type = CDISASM_VE_OP_IMM, op->value = v;
        else op->type = CDISASM_VE_OP_MIMM, op->value = v & 63u, op->reg = (uint8_t)((v & 64u) ? 0 : 1);
        return 1;
    }
    if (pk >= CDISASM_VE_PK_VVX && pk <= CDISASM_VE_PK_MVW) {
        uint32_t k = (pk - CDISASM_VE_PK_VVX) / 4u;
        v = ve_field(w, ve_pos8[(pk - CDISASM_VE_PK_VVX) % 4u], 8);
        switch (k) {
            case 0:
                if (v >= 64u && v != 255u) return 0;
                op->type = CDISASM_VE_OP_VREG, op->reg = (uint8_t)v;
                return 1;
            case 1:
                if (v >= 16u) return 0;
                op->type = CDISASM_VE_OP_VMREG, op->reg = (uint8_t)v;
                return 1;
            case 2: op->type = CDISASM_VE_OP_IMM, op->value = v; return 1;
            case 3:
                if (v >= 64u) return 0;
                op->type = CDISASM_VE_OP_SREG, op->reg = (uint8_t)v;
                return 1;
            case 4:
                if (v >= 128u) return 0;
                op->type = CDISASM_VE_OP_IMM, op->value = ve_sext7(v);
                return 1;
            default:
                if (v >= 128u) return 0;
                op->type = CDISASM_VE_OP_MIMM, op->value = v & 63u, op->reg = (uint8_t)((v & 64u) ? 0 : 1);
                return 1;
        }
    }
    switch (pk) {
        case CDISASM_VE_PK_RX:
        case CDISASM_VE_PK_RY:
        case CDISASM_VE_PK_RZ:
            v = ve_field(w, ve_pos7[pk - CDISASM_VE_PK_RX], 7);
            if (!cdisasm_ve_misc_register_name(v)) return 0;
            op->type = CDISASM_VE_OP_MISC, op->reg = (uint8_t)v;
            return 1;
        case CDISASM_VE_PK_KVM:
        case CDISASM_VE_PK_OVM:
            op->type = CDISASM_VE_OP_VMREG, op->reg = (uint8_t)ve_field(w, 48, 4);
            return pk == CDISASM_VE_PK_OVM && op->reg == 0 ? 2 : 1;
        case CDISASM_VE_PK_OIY:
            op->type = CDISASM_VE_OP_IMM, op->value = ve_sext7(sy);
            return sy ? 1 : 2;
        case CDISASM_VE_PK_I32: op->type = CDISASM_VE_OP_IMM, op->value = disp; return 1;
        case CDISASM_VE_PK_U32: op->type = CDISASM_VE_OP_IMM, op->value = (int64_t)(uint32_t)w; return 1;
        case CDISASM_VE_PK_MASX:
        case CDISASM_VE_PK_MAS:
        case CDISASM_VE_PK_MRRM:
        case CDISASM_VE_PK_MHM:
            op->type = CDISASM_VE_OP_MEM, op->value = disp;
            if (cz) {
                if (sz >= 64u) return 0;
                op->base_kind = 1, op->reg = (uint8_t)sz;
            }
            if (pk == CDISASM_VE_PK_MASX) {
                if (cy) {
                    if (sy >= 64u) return 0;
                    op->index_kind = 1, op->index = sy;
                } else op->index_kind = 2, op->index = ve_sext7(sy);
            }
            return 1;
        case CDISASM_VE_PK_VIDX:
        case CDISASM_VE_PK_VIDXS:
            v = ve_field(w, 24, 8);
            if (v >= 64u && v != 255u) return 0;
            op->type = CDISASM_VE_OP_VIDX, op->reg = (uint8_t)v;
            if (cy) {
                if (sy >= 64u) return 0;
                op->index_kind = 1, op->index = sy;
            } else op->index_kind = 2, op->index = pk == CDISASM_VE_PK_VIDXS ? ve_sext7(sy) : (int64_t)sy;
            return 1;
        case CDISASM_VE_PK_VPYZ:
            v = ve_field(w, 16, 8);
            if ((v >= 64u && v != 255u) || (ve_field(w, 8, 8) >= 64u && ve_field(w, 8, 8) != 255u)) return 0;
            op->type = CDISASM_VE_OP_VPAIR, op->reg = (uint8_t)v, op->index = ve_field(w, 8, 8);
            return 1;
        default: return 0;
    }
}

static int ve_try(const cdisasm_ve_form *f, uint64_t w, cdisasm_ve_instruction *in)
{
    uint32_t i;
    cdisasm_ve_operand op;
    if ((w & f->mask) != f->match) return 0;
    if (in) in->operand_count = 0;
    for (i = 0; i < f->operand_count; ++i) {
        int r = ve_operand(f->printer[i], w, &op);
        if (!r) return 0;
        if (r == 1 && in) in->operand[in->operand_count++] = op;
    }
    return 1;
}

uint32_t CDISASM_CALL cdisasm_ve_find_form(uint64_t word)
{
    uint32_t b = (uint32_t)(word >> 56), i;
    for (i = ve_op_first[b]; i < ve_op_first[b + 1]; ++i)
        if (ve_try(&ve_forms[i], word, NULL)) return i;
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_ve_decode_word(uint64_t word, uint64_t address, cdisasm_ve_instruction *in)
{
    uint32_t id = cdisasm_ve_find_form(word);
    if (!in) return 0;
    if (id == 0xFFFFFFFFu) {
        memset(in, 0, sizeof(*in));
        return 0;
    }
    return cdisasm_ve_decode_as(word, id, address, in);
}

uint32_t CDISASM_CALL cdisasm_ve_decode_as(uint64_t word, uint32_t id, uint64_t address, cdisasm_ve_instruction *in)
{
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (id >= CDISASM_VE_FORM_COUNT || !ve_try(&ve_forms[id], word, in)) {
        memset(in, 0, sizeof(*in));
        return 0;
    }
    in->address = address;
    in->word = word;
    in->size = 8;
    in->form_id = id;
    in->name_id = ve_forms[id].name_id;
    switch (word >> 56) {
        case 0x18: /* BCR: relative */
            in->flags = CDISASM_VE_FLAG_BRANCH | CDISASM_VE_FLAG_CONDITIONAL | CDISASM_VE_FLAG_RELATIVE;
            in->branch_target = address + (uint64_t)(int64_t)(int32_t)(uint32_t)word;
            break;
        case 0x19: /* BC, BCS, BCF */
        case 0x1B:
        case 0x1C: in->flags = CDISASM_VE_FLAG_BRANCH | CDISASM_VE_FLAG_CONDITIONAL; break;
        case 0x08: in->flags = CDISASM_VE_FLAG_BRANCH; break; /* BSIC */
        default: break;
    }
    return 8;
}

uint32_t CDISASM_CALL cdisasm_ve_decode(cdisasm_ve_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                        const cdisasm_decode_flags *flags, cdisasm_ve_instruction *in)
{
    uint64_t w = 0;
    uint32_t i;
    (void)mode, (void)flags;
    if (!in) return 0;
    if (!code || code_size < 8u || !cdisasm_ve_cpu_name(cpu_id)) {
        memset(in, 0, sizeof(*in)); /* as the other backends: no stale fields on a failed decode */
        return 0;
    }
    for (i = 0; i < 8u; ++i) w |= (uint64_t)code[i] << (8u * i);
    return cdisasm_ve_decode_word(w, address, in);
}
