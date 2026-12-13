/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#include "cdisasm/cdisasm_ia64.h"
#include <string.h>
#include "generated/cdisasm_ia64_tables.inc"

static uint64_t low_mask(unsigned bits)
{
    return bits == 64 ? UINT64_MAX : (UINT64_C(1) << bits) - 1;
}
static int valid_cpu(cdisasm_cpu_id cpu)
{
    return CDISASM_CPU_GROUP_OF(cpu) == CDISASM_CPU_GROUP_IA64 && CDISASM_CPU_ORDINAL_OF(cpu) < 5;
}
static int equal_name(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *b) {
        unsigned ca = (unsigned char)*a++, cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca += 'a' - 'A';
        if (cb >= 'A' && cb <= 'Z') cb += 'a' - 'A';
        if (ca != cb) return 0;
    }
    return *a == *b;
}
uint32_t CDISASM_CALL cdisasm_ia64_profile_count(void)
{
    return 5;
}
const cdisasm_ia64_profile *CDISASM_CALL cdisasm_ia64_profiles(void)
{
    return profiles;
}
const char *CDISASM_CALL cdisasm_ia64_cpu_name(cdisasm_cpu_id cpu)
{
    return valid_cpu(cpu) ? profiles[CDISASM_CPU_ORDINAL_OF(cpu)].name : NULL;
}
cdisasm_cpu_id CDISASM_CALL cdisasm_ia64_cpu_from_name(const char *name)
{
    unsigned i;
    if (equal_name(name, "ia64-sdm23")) return CDISASM_IA64_CPU_SDM23;
    for (i = 0; i < 5; i++)
        if (equal_name(name, profiles[i].name)) return profiles[i].cpu_id;
    return CDISASM_CPU_UNKNOWN;
}
cdisasm_status CDISASM_CALL cdisasm_ia64_cpu_decode_flag_mask(cdisasm_cpu_id cpu, uint32_t mode, cdisasm_decode_flags *flags)
{
    cdisasm_decode_flags_reset(flags);
    return flags && valid_cpu(cpu) && (mode == 0 || mode == 64) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}
const cdisasm_ia64_template *CDISASM_CALL cdisasm_ia64_templates(void)
{
    return ia64_templates;
}
uint32_t CDISASM_CALL cdisasm_ia64_form_count(void)
{
    return (uint32_t)(sizeof(ia64_forms) / sizeof(ia64_forms[0]));
}
const cdisasm_ia64_form *CDISASM_CALL cdisasm_ia64_forms(void)
{
    return ia64_forms;
}
static int valid_operand(const cdisasm_ia64_form_operand *op)
{
    unsigned i;
    uint64_t occupied[2] = {0, 0}, values = 0;
    if (!op || op->field_count > 6 || !op->bits || op->bits > 64) return 0;
    for (i = 0; i < op->field_count; i++) {
        const cdisasm_ia64_field *f = &op->field[i];
        uint64_t m, v;
        if (f->word > 1 || !f->width || f->lsb >= 41 || f->width > 41 - f->lsb || f->value_lsb >= 64 || f->width > op->bits || f->value_lsb > op->bits - f->width)
            return 0;
        m = low_mask(f->width) << f->lsb;
        v = low_mask(f->width) << f->value_lsb;
        if ((occupied[f->word] & m) || (values & v)) return 0;
        occupied[f->word] |= m;
        values |= v;
    }
    return 1;
}
uint64_t CDISASM_CALL cdisasm_ia64_field_get(uint64_t word, uint64_t extension, const cdisasm_ia64_form_operand *op)
{
    unsigned i;
    uint64_t value = 0;
    if (!valid_operand(op)) return 0;
    for (i = 0; i < op->field_count; i++) {
        const cdisasm_ia64_field *f = &op->field[i];
        value |= (((f->word ? extension : word) >> f->lsb) & low_mask(f->width)) << f->value_lsb;
    }
    return value;
}
int CDISASM_CALL cdisasm_ia64_field_set(uint64_t *word, uint64_t *extension, const cdisasm_ia64_form_operand *op, uint64_t raw)
{
    unsigned i;
    uint64_t words[2], covered = 0;
    if (!word || !extension || word == extension || !valid_operand(op) || (raw & ~low_mask(op->bits))) return 0;
    words[0] = *word;
    words[1] = *extension;
    for (i = 0; i < op->field_count; i++) {
        const cdisasm_ia64_field *f = &op->field[i];
        uint64_t mask = low_mask(f->width);
        words[f->word] = (words[f->word] & ~(mask << f->lsb)) | (((raw >> f->value_lsb) & mask) << f->lsb);
        covered |= mask << f->value_lsb;
    }
    if (raw & ~covered) return 0;
    *word = words[0];
    *extension = words[1];
    return 1;
}
static uint64_t slot_bits(const uint8_t *code, unsigned slot)
{
    uint64_t value = 0;
    unsigned bit;
    for (bit = 0; bit < 41; bit++) {
        unsigned pos = 5 + 41 * slot + bit;
        value |= (uint64_t)(((unsigned)code[pos / 8] >> (pos % 8)) & 1u) << bit;
    }
    return value;
}
static void decode_operation(cdisasm_ia64_instruction *ins)
{
    unsigned unit = ins->unit == 1 ? 0 : ins->unit == 2 ? 1 : ins->unit == 4 ? 2 : ins->unit == 8 ? 3 : 4;
    const uint16_t *bucket = ia64_dispatch[unit][ins->word >> 37];
    unsigned i, j;
    ins->status = CDISASM_STATUS_UNSUPPORTED_INSTRUCTION;
    for (i = 0; i < bucket[1]; i++) {
        const cdisasm_ia64_form *f = &ia64_forms[ia64_dispatch_indices[bucket[0] + i]];
        if ((ins->word & f->mask) != f->match || (ins->extension & f->extension_mask) != f->extension_match) continue;
        ins->form_id = f->id;
        ins->semantic_id = f->semantic_id;
        ins->profile_mask = f->profile_mask;
        ins->native_profile_mask = f->native_profile_mask;
        ins->qp = (uint8_t)(ins->word & 63);
        ins->operand_count = f->operand_count;
        for (j = 0; j < f->operand_count; j++) {
            const cdisasm_ia64_form_operand *o = &f->operand[j];
            cdisasm_ia64_operand *v = &ins->operand[j];
            v->kind = o->kind;
            v->bits = o->bits;
            v->is_signed = o->is_signed;
            v->shift = o->shift;
            v->raw = cdisasm_ia64_field_get(ins->word, ins->extension, o);
            v->value = v->raw;
            if (o->is_signed && (v->raw & (UINT64_C(1) << (o->bits - 1)))) v->value |= ~low_mask(o->bits);
            v->value = (v->value << o->shift) + (uint64_t)(int64_t)o->bias;
            if (o->kind == CDISASM_IA64_OP_TARGET) v->target = ins->bundle_address + v->value;
        }
        ins->status = CDISASM_STATUS_OK;
        return;
    }
}
uint32_t CDISASM_CALL cdisasm_ia64_decode_bundle(cdisasm_cpu_id cpu, uint32_t mode, const uint8_t *code, size_t size, uint64_t address, const cdisasm_decode_flags *flags,
                                                 cdisasm_ia64_bundle *out)
{
    unsigned i, slot = 0;
    const cdisasm_ia64_template *t;
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    out->status = CDISASM_STATUS_INVALID_ARGUMENT;
    if (!code || !valid_cpu(cpu) || (mode != 0 && mode != 64) || (address & 15)) return 0;
    if (flags)
        for (i = 0; i < CDISASM_DECODE_FLAGS_BITMAP_COUNT; i++)
            if (flags->bitmap[i]) return 0;
    if (size < 16) {
        out->status = CDISASM_STATUS_TRUNCATED;
        return 0;
    }
    out->cpu_id = cpu;
    out->address = address;
    memcpy(out->bytes, code, 16);
    out->template_value = code[0] & 31;
    t = &ia64_templates[out->template_value];
    if (!t->valid) {
        out->status = CDISASM_STATUS_INVALID_INSTRUCTION;
        return 0;
    }
    out->logical_count = t->logical_count;
    out->stop_mask = t->stop_mask;
    out->status = CDISASM_STATUS_OK;
    for (i = 0; i < t->logical_count; i++) {
        cdisasm_ia64_instruction *ins = &out->instruction[i];
        ins->cpu_id = cpu;
        ins->bundle_address = address;
        ins->address = address + slot;
        ins->slot_index = (uint8_t)slot;
        ins->slot_span = t->unit[slot] == CDISASM_IA64_UNIT_L ? 2 : 1;
        ins->unit = t->unit[slot + ins->slot_span - 1];
        ins->word = slot_bits(code, slot + ins->slot_span - 1);
        if (ins->slot_span == 2) ins->extension = slot_bits(code, slot);
        ins->stop_after = (uint8_t)((t->stop_mask >> (slot + ins->slot_span - 1)) & 1);
        decode_operation(ins);
        if (ins->status != CDISASM_STATUS_OK) out->status = ins->status;
        slot += ins->slot_span;
    }
    return out->status == CDISASM_STATUS_OK ? 16 : 0;
}
cdisasm_status CDISASM_CALL cdisasm_ia64_decode_slot(cdisasm_cpu_id cpu, uint32_t mode, const uint8_t *code, size_t size, uint64_t address,
                                                     const cdisasm_decode_flags *flags, cdisasm_ia64_cursor *cursor, cdisasm_ia64_instruction *out)
{
    cdisasm_ia64_bundle b;
    unsigned i;
    if (!out) return CDISASM_STATUS_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    out->status = CDISASM_STATUS_INVALID_ARGUMENT;
    if (!cursor || !code || cursor->slot > 2 || (cursor->bundle_offset & 15) || cursor->bundle_offset > size || cursor->bundle_offset > UINT64_MAX - address ||
        cursor->bundle_offset > SIZE_MAX - 16)
        return out->status;
    (void)cdisasm_ia64_decode_bundle(cpu, mode, code + cursor->bundle_offset, size - cursor->bundle_offset, address + cursor->bundle_offset, flags, &b);
    if (!b.logical_count) {
        out->status = b.status;
        return out->status;
    }
    if (b.logical_count == 2 && cursor->slot == 2) {
        out->status = CDISASM_IA64_STATUS_CONTINUATION;
        return out->status;
    }
    for (i = 0; i < b.logical_count; i++)
        if (b.instruction[i].slot_index == cursor->slot) {
            *out = b.instruction[i];
            if (out->status == CDISASM_STATUS_OK) {
                cursor->slot = (uint8_t)(cursor->slot + out->slot_span);
                if (cursor->slot == 3) {
                    cursor->slot = 0;
                    cursor->bundle_offset += 16;
                }
            }
            return out->status;
        }
    return out->status;
}
