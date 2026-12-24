/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * VAX decoder: the opcode selects a form (tools/data/vax/); each operand
 * is a branch displacement or an operand specifier, read as the VAX
 * Architecture Reference Manual defines them, with objdump's handling of
 * index mode on an invalid base (the base is not consumed). */
#include "cdisasm/cdisasm_vax.h"

#include <stdbool.h>
#include <string.h>

#include "generated/vax_forms.inc"

static int vax_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_vax_cpu_name(cdisasm_vax_cpu_id cpu_id)
{
    return cpu_id == CDISASM_VAX_CPU_VAX ? "vax" : NULL;
}

cdisasm_vax_cpu_id CDISASM_CALL cdisasm_vax_cpu_from_name(const char *name)
{
    if (!name) return 0;
    if (vax_lower_equal(name, "vax") || vax_lower_equal(name, "generic")) return CDISASM_VAX_CPU_VAX;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_vax_cpu_decode_flag_mask(cdisasm_vax_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_vax_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_vax_form_count(void)
{
    return CDISASM_VAX_FORM_COUNT;
}

const cdisasm_vax_form *CDISASM_CALL cdisasm_vax_forms(void)
{
    return vax_forms;
}

uint32_t CDISASM_CALL cdisasm_vax_alias_count(void)
{
    return CDISASM_VAX_ALIAS_COUNT;
}

const cdisasm_vax_alias *CDISASM_CALL cdisasm_vax_aliases(void)
{
    return vax_aliases;
}

const char *CDISASM_CALL cdisasm_vax_name(uint32_t name_id)
{
    return name_id < CDISASM_VAX_NAME_COUNT ? vax_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_vax_name_count(void)
{
    return CDISASM_VAX_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_vax_type_size(uint32_t type)
{
    static const uint8_t sizes[10] = {0, 1, 2, 4, 8, 16, 4, 8, 8, 16};
    return type < 10 ? sizes[type] : 0;
}

uint32_t CDISASM_CALL cdisasm_vax_find_form(uint32_t opcode)
{
    uint32_t id;
    if (opcode < 0x100u) id = opcode == 0xFDu || opcode == 0xFFu ? 0xFFFFu : vax_lookup_one[opcode];
    else if ((opcode >> 8) == 0xFDu) id = vax_lookup_fd[opcode & 0xFFu];
    else if ((opcode >> 8) == 0xFFu) id = vax_lookup_ff[opcode & 0xFFu];
    else id = 0xFFFFu;
    return id == 0xFFFFu ? 0xFFFFFFFFu : id;
}

typedef struct vax_reader {
    const uint8_t *code;
    size_t size;
    size_t pos;
} vax_reader;

/* little-endian signed value of n bytes; 0 when truncated */
static int vax_read(vax_reader *r, uint32_t n, int64_t *value)
{
    uint64_t v = 0;
    uint32_t i;
    if (r->size - r->pos < n) return 0;
    for (i = 0; i < n; ++i) v |= (uint64_t)r->code[r->pos + i] << (8 * i);
    r->pos += n;
    if (n < 8 && (v >> (8 * n - 1)) & 1u) v |= ~UINT64_C(0) << (8 * n);
    *value = (int64_t)v;
    return 1;
}

/* One specifier (not index mode) for an operand of `size` bytes. 0: truncated. */
static int vax_specifier(vax_reader *r, uint64_t address, uint32_t spec, cdisasm_vax_operand *op)
{
    uint32_t mode = spec >> 4, reg = spec & 15u;
    int64_t v;
    op->reg = (uint8_t)reg;
    switch (mode) {
        case 0: case 1: case 2: case 3:
            op->mode = CDISASM_VAX_MODE_LITERAL;
            op->value = spec & 0x3Fu;
            return 1;
        case 5: op->mode = CDISASM_VAX_MODE_REGISTER; return 1;
        case 6: op->mode = CDISASM_VAX_MODE_DEFERRED; return 1;
        case 7: op->mode = CDISASM_VAX_MODE_AUTODEC; return 1;
        case 8:
            if (reg != 15u) {
                op->mode = CDISASM_VAX_MODE_AUTOINC;
                return 1;
            }
            op->mode = CDISASM_VAX_MODE_IMMEDIATE;
            if (r->size - r->pos < op->size) return 0;
            memcpy(op->imm, r->code + r->pos, op->size);
            {
                uint32_t i, n = op->size < 8 ? op->size : 8;
                uint64_t lo = 0;
                for (i = 0; i < n; ++i) lo |= (uint64_t)op->imm[i] << (8 * i);
                op->value = (int64_t)lo;
            }
            r->pos += op->size;
            return 1;
        case 9:
            if (reg != 15u) {
                op->mode = CDISASM_VAX_MODE_AUTOINCDEF;
                return 1;
            }
            op->mode = CDISASM_VAX_MODE_ABSOLUTE;
            if (!vax_read(r, 4, &v)) return 0;
            op->value = (int64_t)((uint64_t)v & 0xFFFFFFFFu);
            return 1;
        default: {
            uint32_t n = mode <= 0xBu ? 1u : mode <= 0xDu ? 2u : 4u;
            bool deferred = (mode & 1u) != 0;
            if (!vax_read(r, n, &v)) return 0;
            op->disp_size = (uint8_t)n;
            op->value = v;
            if (reg == 15u) {
                op->mode = deferred ? CDISASM_VAX_MODE_RELDEF : CDISASM_VAX_MODE_RELATIVE;
                op->target = (address + r->pos + (uint64_t)v) & 0xFFFFFFFFu;
            } else {
                op->mode = deferred ? CDISASM_VAX_MODE_DISPDEF : CDISASM_VAX_MODE_DISP;
            }
            return 1;
        }
    }
}

/* Reserved addressing modes and UNPREDICTABLE specifiers (DEC), which objdump prints. */
static int vax_reserved(const cdisasm_vax_operand *op)
{
    if (op->mode == CDISASM_VAX_MODE_INVALID_BASE) return 1;
    if (op->index != CDISASM_VAX_INDEX_NONE && op->index == 15u) return 1;
    if (op->mode == CDISASM_VAX_MODE_LITERAL && op->access != CDISASM_VAX_ACCESS_READ) return 1;
    if (op->mode == CDISASM_VAX_MODE_REGISTER &&
        (op->access == CDISASM_VAX_ACCESS_ADDRESS || (op->reg == 15u) || (op->size > 4 && op->reg >= 14u) || (op->size > 8 && op->reg >= 12u)))
        return 1;
    if (op->mode == CDISASM_VAX_MODE_IMMEDIATE && (op->access == CDISASM_VAX_ACCESS_MODIFY || op->access == CDISASM_VAX_ACCESS_WRITE)) return 1;
    if ((op->mode == CDISASM_VAX_MODE_DEFERRED || op->mode == CDISASM_VAX_MODE_AUTODEC) && op->reg == 15u) return 1;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_vax_decode(cdisasm_vax_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                        const cdisasm_decode_flags *flags, cdisasm_vax_instruction *instruction)
{
    vax_reader r;
    uint32_t opcode, id, i;
    const cdisasm_vax_form *form;
    (void)mode;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cdisasm_vax_cpu_name(cpu_id) || !code || code_size < 1) return 0;
    opcode = code[0];
    r.code = code;
    r.size = code_size;
    r.pos = 1;
    if (opcode == 0xFDu || opcode == 0xFFu) {
        if (code_size < 2) return 0;
        opcode = opcode << 8 | code[1];
        r.pos = 2;
    }
    id = cdisasm_vax_find_form(opcode);
    if (id == 0xFFFFFFFFu) return 0;
    form = &vax_forms[id];
    instruction->address = address;
    instruction->opcode = (uint16_t)opcode;
    instruction->opcode_length = (uint8_t)r.pos;
    instruction->form_id = (uint16_t)id;
    instruction->name_id = form->name_id;
    instruction->flags = form->flags;
    instruction->operand_count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i) {
        cdisasm_vax_operand *op = &instruction->operand[i];
        uint32_t spec;
        op->access = (uint8_t)(form->operand[i] >> 4);
        op->type = (uint8_t)(form->operand[i] & 15u);
        op->size = (uint8_t)cdisasm_vax_type_size(op->type);
        op->index = CDISASM_VAX_INDEX_NONE;
        op->offset = (uint8_t)r.pos;
        if (op->access == CDISASM_VAX_ACCESS_BRANCH) {
            int64_t d;
            uint32_t n = op->type == CDISASM_VAX_TYPE_BYTE ? 1u : 2u;
            if (!vax_read(&r, n, &d)) goto truncated;
            op->mode = CDISASM_VAX_MODE_BRANCH;
            op->disp_size = (uint8_t)n;
            op->value = d;
            op->target = (address + r.pos + (uint64_t)d) & 0xFFFFFFFFu;
            instruction->branch_target = op->target;
        } else {
            if (r.pos >= r.size) goto truncated;
            spec = r.code[r.pos++];
            if ((spec >> 4) == 4u) {
                uint32_t base;
                op->index = (uint8_t)(spec & 15u);
                if (r.pos >= r.size) goto truncated;
                base = r.code[r.pos];
                if ((base >> 4) <= 5u || base == 0x8Fu) {
                    /* objdump: "[invalid base]", the base byte is the next operand */
                    op->mode = CDISASM_VAX_MODE_INVALID_BASE;
                } else {
                    ++r.pos;
                    if (!vax_specifier(&r, address, base, op)) goto truncated;
                }
            } else if (!vax_specifier(&r, address, spec, op)) {
                goto truncated;
            }
            if (vax_reserved(op)) instruction->flags |= CDISASM_VAX_FLAG_RESERVED;
        }
        op->length = (uint8_t)(r.pos - op->offset);
    }
    instruction->length = (uint16_t)r.pos;
    return (uint32_t)r.pos;
truncated:
    memset(instruction, 0, sizeof(*instruction));
    return 0;
}
