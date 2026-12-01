/* Copyright (c) 2026 hors<horsicq@gmail.com> */
/* Finite profile-specific prefix grammar; opt-in additions are community-documented, not manufacturer-documented. */
#include "cdisasm/cdisasm_z80.h"
#include "generated/z80_aliases.inc"
#include "generated/z80_forms.inc"
#include "generated/z80_profiles.inc"
#include <string.h>
static int z_equal(const char *a, const char *b) {
  if (!a || !b)
    return 0;
  for (; *a && *b; ++a, ++b) {
    unsigned x = (unsigned char)*a, y = (unsigned char)*b;
    if (x >= 'A' && x <= 'Z')
      x += 'a' - 'A';
    if (y >= 'A' && y <= 'Z')
      y += 'a' - 'A';
    if (x != y)
      return 0;
  }
  return !*a && !*b;
}
static const cdisasm_z80_profile *z_cpu(cdisasm_z80_cpu_id cpu) {
  uint32_t i;
  for (i = 0; i < CDISASM_Z80_PROFILE_COUNT; ++i)
    if (z80_profiles[i].cpu_id == cpu)
      return &z80_profiles[i];
  return NULL;
}
static int z_ez80(cdisasm_z80_cpu_id cpu) {
  return cpu == CDISASM_Z80_CPU_EZ80 || cpu == CDISASM_Z80_CPU_EZ80_ADL;
}
static uint64_t z_supported_flags(cdisasm_z80_cpu_id cpu) {
  return cpu == CDISASM_Z80_CPU_Z80 || cpu == CDISASM_Z80_CPU_Z80_UNDOC
             ? CDISASM_Z80_DECODE_UNDOCUMENTED : 0;
}
static const cdisasm_z80_profile *z_decode_profile(cdisasm_z80_cpu_id cpu,
                                                   uint32_t mode,
                                                   const cdisasm_decode_flags *flags) {
  unsigned i;
  if (mode && mode != 16 && !(z_ez80(cpu) && mode == 24))
    return NULL;
  if (flags) {
    if (flags->bitmap[0] & ~z_supported_flags(cpu))
      return NULL;
    for (i = 1; i < CDISASM_DECODE_FLAGS_BITMAP_COUNT; ++i)
      if (flags->bitmap[i])
        return NULL;
    if (flags->bitmap[0] & CDISASM_Z80_DECODE_UNDOCUMENTED)
      cpu = CDISASM_Z80_CPU_Z80_UNDOC;
  }
  return z_cpu(cpu);
}
const char *CDISASM_CALL cdisasm_z80_cpu_name(cdisasm_z80_cpu_id cpu) {
  const cdisasm_z80_profile *p = z_cpu(cpu);
  return p ? p->name : NULL;
}
cdisasm_z80_cpu_id CDISASM_CALL cdisasm_z80_cpu_from_name(const char *name) {
  uint32_t i;
  for (i = 0; i < CDISASM_Z80_PROFILE_COUNT; ++i)
    if (z_equal(name, z80_profiles[i].name))
      return z80_profiles[i].cpu_id;
  for (i = 0; i < sizeof(z80_cpu_aliases) / sizeof(z80_cpu_aliases[0]); ++i)
    if (z_equal(name, z80_cpu_aliases[i].name))
      return z80_cpu_aliases[i].cpu;
  return CDISASM_CPU_UNKNOWN;
}
uint32_t CDISASM_CALL cdisasm_z80_cpu_mode_mask(cdisasm_z80_cpu_id cpu) {
  return z_cpu(cpu) ? CDISASM_Z80_MODE_MASK_16 | (z_ez80(cpu) ? CDISASM_Z80_MODE_MASK_24 : 0u) : 0;
}
uint32_t CDISASM_CALL cdisasm_z80_profile_count(void) {
  return CDISASM_Z80_PROFILE_COUNT;
}
const cdisasm_z80_profile *CDISASM_CALL cdisasm_z80_profiles(void) {
  return z80_profiles;
}
const cdisasm_z80_profile *CDISASM_CALL cdisasm_z80_profile_at(uint32_t i) {
  return i < CDISASM_Z80_PROFILE_COUNT ? &z80_profiles[i] : NULL;
}
uint32_t CDISASM_CALL cdisasm_z80_form_count(void) {
  return CDISASM_Z80_FORM_COUNT;
}
const cdisasm_z80_form *CDISASM_CALL cdisasm_z80_forms(void) {
  return z80_forms;
}
const char *CDISASM_CALL cdisasm_z80_name(uint32_t i) {
  return i < CDISASM_Z80_NAME_COUNT ? z80_names[i] : NULL;
}
uint32_t CDISASM_CALL cdisasm_z80_alias_count(void) { return sizeof(z80_aliases) / sizeof(z80_aliases[0]); }
const cdisasm_z80_alias *CDISASM_CALL cdisasm_z80_aliases(void) { return z80_aliases; }
cdisasm_status CDISASM_CALL cdisasm_z80_cpu_decode_flag_mask(
    cdisasm_z80_cpu_id cpu, uint32_t mode, cdisasm_decode_flags *flags) {
  if (!flags)
    return CDISASM_STATUS_INVALID_ARGUMENT;
  cdisasm_decode_flags_reset(flags);
  if (!z_decode_profile(cpu, mode, NULL))
    return CDISASM_STATUS_INVALID_ARGUMENT;
  flags->bitmap[0] = z_supported_flags(cpu);
  return CDISASM_STATUS_OK;
}
static int z_form_matches_profile(const cdisasm_z80_form *form,
                                  const cdisasm_z80_profile *profile,
                                  uint32_t mode) {
  return (form->profile_mask & profile->profile_mask) != 0 &&
         (!form->mode || form->mode == (mode ? mode : profile->mode));
}
int CDISASM_CALL cdisasm_z80_form_available(const cdisasm_z80_form *f,
                                            cdisasm_z80_cpu_id cpu,
                                            uint32_t mode,
                                            const cdisasm_decode_flags *flags) {
  const cdisasm_z80_profile *profile = z_decode_profile(cpu, mode, flags);
  return f && profile && z_form_matches_profile(f, profile, mode);
}
static uint32_t z_encoded_length(const cdisasm_z80_form *form) {
  return form->length <= CDISASM_Z80_MAX_LENGTH ? form->length : 0;
}
uint32_t CDISASM_CALL
cdisasm_z80_form_length(const cdisasm_z80_form *f, cdisasm_z80_cpu_id cpu,
                        uint32_t mode, const cdisasm_decode_flags *flags) {
  return cdisasm_z80_form_available(f, cpu, mode, flags) ? z_encoded_length(f) : 0;
}
static int z_form_matches_bytes(const cdisasm_z80_form *f,
                                const uint8_t *code, size_t size) {
  unsigned i;
  uint32_t n = z_encoded_length(f);
  if (!code || !n || size < n || f->opcode_count > sizeof(f->opcode_bytes))
    return 0;
  for (i = 0; i < f->opcode_count; ++i)
    if (f->opcode_offsets[i] >= n ||
        code[f->opcode_offsets[i]] != f->opcode_bytes[i])
      return 0;
  return 1;
}
int CDISASM_CALL cdisasm_z80_form_valid(const cdisasm_z80_form *f,
                                        cdisasm_z80_cpu_id cpu, uint32_t mode,
                                        const cdisasm_decode_flags *flags,
                                        const uint8_t *code, size_t size) {
  return cdisasm_z80_form_available(f, cpu, mode, flags) &&
         z_form_matches_bytes(f, code, size);
}
uint32_t CDISASM_CALL cdisasm_z80_form_sample(uint32_t id,
                                              cdisasm_z80_cpu_id cpu,
                                              uint32_t mode,
                                              const cdisasm_decode_flags *flags,
                                              uint8_t *code, size_t capacity) {
  unsigned i, j;
  uint32_t n;
  const cdisasm_z80_form *f;
  if (id >= CDISASM_Z80_FORM_COUNT || !code)
    return 0;
  f = &z80_forms[id];
  n = cdisasm_z80_form_length(f, cpu, mode, flags);
  if (!n || capacity < n)
    return 0;
  memset(code, 0, n);
  for (i = 0; i < f->opcode_count; ++i)
    code[f->opcode_offsets[i]] = f->opcode_bytes[i];
  for (i = 0; i < f->operand_count; ++i)
    for (j = 0; j < f->operand[i].bytes; ++j)
      code[f->operand[i].offset + j] =
          (uint8_t)((f->operand[i].flags & CDISASM_Z80_OPERAND_SIGNED)
                        ? 0xfe
                        : (j ? 0x34 : 0x12));
  return n;
}
uint32_t CDISASM_CALL cdisasm_z80_decode(cdisasm_z80_cpu_id cpu, uint32_t mode,
                                         const uint8_t *code, size_t size,
                                         uint64_t address,
                                         const cdisasm_decode_flags *flags,
                                         cdisasm_z80_instruction *ins) {
  const cdisasm_z80_profile *p;
  const cdisasm_z80_form *f = NULL;
  unsigned page = 0, op, i, j, slot, id = 0, start = 0, width_prefix = 0;
  uint64_t address_mask;
  int z80;
  if (!ins)
    return 0;
  memset(ins, 0, sizeof(*ins));
  ins->status = CDISASM_STATUS_INVALID_ARGUMENT;
  p = z_decode_profile(cpu, mode, flags);
  if (!p || (!code && size))
    return 0;
  mode = mode ? mode : p->mode;
  address_mask = mode == 24 ? UINT64_C(0xffffff) : UINT64_C(0xffff);
  if (address > address_mask) return 0;
  ins->cpu_id = cpu;
  ins->state = flags ? flags->bitmap[0] : 0;
  ins->mode = mode;
  ins->address = address;
  if (!size) {
    ins->status = CDISASM_STATUS_END_OF_INPUT;
    return 0;
  }
  z80 = cpu == CDISASM_Z80_CPU_Z80 || cpu == CDISASM_Z80_CPU_Z80_UNDOC || cpu == CDISASM_Z80_CPU_Z180 ||
        cpu == CDISASM_Z80_CPU_HD64180 || z_ez80(cpu);
  op = code[0];
  if (z_ez80(cpu) && (op == 0x40 || op == 0x49 || op == 0x52 || op == 0x5b)) {
    width_prefix = op; start = 1;
    if (size == 1) goto truncated;
    op = code[start];
    if (op == 0x40 || op == 0x49 || op == 0x52 || op == 0x5b) {
      ins->status = CDISASM_STATUS_UNSUPPORTED_INSTRUCTION; return 0;
    }
  }
  if ((z80 || cpu == CDISASM_Z80_CPU_SM83) && op == 0xcb) {
    page = 1;
    if (size < start + 2)
      goto truncated;
    op = code[start + 1];
  } else if (z80 && (op == 0xed || op == 0xdd || op == 0xfd)) {
    page = op == 0xed ? 2 : op == 0xdd ? 3 : 4;
    if (size < start + 2)
      goto truncated;
    op = code[start + 1];
    if (page >= 3 && op == 0xcb) {
      page += 2;
      if (size < start + 4)
        goto truncated;
      op = code[start + 3];
    }
  }
  slot = page * 256 + op;
  for (i = z80_dispatch_offsets[slot];
       (z80_legal_next[p - z80_profiles][page][op / 8] & (1u << (op % 8))) &&
       i < z80_dispatch_offsets[slot + 1];
       ++i) {
    id = z80_dispatch_forms[i];
    if (z80_forms[id].width_prefix == width_prefix &&
        z_form_matches_profile(&z80_forms[id], p, mode)) {
      f = &z80_forms[id];
      break;
    }
  }
  if (!f) {
    ins->status = (width_prefix || page >= 3 || (p->cpu_id == CDISASM_Z80_CPU_Z80_UNDOC && page == 2) || (page == 1 && op >= 0x30 && op <= 0x37 && z80))
                      ? CDISASM_STATUS_UNSUPPORTED_INSTRUCTION
                      : CDISASM_STATUS_INVALID_INSTRUCTION;
    return 0;
  }
  if (size < f->length)
    goto truncated;
  if (!z_form_matches_bytes(f, code, size)) {
    ins->status = CDISASM_STATUS_INVALID_INSTRUCTION;
    return 0;
  }
  ins->length = f->length;
  ins->form_id = id;
  ins->name_id = f->name_id;
  ins->flags = f->flags;
  ins->operand_count = f->operand_count;
  memcpy(ins->bytes, code, f->length);
  for (i = 0; i < f->operand_count; ++i) {
    const cdisasm_z80_form_operand *r = &f->operand[i];
    cdisasm_z80_operand *o = &ins->operand[i];
    o->type = r->kind == CDISASM_Z80_OP_LITERAL ? r->literal_type : r->kind;
    o->bits = (uint8_t)(r->bytes * 8);
    o->reg = r->reg;
    o->index = r->index;
    o->indirect = r->indirect;
    o->flags = r->flags;
    o->address_mode = r->address_mode;
    o->size = r->size;
    o->update = r->update;
    o->reg_class = r->reg_class;
    if (r->kind == CDISASM_Z80_OP_LITERAL &&
        r->literal_type == CDISASM_Z80_OP_REGISTER)
      o->bits = r->reg_class;
    o->raw = (uint32_t)r->fixed_value;
    for (j = 0; j < r->bytes; ++j)
      o->raw |= (uint32_t)code[r->offset + j] << (j * 8);
    o->value = o->raw;
    if (r->bytes && (r->flags & CDISASM_Z80_OPERAND_SIGNED) &&
        (o->raw & (UINT32_C(1) << (o->bits - 1))))
      o->value = (int64_t)o->raw - (INT64_C(1) << o->bits);
    if (r->flags & CDISASM_Z80_OPERAND_RELATIVE) {
      o->pc_base = (address + (r->pc_base == CDISASM_Z80_PC_END ? f->length
                                                                : r->pc_base)) &
                   address_mask;
      o->target = (uint64_t)((int64_t)o->pc_base + o->value) & address_mask;
      o->flags |= CDISASM_Z80_OPERAND_TARGET_KNOWN;
      ins->branch_target = o->target;
    } else if (r->kind == CDISASM_Z80_OP_MEMORY &&
               r->address_mode == CDISASM_Z80_AM_HIGH_IO) {
      o->target = UINT64_C(0xff00) + o->raw;
      o->flags |= CDISASM_Z80_OPERAND_TARGET_KNOWN;
    } else if (r->kind == CDISASM_Z80_OP_MEMORY &&
               r->address_mode == CDISASM_Z80_AM_ABSOLUTE) {
      o->target = o->raw;
      o->flags |= CDISASM_Z80_OPERAND_TARGET_KNOWN;
    } else if (r->kind == CDISASM_Z80_OP_ADDRESS) {
      o->target = o->raw;
      o->flags |= CDISASM_Z80_OPERAND_TARGET_KNOWN;
      ins->branch_target = o->target;
    }
    if (z_ez80(cpu) && (o->flags & CDISASM_Z80_OPERAND_TARGET_KNOWN)) {
      int data_short = width_prefix ? (width_prefix == 0x40 || width_prefix == 0x52) : mode == 16;
      int needs_mbase = (r->flags & CDISASM_Z80_OPERAND_RELATIVE) ? mode == 16 :
          r->kind == CDISASM_Z80_OP_MEMORY ? data_short :
          r->kind == CDISASM_Z80_OP_ADDRESS ? (r->bytes ? r->bytes == 2 : data_short) : 0;
      if (needs_mbase) {
        o->target &= UINT64_C(0xffff);
        o->flags = (uint16_t)((o->flags & ~CDISASM_Z80_OPERAND_TARGET_KNOWN) | CDISASM_Z80_OPERAND_MBASE_DEPENDENT);
        if (r->kind == CDISASM_Z80_OP_ADDRESS) ins->branch_target = o->target;
      }
    }
  }
  ins->status = CDISASM_STATUS_OK;
  return f->length;
truncated:
  ins->status = CDISASM_STATUS_TRUNCATED;
  return 0;
}
