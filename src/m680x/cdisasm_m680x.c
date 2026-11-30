/* Copyright (c) 2026 hors<horsicq@gmail.com> */
/* Manufacturer-defined opcode recipes and bounded postbyte interpreters. */
#include "cdisasm/cdisasm_m680x.h"
#include "generated/m680x_aliases.inc"
#include "generated/m680x_forms.inc"
#include "generated/m680x_profiles.inc"
#include <string.h>
static int m_equal(const char *a, const char *b) {
  if (!a || !b)
    return 0;
  for (; *a && *b; ++a, ++b) {
    unsigned x = (unsigned char)*a, y = (unsigned char)*b;
    if (x >= 'A' && x <= 'Z')
      x += 32;
    if (y >= 'A' && y <= 'Z')
      y += 32;
    if (x != y)
      return 0;
  }
  return !*a && !*b;
}
static const cdisasm_m680x_profile *m_cpu(cdisasm_m680x_cpu_id cpu) {
  unsigned i;
  for (i = 0; i < CDISASM_M680X_PROFILE_COUNT; ++i)
    if (m680x_profiles[i].cpu_id == cpu)
      return &m680x_profiles[i];
  return NULL;
}
static int m_context(cdisasm_m680x_cpu_id cpu, uint32_t mode,
                     const cdisasm_decode_flags *flags) {
  unsigned i;
  if (!m_cpu(cpu) || (mode && mode != 16))
    return 0;
  if (flags) {
    if (flags->bitmap[0] & ~CDISASM_M680X_DECODE_BIG_ENDIAN)
      return 0;
    for (i = 1; i < CDISASM_DECODE_FLAGS_BITMAP_COUNT; ++i)
      if (flags->bitmap[i])
        return 0;
  }
  return 1;
}
const char *CDISASM_CALL cdisasm_m680x_cpu_name(cdisasm_m680x_cpu_id cpu) {
  const cdisasm_m680x_profile *p = m_cpu(cpu);
  return p ? p->name : NULL;
}
cdisasm_m680x_cpu_id CDISASM_CALL
cdisasm_m680x_cpu_from_name(const char *name) {
  unsigned i;
  for (i = 0; i < CDISASM_M680X_PROFILE_COUNT; ++i)
    if (m_equal(name, m680x_profiles[i].name))
      return m680x_profiles[i].cpu_id;
  return CDISASM_CPU_UNKNOWN;
}
uint32_t CDISASM_CALL cdisasm_m680x_cpu_mode_mask(cdisasm_m680x_cpu_id cpu) {
  return m_cpu(cpu) ? CDISASM_M680X_MODE_MASK_16 : 0;
}
uint32_t CDISASM_CALL cdisasm_m680x_profile_count(void) {
  return CDISASM_M680X_PROFILE_COUNT;
}
const cdisasm_m680x_profile *CDISASM_CALL cdisasm_m680x_profiles(void) {
  return m680x_profiles;
}
const cdisasm_m680x_profile *CDISASM_CALL cdisasm_m680x_profile_at(uint32_t i) {
  return i < CDISASM_M680X_PROFILE_COUNT ? &m680x_profiles[i] : NULL;
}
uint32_t CDISASM_CALL cdisasm_m680x_form_count(void) {
  return CDISASM_M680X_FORM_COUNT;
}
const cdisasm_m680x_form *CDISASM_CALL cdisasm_m680x_forms(void) {
  return m680x_forms;
}
const char *CDISASM_CALL cdisasm_m680x_name(uint32_t id) {
  return id < CDISASM_M680X_NAME_COUNT ? m680x_names[id] : NULL;
}
const char *CDISASM_CALL cdisasm_m680x_register_name(uint32_t reg) {
  static const char *const names[] = {"",  "a",  "b",  "d",  "x", "y",  "u",
                                      "s", "pc", "cc", "dp", "h", "hx", "sp",
                                      "e", "f", "w", "q", "v", "md", "0"};
  return reg < sizeof(names) / sizeof(names[0]) ? names[reg] : NULL;
}
uint32_t CDISASM_CALL cdisasm_m680x_alias_count(void) {
  return CDISASM_M680X_ALIAS_COUNT;
}
const cdisasm_m680x_alias *CDISASM_CALL cdisasm_m680x_aliases(void) {
  return m680x_aliases;
}
cdisasm_status CDISASM_CALL cdisasm_m680x_cpu_decode_flag_mask(
    cdisasm_m680x_cpu_id cpu, uint32_t mode, cdisasm_decode_flags *flags) {
  if (!flags)
    return CDISASM_STATUS_INVALID_ARGUMENT;
  cdisasm_decode_flags_reset(flags);
  if (!m_context(cpu, mode, NULL))
    return CDISASM_STATUS_INVALID_ARGUMENT;
  flags->bitmap[0] = CDISASM_M680X_DECODE_BIG_ENDIAN;
  return CDISASM_STATUS_OK;
}
static int m_shape(const cdisasm_m680x_form *f) {
  unsigned i, j;
  if (!f || !f->length || f->length > 16 || !f->opcode_count ||
      f->opcode_count > 3 || f->operand_count > 8 || f->postbyte_count > 2 ||
      f->recipe > 12)
    return 0;
  if ((f->recipe == 0) != (f->postbyte_count == 0))
    return 0;
  if (f->recipe && f->recipe != 7 && f->postbyte_count != 1)
    return 0;
  if ((f->recipe == 1 || f->recipe == 4 || f->recipe == 9) &&
      f->recipe_operand >= f->operand_count)
    return 0;
  if ((f->recipe == 2 || f->recipe == 5 || f->recipe == 6 || f->recipe == 8 || f->recipe == 10 || f->recipe == 11) &&
      f->operand_count != 2)
    return 0;
  if ((f->recipe == 12 && f->operand_count != 4) ||
      (f->recipe == 11 && f->recipe_aux > 3))
    return 0;
  if (f->recipe == 3 && f->operand_count != 1)
    return 0;
  for (i = 0; i < f->opcode_count; ++i) {
    if (f->opcode_offsets[i] >= f->length)
      return 0;
    for (j = 0; j < i; ++j)
      if (f->opcode_offsets[i] == f->opcode_offsets[j])
        return 0;
  }
  for (i = 0; i < f->postbyte_count; ++i) {
    if (f->postbyte_offsets[i] >= f->length)
      return 0;
    for (j = 0; j < f->opcode_count; ++j)
      if (f->postbyte_offsets[i] == f->opcode_offsets[j])
        return 0;
    for (j = 0; j < i; ++j)
      if (f->postbyte_offsets[i] == f->postbyte_offsets[j])
        return 0;
  }
  for (i = 0; i < f->operand_count; ++i)
    if (f->operand[i].kind > 6 || f->operand[i].bytes > 4 ||
        f->operand[i].bits > 32 ||
        f->operand[i].offset + f->operand[i].bytes > f->length)
      return 0;
  return 1;
}
int CDISASM_CALL cdisasm_m680x_form_available(
    const cdisasm_m680x_form *f, cdisasm_m680x_cpu_id cpu, uint32_t mode,
    const cdisasm_decode_flags *flags) {
  const cdisasm_m680x_profile *p = m_cpu(cpu);
  return m_shape(f) && p && m_context(cpu, mode, flags) &&
         (f->profile_mask & p->profile_mask) != 0;
}
uint32_t CDISASM_CALL
cdisasm_m680x_form_length(const cdisasm_m680x_form *f, cdisasm_m680x_cpu_id cpu,
                          uint32_t mode, const cdisasm_decode_flags *flags) {
  return cdisasm_m680x_form_available(f, cpu, mode, flags) ? f->length : 0;
}
static void m_reg(cdisasm_m680x_form_operand *o, unsigned reg) {
  memset(o, 0, sizeof(*o));
  o->kind = CDISASM_M680X_OP_REGISTER;
  o->reg = (uint8_t)reg;
  o->bits = (reg == 1 || reg == 2 || reg == 9 || reg == 10 || reg == 14 || reg == 15 || reg == 19 || reg == 20) ? 8 : 16;
  o->size = o->bits;
  o->reg_class = 1;
}
/* M6809PM Table2-1, printed2-3: RR is ignored for PC-relative controls;
 * extended indirect has the uniquely prescribed10011111 postbyte. */
static int m_idx9(cdisasm_m680x_form_operand *o, unsigned pb, unsigned at) {
  static const unsigned regs[] = {4, 5, 6, 7};
  unsigned lo = pb & 15;
  o->index = (uint8_t)regs[(pb >> 5) & 3];
  o->offset = (uint8_t)(at + 1);
  o->bytes = 0;
  o->bits = 0;
  o->fixed_value = 0;
  o->flags = CDISASM_M680X_OPERAND_FIXED;
  o->offset_reg = 0;
  o->update = 0;
  o->indirect = 0;
  o->address_mode = 3;
  if (!(pb & 128)) {
    o->bits = 5;
    o->fixed_value = (int32_t)(pb & 31) - ((pb & 16) ? 32 : 0);
    o->flags |= CDISASM_M680X_OPERAND_SIGNED;
    return 1;
  }
  o->indirect = (uint8_t)((pb >> 4) & 1);
  switch (lo) {
  case 0:
  case 1:
    o->update = (int8_t)(lo + 1);
    if (o->indirect && lo == 0)
      return 0;
    break;
  case 2:
  case 3:
    o->update = (int8_t)(1 - (int)lo);
    o->flags |= CDISASM_M680X_OPERAND_PRE_UPDATE;
    if (o->indirect && lo == 2)
      return 0;
    break;
  case 4:
    break;
  case 5:
    o->offset_reg = 2;
    break;
  case 6:
    o->offset_reg = 1;
    break;
  case 8:
    o->bytes = 1;
    o->bits = 8;
    o->flags = CDISASM_M680X_OPERAND_SIGNED;
    break;
  case 9:
    o->bytes = 2;
    o->bits = 16;
    o->flags = CDISASM_M680X_OPERAND_SIGNED;
    break;
  case 11:
    o->offset_reg = 3;
    break;
  case 12:
  case 13:
    o->index = 8;
    o->bytes = (uint8_t)(lo - 11);
    o->bits = (uint8_t)(o->bytes * 8);
    o->flags = CDISASM_M680X_OPERAND_SIGNED | CDISASM_M680X_OPERAND_RELATIVE;
    o->pc_base = 255;
    break;
  case 15:
    if (pb != 0x9f)
      return 0;
    o->index = 0;
    o->bytes = 2;
    o->bits = 16;
    o->flags = 0;
    break;
  default:
    return 0;
  }
  return 1;
}
/* Burke Second Edition Appendix A pA-13; Simpson/DeKok1994 p26.
 * The W-based controls occupy otherwise reserved 6809 encodings. */
static int m_idx6309(cdisasm_m680x_form_operand *o, unsigned pb, unsigned at) {
  if ((pb & 0x9f) == 0x8f || (pb & 0x9f) == 0x90) {
    unsigned mode = (pb >> 5) & 3;
    if (!m_idx9(o, 0x84, at)) return 0;
    o->index = CDISASM_M680X_REG_W;
    o->indirect = (uint8_t)((pb & 0x10) != 0);
    if (mode == 1) {
      o->bytes = 2; o->bits = 16;
      o->flags = CDISASM_M680X_OPERAND_SIGNED;
    } else if (mode >= 2) {
      o->update = (int8_t)(mode == 2 ? 2 : -2);
      if (mode == 3) o->flags |= CDISASM_M680X_OPERAND_PRE_UPDATE;
    }
    return 1;
  }
  if ((pb & 0x80) && ((pb & 15) == 7 || (pb & 15) == 10 || (pb & 15) == 14)) {
    if (!m_idx9(o, (pb & 0xf0) | 6, at)) return 0;
    o->offset_reg = (uint8_t)((pb & 15) == 7 ? CDISASM_M680X_REG_E :
                            (pb & 15) == 10 ? CDISASM_M680X_REG_F : CDISASM_M680X_REG_W);
    return 1;
  }
  return m_idx9(o, pb, at);
}
/* CPU12RM Rev4 Tables3-2/A-3/A-4, printed33/367–368. */
static int m_idx12(cdisasm_m680x_form_operand *o, unsigned pb, unsigned at,
                   int short_only) {
  static const unsigned regs[] = {4, 5, 13, 8};
  unsigned lo = pb & 7;
  o->offset = (uint8_t)(at + 1);
  o->bytes = 0;
  o->bits = 0;
  o->fixed_value = 0;
  o->flags = CDISASM_M680X_OPERAND_FIXED;
  o->offset_reg = 0;
  o->update = 0;
  o->indirect = 0;
  o->address_mode = 3;
  if ((pb & 0x20) == 0) {
    o->index = (uint8_t)regs[pb >> 6];
    o->bits = 5;
    o->fixed_value = (int32_t)(pb & 31) - ((pb & 16) ? 32 : 0);
    o->flags |= CDISASM_M680X_OPERAND_SIGNED;
  } else if ((pb & 0xc0) != 0xc0) {
    o->index = (uint8_t)regs[pb >> 6];
    o->update = (int8_t)((pb & 8) ? (int)(pb & 15) - 16 : (int)(pb & 7) + 1);
    if (!(pb & 16))
      o->flags |= CDISASM_M680X_OPERAND_PRE_UPDATE;
  } else {
    o->index = (uint8_t)regs[(pb >> 3) & 3];
    if (lo < 4) {
      if (short_only)
        return 0;
      o->bytes = (uint8_t)(lo < 2 ? 1 : 2);
      o->bits = (uint8_t)(lo < 2 ? 9 : 16);
      o->fixed_value = lo == 1 ? -256 : 0;
      o->indirect = (uint8_t)(lo == 3);
      o->flags = CDISASM_M680X_OPERAND_SIGNED;
    } else {
      if (short_only && lo == 7)
        return 0;
      o->offset_reg = (uint8_t)(lo == 4 ? 1 : lo == 5 ? 2 : 3);
      o->indirect = (uint8_t)(lo == 7);
    }
  }
  if (o->index == 8 && !o->offset_reg) {
    o->flags |= CDISASM_M680X_OPERAND_RELATIVE;
    o->pc_base = 255;
  }
  return 1;
}
int CDISASM_CALL cdisasm_m680x_resolve_form(const cdisasm_m680x_form *f,
                                            const uint8_t *pbs, size_t count,
                                            cdisasm_m680x_form *r) {
  unsigned pb, i, at, extra = 0;
  static const unsigned r9[] = {3, 4, 5, 6,  7, 8, 0, 0,
                                1, 2, 9, 10, 0, 0, 0, 0};
  static const unsigned r6309[] = {3,4,5,6,7,8,16,18,1,2,9,10,20,20,14,15};
  static const unsigned r12[] = {1, 2, 9, 0, 3, 4, 5, 13};
  if (!m_shape(f) || !r || count != f->postbyte_count || (count && !pbs))
    return 0;
  *r = *f;
  if (!f->recipe)
    return count == 0;
  pb = pbs[0];
  at = f->postbyte_offsets[0];
  switch (f->recipe) {
  case CDISASM_M680X_RECIPE_INDEX_6309:
    if (!m_idx6309(&r->operand[f->recipe_operand], pb, at)) return 0;
    extra = r->operand[f->recipe_operand].bytes;
    break;
  case CDISASM_M680X_RECIPE_PAIR_6309:
    /* Simpson/DeKok1994 pp4,25: mixed-size selectors and both zero codes
     * are encoded controls. Preserve selectors in .pb exact syntax. */
    m_reg(&r->operand[0], r6309[pb >> 4]);
    m_reg(&r->operand[1], r6309[pb & 15]);
    break;
  case CDISASM_M680X_RECIPE_TFM_6309:
    /* Burke3-139: only D,X,Y,U,S are address registers for TFM. */
    if ((pb >> 4) > 4 || (pb & 15) > 4) return 0;
    m_reg(&r->operand[0], r6309[pb >> 4]);
    m_reg(&r->operand[1], r6309[pb & 15]);
    r->operand[0].update = (int8_t)(f->recipe_aux == 3 ? 0 : f->recipe_aux == 1 ? -1 : 1);
    r->operand[1].update = (int8_t)(f->recipe_aux == 2 ? 0 : f->recipe_aux == 1 ? -1 : 1);
    break;
  case CDISASM_M680X_RECIPE_BIT_6309:
    /* Burke3-23 and Simpson24: RR, source bit, destination bit, direct. */
    if ((pb >> 6) == 3) return 0;
    m_reg(&r->operand[0], (pb >> 6) == 0 ? 9 : (pb >> 6) == 1 ? 1 : 2);
    r->operand[1].fixed_value = (int32_t)((pb >> 3) & 7);
    r->operand[2].fixed_value = (int32_t)(pb & 7);
    break;
  case CDISASM_M680X_RECIPE_INDEX_6809:
    if (!m_idx9(&r->operand[f->recipe_operand], pb, at))
      return 0;
    extra = r->operand[f->recipe_operand].bytes;
    break;
  case CDISASM_M680X_RECIPE_INDEX_CPU12:
    if (!m_idx12(&r->operand[f->recipe_operand], pb, at, f->recipe_aux == 2))
      return 0;
    extra = r->operand[f->recipe_operand].bytes;
    if (f->recipe_aux == 1 && r->operand[f->recipe_operand].indirect) {
      r->operand_count--;
      r->length--;
    }
    break;
  case CDISASM_M680X_RECIPE_PAIR_6809:
    if (!r9[pb >> 4] || !r9[pb & 15] || ((pb >> 4) >= 8) != ((pb & 15) >= 8))
      return 0;
    m_reg(&r->operand[0], r9[pb >> 4]);
    m_reg(&r->operand[1], r9[pb & 15]);
    break;
  case CDISASM_M680X_RECIPE_LIST_6809:
    r->operand[0].fixed_value = (int32_t)pb;
    r->operand[0].flags = CDISASM_M680X_OPERAND_FIXED;
    break;
  case CDISASM_M680X_RECIPE_PAIR_CPU12:
  case CDISASM_M680X_RECIPE_SEX_CPU12: {
    unsigned src = (pb >> 4) & 7, dst = pb & 7;
    int sex = src < 3 && dst >= 4;
    if (!r12[src] || !r12[dst])
      return 0;
    if (f->recipe == CDISASM_M680X_RECIPE_SEX_CPU12) {
      if ((pb & 128) || !sex)
        return 0;
    } else if ((pb & 128) != f->recipe_aux || (!(pb & 128) && sex))
      return 0;
    m_reg(&r->operand[0], r12[src]);
    m_reg(&r->operand[1], r12[dst]);
    break;
  }
  case CDISASM_M680X_RECIPE_LOOP_CPU12:
    if ((pb & 0xe0) != f->recipe_aux || !r12[pb & 7] || (pb & 7) == 2)
      return 0;
    m_reg(&r->operand[0], r12[pb & 7]);
    r->operand[1].fixed_value = (pb & 16) ? -256 : 0;
    break;
  case CDISASM_M680X_RECIPE_MOVE_CPU12: {
    unsigned k = 0;
    for (i = 0; i < r->operand_count; ++i)
      if (r->operand[i].address_mode == 3) {
        if (k >= count ||
            !m_idx12(&r->operand[i], pbs[k], f->postbyte_offsets[k], 1))
          return 0;
        ++k;
      }
    /* Original M68HC12 queue PC, CPU12RM Rev4 Table3-3 p38. */
    for (i = 0; i < r->operand_count; ++i)
      if (r->operand[i].index == 8 && !r->operand[i].offset_reg) {
        int correction;
        if (r->postbyte_count == 2)
          correction = i ? 1 : -1;
        else if (i == 0)
          correction = -2;
        else
          correction = r->operand[0].bytes;
        r->operand[i].pc_base = (uint8_t)((int)r->length + correction);
      }
    break;
  }
  default:
    return 0;
  }
  if (extra) {
    r->length = (uint8_t)(r->length + extra);
    for (i = 0; i < r->operand_count; ++i)
      if (i != f->recipe_operand && r->operand[i].offset > at)
        r->operand[i].offset = (uint8_t)(r->operand[i].offset + extra);
  }
  return r->length <= 16;
}
static int m_match(const cdisasm_m680x_form *f, const uint8_t *code,
                   size_t size, cdisasm_m680x_form *r, int *truncated) {
  unsigned i;
  uint8_t pbs[2];
  for (i = 0; i < f->opcode_count; ++i) {
    if (f->opcode_offsets[i] >= size) {
      *truncated = 1;
      return 0;
    }
    if (code[f->opcode_offsets[i]] != f->opcode_bytes[i])
      return 0;
  }
  for (i = 0; i < f->postbyte_count; ++i) {
    if (f->postbyte_offsets[i] >= size) {
      *truncated = 1;
      return 0;
    }
    pbs[i] = code[f->postbyte_offsets[i]];
  }
  if (!cdisasm_m680x_resolve_form(f, pbs, f->postbyte_count, r))
    return 0;
  if (size < r->length) {
    *truncated = 1;
    return 0;
  }
  return 1;
}
int CDISASM_CALL cdisasm_m680x_form_valid(const cdisasm_m680x_form *f,
                                          cdisasm_m680x_cpu_id cpu,
                                          uint32_t mode,
                                          const cdisasm_decode_flags *flags,
                                          const uint8_t *code, size_t size) {
  cdisasm_m680x_form r;
  int t = 0;
  return code && cdisasm_m680x_form_available(f, cpu, mode, flags) &&
         m_match(f, code, size, &r, &t);
}
uint32_t CDISASM_CALL cdisasm_m680x_form_sample(
    uint32_t id, cdisasm_m680x_cpu_id cpu, uint32_t mode,
    const cdisasm_decode_flags *flags, uint8_t *code, size_t cap) {
  const cdisasm_m680x_form *f;
  cdisasm_m680x_form r;
  uint8_t pbs[2] = {0, 0};
  unsigned i, j, pb;
  if (id >= CDISASM_M680X_FORM_COUNT || !code)
    return 0;
  f = &m680x_forms[id];
  if (!cdisasm_m680x_form_available(f, cpu, mode, flags))
    return 0;
  if (f->postbyte_count) {
    for (pb = 0; pb < 256; ++pb) {
      pbs[0] = (uint8_t)pb;
      if (cdisasm_m680x_resolve_form(f, pbs, f->postbyte_count, &r))
        break;
    }
    if (pb == 256)
      return 0;
  } else if (!cdisasm_m680x_resolve_form(f, NULL, 0, &r))
    return 0;
  if (cap < r.length)
    return 0;
  memset(code, 0, r.length);
  for (i = 0; i < r.opcode_count; ++i)
    code[r.opcode_offsets[i]] = r.opcode_bytes[i];
  for (i = 0; i < r.postbyte_count; ++i)
    code[r.postbyte_offsets[i]] = pbs[i];
  for (i = 0; i < r.operand_count; ++i)
    for (j = 0; j < r.operand[i].bytes; ++j)
      code[r.operand[i].offset + j] = (uint8_t)(j ? 0x34 : 0x12);
  return r.length;
}
uint32_t CDISASM_CALL cdisasm_m680x_decode(cdisasm_m680x_cpu_id cpu,
                                           uint32_t mode, const uint8_t *code,
                                           size_t size, uint64_t address,
                                           const cdisasm_decode_flags *flags,
                                           cdisasm_m680x_instruction *ins) {
  const cdisasm_m680x_profile *p;
  const cdisasm_m680x_form *f = NULL;
  cdisasm_m680x_form r;
  unsigned i, j, k, id = 0, page, slot;
  int truncated = 0;
  if (!ins)
    return 0;
  memset(ins, 0, sizeof(*ins));
  ins->status = CDISASM_STATUS_INVALID_ARGUMENT;
  if (!m_context(cpu, mode, flags) || (!code && size) || address > 65535)
    return 0;
  p = m_cpu(cpu);
  ins->cpu_id = cpu;
  ins->mode = 16;
  ins->address = address;
  if (!size) {
    ins->status = CDISASM_STATUS_END_OF_INPUT;
    return 0;
  }
  page = m680x_prefix_pages[p - m680x_profiles][code[0]];
  if (page && size < 2) {
    ins->status = CDISASM_STATUS_TRUNCATED;
    return 0;
  }
  slot = page * 256 + code[page ? 1 : 0];
  for (k = m680x_dispatch_offsets[slot]; k < m680x_dispatch_offsets[slot + 1];
       ++k) {
    id = m680x_dispatch_forms[k];
    if ((m680x_forms[id].profile_mask & p->profile_mask) &&
        m_match(&m680x_forms[id], code, size, &r, &truncated)) {
      f = &m680x_forms[id];
      break;
    }
  }
  if (!f) {
    /* CPU12RM Table A-5: register code3 is factory-only TMP2/TMP3.
     * The user instruction profile deliberately does not expose factory state.
     */
    if (cpu == CDISASM_M680X_CPU_68HC12 && size >= 2 && code[0] == 0xb7 &&
        (((code[1] >> 4) & 7) == 3 || (code[1] & 7) == 3)) {
      ins->status = CDISASM_STATUS_UNSUPPORTED_INSTRUCTION;
      return 0;
    }
    ins->status = truncated ? CDISASM_STATUS_TRUNCATED
                            : CDISASM_STATUS_INVALID_INSTRUCTION;
    return 0;
  }
  ins->length = r.length;
  ins->form_id = id;
  ins->name_id = r.name_id;
  ins->flags = r.flags;
  ins->operand_count = r.operand_count;
  ins->postbyte_count = r.postbyte_count;
  memcpy(ins->bytes, code, r.length);
  for (i = 0; i < r.postbyte_count; ++i)
    ins->postbytes[i] = code[r.postbyte_offsets[i]];
  for (i = 0; i < r.operand_count; ++i) {
    const cdisasm_m680x_form_operand *s = &r.operand[i];
    cdisasm_m680x_operand *o = &ins->operand[i];
    uint32_t raw = 0;
    int64_t value;
    if (s->bytes) {
      for (j = 0; j < s->bytes; ++j)
        raw = (raw << 8) | code[s->offset + j];
      if (s->bits == 9) {
        raw |= (uint32_t)s->fixed_value & 256u;
        value = (int64_t)(raw & 255) + s->fixed_value;
      } else {
        value = raw;
        if ((s->flags & CDISASM_M680X_OPERAND_SIGNED) && s->bits &&
            (raw & (1u << (s->bits - 1))))
          value -= (INT64_C(1) << s->bits);
      }
    } else {
      value = s->fixed_value;
      raw = s->bits ? (uint32_t)value & (s->bits == 32 ? UINT32_MAX : (1u << s->bits) - 1u) : 0;
    }
    o->raw = raw;
    o->value = value;
    o->type = s->kind;
    o->bits = s->bits;
    o->size = s->size;
    o->reg = s->reg;
    o->index = s->index;
    o->offset_reg = s->offset_reg;
    o->indirect = s->indirect;
    o->address_mode = s->address_mode;
    o->update = s->update;
    o->reg_class = s->reg_class;
    o->flags = s->flags;
    if (s->flags & CDISASM_M680X_OPERAND_RELATIVE) {
      o->pc_base =
          (address + (s->pc_base == 255 ? r.length : s->pc_base)) & 65535u;
      o->target = (o->pc_base + (uint64_t)value) & 65535u;
      o->flags |= CDISASM_M680X_OPERAND_TARGET_KNOWN;
      if (s->kind == CDISASM_M680X_OP_ADDRESS)
        ins->branch_target = o->target;
    } else if (s->kind == CDISASM_M680X_OP_ADDRESS ||
               s->address_mode == CDISASM_M680X_AM_EXTENDED) {
      o->target = raw;
      o->flags |= CDISASM_M680X_OPERAND_TARGET_KNOWN;
      if (s->kind == CDISASM_M680X_OP_ADDRESS)
        ins->branch_target = o->target;
    }
  }
  ins->status = CDISASM_STATUS_OK;
  return ins->length;
}
