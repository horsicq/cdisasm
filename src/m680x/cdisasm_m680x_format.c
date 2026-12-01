/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#include "cdisasm/cdisasm_m680x.h"
#include <stdio.h>
#include <string.h>
static size_t m_copy(char *dst, size_t cap, const char *src) {
  size_t n = strlen(src);
  if (dst && cap) {
    size_t k = n < cap - 1 ? n : cap - 1;
    memcpy(dst, src, k);
    dst[k] = 0;
  }
  return n;
}
static int m_valid(const cdisasm_m680x_instruction *i, uint32_t opt) {
  return i && i->status == CDISASM_STATUS_OK &&
         i->form_id < cdisasm_m680x_form_count() &&
         i->operand_count <= CDISASM_M680X_MAX_OPERANDS &&
         i->postbyte_count <= sizeof(i->postbytes) && i->length <= CDISASM_M680X_MAX_LENGTH &&
         !(opt & ~CDISASM_M680X_FORMAT_EXACT_ENCODING) &&
         cdisasm_m680x_name(i->name_id);
}
static size_t m_format_operand(const cdisasm_m680x_operand *o, cdisasm_m680x_cpu_id cpu,
                               char *text, size_t cap) {
  char b[256] = {0}, val[64] = {0}, inner[160] = {0};
  const char *reg, *offreg;
  size_t n = 0;
  unsigned k;
  reg = cdisasm_m680x_register_name(o->index);
  offreg = cdisasm_m680x_register_name(o->offset_reg);
  if (!reg || !offreg)
    return m_copy(text, cap, "");
  if (o->flags & CDISASM_M680X_OPERAND_RELATIVE)
    snprintf(val, sizeof(val), "$%04x", (unsigned)o->target);
  else if (o->flags & CDISASM_M680X_OPERAND_SIGNED)
    snprintf(val, sizeof(val), "%lld", (long long)o->value);
  else
    snprintf(val, sizeof(val), "$%0*x", o->bits > 16 ? 8 : o->bits > 8 ? 4 : 2, (unsigned)o->raw);
  if (o->type == CDISASM_M680X_OP_REGISTER) {
    const char *r = cdisasm_m680x_register_name(o->reg);
    if (!r || o->reg == CDISASM_M680X_REG_NONE)
      return m_copy(text, cap, "");
    snprintf(b, sizeof(b), "%s%s", r, o->update > 0 ? "+" : o->update < 0 ? "-" : "");
  } else if (o->type == CDISASM_M680X_OP_REGLIST) {
    static const unsigned regs[] = {9, 1, 2, 10, 4, 5, 0, 8};
    for (k = 0; k < 8; ++k)
      if (o->raw & (1u << k)) {
        const char *r = cdisasm_m680x_register_name(
            k == 6 ? (o->index == 7 ? 6 : 7) : regs[k]);
        n += (size_t)snprintf(b + n, sizeof(b) - n, "%s%s", n ? "," : "", r);
      }
    if (!n)
      snprintf(b, sizeof(b), "0");
  } else if (o->type == CDISASM_M680X_OP_BIT)
    snprintf(b, sizeof(b), "%u", (unsigned)o->raw);
  else if (o->type == CDISASM_M680X_OP_IMMEDIATE)
    snprintf(b, sizeof(b), "#%s", val);
  else if (o->address_mode == CDISASM_M680X_AM_INDEXED) {
    if (o->update) {
      if (cpu == CDISASM_M680X_CPU_68HC12) {
        unsigned u = (unsigned)(o->update < 0 ? -o->update : o->update);
        char sign = o->update < 0 ? '-' : '+';
        if (o->flags & CDISASM_M680X_OPERAND_PRE_UPDATE)
          snprintf(inner, sizeof(inner), "%u,%c%s", u, sign, reg);
        else
          snprintf(inner, sizeof(inner), "%u,%s%c", u, reg, sign);
      } else {
        const char *sign = o->update < 0 ? (o->update == -2 ? "--" : "-")
                                         : (o->update == 2 ? "++" : "+");
        if (o->flags & CDISASM_M680X_OPERAND_PRE_UPDATE)
          snprintf(inner, sizeof(inner), ",%s%s", sign, reg);
        else
          snprintf(inner, sizeof(inner), "%s,%s%s", o->bits ? val : "", reg,
                   sign);
      }
    } else if (o->offset_reg)
      snprintf(inner, sizeof(inner), "%s,%s", offreg, reg);
    else if (o->index)
      snprintf(inner, sizeof(inner), "%s,%s", o->bits ? val : "", reg);
    else
      snprintf(inner, sizeof(inner), "%s", val);
    snprintf(b, sizeof(b), o->indirect ? "[%s]" : "%s", inner);
  } else if (o->address_mode == CDISASM_M680X_AM_DIRECT)
    snprintf(b, sizeof(b), "<%s", val);
  else if (o->address_mode == CDISASM_M680X_AM_EXTENDED)
    snprintf(b, sizeof(b), ">%s", val);
  else
    snprintf(b, sizeof(b), "%s", val);
  return m_copy(text, cap, b);
}
size_t CDISASM_CALL
cdisasm_m680x_format_operand(const cdisasm_m680x_instruction *ins, uint32_t idx,
                             uint32_t options, char *text, size_t cap) {
  if (!m_valid(ins, options) || idx >= ins->operand_count)
    return m_copy(text, cap, "");
  return m_format_operand(&ins->operand[idx], ins->cpu_id, text, cap);
}
size_t CDISASM_CALL cdisasm_m680x_format(const cdisasm_m680x_instruction *ins,
                                         uint32_t options, char *text,
                                         size_t cap) {
  char b[2048], o[256];
  size_t n;
  unsigned k;
  const cdisasm_m680x_form *f;
  if (!m_valid(ins, options))
    return m_copy(text, cap, "");
  f = &cdisasm_m680x_forms()[ins->form_id];
  n = (size_t)snprintf(b, sizeof(b), "%s", cdisasm_m680x_name(ins->name_id));
  if (options & CDISASM_M680X_FORMAT_EXACT_ENCODING) {
    n += (size_t)snprintf(b + n, sizeof(b) - n, ".op");
    for (k = 0; k < f->opcode_count; ++k)
      n += (size_t)snprintf(b + n, sizeof(b) - n, "%02x", f->opcode_bytes[k]);
    if (ins->postbyte_count) {
      n += (size_t)snprintf(b + n, sizeof(b) - n, ".pb");
      for (k = 0; k < ins->postbyte_count; ++k)
        n += (size_t)snprintf(b + n, sizeof(b) - n, "%02x", ins->postbytes[k]);
    }
  }
  for (k = 0; k < ins->operand_count; ++k) {
    if (!m_format_operand(&ins->operand[k], ins->cpu_id, o, sizeof(o)))
      return m_copy(text, cap, "");
    n += (size_t)snprintf(b + n, sizeof(b) - n, "%s%s", k ? "," : " ", o);
  }
  return m_copy(text, cap, b);
}
