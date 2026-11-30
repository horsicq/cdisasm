/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#include "cdisasm/cdisasm_z80.h"
#include <stdio.h>
#include <string.h>
static size_t z_copy(const char *s, char *out, size_t capacity) {
  size_t n = strlen(s);
  if (out && capacity) {
    size_t k = n < capacity - 1 ? n : capacity - 1;
    memcpy(out, s, k);
    out[k] = 0;
  }
  return n;
}
static const cdisasm_z80_form *z_format_form(const cdisasm_z80_instruction *in,
                                             uint32_t options) {
  if (!in || in->status != CDISASM_STATUS_OK ||
      in->form_id >= cdisasm_z80_form_count() || (options & ~3u))
    return NULL;
  if ((options & CDISASM_Z80_FORMAT_INTEL_MNEMONICS) &&
      in->cpu_id != CDISASM_Z80_CPU_8080 && in->cpu_id != CDISASM_Z80_CPU_8085)
    return NULL;
  return &cdisasm_z80_forms()[in->form_id];
}
size_t CDISASM_CALL
cdisasm_z80_format_operand(const cdisasm_z80_instruction *in, uint32_t index,
                           uint32_t options, char *text, size_t capacity) {
  const cdisasm_z80_form *f = z_format_form(in, options);
  const cdisasm_z80_form_operand *r;
  const cdisasm_z80_operand *o;
  char b[128];
  int intel = (options & 2u) != 0;
  if (text && capacity)
    text[0] = 0;
  if (!f || index >= f->operand_count)
    return 0;
  r = &f->operand[index];
  o = &in->operand[index];
  if (intel && r->intel_hidden)
    return 0;
  if (intel && r->intel_text)
    return z_copy(r->intel_text, text, capacity);
  if (r->kind == CDISASM_Z80_OP_LITERAL)
    return z_copy(r->prefix, text, capacity);
  if (r->flags & CDISASM_Z80_OPERAND_RELATIVE)
    snprintf(b, sizeof(b), "0x%0*llx", in->mode == 24 ? 6 : 4, (unsigned long long)o->target);
  else if (r->flags & CDISASM_Z80_OPERAND_INDEXED)
    snprintf(b, sizeof(b), "%s%+lld%s", r->prefix, (long long)o->value,
             r->suffix);
  else if (r->flags & CDISASM_Z80_OPERAND_SIGNED)
    snprintf(b, sizeof(b), "%s%lld%s", r->prefix, (long long)o->value,
             r->suffix);
  else if (!r->bytes)
    snprintf(b, sizeof(b), "%s%lld%s", r->prefix, (long long)o->value,
             r->suffix);
  else
    snprintf(b, sizeof(b), "%s0x%0*llx%s", intel ? "" : r->prefix,
             r->bytes == 3 ? 6 : r->bytes == 2 ? 4 : 2, (unsigned long long)o->raw,
             intel ? "" : r->suffix);
  return z_copy(b, text, capacity);
}
size_t CDISASM_CALL cdisasm_z80_format(const cdisasm_z80_instruction *in,
                                       uint32_t options, char *text,
                                       size_t capacity) {
  const cdisasm_z80_form *f = z_format_form(in, options);
  char b[1024], operand[128];
  size_t used;
  unsigned i, count = 0;
  const char *name;
  if (text && capacity)
    text[0] = 0;
  if (!f)
    return 0;
  name = (options & 2u) ? f->intel_name : cdisasm_z80_name(in->name_id);
  if (!name)
    return 0;
  used = (size_t)snprintf(b, sizeof(b), "%s", name);
  if (f->width_prefix)
    used += (size_t)snprintf(b + used, sizeof(b) - used, ".%s",
        f->width_prefix == 0x40 ? "sis" : f->width_prefix == 0x49 ? "lis" : f->width_prefix == 0x52 ? "sil" : "lil");
  if ((options & 1u) && f->exact_selector) {
    used += (size_t)snprintf(b + used, sizeof(b) - used, ".op");
    for (i = 0; i < f->opcode_count; ++i)
      used += (size_t)snprintf(b + used, sizeof(b) - used, "%02x",
                               f->opcode_bytes[i]);
  }
  for (i = 0; i < f->operand_count; ++i) {
    if ((options & 2u) && f->operand[i].intel_hidden)
      continue;
    if (!cdisasm_z80_format_operand(in, i, options, operand, sizeof(operand)))
      return 0;
    used += (size_t)snprintf(b + used, sizeof(b) - used, "%s%s",
                             count ? ", " : " ", operand);
    ++count;
  }
  return z_copy(b, text, capacity);
}
