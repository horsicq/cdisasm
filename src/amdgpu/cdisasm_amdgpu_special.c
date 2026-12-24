/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * AMDGPU special operands (s_waitcnt counters, hwreg(), sendmsg(), gpr_idx())
 * and instruction flags. */
#include "cdisasm_amdgpu_internal.h"

#include <stdio.h>
#include <string.h>

enum { SP_NONE, SP_HWREG, SP_SENDMSG, SP_GPRIDX, SP_WAITCNT, SP_SMEM_OFF, SP_FLAT_VADDR, SP_MUBUF_VADDR, SP_MIMG_VDATA, SP_FLAT_VDST, SP_ATTR, SP_VOP3_ATTR, SP_SWIZZLE, SP_MUBUF_VDATA, SP_FLAT_VDST_GLC, SP_EXP_SRC, SP_LDS_COMMA, SP_INTERP_HIGH, SP_DPP8, SP_MIMG_VADDR, SP_DEPCTR, SP_UCVER };

/* ISA generation of a CPU id, times 10 (gfx10.1 = 101, gfx10.3 = 103). */
static const uint8_t amdgpu_gen10[CDISASM_AMDGPU_CPU_COUNT] = {60, 70, 80, 90, 90, 90, 101, 103, 110, 120};

static uint32_t amdgpu_bits(const cdisasm_amdgpu_instruction *in, uint32_t pos, uint32_t width)
{
    uint64_t q = (uint64_t)in->dword[pos / 32] | ((pos / 32 + 1 < CDISASM_AMDGPU_MAX_DWORDS ? (uint64_t)in->dword[pos / 32 + 1] : 0) << 32);
    return (uint32_t)((q >> (pos % 32)) & ((1ull << width) - 1u));
}

/* A field by role (0 when the encoding has no such field on the CPU). */
static uint32_t amdgpu_role(const cdisasm_amdgpu_instruction *in, uint32_t role)
{
    uint16_t f = amdgpu_roles[in->cpu][in->encoding][role];
    return f ? amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, f - 1u) : 0u;
}

static int amdgpu_has_role(const cdisasm_amdgpu_instruction *in, uint32_t role)
{
    return amdgpu_roles[in->cpu][in->encoding][role] != 0;
}

static size_t amdgpu_vregs_p(char p, uint32_t r, uint32_t w, char *out, size_t cap)
{
    if (w <= 1 || r + w > 256u) return (size_t)snprintf(out, cap, "%c%u", p, (unsigned)r);
    return (size_t)snprintf(out, cap, "%c[%u:%u]", p, (unsigned)r, (unsigned)(r + w - 1u));
}

static size_t amdgpu_vregs(uint32_t r, uint32_t w, char *out, size_t cap)
{
    return amdgpu_vregs_p('v', r, w, out, cap);
}

/* CDNA (gfx90a, gfx942): the memory encodings' acc bit makes the data registers AGPRs;
 * the bit is tfe (MUBUF/MTBUF/MIMG) or nv (FLAT) elsewhere. */
static int amdgpu_cdna(const cdisasm_amdgpu_instruction *in)
{
    return in->cpu == 4u || in->cpu == 5u;
}

static uint32_t amdgpu_acc_bit(const cdisasm_amdgpu_instruction *in)
{
    if (!amdgpu_cdna(in)) return 0;
    switch (in->encoding) {
        case CDISASM_AMDGPU_ENC_MUBUF:
        case CDISASM_AMDGPU_ENC_MTBUF:
        case CDISASM_AMDGPU_ENC_FLAT:
        case CDISASM_AMDGPU_ENC_GLOBAL:
        case CDISASM_AMDGPU_ENC_SCRATCH: return amdgpu_bits(in, 55, 1);
        case CDISASM_AMDGPU_ENC_MIMG: return amdgpu_bits(in, 16, 1);
        default: return 0;
    }
}

/* tfe of MUBUF/MTBUF (bit 55); 0 on CDNA */
static uint32_t amdgpu_tfe55(const cdisasm_amdgpu_instruction *in)
{
    return amdgpu_cdna(in) ? 0u : amdgpu_role(in, AMDGPU_R_TFE);
}

static size_t amdgpu_data_regs(const cdisasm_amdgpu_instruction *in, uint32_t r, uint32_t w, char *out, size_t cap)
{
    return amdgpu_vregs_p(amdgpu_acc_bit(in) ? 'a' : 'v', r, w, out, cap);
}

static size_t amdgpu_sreg(const cdisasm_amdgpu_instruction *in, uint32_t code, char *out, size_t cap)
{
    const char *n = amdgpu_reg_name(in->cpu, code, 1);
    return n ? (size_t)snprintf(out, cap, "%s", n) : 0;
}

/* signed offset printed as 0x / -0x */
static size_t amdgpu_shex(uint32_t v, uint32_t bits, const char *prefix, char *out, size_t cap)
{
    if ((v >> (bits - 1u)) & 1u) return (size_t)snprintf(out, cap, "%s-0x%x", prefix, (unsigned)((1u << bits) - v));
    return (size_t)snprintf(out, cap, "%s0x%x", prefix, (unsigned)v);
}

/* MIMG (gfx10+): the address operand of the form (value, registers); 0 when the form has none.
 * *fallback: LLVM decodes the operands as single registers (a range past v255, an address size the dim cannot have). */
static uint32_t amdgpu_mimg_addr(const cdisasm_amdgpu_instruction *in, uint32_t *value, uint32_t *fallback, uint32_t *fallback_width)
{
    const uint16_t *t = amdgpu_templates[cdisasm_amdgpu_forms()[in->form_id].template_id];
    *value = 0, *fallback = 0, *fallback_width = 1;
    for (; *t != AMDGPU_T_END; t += cdisasm_amdgpu_item_size(t)) {
        if (*t == AMDGPU_T_SPECIAL && (t[1] & 0xFFu) == SP_MIMG_VADDR) {
            uint32_t pw = t[1] >> 8, dim = amdgpu_role(in, AMDGPU_R_DIM) & 7u;
            uint32_t k = dim + (amdgpu_role(in, AMDGPU_R_A16) ? 8u : 0u), w = (uint32_t)((amdgpu_mimg_widths[pw][0] >> (4u * k)) & 15u);
            *value = amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, t[2] - 1u);
            *fallback = (uint32_t)((amdgpu_mimg_widths[pw][1] >> (dim + (amdgpu_role(in, AMDGPU_R_A16) ? 16u : 0u))) & 1u);
            *fallback_width = (uint32_t)((amdgpu_mimg_widths[pw][1] >> 8) & 15u);
            if (!*fallback_width) *fallback_width = 1;
            /* gather4 with d16 and tfe: LLVM has no opcode variant for the data size and falls back */
            if (!strncmp(amdgpu_names[in->name_id], "image_gather4", 13) && amdgpu_role(in, AMDGPU_R_D16) && amdgpu_role(in, AMDGPU_R_TFE)) *fallback = 1;
            return w ? w : 1u;
        }
    }
    return 0;
}

/* vdata width: per-form widths by dmask (from the probe), d16 packs two per register, tfe adds one */
static uint32_t amdgpu_mimg_width_base(const cdisasm_amdgpu_instruction *in, uint32_t table)
{
    uint32_t dmask = amdgpu_role(in, AMDGPU_R_DMASK), w;
    uint32_t tfe = amdgpu_cdna(in) ? 0u : amdgpu_role(in, AMDGPU_R_TFE);
    uint32_t d16 = amdgpu_role(in, AMDGPU_R_D16);
    uint32_t r = amdgpu_role(in, AMDGPU_R_VDATA), n = 0, d;
    for (d = dmask; d; d &= d - 1u) ++n;
    if (!n) n = 1;
    w = (uint32_t)((amdgpu_mimg_widths[table][0] >> (4u * dmask)) & 15u);
    if (!strncmp(amdgpu_names[in->name_id], "image_gather4", 13) && d16 && amdgpu_gen10[in->cpu] >= 90) w = 2; /* LLVM: no tfe slot */
    else if (w == n || !strncmp(amdgpu_names[in->name_id], "image_gather4", 13)) {
        if (d16 && amdgpu_gen10[in->cpu] >= 90) w = (w + 1u) / 2u;
        w += tfe;
        /* atomics other than cmpswap have no 4-register data class: LLVM falls back to the dmask-1 class */
        if (w > 3u && !strncmp(amdgpu_names[in->name_id], "image_atomic", 12) && !strstr(amdgpu_names[in->name_id], "cmpswap"))
            w = (uint32_t)amdgpu_mimg_widths[table][1];
    }
    (void)r;
    return w;
}

static uint32_t amdgpu_mimg_width(const cdisasm_amdgpu_instruction *in, uint32_t table)
{
    uint32_t r = amdgpu_role(in, AMDGPU_R_VDATA), w = amdgpu_mimg_width_base(in, table);
    /* a range past v255: LLVM keeps the form's own (dmask 1) register class */
    if (r + w > 256u) w = (uint32_t)amdgpu_mimg_widths[table][1];
    else {
        uint32_t av = 0, afb = 0, afw = 1, aw = amdgpu_mimg_addr(in, &av, &afb, &afw);
        if (aw && (afb || av + aw > 256u)) w = (uint32_t)amdgpu_mimg_widths[table][1];
    }
    return w;
}

static size_t amdgpu_swizzle(uint32_t v, uint32_t gen, char *out, size_t cap)
{
    uint32_t a = v & 31u, o = (v >> 5) & 31u, x = (v >> 10) & 31u, b, sz;
    char perm[6] = {0};
    if (!v) return 0;
    if (v & 0x8000u) {
        if (gen < 90 && (v & 0x4000u)) return (size_t)snprintf(out, cap, " offset:%u", (unsigned)v); /* FFT, ROTATE: gfx9+ */
        if ((v & 0xE000u) == 0xE000u) return (size_t)snprintf(out, cap, " offset:swizzle(FFT,%u)", (unsigned)(v & 31u));
        if (v & 0x4000u) return (size_t)snprintf(out, cap, " offset:swizzle(ROTATE,%u,%u)", (unsigned)((v >> 10) & 1u), (unsigned)((v >> 5) & 31u));
        if (v & 0x7F00u) return (size_t)snprintf(out, cap, " offset:%u", (unsigned)v);
        return (size_t)snprintf(out, cap, " offset:swizzle(QUAD_PERM,%u,%u,%u,%u)", (unsigned)(v & 3u), (unsigned)((v >> 2) & 3u),
                                (unsigned)((v >> 4) & 3u), (unsigned)((v >> 6) & 3u));
    }
    if (!x)
        for (sz = 2; sz <= 32; sz <<= 1)
            if (a == (~(sz - 1u) & 31u) && o < sz) return (size_t)snprintf(out, cap, " offset:swizzle(BROADCAST,%u,%u)", (unsigned)sz, (unsigned)o);
    if (a == 31u && !o) {
        if (x == 1 || x == 2 || x == 4 || x == 8 || x == 16) return (size_t)snprintf(out, cap, " offset:swizzle(SWAP,%u)", (unsigned)x);
        if (x == 3 || x == 7 || x == 15 || x == 31) return (size_t)snprintf(out, cap, " offset:swizzle(REVERSE,%u)", (unsigned)(x + 1u));
    }
    for (b = 0; b < 5; ++b) {
        uint32_t ab = (a >> (4u - b)) & 1u, ob = (o >> (4u - b)) & 1u, xb = (x >> (4u - b)) & 1u;
        perm[b] = ob ? (char)('0' + (1u ^ xb)) : ab ? (xb ? 'i' : 'p') : (char)('0' + xb);
    }
    perm[5] = 0;
    return (size_t)snprintf(out, cap, " offset:swizzle(BITMASK_PERM,\"%s\")", perm);
}

int amdgpu_special_valid(const cdisasm_amdgpu_instruction *in, uint32_t printer, uint32_t field, uint32_t ndw)
{
    char tmp[64] = {0};
    (void)field;
    (void)ndw;
    switch (printer & 0xFFu) {
        case SP_SMEM_OFF: {
            uint32_t imm = amdgpu_role(in, AMDGPU_R_IMM), soe = amdgpu_role(in, AMDGPU_R_SOE);
            if (!amdgpu_has_role(in, AMDGPU_R_IMM)) /* gfx10+: offset and soffset (null = none) */
                return amdgpu_role(in, AMDGPU_R_SOFFSET) == amdgpu_null_code[in->cpu] || amdgpu_sreg(in, amdgpu_role(in, AMDGPU_R_SOFFSET), tmp, sizeof(tmp)) != 0;
            if (soe) return amdgpu_sreg(in, amdgpu_role(in, AMDGPU_R_SOFFSET), tmp, sizeof(tmp)) != 0;
            if (!imm) return amdgpu_sreg(in, amdgpu_role(in, AMDGPU_R_OFFSET) & 127u, tmp, sizeof(tmp)) != 0;
            return 1;
        }
        case SP_FLAT_VADDR: {
            uint32_t saddr = amdgpu_role(in, AMDGPU_R_SADDR), off = amdgpu_saddr_off[in->cpu], w = (printer >> 8) ? (printer >> 8) : 2u;
            uint32_t v = amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, field - 1u);
            if (in->encoding == CDISASM_AMDGPU_ENC_GLOBAL) w = saddr == off ? 2u : 1u;
            else if (in->encoding == CDISASM_AMDGPU_ENC_SCRATCH) w = 1;
            return v + w <= 256u;
        }
        case SP_VOP3_ATTR: {
            uint32_t v = amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, field - 1u);
            return v < 256u || (printer >> 8);
        }
        case SP_MIMG_VDATA: return amdgpu_role(in, AMDGPU_R_VDATA) + amdgpu_mimg_width(in, printer >> 8) <= 256u;
        case SP_MIMG_VADDR: {
            uint32_t av = 0, afb = 0, afw = 1, w = amdgpu_mimg_addr(in, &av, &afb, &afw), dw = 0;
            const uint16_t *t = amdgpu_templates[cdisasm_amdgpu_forms()[in->form_id].template_id];
            for (; *t != AMDGPU_T_END; t += cdisasm_amdgpu_item_size(t))
                if (*t == AMDGPU_T_SPECIAL && (t[1] & 0xFFu) == SP_MIMG_VDATA) dw = amdgpu_mimg_width_base(in, t[1] >> 8);
            if (afb || av + w > 256u || amdgpu_role(in, AMDGPU_R_VDATA) + dw > 256u) w = afw;
            return av + w <= 256u;
        }
        case SP_FLAT_VDST_GLC:
            return !amdgpu_role(in, AMDGPU_R_GLC) || amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, field - 1u) + ((printer >> 8) ? (printer >> 8) : 1u) <= 256u;
        case SP_MUBUF_VADDR:
            return !(amdgpu_role(in, AMDGPU_R_OFFEN) && amdgpu_role(in, AMDGPU_R_IDXEN)) || amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, field - 1u) < 255u;
        case SP_FLAT_VDST:
            /* lds loads cannot also return tfe status, nor (CDNA) name AGPRs */
            if (in->encoding == CDISASM_AMDGPU_ENC_MUBUF)
                return !(amdgpu_role(in, AMDGPU_R_LDS) && (amdgpu_tfe55(in) || amdgpu_acc_bit(in))) &&
                       amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, field - 1u) + ((printer >> 8) ? (printer >> 8) : 1u) + amdgpu_tfe55(in) <= 256u;
            /* gfx942 scratch: the destination range must fit */
            if (in->cpu == 5u && in->encoding == CDISASM_AMDGPU_ENC_SCRATCH &&
                amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, field - 1u) + ((printer >> 8) ? (printer >> 8) : 1u) > 256u)
                return 0;
            /* lds loads take no scalar address */
            return !(amdgpu_role(in, AMDGPU_R_LDS) && amdgpu_role(in, AMDGPU_R_NV));
        case SP_MUBUF_VDATA: {
            uint32_t v = amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, field - 1u);
            return v + ((printer >> 8) ? (printer >> 8) : 1u) + amdgpu_tfe55(in) <= 256u;
        }
        default: return 1;
    }
}

size_t amdgpu_special_text(const cdisasm_amdgpu_instruction *in, uint32_t printer, uint32_t field, char *out, size_t cap)
{
    uint32_t v = field ? amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, field - 1u) : 0;
    uint32_t g = amdgpu_gen10[in->cpu];
    uint32_t pw = printer >> 8;
    if (cap) out[0] = 0;
    switch (printer & 0xFFu) {
        case SP_SMEM_OFF: {
            uint32_t imm = amdgpu_role(in, AMDGPU_R_IMM), soe = amdgpu_role(in, AMDGPU_R_SOE), off = amdgpu_role(in, AMDGPU_R_OFFSET);
            uint32_t ob = cdisasm_amdgpu_field_width(amdgpu_roles[in->cpu][in->encoding][AMDGPU_R_OFFSET]);
            if (!ob) ob = 21;
            if (g < 90) ob = 32; /* gfx8: unsigned 20-bit offset */
            if (!amdgpu_has_role(in, AMDGPU_R_IMM)) { /* gfx10+ */
                uint32_t so = amdgpu_role(in, AMDGPU_R_SOFFSET);
                size_t n;
                if (so == amdgpu_null_code[in->cpu]) return off ? amdgpu_shex(off, ob, "", out, cap) : (size_t)snprintf(out, cap, "null");
                n = amdgpu_sreg(in, so, out, cap);
                if (off) n += amdgpu_shex(off, ob, " offset:", out + (n < cap ? n : cap), n < cap ? cap - n : 0);
                return n;
            }
            if (soe) {
                size_t n = amdgpu_sreg(in, amdgpu_role(in, AMDGPU_R_SOFFSET), out, cap);
                if (imm) n += amdgpu_shex(off, ob, " offset:", out + (n < cap ? n : cap), n < cap ? cap - n : 0);
                return n;
            }
            if (!imm) return amdgpu_sreg(in, off & 127u, out, cap);
            return amdgpu_shex(off, ob, "", out, cap);
        }
        case SP_FLAT_VADDR: {
            uint32_t saddr = amdgpu_role(in, AMDGPU_R_SADDR), off = amdgpu_saddr_off[in->cpu];
            switch (in->encoding) {
                case CDISASM_AMDGPU_ENC_GLOBAL: return amdgpu_vregs(v, saddr == off ? 2u : 1u, out, cap);
                case CDISASM_AMDGPU_ENC_FLAT: return amdgpu_vregs(v, pw ? pw : 2u, out, cap);
                case CDISASM_AMDGPU_ENC_SCRATCH:
                    if (amdgpu_has_role(in, AMDGPU_R_SVE)) return amdgpu_role(in, AMDGPU_R_SVE) ? amdgpu_vregs(v, 1, out, cap) : (size_t)snprintf(out, cap, "off");
                    return saddr == off ? amdgpu_vregs(v, 1, out, cap) : (size_t)snprintf(out, cap, "off");
                default: return amdgpu_vregs(v, 2, out, cap);
            }
        }
        case SP_MUBUF_VADDR: {
            uint32_t offen = amdgpu_role(in, AMDGPU_R_OFFEN), idxen = amdgpu_role(in, AMDGPU_R_IDXEN);
            if (!offen && !idxen) return (size_t)snprintf(out, cap, "off");
            return amdgpu_vregs(v, offen && idxen ? 2u : 1u, out, cap);
        }
        case SP_MIMG_VDATA: return amdgpu_data_regs(in, v, amdgpu_mimg_width(in, pw), out, cap);
        case SP_SWIZZLE: return amdgpu_swizzle(v, g, out, cap);
        case SP_EXP_SRC: {
            uint32_t k = pw & 3u, compr = amdgpu_role(in, AMDGPU_R_COMPR);
            if (!((amdgpu_role(in, AMDGPU_R_EN) >> k) & 1u)) return (size_t)snprintf(out, cap, "off");
            return amdgpu_vregs(amdgpu_bits(in, 32 + 8 * (compr ? (k < 2 ? 0u : 1u) : k), 8), 1, out, cap);
        }
        case SP_INTERP_HIGH: return (v & 256u) ? (size_t)snprintf(out, cap, " high") : 0;
        case SP_DEPCTR: {
            /* s_waitcnt_depctr / s_wait_alu: named fields unless unused bits are set; fields at their maximum omitted unless all are */
            static const struct {
                const char *name;
                uint8_t pos, width;
            } df[7] = {{"hold_cnt", 7, 1}, {"sa_sdst", 0, 1}, {"va_vdst", 12, 4}, {"va_sdst", 9, 3}, {"va_ssrc", 8, 1}, {"va_vcc", 1, 1}, {"vm_vsrc", 2, 3}};
            uint32_t k, k0 = g >= 103 ? 0u : 1u, used = 0, all = 1;
            size_t n = 0;
            for (k = k0; k < 7; ++k) {
                uint32_t m = (1u << df[k].width) - 1u;
                used |= m << df[k].pos;
                if (((v >> df[k].pos) & m) != m) all = 0;
            }
            if (v & ~used & 0xFFFFu) return (size_t)snprintf(out, cap, "0x%x", (unsigned)v);
            for (k = k0; k < 7; ++k) {
                uint32_t m = (1u << df[k].width) - 1u, x = (v >> df[k].pos) & m;
                if (all || x != m)
                    n += (size_t)snprintf(out + (n < cap ? n : cap), n < cap ? cap - n : 0, "%sdepctr_%s(%u)", n ? " " : "", df[k].name, (unsigned)x);
            }
            return n;
        }
        case SP_UCVER: {
            /* s_version: UC_VERSION_* | UC_VERSION_{W64,W32,MDP}_BIT */
            static const char *const fl[3] = {"UC_VERSION_W64_BIT", "UC_VERSION_W32_BIT", "UC_VERSION_MDP_BIT"};
            char a[200], b[200];
            uint32_t ver = v & 0x1FFFu, k, nf = 0;
            const char *vn = ver == 0 ? "UC_VERSION_GFX7" : ver == 4 ? "UC_VERSION_GFX10" : ver == 6 ? "UC_VERSION_GFX11" : ver == 9 ? "UC_VERSION_GFX12" : NULL;
            if (vn) snprintf(a, sizeof(a), "%s", vn);
            else snprintf(a, sizeof(a), ver <= 255u ? "%u" : "0x%x", (unsigned)ver);
            if (!vn && ver > 255u) return (size_t)snprintf(out, cap, "0x%x", (unsigned)v);
            for (k = 0; k < 3; ++k)
                if ((v >> (13u + k)) & 1u) {
                    snprintf(b, sizeof(b), nf ? "(%s)|%s" : "%s|%s", a, fl[k]);
                    memcpy(a, b, sizeof(a));
                    ++nf;
                }
            return (size_t)snprintf(out, cap, "%s", a);
        }
        case SP_DPP8: {
            uint32_t p = field ? amdgpu_field_table[field - 1u].pos[0] : 40u, k, sel[8];
            for (k = 0; k < 8; ++k) sel[k] = amdgpu_bits(in, p + 3u * k, 3);
            return (size_t)snprintf(out, cap, " dpp8:[%u,%u,%u,%u,%u,%u,%u,%u]%s", (unsigned)sel[0], (unsigned)sel[1], (unsigned)sel[2], (unsigned)sel[3],
                                    (unsigned)sel[4], (unsigned)sel[5], (unsigned)sel[6], (unsigned)sel[7], (in->dword[0] & 0x1FFu) == 0xEAu ? " fi:1" : "");
        }
        case SP_MIMG_VADDR: {
            uint32_t av = 0, afb = 0, afw = 1, w = amdgpu_mimg_addr(in, &av, &afb, &afw);
            uint32_t dv = amdgpu_role(in, AMDGPU_R_VDATA), dw = 0;
            const uint16_t *t = amdgpu_templates[cdisasm_amdgpu_forms()[in->form_id].template_id];
            for (; *t != AMDGPU_T_END; t += cdisasm_amdgpu_item_size(t))
                if (*t == AMDGPU_T_SPECIAL && (t[1] & 0xFFu) == SP_MIMG_VDATA) dw = amdgpu_mimg_width_base(in, t[1] >> 8);
            (void)pw;
            if (afb || v + w > 256u || dv + dw > 256u) w = afw;
            return amdgpu_vregs(v, w ? w : 1u, out, cap);
        }
        case SP_MUBUF_VDATA: return amdgpu_data_regs(in, v, (pw ? pw : 1u) + amdgpu_tfe55(in), out, cap);
        case SP_FLAT_VDST_GLC: {
            size_t n;
            if (!amdgpu_role(in, AMDGPU_R_GLC)) return 0;
            n = amdgpu_data_regs(in, v, pw ? pw : 1u, out, cap);
            if (n + 2 < cap) out[n] = ',', out[n + 1] = ' ', out[n + 2] = 0;
            return n + 2;
        }
        case SP_HWREG: {
            uint32_t id = v & 63u, off = (v >> 6) & 31u, size = ((v >> 11) & 31u) + 1u;
            const char *nm = amdgpu_hwreg_names[in->cpu][id];
            char idt[16] = {0};
            if (!nm) snprintf(idt, sizeof(idt), "%u", (unsigned)id), nm = idt;
            if (!off && size == 32) return (size_t)snprintf(out, cap, "hwreg(%s)", nm);
            return (size_t)snprintf(out, cap, "hwreg(%s, %u, %u)", nm, (unsigned)off, (unsigned)size);
        }
        case SP_SENDMSG: {
            uint32_t id = v & 15u, op = (v >> 4) & 7u, st = (v >> 8) & 3u;
            uint32_t r = amdgpu_msg_rule[in->cpu][v & 1023u];
            const char *mn = amdgpu_msg_names[in->cpu][id], *on = amdgpu_msg_ops[in->cpu][id][op];
            if (r == 1 && (v >> 10)) r = 0;
            if (r >= 2 && !mn) r = 0;
            if (r >= 3 && !on) r = 0;
            switch (r) {
                case 1: return (size_t)snprintf(out, cap, "sendmsg(%u, %u, %u)", (unsigned)id, (unsigned)op, (unsigned)st);
                case 2: return (size_t)snprintf(out, cap, "sendmsg(%s)", mn);
                case 3: return (size_t)snprintf(out, cap, "sendmsg(%s, %s)", mn, on);
                case 4: return (size_t)snprintf(out, cap, "sendmsg(%s, %s, %u)", mn, on, (unsigned)st);
                default: return (size_t)snprintf(out, cap, "%u", (unsigned)v);
            }
        }
        case SP_GPRIDX: {
            static const char *const nm[4] = {"SRC0", "SRC1", "SRC2", "DST"};
            size_t n;
            uint32_t i, first = 1;
            if (v > 15u) return (size_t)snprintf(out, cap, "0x%x", (unsigned)v);
            n = (size_t)snprintf(out, cap, "gpr_idx(");
            for (i = 0; i < 4; ++i)
                if ((v >> i) & 1u) {
                    n += (size_t)snprintf(out + (n < cap ? n : cap), n < cap ? cap - n : 0, "%s%s", first ? "" : ",", nm[i]);
                    first = 0;
                }
            n += (size_t)snprintf(out + (n < cap ? n : cap), n < cap ? cap - n : 0, ")");
            return n;
        }
        case SP_WAITCNT: {
            uint32_t vm, ex, lg, vmmax, exmax = 7, lgmax;
            size_t n = 0;
            int all;
            if (g >= 110) {
                vm = (v >> 10) & 63u, vmmax = 63, ex = v & 7u, lg = (v >> 4) & 63u, lgmax = 63;
            } else {
                vm = (v & 15u) | (g >= 90 ? ((v >> 14) & 3u) << 4 : 0u);
                vmmax = g >= 90 ? 63u : 15u;
                ex = (v >> 4) & 7u;
                lg = (v >> 8) & (g >= 100 ? 63u : 15u);
                lgmax = g >= 100 ? 63u : 15u;
            }
            all = vm == vmmax && ex == exmax && lg == lgmax;
#define AMDGPU_CNT(name, val, max)                                                                                                     \
    if (all || (val) != (max)) n += (size_t)snprintf(out + (n < cap ? n : cap), n < cap ? cap - n : 0, "%s%s(%u)", n ? " " : "", name, (unsigned)(val))
            AMDGPU_CNT("vmcnt", vm, vmmax);
            AMDGPU_CNT("expcnt", ex, exmax);
            AMDGPU_CNT("lgkmcnt", lg, lgmax);
#undef AMDGPU_CNT
            return n;
        }
        case SP_ATTR: {
            /* VINTRP: attr bits 10-15, channel bits 8-9 */
            static const char ch[4] = {'x', 'y', 'z', 'w'};
            return (size_t)snprintf(out, cap, "attr%u.%c", (unsigned)amdgpu_bits(in, 10, 6), ch[amdgpu_bits(in, 8, 2)]);
        }
        case SP_VOP3_ATTR: {
            static const char ch[4] = {'x', 'y', 'z', 'w'};
            return (size_t)snprintf(out, cap, "attr%u.%c", (unsigned)(v & 63u), ch[(v >> 6) & 3u]);
        }
        case SP_FLAT_VDST: {
            /* the lds bit: the load goes to LDS, no destination */
            size_t n;
            if (amdgpu_role(in, AMDGPU_R_LDS)) return 0;
            n = amdgpu_data_regs(in, v, (pw ? pw : 1u) + (in->encoding == CDISASM_AMDGPU_ENC_MUBUF ? amdgpu_tfe55(in) : 0u), out, cap);
            if (n + 2 < cap) out[n] = ',', out[n + 1] = ' ', out[n + 2] = 0;
            return n + 2;
        }
        default: (void)g; return (size_t)snprintf(out, cap, "0x%x", (unsigned)v);
    }
}

void amdgpu_set_flags(cdisasm_amdgpu_instruction *in)
{
    const char *n = amdgpu_names[in->name_id];
    uint32_t f = 0;
    if (!strncmp(n, "s_cbranch_", 10)) {
        f = CDISASM_AMDGPU_FLAG_BRANCH | CDISASM_AMDGPU_FLAG_CONDITIONAL;
        if (!strcmp(n, "s_cbranch_join") || !strcmp(n, "s_cbranch_g_fork")) f |= CDISASM_AMDGPU_FLAG_INDIRECT;
    } else if (!strcmp(n, "s_branch")) f = CDISASM_AMDGPU_FLAG_BRANCH;
    else if (!strncmp(n, "s_call_b64", 10)) f = CDISASM_AMDGPU_FLAG_BRANCH | CDISASM_AMDGPU_FLAG_CALL;
    else if (!strncmp(n, "s_setpc_b64", 11)) f = CDISASM_AMDGPU_FLAG_BRANCH | CDISASM_AMDGPU_FLAG_INDIRECT;
    else if (!strncmp(n, "s_swappc_b64", 12)) f = CDISASM_AMDGPU_FLAG_BRANCH | CDISASM_AMDGPU_FLAG_INDIRECT | CDISASM_AMDGPU_FLAG_CALL;
    else if (!strncmp(n, "s_endpgm", 8)) f = CDISASM_AMDGPU_FLAG_RETURN;
    in->flags |= f;
    if ((f & CDISASM_AMDGPU_FLAG_BRANCH) && !(f & CDISASM_AMDGPU_FLAG_INDIRECT) &&
        (in->encoding == CDISASM_AMDGPU_ENC_SOPP || in->encoding == CDISASM_AMDGPU_ENC_SOPK)) {
        int16_t simm = (int16_t)(in->dword[0] & 0xFFFFu);
        uint32_t i;
        in->branch_target = in->address + 4u + (uint64_t)((int64_t)simm * 4);
        /* the simm16 operand (the last immediate) is the branch label */
        for (i = in->operand_count; i-- > 0;)
            if (in->operand[i].type == CDISASM_AMDGPU_OP_IMM) {
                in->operand[i].type = CDISASM_AMDGPU_OP_LABEL;
                in->operand[i].value = (int64_t)simm * 4;
                in->operand[i].target = in->branch_target;
                break;
            }
    }
}
