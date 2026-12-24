/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * AMDGPU inline constants and literals as LLVM prints them: a literal whose
 * bits are an inline constant of the operand type prints as that constant. */
#include "cdisasm_amdgpu_internal.h"

#include <stdio.h>

static const char *const amdgpu_float_text[9] = {"0.5", "-0.5", "1.0", "-1.0", "2.0", "-2.0", "4.0", "-4.0", "0.15915494"};
static const uint32_t amdgpu_f32_bits[9] = {0x3f000000u, 0xbf000000u, 0x3f800000u, 0xbf800000u, 0x40000000u, 0xc0000000u, 0x40800000u, 0xc0800000u, 0x3e22f983u};
static const uint32_t amdgpu_f64_hi[8] = {0x3fe00000u, 0xbfe00000u, 0x3ff00000u, 0xbff00000u, 0x40000000u, 0xc0000000u, 0x40100000u, 0xc0100000u};
static const uint16_t amdgpu_f16_bits[9] = {0x3800u, 0xb800u, 0x3c00u, 0xbc00u, 0x4000u, 0xc000u, 0x4400u, 0xc400u, 0x3118u};
static const uint16_t amdgpu_bf16_bits[9] = {0x3f00u, 0xbf00u, 0x3f80u, 0xbf80u, 0x4000u, 0xc000u, 0x4080u, 0xc080u, 0x3e22u};

static size_t amdgpu_put(char *out, size_t cap, const char *fmt, long long v)
{
    int n = snprintf(out, cap, fmt, v);
    return n < 0 ? 0 : (size_t)n;
}

size_t amdgpu_print_inline(uint32_t code, uint32_t optype, int gen, char *out, size_t cap)
{
    (void)gen;
    if (code >= 128 && code <= 192) return amdgpu_put(out, cap, "%lld", (long long)code - 128);
    if (code >= 193 && code <= 208) return amdgpu_put(out, cap, "%lld", 192 - (long long)code);
    if (code >= 240 && code <= 248) {
        if (code == 248 && optype == AMDGPU_OT_F64) return (size_t)snprintf(out, cap, "0.15915494309189532");
        if (optype == AMDGPU_OT_B16) return (size_t)snprintf(out, cap, "0x%x", (unsigned)amdgpu_f16_bits[code - 240]);
        return (size_t)snprintf(out, cap, "%s", amdgpu_float_text[code - 240]);
    }
    if (cap) out[0] = 0;
    return 0;
}

static int amdgpu_int_inline(int64_t v)
{
    return v >= -16 && v <= 64;
}

size_t amdgpu_print_literal(uint32_t lit, uint32_t optype, char *out, size_t cap)
{
    uint32_t i;
    switch (optype) {
        case AMDGPU_OT_B64:
            if (lit <= 64) return amdgpu_put(out, cap, "%lld", (long long)lit);
            return amdgpu_put(out, cap, "0x%llx", (long long)lit);
        case AMDGPU_OT_F64:
            if (lit == 0) return (size_t)snprintf(out, cap, "0");
            for (i = 0; i < 8; ++i)
                if (lit == amdgpu_f64_hi[i]) return (size_t)snprintf(out, cap, "%s", amdgpu_float_text[i]);
            return amdgpu_put(out, cap, "0x%llx", (long long)lit);
        case AMDGPU_OT_B16:
            if (amdgpu_int_inline((int32_t)lit)) return amdgpu_put(out, cap, "%lld", (long long)(int32_t)lit);
            for (i = 0; i < 9; ++i)
                if (lit == amdgpu_f32_bits[i]) return (size_t)snprintf(out, cap, "%s", amdgpu_float_text[i]);
            return amdgpu_put(out, cap, "0x%llx", (long long)(lit & 0xFFFFu));
        case AMDGPU_OT_F16:
        case AMDGPU_OT_BF16: {
            uint16_t h = (uint16_t)lit;
            const uint16_t *bits = optype == AMDGPU_OT_F16 ? amdgpu_f16_bits : amdgpu_bf16_bits;
            if (amdgpu_int_inline((int16_t)h)) return amdgpu_put(out, cap, "%lld", (long long)(int16_t)h);
            for (i = 0; i < 9; ++i)
                if (h == bits[i]) return (size_t)snprintf(out, cap, "%s", amdgpu_float_text[i]);
            return amdgpu_put(out, cap, "0x%llx", (long long)h);
        }
        default:
            if (amdgpu_int_inline((int32_t)lit)) return amdgpu_put(out, cap, "%lld", (long long)(int32_t)lit);
            for (i = 0; i < 9; ++i)
                if (lit == amdgpu_f32_bits[i]) return (size_t)snprintf(out, cap, "%s", amdgpu_float_text[i]);
            return amdgpu_put(out, cap, "0x%llx", (long long)lit);
    }
}
