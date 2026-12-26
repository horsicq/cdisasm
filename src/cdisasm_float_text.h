/* Copyright (c) 2026 hors<horsicq@gmail.com> */
/* Locale-independent printf of one double.
 *
 * printf's %e %f %g follow LC_NUMERIC: under de_DE or ru_RU the decimal
 * point is ',', and the process locale belongs to the application (Qt calls
 * setlocale(LC_ALL, "") on Unix). The formatters print float operands with
 *
 *   int cdisasm_format_double_c(char *buf, size_t size, const char *printf_format, double v);
 *
 * which writes what snprintf(buf, size, printf_format, v) writes in the "C"
 * locale (glibc's text), and returns what it returns: the length of the
 * whole text without the terminator, also when it did not fit. The buffer
 * is always terminated when size > 0; buf may be NULL when size is 0.
 *
 * printf_format is literal text with exactly one conversion:
 *   %[flags][width][.precision][l]{e E f F g G}
 * flags: '-' '+' ' ' '#' '0'; width and precision are decimal numbers up to
 * 2^30 ("*" is not taken); "%%" is a literal '%'. "$%g", "%.9g", "%+12.3e"
 * are fine. Anything else (%a, %d, %Lf, no conversion, two conversions, ...)
 * returns -1 with an empty text.
 *
 * Infinity and NaN print as "inf" / "nan" ("INF" / "NAN" for E F G) with the
 * sign of the value ("-nan" for a NaN with the sign bit, as glibc); the '0'
 * flag pads them with spaces.
 *
 * Nothing is taken from the C library: no printf, no locale object, no
 * setlocale / uselocale / localeconv. The exact decimal expansion of the
 * value is computed with integer arithmetic on the stack (about 2 KB) and
 * rounded to nearest, ties to even, so the text is the same on glibc, musl,
 * macOS, MSVC and MinGW (two exponent digits at least, never the three of
 * old msvcrt, never "1.#INF"), in every locale and rounding mode. No static
 * mutable state: reentrant and thread-safe. Requires IEEE 754 binary64
 * double with the byte order of uint64_t.
 *
 * A float is passed as (double)f, as printf's default promotion does. */

#ifndef CDISASM_FLOAT_TEXT_H
#define CDISASM_FLOAT_TEXT_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CDISASM_FLOAT_LIMBS 84    /* 2688 bits; the largest value, 2^53 * 5^1074, has 2547 */
#define CDISASM_FLOAT_DIGITS 792  /* 88 groups of 9 digits; at most 767 are significant */
#define CDISASM_FLOAT_MAX_FIELD (1 << 30)

typedef struct cdisasm_float_out {
    char *buf;
    size_t size;
    size_t at; /* length so far, also beyond size */
} cdisasm_float_out;

static inline void cdisasm_float_put(cdisasm_float_out *o, char c)
{
    if (o->size && o->at < o->size - 1) o->buf[o->at] = c;
    ++o->at;
}

static inline void cdisasm_float_fill(cdisasm_float_out *o, char c, size_t count)
{
    while (count && o->size && o->at < o->size - 1) {
        o->buf[o->at++] = c;
        --count;
    }
    o->at += count;
}

/* The exact decimal digits of a finite v > 0 given by its bits: v is
 * 0.d1 d2 ... dn * 10^(*point), digits[0] is not '0'. Returns n. */
static inline int cdisasm_float_digits(uint64_t bits, char *digits, int *point)
{
    uint32_t w[CDISASM_FLOAT_LIMBS];
    char text[CDISASM_FLOAT_DIGITS];
    uint64_t m = bits & ((UINT64_C(1) << 52) - 1u);
    int e = (int)((bits >> 52) & 0x7ffu), n = 0, fraction = 0, at = CDISASM_FLOAT_DIGITS, i, count;
    if (e) m |= UINT64_C(1) << 52;
    else e = 1;
    e -= 1075; /* v = m * 2^e */
    while (e < 0 && !(m & 1u)) {
        m >>= 1;
        ++e;
    }
    w[n++] = (uint32_t)m;
    if (m >> 32) w[n++] = (uint32_t)(m >> 32);
    if (e > 0) {
        /* m << e */
        int limbs = e / 32, shift = e % 32;
        if (shift) {
            uint32_t carry = 0;
            for (i = 0; i < n; ++i) {
                uint32_t v = w[i];
                w[i] = (v << shift) | carry;
                carry = v >> (32 - shift);
            }
            if (carry) w[n++] = carry;
        }
        if (limbs) {
            memmove(w + limbs, w, (size_t)n * sizeof(w[0]));
            memset(w, 0, (size_t)limbs * sizeof(w[0]));
            n += limbs;
        }
    } else if (e < 0) {
        /* m * 2^e = m * 5^-e / 10^-e */
        fraction = -e;
        for (count = fraction; count > 0;) {
            uint32_t mul = 1;
            uint64_t carry = 0;
            int k;
            for (k = 0; k < 13 && count > 0; ++k, --count) mul *= 5u; /* 5^13 < 2^32 */
            for (i = 0; i < n; ++i) {
                uint64_t t = (uint64_t)w[i] * mul + carry;
                w[i] = (uint32_t)t;
                carry = t >> 32;
            }
            if (carry) w[n++] = (uint32_t)carry;
        }
    }
    while (n) {
        /* w /= 10^9, the remainder is the next nine digits from the right */
        uint64_t rem = 0;
        uint32_t r;
        for (i = n - 1; i >= 0; --i) {
            uint64_t t = (rem << 32) | w[i];
            w[i] = (uint32_t)(t / 1000000000u);
            rem = t % 1000000000u;
        }
        while (n && !w[n - 1]) --n;
        r = (uint32_t)rem;
        for (i = 0; i < 9; ++i) {
            text[--at] = (char)('0' + r % 10u);
            r /= 10u;
        }
    }
    while (text[at] == '0') ++at; /* v > 0: a non-zero digit exists */
    count = CDISASM_FLOAT_DIGITS - at;
    memcpy(digits, text + at, (size_t)count);
    *point = count - fraction;
    return count;
}

/* Keeps the first keep digits, rounding to nearest even. */
static inline void cdisasm_float_round(char *digits, int *count, int *point, long keep)
{
    int up, i;
    if (keep >= *count) return;
    if (keep < 0) {
        *count = 0;
        return;
    }
    if (digits[keep] != '5') {
        up = digits[keep] > '5';
    } else {
        up = keep > 0 && ((digits[keep - 1] - '0') & 1);
        for (i = (int)keep + 1; i < *count && !up; ++i) up = digits[i] != '0';
    }
    *count = (int)keep;
    if (!up) return;
    for (i = (int)keep - 1; i >= 0 && digits[i] == '9'; --i) digits[i] = '0';
    if (i >= 0) {
        ++digits[i];
    } else {
        digits[0] = '1'; /* 99.9 -> 100: the other digits are zeros already */
        if (!keep) *count = 1;
        ++*point;
    }
}

/* One conversion; format is behind the '%'. Returns the end of the conversion or NULL. */
static inline const char *cdisasm_float_conversion(cdisasm_float_out *o, const char *format, double v)
{
    char digits[CDISASM_FLOAT_DIGITS];
    char sign = 0, conv, lower;
    int left = 0, plus = 0, space = 0, alt = 0, zero = 0, upper, exponent_style;
    int count = 0, point = 1, exponent = 0, exponent_digits = 2, i;
    long width = 0, precision = -1;
    size_t body, total, pad;
    uint64_t bits;
    for (;; ++format) {
        if (*format == '-') left = 1;
        else if (*format == '+') plus = 1;
        else if (*format == ' ') space = 1;
        else if (*format == '#') alt = 1;
        else if (*format == '0') zero = 1;
        else break;
    }
    for (; *format >= '0' && *format <= '9'; ++format) {
        width = width * 10 + (*format - '0');
        if (width > CDISASM_FLOAT_MAX_FIELD) return NULL;
    }
    if (*format == '.') {
        precision = 0;
        for (++format; *format >= '0' && *format <= '9'; ++format) {
            precision = precision * 10 + (*format - '0');
            if (precision > CDISASM_FLOAT_MAX_FIELD) return NULL;
        }
    }
    if (*format == 'l') ++format; /* %lf is %f */
    conv = *format;
    lower = (char)(conv | 0x20);
    if ((lower != 'e' && lower != 'f' && lower != 'g') || (conv != lower && conv != lower - 32)) return NULL;
    upper = conv != lower;
    memcpy(&bits, &v, sizeof(bits));
    if (bits >> 63) sign = '-';
    else if (plus) sign = '+';
    else if (space) sign = ' ';
    bits &= ~(UINT64_C(1) << 63);
    if ((bits >> 52) == 0x7ffu) {
        const char *word = (bits << 12) ? (upper ? "NAN" : "nan") : (upper ? "INF" : "inf");
        total = 3u + (sign != 0);
        pad = (size_t)width > total ? (size_t)width - total : 0;
        if (!left) cdisasm_float_fill(o, ' ', pad);
        if (sign) cdisasm_float_put(o, sign);
        for (i = 0; i < 3; ++i) cdisasm_float_put(o, word[i]);
        if (left) cdisasm_float_fill(o, ' ', pad);
        return format + 1;
    }
    if (bits) count = cdisasm_float_digits(bits, digits, &point);
    if (precision < 0) precision = 6;
    if (lower == 'e') {
        cdisasm_float_round(digits, &count, &point, precision + 1);
        exponent_style = 1;
    } else if (lower == 'f') {
        cdisasm_float_round(digits, &count, &point, point + precision);
        exponent_style = 0;
    } else {
        long significant = precision ? precision : 1;
        int used;
        cdisasm_float_round(digits, &count, &point, significant);
        exponent = point - 1;
        exponent_style = exponent < -4 || exponent >= significant;
        precision = exponent_style ? significant - 1 : significant - 1 - exponent;
        if (!alt) {
            /* without '#' the zeros at the end of the fraction are not printed */
            for (used = count; used > 0 && digits[used - 1] == '0'; --used) {}
            used -= exponent_style ? 1 : point;
            if (used < 0) used = 0;
            if (precision > used) precision = used;
        }
    }
    if (exponent_style) {
        exponent = count ? point - 1 : 0;
        exponent_digits = exponent <= -100 || exponent >= 100 ? 3 : 2;
        body = 1u + (size_t)precision + 2u + (size_t)exponent_digits;
    } else {
        body = (size_t)(point > 0 ? point : 1) + (size_t)precision;
    }
    if (precision > 0 || alt) ++body;
    total = body + (sign != 0);
    pad = (size_t)width > total ? (size_t)width - total : 0;
    if (!left && !zero) cdisasm_float_fill(o, ' ', pad);
    if (sign) cdisasm_float_put(o, sign);
    if (!left && zero) cdisasm_float_fill(o, '0', pad);
    if (exponent_style) {
        unsigned magnitude = (unsigned)(exponent < 0 ? -exponent : exponent);
        size_t have = count > 1 ? (size_t)(count - 1) : 0;
        if (have > (size_t)precision) have = (size_t)precision;
        cdisasm_float_put(o, count ? digits[0] : '0');
        if (precision > 0 || alt) cdisasm_float_put(o, '.');
        for (i = 0; (size_t)i < have; ++i) cdisasm_float_put(o, digits[1 + i]);
        cdisasm_float_fill(o, '0', (size_t)precision - have);
        cdisasm_float_put(o, upper ? 'E' : 'e');
        cdisasm_float_put(o, exponent < 0 ? '-' : '+');
        if (exponent_digits == 3) cdisasm_float_put(o, (char)('0' + magnitude / 100u));
        cdisasm_float_put(o, (char)('0' + magnitude / 10u % 10u));
        cdisasm_float_put(o, (char)('0' + magnitude % 10u));
    } else {
        size_t left_digits = (size_t)precision, zeros;
        if (point <= 0 || !count) {
            cdisasm_float_put(o, '0');
        } else {
            for (i = 0; i < point; ++i) cdisasm_float_put(o, i < count ? digits[i] : '0');
        }
        if (precision > 0 || alt) cdisasm_float_put(o, '.');
        zeros = count && point < 0 ? (size_t)-point : 0; /* 0.000ddd */
        if (zeros > left_digits) zeros = left_digits;
        cdisasm_float_fill(o, '0', zeros);
        left_digits -= zeros;
        for (i = count && point > 0 ? point : 0; i < count && left_digits; ++i, --left_digits) cdisasm_float_put(o, digits[i]);
        cdisasm_float_fill(o, '0', left_digits);
    }
    if (left) cdisasm_float_fill(o, ' ', pad);
    return format + 1;
}

static inline int cdisasm_format_double_c(char *buf, size_t size, const char *printf_format, double v)
{
    cdisasm_float_out o;
    const char *f = printf_format;
    int converted = 0;
    o.buf = buf;
    o.size = buf ? size : 0;
    o.at = 0;
    while (f && *f) {
        if (*f != '%') {
            cdisasm_float_put(&o, *f++);
        } else if (f[1] == '%') {
            cdisasm_float_put(&o, '%');
            f += 2;
        } else {
            f = converted ? NULL : cdisasm_float_conversion(&o, f + 1, v);
            converted = 1;
        }
    }
    if (!f || !converted || o.at > (size_t)INT_MAX) {
        if (o.size) buf[0] = 0;
        return -1;
    }
    if (o.size) buf[o.at < o.size ? o.at : o.size - 1] = 0;
    return (int)o.at;
}

#endif
