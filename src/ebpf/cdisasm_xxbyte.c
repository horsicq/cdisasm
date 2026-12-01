/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#include "cdisasm_xxbyte.h"
#include <cdisasm/cdisasm_config.h>
#include "xxbyte_decode_fields.h"
#include "xxbyte_ebpf_decode.inc"

xxbyte_status cdisasm_xxbyte_decode(uint32_t mode, const uint8_t *code, size_t code_size,
                                   uint64_t address, xxbyte_instruction *instruction)
{
    xxbyte_status status;
    memset(instruction, 0, sizeof(*instruction));
    instruction->family = XXBYTE_FAMILY_EBPF;
    instruction->mode = mode;
    instruction->address = address;
    status = ebpf_linux_check_mode(mode);
    if (status != XXBYTE_STATUS_OK) return status;
    if (!code_size) return XXBYTE_STATUS_END_OF_INPUT;
    if (!code) return XXBYTE_STATUS_INVALID_ARGUMENT;
    instruction->code = code;
    return ebpf_linux_decode(mode, NULL, code, code_size, address, instruction);
}

#if USE_DISASM_FORMAT
#include <stdarg.h>
#include <stdio.h>

/* The shared formatter writes directly into the caller's buffer. length
 * includes any characters past the end, for size queries and truncation. */
typedef struct xxbyte_fmt {
    char *buffer;
    size_t capacity;
    size_t length;
    uint32_t flags;
} xxbyte_fmt;

static int xxbyte_fmt_str(xxbyte_fmt *out, const char *text)
{
    size_t size = strlen(text);
    if (out->length < out->capacity) {
        size_t remaining = out->capacity - out->length - 1;
        size_t count = size < remaining ? size : remaining;
        memcpy(out->buffer + out->length, text, count);
        out->buffer[out->length + count] = '\0';
    }
    out->length += size;
    return 1;
}

static int xxbyte_fmt_char(xxbyte_fmt *out, char c)
{
    char text[2] = {c, '\0'};
    return xxbyte_fmt_str(out, text);
}

static int xxbyte_fmt_printf(xxbyte_fmt *out, const char *format, ...)
{
    va_list args;
    int count;
    size_t remaining = out->length < out->capacity ? out->capacity - out->length : 0;
    va_start(args, format);
    count = vsnprintf(remaining ? out->buffer + out->length : NULL, remaining, format, args);
    va_end(args);
    if (count < 0) return 0;
    out->length += (size_t)count;
    return 1;
}

/* Raw cdisasm instructions have no ELF symbol resolver. */
static int xxbyte_fmt_resolve(xxbyte_fmt *out, const xxbyte_instruction *instruction, uint32_t index)
{
    (void)out;
    (void)instruction;
    (void)index;
    return 0;
}

#include "xxbyte_ebpf_format.inc"

size_t cdisasm_xxbyte_format(const xxbyte_instruction *instruction, uint32_t options,
                            char *buffer, size_t capacity)
{
    xxbyte_fmt out = {buffer, capacity, 0, options};
    const ebpf_op *op;
    if (!buffer && capacity) return 0;
    if (capacity) buffer[0] = '\0';
    if (!instruction->id || instruction->id >= XXBYTE_EBPF_ID_COUNT) return 0;
    op = &ebpf_ops[instruction->id - 1];
    if (!op->cpu || !ebpf_operands_fit(instruction, op) || !ebpf_format_text(instruction, op, &out)) return 0;
    return out.length;
}
#endif
