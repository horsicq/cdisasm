/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_XXBYTE_H
#define CDISASM_XXBYTE_H

#include <xxbyte/xxbyte_ebpf.h>

xxbyte_status cdisasm_xxbyte_decode(uint32_t mode, const uint8_t *code, size_t code_size,
                                   uint64_t address, xxbyte_instruction *instruction);
size_t cdisasm_xxbyte_format(const xxbyte_instruction *instruction, uint32_t options,
                            char *buffer, size_t capacity);

#endif
