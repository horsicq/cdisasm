#ifndef CDISASM_ARM_VFP_SYSTEM_H
#define CDISASM_ARM_VFP_SYSTEM_H

#include <stdint.h>

static inline int arm_vfp_system_valid(uint64_t reg, int read_status)
{
    /* MVFR2..MVFR0 are read-only. */
    return reg <= 1u || (read_status && reg >= 5u && reg <= 7u) || (reg >= 8u && reg <= 10u);
}

#endif
