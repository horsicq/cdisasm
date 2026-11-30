/* Generated source-qualified profile inventory. */
#define CDISASM_Z80_PROFILE_COUNT 9u
static const cdisasm_z80_profile z80_profiles[] = {
    {CDISASM_CPU_GROUP_Z80 | 0u,16u,4u,UINT64_C(1),"z80"},
    {CDISASM_CPU_GROUP_Z80 | 2u,16u,3u,UINT64_C(4),"8080"},
    {CDISASM_CPU_GROUP_Z80 | 3u,16u,3u,UINT64_C(8),"8085"},
    {CDISASM_CPU_GROUP_Z80 | 4u,16u,4u,UINT64_C(16),"z180"},
    {CDISASM_CPU_GROUP_Z80 | 5u,16u,4u,UINT64_C(32),"hd64180"},
    {CDISASM_CPU_GROUP_Z80 | 6u,16u,3u,UINT64_C(64),"sm83"},
    {CDISASM_CPU_GROUP_Z80 | 1u,16u,4u,UINT64_C(2),"z80-undoc"},
    {CDISASM_CPU_GROUP_Z80 | 7u,16u,6u,UINT64_C(128),"ez80"},
    {CDISASM_CPU_GROUP_Z80 | 8u,24u,6u,UINT64_C(256),"ez80-adl"},
};
static const struct { const char *name; cdisasm_z80_cpu_id cpu; } z80_cpu_aliases[] = {
    {"gbz80",CDISASM_CPU_GROUP_Z80 | 6u},
    {"lr35902",CDISASM_CPU_GROUP_Z80 | 6u},
};
