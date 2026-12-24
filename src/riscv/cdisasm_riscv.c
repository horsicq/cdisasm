/* Copyright (c) 2026 hors<horsicq@gmail.com> */
/* RISC-V decoder: table-driven from the generated forms. */
#include "cdisasm/cdisasm_riscv.h"

#include <string.h>

#include "generated/riscv_forms.inc"

/* ---- profiles --------------------------------------------------------------- */

static const char *const riscv_cpu_names[CDISASM_RISCV_CPU_COUNT] = {
    "riscv32", "riscv64", "rv32i", "rv32e", "rv32imac", "rv32imafc", "rv32gc", "rv64i",
    "rv64imac", "rv64gc", "rv64gcv", "rva20u64", "rva22u64", "rva23u64", "rv32-zinx", "rv64-zinx",
};

/* ISA strings of the profiles (cdisasm_riscv_features_from_string syntax).
 * "all" is every extension except the Zinx family (which replaces F/D/Zfh). */
static const char *const riscv_cpu_isa[CDISASM_RISCV_CPU_COUNT] = {
    "rv32all", "rv64all", "rv32i", "rv32e", "rv32imac_zicsr", "rv32imafc_zicsr", "rv32gc", "rv64i",
    "rv64imac_zicsr", "rv64gc", "rv64gcv",
    "rv64gc_zicntr",
    "rv64gc_zba_zbb_zbs_zicbom_zicbop_zicboz_zihintpause_zfhmin_zkt",
    "rv64gcv_zba_zbb_zbs_zicbom_zicbop_zicboz_zihintpause_zihintntl_zicond_zimop_zcmop_zcb_zfa_zawrs_zfhmin_zvfhmin_zvbb_zvkt_"
    "zkt_priv_h_svinval",
    "rv32imac_zicsr_zifencei_zfinx_zdinx_zhinx_zba_zbb_zbs_zcb_zicond",
    "rv64imac_zicsr_zifencei_zfinx_zdinx_zhinx_zba_zbb_zbs_zcb_zicond",
};

static int riscv_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char x = *a >= 'A' && *a <= 'Z' ? (char)(*a + 32) : *a;
        if (x != *b) return 0;
    }
    return !*a && !*b;
}

static void riscv_set(cdisasm_riscv_features *features, uint32_t bit)
{
    features->bits[bit / 64u] |= UINT64_C(1) << (bit % 64u);
}

static int riscv_has(const cdisasm_riscv_features *features, uint32_t bit)
{
    return (features->bits[bit / 64u] >> (bit % 64u)) & 1u;
}

int CDISASM_CALL cdisasm_riscv_feature_from_name(const char *name)
{
    uint32_t i;
    if (!name) return -1;
    for (i = 0; i < CDISASM_RISCV_EXT_COUNT; ++i)
        if (riscv_lower_equal(name, riscv_feature_names[i])) return (int)i;
    return -1;
}

const char *CDISASM_CALL cdisasm_riscv_feature_name(uint32_t feature)
{
    return feature < CDISASM_RISCV_EXT_COUNT ? riscv_feature_names[feature] : NULL;
}

static int riscv_add_named(cdisasm_riscv_features *features, const char *name)
{
    /* Umbrella names: implied extensions (unprivileged spec chapters and
     * the profile specification). */
    static const struct {
        const char *name;
        const char *members;
    } groups[] = {
        {"g", "i,m,zmmul,zaamo,zalrsc,f,d,zicsr,zifencei"},
        {"m", "m,zmmul"},
        {"a", "zaamo,zalrsc"},
        {"c", "zca"},
        {"b", "zba,zbb,zbs"},
        {"zk", "zbkb,zbkc,zbkx,zknd,zkne,zknh"},
        {"zkn", "zbkb,zbkc,zbkx,zknd,zkne,zknh"},
        {"zks", "zbkb,zbkc,zbkx,zksed,zksh"},
        {"zkt", ""}, {"zicntr", ""}, {"zihpm", ""}, {"zvkt", ""}, {"zvfhmin", "zvfh"},
        {"zfh", "zfh,zfhmin"},
        {"zhinx", "zhinx,zhinxmin"},
        {"d", "d,f"},
        {"q", "q,d,f"},
        {"zdinx", "zdinx,zfinx"},
        {"v", "zve32x,zve32f,zve64x,zve64f,zve64d"},
        {"zve64d", "zve32x,zve32f,zve64x,zve64f,zve64d"},
        {"zve64f", "zve32x,zve32f,zve64x,zve64f"},
        {"zve64x", "zve32x,zve64x"},
        {"zve32f", "zve32x,zve32f"},
        {"zvkn", "zvkned,zvknhb,zvkb"},
        {"zvks", "zvksed,zvksh,zvkb"},
        {"zvbb", "zvbb,zvkb"},
        {"zacas", "zacas,zaamo"},
    };
    size_t i;
    int bit;
    for (i = 0; i < sizeof(groups) / sizeof(groups[0]); ++i)
        if (riscv_lower_equal(name, groups[i].name)) {
            const char *p = groups[i].members;
            while (*p) {
                char member[16];
                size_t n = 0;
                while (*p && *p != ',' && n + 1 < sizeof(member)) member[n++] = *p++;
                member[n] = 0;
                if (*p == ',') ++p;
                bit = cdisasm_riscv_feature_from_name(member);
                if (bit < 0) return 0;
                riscv_set(features, (uint32_t)bit);
            }
            return 1;
        }
    bit = cdisasm_riscv_feature_from_name(name);
    if (bit < 0) return 0;
    riscv_set(features, (uint32_t)bit);
    return 1;
}

int CDISASM_CALL cdisasm_riscv_features_from_string(const char *isa, cdisasm_riscv_features *features)
{
    char token[24];
    const char *p;
    if (!isa || !features) return 0;
    memset(features, 0, sizeof(*features));
    if (!((isa[0] == 'r' || isa[0] == 'R') && (isa[1] == 'v' || isa[1] == 'V'))) return 0;
    if (isa[2] == '6' && isa[3] == '4') riscv_set(features, CDISASM_RISCV_EXT_RV64);
    else if (!(isa[2] == '3' && isa[3] == '2')) return 0;
    p = isa + 4;
    if (riscv_lower_equal(p, "all")) {
        uint32_t i;
        for (i = 0; i < CDISASM_RISCV_EXT_COUNT; ++i) {
            const char *n = riscv_feature_names[i];
            if (i == CDISASM_RISCV_EXT_RV64 || i == CDISASM_RISCV_EXT_E || !strcmp(n, "zfinx") || !strcmp(n, "zdinx") || !strcmp(n, "zhinx") ||
                !strcmp(n, "zhinxmin"))
                continue;
            riscv_set(features, i);
        }
        return 1;
    }
    /* Single-letter extensions up to the first '_', then '_'-separated names. */
    while (*p && *p != '_') {
        char letter[2] = {(char)(*p >= 'A' && *p <= 'Z' ? *p + 32 : *p), 0};
        if (letter[0] == 'e') riscv_set(features, CDISASM_RISCV_EXT_I), riscv_set(features, CDISASM_RISCV_EXT_E);
        else if (!riscv_add_named(features, letter)) return 0;
        ++p;
    }
    while (*p == '_') {
        size_t n = 0;
        ++p;
        while (*p && *p != '_' && n + 1 < sizeof(token)) token[n++] = *p++;
        token[n] = 0;
        if (n && !riscv_add_named(features, token)) return 0;
    }
    /* The base privileged instructions (mret, sret, wfi, sfence.vma) and
     * Zicsr, which the privileged architecture requires, come with every base ISA. */
    if (riscv_has(features, CDISASM_RISCV_EXT_I)) riscv_set(features, RISCV_F_PRIV), riscv_set(features, RISCV_F_ZICSR);
    return *p == 0;
}

const char *CDISASM_CALL cdisasm_riscv_cpu_name(cdisasm_riscv_cpu_id cpu_id)
{
    uint32_t ordinal = CDISASM_CPU_ORDINAL_OF(cpu_id);
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_RISCV || ordinal >= CDISASM_RISCV_CPU_COUNT) return NULL;
    return riscv_cpu_names[ordinal];
}

cdisasm_riscv_cpu_id CDISASM_CALL cdisasm_riscv_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return CDISASM_CPU_UNKNOWN;
    for (i = 0; i < CDISASM_RISCV_CPU_COUNT; ++i)
        if (riscv_lower_equal(name, riscv_cpu_names[i])) return CDISASM_CPU_GROUP_RISCV | i;
    if (riscv_lower_equal(name, "riscv") || riscv_lower_equal(name, "rv64")) return CDISASM_RISCV_CPU_RISCV64;
    if (riscv_lower_equal(name, "rv32")) return CDISASM_RISCV_CPU_RISCV32;
    return CDISASM_CPU_UNKNOWN;
}

int CDISASM_CALL cdisasm_riscv_cpu_features(cdisasm_riscv_cpu_id cpu_id, cdisasm_riscv_features *features)
{
    uint32_t ordinal = CDISASM_CPU_ORDINAL_OF(cpu_id);
    if (!features) return 0;
    memset(features, 0, sizeof(*features));
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_RISCV || ordinal >= CDISASM_RISCV_CPU_COUNT) return 0;
    return cdisasm_riscv_features_from_string(riscv_cpu_isa[ordinal], features);
}

cdisasm_status CDISASM_CALL cdisasm_riscv_cpu_decode_flag_mask(cdisasm_riscv_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_riscv_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_riscv_form_count(void)
{
    return CDISASM_RISCV_FORM_COUNT;
}

const cdisasm_riscv_form *CDISASM_CALL cdisasm_riscv_forms(void)
{
    return riscv_forms;
}

const char *CDISASM_CALL cdisasm_riscv_name(uint32_t name_id)
{
    return name_id < CDISASM_RISCV_NAME_COUNT ? riscv_names[name_id] : NULL;
}

/* ---- CSRs (Privileged Architecture 20240411, CSR listing, plus the
 * ratified Sstc, Smaia/Ssaia, Smstateen, Sscofpmf, Zkr, Zicfiss, Zcmt and
 * vector CSRs) ------------------------------------------------------------- */

typedef struct riscv_csr_range {
    uint16_t first;
    uint16_t count;  /* numbered family: names in riscv_csr_families */
    uint8_t first_index;
    uint8_t rv32_only;
    const char *name;
} riscv_csr_range;

static const riscv_csr_range riscv_csrs[] = {
    {0x001, 1, 0, 0, "fflags"}, {0x002, 1, 0, 0, "frm"}, {0x003, 1, 0, 0, "fcsr"},
    {0x008, 1, 0, 0, "vstart"}, {0x009, 1, 0, 0, "vxsat"}, {0x00a, 1, 0, 0, "vxrm"}, {0x00f, 1, 0, 0, "vcsr"},
    {0x011, 1, 0, 0, "ssp"}, {0x015, 1, 0, 0, "seed"}, {0x017, 1, 0, 0, "jvt"},
    {0xc00, 1, 0, 0, "cycle"}, {0xc01, 1, 0, 0, "time"}, {0xc02, 1, 0, 0, "instret"}, {0xc03, 29, 3, 0, "hpmcounter"},
    {0xc20, 1, 0, 0, "vl"}, {0xc21, 1, 0, 0, "vtype"}, {0xc22, 1, 0, 0, "vlenb"},
    {0xc80, 1, 0, 1, "cycleh"}, {0xc81, 1, 0, 1, "timeh"}, {0xc82, 1, 0, 1, "instreth"}, {0xc83, 29, 3, 1, "hpmcounter#h"},
    /* supervisor */
    {0x100, 1, 0, 0, "sstatus"}, {0x104, 1, 0, 0, "sie"}, {0x105, 1, 0, 0, "stvec"}, {0x106, 1, 0, 0, "scounteren"},
    {0x10a, 1, 0, 0, "senvcfg"}, {0x10c, 4, 0, 0, "sstateen"}, {0x120, 1, 0, 0, "scountinhibit"},
    {0x140, 1, 0, 0, "sscratch"}, {0x141, 1, 0, 0, "sepc"}, {0x142, 1, 0, 0, "scause"}, {0x143, 1, 0, 0, "stval"},
    {0x144, 1, 0, 0, "sip"}, {0x14d, 1, 0, 0, "stimecmp"}, {0x15d, 1, 0, 1, "stimecmph"}, {0x150, 1, 0, 0, "siselect"},
    {0x151, 1, 0, 0, "sireg"}, {0x152, 1, 0, 0, "sireg2"}, {0x153, 1, 0, 0, "sireg3"}, {0x155, 1, 0, 0, "sireg4"},
    {0x156, 1, 0, 0, "sireg5"}, {0x157, 1, 0, 0, "sireg6"}, {0x15c, 1, 0, 0, "stopei"}, {0x180, 1, 0, 0, "satp"},
    {0x181, 1, 0, 0, "srmcfg"}, {0x14e, 1, 0, 0, "sctrctl"}, {0x14f, 1, 0, 0, "sctrstatus"}, {0x15f, 1, 0, 0, "sctrdepth"}, {0x24e, 1, 0, 0, "vsctrctl"},
    {0x34e, 1, 0, 0, "mctrctl"}, {0x5a8, 1, 0, 0, "scontext"}, {0xda0, 1, 0, 0, "scountovf"}, {0xdb0, 1, 0, 0, "stopi"},
    {0x114, 1, 0, 1, "sieh"}, {0x154, 1, 0, 1, "siph"},
    /* hypervisor */
    {0x600, 1, 0, 0, "hstatus"}, {0x602, 1, 0, 0, "hedeleg"}, {0x603, 1, 0, 0, "hideleg"}, {0x604, 1, 0, 0, "hie"},
    {0x605, 1, 0, 0, "htimedelta"}, {0x606, 1, 0, 0, "hcounteren"}, {0x607, 1, 0, 0, "hgeie"}, {0x608, 1, 0, 0, "hvien"},
    {0x609, 1, 0, 0, "hvictl"}, {0x60a, 1, 0, 0, "henvcfg"}, {0x60c, 4, 0, 0, "hstateen"}, {0x612, 1, 0, 1, "hedelegh"},
    {0x613, 1, 0, 1, "hidelegh"}, {0x615, 1, 0, 1, "htimedeltah"}, {0x618, 1, 0, 1, "hvienh"}, {0x61a, 1, 0, 1, "henvcfgh"},
    {0x61c, 4, 0, 1, "hstateen#h"}, {0x643, 1, 0, 0, "htval"}, {0x644, 1, 0, 0, "hip"}, {0x645, 1, 0, 0, "hvip"},
    {0x646, 1, 0, 0, "hviprio1"}, {0x647, 1, 0, 0, "hviprio2"}, {0x64a, 1, 0, 0, "htinst"}, {0x655, 1, 0, 1, "hviph"},
    {0x656, 1, 0, 1, "hviprio1h"}, {0x657, 1, 0, 1, "hviprio2h"}, {0x680, 1, 0, 0, "hgatp"}, {0x6a8, 1, 0, 0, "hcontext"},
    {0xe12, 1, 0, 0, "hgeip"},
    {0x200, 1, 0, 0, "vsstatus"}, {0x204, 1, 0, 0, "vsie"}, {0x205, 1, 0, 0, "vstvec"}, {0x240, 1, 0, 0, "vsscratch"},
    {0x241, 1, 0, 0, "vsepc"}, {0x242, 1, 0, 0, "vscause"}, {0x243, 1, 0, 0, "vstval"}, {0x244, 1, 0, 0, "vsip"},
    {0x24d, 1, 0, 0, "vstimecmp"}, {0x25d, 1, 0, 1, "vstimecmph"}, {0x250, 1, 0, 0, "vsiselect"}, {0x251, 1, 0, 0, "vsireg"},
    {0x252, 1, 0, 0, "vsireg2"}, {0x253, 1, 0, 0, "vsireg3"}, {0x255, 1, 0, 0, "vsireg4"}, {0x256, 1, 0, 0, "vsireg5"},
    {0x257, 1, 0, 0, "vsireg6"}, {0x25c, 1, 0, 0, "vstopei"}, {0x280, 1, 0, 0, "vsatp"}, {0xeb0, 1, 0, 0, "vstopi"},
    {0x214, 1, 0, 1, "vsieh"}, {0x254, 1, 0, 1, "vsiph"},
    /* machine */
    {0xf11, 1, 0, 0, "mvendorid"}, {0xf12, 1, 0, 0, "marchid"}, {0xf13, 1, 0, 0, "mimpid"}, {0xf14, 1, 0, 0, "mhartid"},
    {0xf15, 1, 0, 0, "mconfigptr"},
    {0x300, 1, 0, 0, "mstatus"}, {0x301, 1, 0, 0, "misa"}, {0x302, 1, 0, 0, "medeleg"}, {0x303, 1, 0, 0, "mideleg"},
    {0x304, 1, 0, 0, "mie"}, {0x305, 1, 0, 0, "mtvec"}, {0x306, 1, 0, 0, "mcounteren"}, {0x308, 1, 0, 0, "mvien"},
    {0x309, 1, 0, 0, "mvip"}, {0x30a, 1, 0, 0, "menvcfg"}, {0x30c, 4, 0, 0, "mstateen"}, {0x310, 1, 0, 1, "mstatush"},
    {0x312, 1, 0, 1, "medelegh"}, {0x313, 1, 0, 1, "midelegh"}, {0x314, 1, 0, 1, "mieh"}, {0x318, 1, 0, 1, "mvienh"},
    {0x319, 1, 0, 1, "mviph"}, {0x31a, 1, 0, 1, "menvcfgh"}, {0x31c, 4, 0, 1, "mstateen#h"},
    {0x320, 1, 0, 0, "mcountinhibit"}, {0x321, 1, 0, 0, "mcyclecfg"}, {0x322, 1, 0, 0, "minstretcfg"},
    {0x323, 29, 3, 0, "mhpmevent"}, {0x721, 1, 0, 1, "mcyclecfgh"}, {0x722, 1, 0, 1, "minstretcfgh"},
    {0x723, 29, 3, 1, "mhpmevent#h"},
    {0x340, 1, 0, 0, "mscratch"}, {0x341, 1, 0, 0, "mepc"}, {0x342, 1, 0, 0, "mcause"}, {0x343, 1, 0, 0, "mtval"},
    {0x344, 1, 0, 0, "mip"}, {0x34a, 1, 0, 0, "mtinst"}, {0x34b, 1, 0, 0, "mtval2"}, {0x350, 1, 0, 0, "miselect"},
    {0x351, 1, 0, 0, "mireg"}, {0x352, 1, 0, 0, "mireg2"}, {0x353, 1, 0, 0, "mireg3"}, {0x355, 1, 0, 0, "mireg4"},
    {0x356, 1, 0, 0, "mireg5"}, {0x357, 1, 0, 0, "mireg6"}, {0x35c, 1, 0, 0, "mtopei"}, {0x354, 1, 0, 1, "miph"},
    {0xfb0, 1, 0, 0, "mtopi"},
    {0x3a0, 16, 0, 0, "pmpcfg"}, {0x3b0, 64, 0, 0, "pmpaddr"}, {0x747, 1, 0, 0, "mseccfg"}, {0x757, 1, 0, 1, "mseccfgh"},
    {0xb00, 1, 0, 0, "mcycle"}, {0xb02, 1, 0, 0, "minstret"}, {0xb03, 29, 3, 0, "mhpmcounter"},
    {0xb80, 1, 0, 1, "mcycleh"}, {0xb82, 1, 0, 1, "minstreth"}, {0xb83, 29, 3, 1, "mhpmcounter#h"},
    {0x740, 1, 0, 0, "mnscratch"}, {0x741, 1, 0, 0, "mnepc"}, {0x742, 1, 0, 0, "mncause"}, {0x744, 1, 0, 0, "mnstatus"},
    /* debug / trigger */
    {0x7a0, 1, 0, 0, "tselect"}, {0x7a1, 1, 0, 0, "tdata1"}, {0x7a2, 1, 0, 0, "tdata2"}, {0x7a3, 1, 0, 0, "tdata3"},
    {0x7a4, 1, 0, 0, "tinfo"}, {0x7a5, 1, 0, 0, "tcontrol"}, {0x7a8, 1, 0, 0, "mcontext"}, {0x7aa, 1, 0, 0, "mscontext"},
    {0x7b0, 1, 0, 0, "dcsr"}, {0x7b1, 1, 0, 0, "dpc"}, {0x7b2, 1, 0, 0, "dscratch0"}, {0x7b3, 1, 0, 0, "dscratch1"},
};

/* Names of the numbered families (constant: no shared buffer, so the
 * decoder and formatter are reentrant). */
#define RISCV_N(p, t, u, s) p #t #u s
#define RISCV_N10(p, t, s) RISCV_N(p, t, 0, s), RISCV_N(p, t, 1, s), RISCV_N(p, t, 2, s), RISCV_N(p, t, 3, s), RISCV_N(p, t, 4, s), \
    RISCV_N(p, t, 5, s), RISCV_N(p, t, 6, s), RISCV_N(p, t, 7, s), RISCV_N(p, t, 8, s), RISCV_N(p, t, 9, s)
#define RISCV_N0_3(p, s) RISCV_N(p, , 0, s), RISCV_N(p, , 1, s), RISCV_N(p, , 2, s), RISCV_N(p, , 3, s)
#define RISCV_N3_31(p, s) RISCV_N(p, , 3, s), RISCV_N(p, , 4, s), RISCV_N(p, , 5, s), RISCV_N(p, , 6, s), RISCV_N(p, , 7, s), \
    RISCV_N(p, , 8, s), RISCV_N(p, , 9, s), RISCV_N10(p, 1, s), RISCV_N10(p, 2, s), RISCV_N(p, 3, 0, s), RISCV_N(p, 3, 1, s)

static const char *const riscv_csr_hpmcounter[29] = {RISCV_N3_31("hpmcounter", "")};
static const char *const riscv_csr_hpmcounterh[29] = {RISCV_N3_31("hpmcounter", "h")};
static const char *const riscv_csr_sstateen[4] = {RISCV_N0_3("sstateen", "")};
static const char *const riscv_csr_hstateen[4] = {RISCV_N0_3("hstateen", "")};
static const char *const riscv_csr_hstateenh[4] = {RISCV_N0_3("hstateen", "h")};
static const char *const riscv_csr_mstateen[4] = {RISCV_N0_3("mstateen", "")};
static const char *const riscv_csr_mstateenh[4] = {RISCV_N0_3("mstateen", "h")};
static const char *const riscv_csr_mhpmevent[29] = {RISCV_N3_31("mhpmevent", "")};
static const char *const riscv_csr_mhpmeventh[29] = {RISCV_N3_31("mhpmevent", "h")};
static const char *const riscv_csr_pmpcfg[16] = {RISCV_N10("pmpcfg", , ""), RISCV_N("pmpcfg", 1, 0, ""), RISCV_N("pmpcfg", 1, 1, ""),
                                                  RISCV_N("pmpcfg", 1, 2, ""), RISCV_N("pmpcfg", 1, 3, ""), RISCV_N("pmpcfg", 1, 4, ""),
                                                  RISCV_N("pmpcfg", 1, 5, "")};
static const char *const riscv_csr_pmpaddr[64] = {RISCV_N10("pmpaddr", , ""), RISCV_N10("pmpaddr", 1, ""), RISCV_N10("pmpaddr", 2, ""),
                                                   RISCV_N10("pmpaddr", 3, ""), RISCV_N10("pmpaddr", 4, ""), RISCV_N10("pmpaddr", 5, ""),
                                                   RISCV_N("pmpaddr", 6, 0, ""), RISCV_N("pmpaddr", 6, 1, ""), RISCV_N("pmpaddr", 6, 2, ""),
                                                   RISCV_N("pmpaddr", 6, 3, "")};
static const char *const riscv_csr_mhpmcounter[29] = {RISCV_N3_31("mhpmcounter", "")};
static const char *const riscv_csr_mhpmcounterh[29] = {RISCV_N3_31("mhpmcounter", "h")};

static const struct {
    uint16_t first;
    const char *const *names;
} riscv_csr_families[] = {
    {0xc03, riscv_csr_hpmcounter}, {0xc83, riscv_csr_hpmcounterh}, {0x10c, riscv_csr_sstateen}, {0x60c, riscv_csr_hstateen},
    {0x61c, riscv_csr_hstateenh}, {0x30c, riscv_csr_mstateen}, {0x31c, riscv_csr_mstateenh}, {0x323, riscv_csr_mhpmevent},
    {0x723, riscv_csr_mhpmeventh}, {0x3a0, riscv_csr_pmpcfg}, {0x3b0, riscv_csr_pmpaddr}, {0xb03, riscv_csr_mhpmcounter},
    {0xb83, riscv_csr_mhpmcounterh},
};

const char *CDISASM_CALL cdisasm_riscv_csr_name(uint32_t csr, uint32_t xlen)
{
    size_t i, k;
    for (i = 0; i < sizeof(riscv_csrs) / sizeof(riscv_csrs[0]); ++i) {
        const riscv_csr_range *r = &riscv_csrs[i];
        if (csr < r->first || csr >= (uint32_t)r->first + r->count) continue;
        if (r->rv32_only && xlen != 32) return NULL;
        if (r->count == 1) return r->name;
        /* pmpcfg1/3/... exist only on RV32. */
        if (r->first == 0x3a0 && ((csr - r->first) & 1u) && xlen != 32) return NULL;
        for (k = 0; k < sizeof(riscv_csr_families) / sizeof(riscv_csr_families[0]); ++k)
            if (riscv_csr_families[k].first == r->first) return riscv_csr_families[k].names[csr - r->first];
        return NULL;
    }
    return NULL;
}

int CDISASM_CALL cdisasm_riscv_csr_from_name(const char *name, uint32_t xlen)
{
    size_t i, k;
    if (!name) return -1;
    for (i = 0; i < sizeof(riscv_csrs) / sizeof(riscv_csrs[0]); ++i) {
        const riscv_csr_range *r = &riscv_csrs[i];
        const char *const *names = NULL;
        if (r->count > 1)
            for (k = 0; k < sizeof(riscv_csr_families) / sizeof(riscv_csr_families[0]); ++k)
                if (riscv_csr_families[k].first == r->first) names = riscv_csr_families[k].names;
        for (k = 0; k < r->count; ++k) {
            uint32_t csr = (uint32_t)r->first + (uint32_t)k;
            const char *n = r->count == 1 ? r->name : names ? names[k] : NULL;
            /* The match must also be the name this XLEN gives the number. */
            if (n && !strcmp(n, name) && cdisasm_riscv_csr_name(csr, xlen) == n) return (int)csr;
        }
    }
    return -1;
}

/* ---- decoding -------------------------------------------------------------- */

static uint64_t riscv_value(uint32_t raw, const cdisasm_riscv_form_operand *op)
{
    uint64_t value = 0;
    unsigned i, bits = 0;
    for (i = 0; i < op->segment_count; ++i) {
        uint32_t width = op->segment[i].width;
        value = (value << width) | ((raw >> op->segment[i].lsb) & ((UINT32_C(1) << width) - 1u));
        bits += width;
    }
    (void)bits;
    return value << op->shift;
}

static unsigned riscv_bits(const cdisasm_riscv_form_operand *op)
{
    unsigned i, bits = op->shift;
    for (i = 0; i < op->segment_count; ++i) bits += op->segment[i].width;
    return bits;
}

static int64_t riscv_sext(uint64_t value, unsigned bits)
{
    uint64_t sign;
    if (!bits || bits >= 64) return (int64_t)value;
    sign = UINT64_C(1) << (bits - 1);
    value &= (sign << 1) - 1u;
    return (int64_t)((value ^ sign) - sign);
}

static int riscv_features_match(const cdisasm_riscv_form *form, const cdisasm_riscv_features *features)
{
    unsigned w;
    int any = 0, any_hit = 0;
    for (w = 0; w < CDISASM_RISCV_FEATURE_WORDS; ++w) {
        if ((form->features[w] & features->bits[w]) != form->features[w]) return 0;
        if (form->excluded[w] & features->bits[w]) return 0;
        if (form->any[w]) {
            any = 1;
            if (form->any[w] & features->bits[w]) any_hit = 1;
        }
    }
    return !any || any_hit;
}

static int riscv_try(const cdisasm_riscv_form *form, const cdisasm_riscv_features *features, uint32_t raw, uint64_t address,
                     cdisasm_riscv_instruction *instruction)
{
    unsigned i;
    int rv64 = riscv_has(features, CDISASM_RISCV_EXT_RV64), rve = riscv_has(features, CDISASM_RISCV_EXT_E);
    for (i = 0; i < form->constraint_count; ++i) {
        const cdisasm_riscv_constraint *c = &form->constraint[i];
        uint32_t field = (raw >> c->lsb) & ((UINT32_C(1) << c->width) - 1u);
        if (c->not_equal ? field == c->value : field != c->value) return 0;
    }
    for (i = 0; i < form->operand_count; ++i) {
        const cdisasm_riscv_form_operand *spec = &form->operand[i];
        cdisasm_riscv_operand *op = &instruction->operand[i];
        uint64_t value = riscv_value(raw, spec);
        unsigned bits = riscv_bits(spec);
        memset(op, 0, sizeof(*op));
        op->type = spec->kind;
        op->access = spec->access;
        switch (spec->kind) {
            case CDISASM_RISCV_OP_X: case CDISASM_RISCV_OP_BASE:
                op->reg = (uint8_t)value;
                if (rve && op->reg > 15) return 0;
                /* Zdinx doubles on RV32 are even/odd pairs. */
                if (spec->aux == 1 && !rv64 && (op->reg & 1u)) return 0;
                break;
            case CDISASM_RISCV_OP_XP:
                op->reg = (uint8_t)value;
                if ((op->reg & 1u) || (rve && op->reg > 15)) return 0;
                break;
            case CDISASM_RISCV_OP_XC: case CDISASM_RISCV_OP_FC: case CDISASM_RISCV_OP_BASEC:
                op->reg = (uint8_t)(8u + value);
                break;
            case CDISASM_RISCV_OP_F: case CDISASM_RISCV_OP_V: op->reg = (uint8_t)value; break;
            case CDISASM_RISCV_OP_BASESP: op->reg = 2; break;
            case CDISASM_RISCV_OP_SIMM: case CDISASM_RISCV_OP_SIMM5: op->imm = riscv_sext(value, bits); break;
            case CDISASM_RISCV_OP_NZSIMM:
                op->imm = riscv_sext(value, bits);
                if (!op->imm) return 0;
                break;
            case CDISASM_RISCV_OP_UIMM: case CDISASM_RISCV_OP_UIMM5: case CDISASM_RISCV_OP_ZIMM: op->imm = (int64_t)value; break;
            case CDISASM_RISCV_OP_NZUIMM:
                op->imm = (int64_t)value;
                if (!op->imm) return 0;
                break;
            case CDISASM_RISCV_OP_MEM:
                /* value 1: implicit zero offset (lr/sc/amo/cbo), not printed. */
                op->imm = !spec->segment_count ? 0 : spec->aux ? (int64_t)value : riscv_sext(value, bits);
                op->value = spec->segment_count ? 0u : 1u;
                break;
            case CDISASM_RISCV_OP_TARGET:
                op->imm = riscv_sext(value, bits);
                op->target = address + (uint64_t)op->imm;
                if (!rv64) op->target &= UINT64_C(0xffffffff);
                instruction->branch_target = op->target;
                break;
            case CDISASM_RISCV_OP_HI: op->imm = (int64_t)value; break;
            case CDISASM_RISCV_OP_CHI:
                if (!value) return 0;
                op->imm = (int64_t)((uint64_t)riscv_sext(value, bits) & UINT64_C(0xfffff));
                break;
            case CDISASM_RISCV_OP_CSR: op->value = (uint32_t)value; break;
            case CDISASM_RISCV_OP_RM:
                if (value == 5 || value == 6) return 0;
                op->value = (uint32_t)value;
                break;
            case CDISASM_RISCV_OP_FENCE: case CDISASM_RISCV_OP_FLI: case CDISASM_RISCV_OP_VM: case CDISASM_RISCV_OP_VTYPEI:
                op->value = (uint32_t)value;
                break;
            case CDISASM_RISCV_OP_LIT: op->value = spec->aux; break;
            case CDISASM_RISCV_OP_V0: op->reg = 0; break;
            default: return 0;
        }
    }
    (void)address;
    return 1;
}

uint32_t CDISASM_CALL cdisasm_riscv_decode_features(const cdisasm_riscv_features *features, const uint8_t *code, size_t code_size,
                                                  uint64_t address, cdisasm_riscv_instruction *instruction)
{
    uint32_t raw, length, bucket, index, last;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!features || !code || code_size < 2) return 0;
    raw = (uint32_t)code[0] | ((uint32_t)code[1] << 8);
    if ((raw & 3u) == 3u) {
        /* 32-bit; 48/64-bit and longer encodings (bits 4:2 = 111) are not decoded. */
        if ((raw & 0x1cu) == 0x1cu || code_size < 4) return 0;
        raw |= ((uint32_t)code[2] << 16) | ((uint32_t)code[3] << 24);
        length = 4;
        bucket = (raw >> 2) & 31u;
    } else {
        if (!riscv_has(features, RISCV_F_ZCA)) return 0;
        length = 2;
        bucket = 32u + (raw & 3u) * 8u + ((raw >> 13) & 7u);
    }
    last = riscv_bucket_first[bucket + 1];
    for (index = riscv_bucket_first[bucket]; index < last; ++index) {
        const cdisasm_riscv_form *form = &riscv_forms[index];
        if ((raw & form->mask) != form->match || form->length != length) continue;
        if (!riscv_features_match(form, features)) continue;
        if (!riscv_try(form, features, raw, address, instruction)) continue;
        instruction->address = address;
        instruction->raw = raw;
        instruction->length = length;
        instruction->flags = form->flags;
        instruction->form_id = (uint16_t)index;
        instruction->name_id = form->name_id;
        instruction->operand_count = form->operand_count;
        instruction->xlen = riscv_has(features, CDISASM_RISCV_EXT_RV64) ? 64 : 32;
        memcpy(instruction->bytes, code, length);
        return length;
    }
    memset(instruction, 0, sizeof(*instruction));
    return 0;
}

uint32_t CDISASM_CALL cdisasm_riscv_decode(cdisasm_riscv_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                         const cdisasm_decode_flags *flags, cdisasm_riscv_instruction *instruction)
{
    cdisasm_riscv_features features;
    (void)mode;
    (void)flags;
    if (!cdisasm_riscv_cpu_features(cpu_id, &features)) {
        if (instruction) memset(instruction, 0, sizeof(*instruction));
        return 0;
    }
    return cdisasm_riscv_decode_features(&features, code, code_size, address, instruction);
}
