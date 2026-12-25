/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 * Independent implementation of Intel SDM Rev2.3 Vol1 sections3.4,4.3.3 and
 * Vol3 Chapter5, with specification update 248699-014 Chapter5. The generated
 * inventory is complete; this partial evaluator covers the register subset
 * described in the public header. It deliberately reports INCOMPLETE.
 */
#include "cdisasm/cdisasm_ia64.h"
#include <stdlib.h>
#include <string.h>
#include "generated/cdisasm_ia64_dependencies.inc"
#include "cdisasm_ia64_dependency_match.h"

#define DEP_READ 1u
#define DEP_WRITE 2u
#define DEP_AND 1u
#define DEP_OR 2u
#define DEP_CHECKLOAD 4u
#define DEP_UNAT_PART 8u
#define DEP_CFM_ROTATING 16u
#define DEP_CFM_MAY_ROTATE 32u
#define DEP_MAX_ACCESS 160u
/* Serialization bookkeeping: row sides held by one instruction, unserialized
 * (in-flight) writers and serializing operations remembered along the path. */
#define DEP_MAX_SERIAL 96u
#define DEP_MAX_PENDING 256u
#define DEP_SIDE_FIRST 1u
#define DEP_SIDE_SECOND 2u
#define DEP_SERIALIZE_DATA 1u
#define DEP_SERIALIZE_INSTR 2u

typedef struct dep_predicates {
    uint64_t known, value, disjoint[64];
    size_t version[64];
    size_t epoch;
} dep_predicates;

typedef struct dep_guard {
    uint64_t disjoint;
    size_t epoch;
    uint8_t predicate, enabled;
} dep_guard;

typedef struct dep_access {
    dep_guard guard;
    uint32_t resource, index;
    uint8_t mode, flags;
} dep_access;

typedef struct dep_node {
    const cdisasm_ia64_instruction *instruction;
    const cdisasm_ia64_form *form;
    cdisasm_ia64_dependency_location location;
    dep_access *access;
    /* Sides of DATA/INSTR/resolved-SC rows: resource holds the row number,
     * mode the row side. */
    dep_access *serial;
    dep_guard guard;
    size_t predicate_version[64];
    size_t count, serial_count, group, stop, index_version;
    uint8_t index_register;
    uint8_t serializer, serial_first, serial_instr;
    uint8_t branch_reader, call, loop, counted, ret, alloc, move_br, unpredicatable, taken_only;
} dep_node;

static int dep_name(const char *name, const char *prefix)
{
    size_t n = strlen(prefix);
    return !strncmp(name, prefix, n) && (!name[n] || name[n] == '.');
}

static int dep_has(const char *name, const char *part)
{
    const char *p = strstr(name, part);
    size_t n = strlen(part);
    return p && (!p[n] || p[n] == '.');
}

uint32_t CDISASM_CALL cdisasm_ia64_dependency_resource_count(void)
{
    return IA64_DEPENDENCY_RESOURCE_COUNT;
}

const char *CDISASM_CALL cdisasm_ia64_dependency_resource_name(uint32_t resource_id)
{
    if (!resource_id || resource_id > IA64_DEPENDENCY_RESOURCE_COUNT) return NULL;
    return ia64_dependency_resources[resource_id - 1].name;
}

static uint32_t dep_pr(unsigned p)
{
    return p == 63 ? IA64_DEP_RESOURCE_PR63 : p >= 16 ? IA64_DEP_RESOURCE_PR_ROTATING : IA64_DEP_RESOURCE_PR_STATIC;
}

static int dep_is_pr(uint32_t resource)
{
    return resource == IA64_DEP_RESOURCE_PR_STATIC || resource == IA64_DEP_RESOURCE_PR_ROTATING || resource == IA64_DEP_RESOURCE_PR63;
}

static dep_guard dep_condition(const dep_predicates *predicates, unsigned p)
{
    dep_guard guard;
    uint64_t bit = UINT64_C(1) << p;
    guard.predicate = (uint8_t)p;
    guard.enabled = !(predicates->known & bit) ? CDISASM_IA64_EFFECT_UNKNOWN :
                    (predicates->value & bit) ? CDISASM_IA64_EFFECT_TRUE : CDISASM_IA64_EFFECT_FALSE;
    guard.disjoint = predicates->disjoint[p];
    guard.epoch = predicates->epoch;
    return guard;
}

static dep_guard dep_always(void)
{
    dep_guard guard = {0, 0, 0, CDISASM_IA64_EFFECT_TRUE};
    return guard;
}

static void dep_add(dep_access *access, size_t *count, unsigned resource, uint32_t index,
                    unsigned mode, unsigned flags, dep_guard guard)
{
    size_t n;
    if (!resource || guard.enabled == CDISASM_IA64_EFFECT_FALSE) return;
    /* A repeated operand still represents one access, hence one diagnostic. */
    for (n = 0; n < *count; ++n)
        if (access[n].resource == resource && access[n].index == index && access[n].mode == mode &&
            access[n].flags == flags && access[n].guard.predicate == guard.predicate &&
            access[n].guard.enabled == guard.enabled && access[n].guard.epoch == guard.epoch) return;
    /* The largest represented operation is a masked PR-file transfer (64
     * entries plus GR/CFM). UNAT transfers use one whole-resource entry. */
    if (*count >= DEP_MAX_ACCESS) return;
    access[*count].resource = resource;
    access[*count].index = index;
    access[*count].mode = (uint8_t)mode;
    access[*count].flags = (uint8_t)flags;
    access[*count].guard = guard;
    ++*count;
}

static unsigned dep_pr_style(const char *name, unsigned operand)
{
    /* SDM3 p3:374: mixed completers classify each target independently. */
    if (dep_has(name, ".or.andcm")) return operand ? DEP_AND : DEP_OR;
    if (dep_has(name, ".and.orcm")) return operand ? DEP_OR : DEP_AND;
    if (dep_has(name, ".and") || dep_has(name, ".andcm")) return DEP_AND;
    if (dep_has(name, ".or") || dep_has(name, ".orcm")) return DEP_OR;
    return 0;
}

static void dep_classify(dep_node *node)
{
    const char *name = node->form->name;
    /* An encoded qp field is not semantic predication. The explicit class
     * (Table5-5 p3:395 / SDM-U p286) controls section5.3.1 p3:374, including
     * alloc and br.ia. Static operand legality is a separate analysis. */
    node->unpredicatable = (uint8_t)(ia64_dep_class_applies(ia64_dep_class_id("unpredicatable-instructions"),
        node->instruction, node->form) == IA64_DEP_MATCH_YES);
    node->call = (uint8_t)(dep_name(name, "br.call") || dep_name(name, "brl.call"));
    node->ret = (uint8_t)dep_name(name, "br.ret");
    node->loop = (uint8_t)(dep_name(name, "br.ctop") || dep_name(name, "br.cexit") ||
                           dep_name(name, "br.wtop") || dep_name(name, "br.wexit"));
    node->counted = (uint8_t)(dep_name(name, "br.cloop") || dep_name(name, "br.ctop") || dep_name(name, "br.cexit"));
    /* A short br.cond/br.call/br.ret is taken exactly when its qualifying
     * predicate is one (SDM3 br pp3:22-26), and a taken short branch ends its
     * instruction group (SDM1 section3.4 p1:40). Every qualifier-conditional
     * resource write of such a branch (section5.3.1 p3:374) therefore occurs
     * only on executions whose group ends at the branch. brl is excluded: it
     * is not a group boundary without its stop. Loop branches write LC/EC/
     * CFM/PR63 on fall-through as well and are excluded. */
    node->taken_only = (uint8_t)(node->form->predicated && node->instruction->qp &&
        (dep_name(name, "br.cond") || dep_name(name, "br.call") || dep_name(name, "br.ret")));
    node->alloc = (uint8_t)dep_name(name, "alloc");
    node->move_br = (uint8_t)!strcmp(node->form->format, "I21");
    /* This is the manual's pr-readers-br class, not simply all B-unit opcodes.
     * brp/ctop/cexit/cloop/br.ia do not read qp. nop.b/hint.b/break.b do. */
    node->branch_reader = (uint8_t)(node->call || node->ret || dep_name(name, "br.cond") ||
        dep_name(name, "brl.cond") || dep_name(name, "br.wtop") || dep_name(name, "br.wexit") ||
        dep_name(name, "nop.b") || dep_name(name, "hint.b") || dep_name(name, "break.b"));
}

/* AR, CR and PSR resources use compiled Table5-2/5-3 row sides, with
 * separately cited effective-class refinements. SDM3 pp3:375-387 and SDM-U
 * pp266-279. This evaluator admits only group-boundary semantics;
 * data/instruction/implementation-specific serialization must not be treated
 * as satisfied by a stop. In particular a CR transfer's RAW serialization is
 * not reduced to its independently listed WAW group-break requirement. */
static int dep_is_ar(uint32_t resource)
{
    return resource >= IA64_DEP_RESOURCE_AR_BSP && resource <= IA64_DEP_RESOURCE_AR_IGNORED;
}

static int dep_index_register(const cdisasm_ia64_instruction *ins, uint32_t resource)
{
    unsigned j, kind = ia64_dependency_indirect_selectors[resource].kind;
    if (!kind) return -1;
    for (j = 0; j < ins->operand_count; ++j)
        if (ins->operand[j].kind == kind) return (int)ins->operand[j].value;
    return -1;
}

static int dep_is_table_resource(uint32_t resource)
{
    return dep_is_ar(resource) || ia64_dependency_indirect_selectors[resource].kind ||
           (resource >= IA64_DEP_RESOURCE_DTC && resource <= IA64_DEP_RESOURCE_DTR) ||
           (resource >= IA64_DEP_RESOURCE_ITC && resource <= IA64_DEP_RESOURCE_ITR) ||
           resource == IA64_DEP_RESOURCE_INSERVICE || resource == IA64_DEP_RESOURCE_DAHR || resource == IA64_DEP_RESOURCE_RSE ||
           (resource >= IA64_DEP_RESOURCE_CR_CMCV && resource <= IA64_DEP_RESOURCE_CR_RESERVED) ||
           (resource >= IA64_DEP_RESOURCE_PSR_AC && resource <= IA64_DEP_RESOURCE_PSR_VM);
}

typedef struct dep_table_rule_context {
    uint32_t resource, index;
    unsigned mode;
    /* Serialization rows additionally use Rules4 and17. */
    int serial;
} dep_table_rule_context;

static int dep_rse_component(const cdisasm_ia64_instruction *ins, const cdisasm_ia64_form *form,
                             uint32_t component, unsigned mode)
{
    size_t i;
    if (component >= IA64_DEPENDENCY_RSE_COMPONENT_COUNT) return IA64_DEP_MATCH_PENDING;
    for (i = 0; i < IA64_DEPENDENCY_RSE_MEMBERSHIP_COUNT; ++i) {
        const ia64_dependency_rse_membership *member = &ia64_dependency_rse_memberships[i];
        uint32_t mask = mode == DEP_READ ? member->reads : member->writes;
        if ((mask & (UINT32_C(1) << component)) &&
            ia64_dep_expression_applies(member->expression, ins, form) == IA64_DEP_MATCH_YES) {
            /* alloc reaches its mandatory RSE stores only when the frame
             * grows (rse_new_frame, SDM3 Table3-1 p3:287). An encoded size
             * i+l+o of zero cannot grow, which is visible in the instruction
             * itself (section5.1 p3:371). */
            if (dep_name(form->name, "alloc") && ins->operand_count >= 5 &&
                !(ins->operand[2].value + ins->operand[3].value + ins->operand[4].value)) continue;
            return IA64_DEP_MATCH_YES;
        }
    }
    /* A missing positive membership is unresolved, not proof of disjointness.
     * The public report remains INCOMPLETE for every analyzed instruction. */
    return IA64_DEP_MATCH_PENDING;
}

static int dep_table_rule(uint32_t rules, const cdisasm_ia64_instruction *ins,
                       const cdisasm_ia64_form *form, void *user)
{
    const dep_table_rule_context *context = (const dep_table_rule_context *)user;
    unsigned i;
    uint32_t supported = UINT32_C(1) | (UINT32_C(1) << 2) | (UINT32_C(1) << 5) | (UINT32_C(1) << 6) | (UINT32_C(1) << 7) |
                         (UINT32_C(1) << 8) | (UINT32_C(1) << 9) | (UINT32_C(1) << 10) | (UINT32_C(1) << 13);
    /* Rule4 (PKR readers at another index) and Rule17 (TPR before an
     * interrupt-enabling PSR write) occur only in serialization rows; the
     * pairwise index identity and enable uncertainty are resolved by
     * dep_serial_compare. SDM3 p3:388; SDM-U pp279-280. */
    if (context->serial) supported |= (UINT32_C(1) << 3) | (UINT32_C(1) << 16);
    if (rules & ~supported) return IA64_DEP_MATCH_PENDING;
    if (rules & (UINT32_C(1) << 3)) {
        if (context->resource != IA64_DEP_RESOURCE_PKR) return IA64_DEP_MATCH_PENDING;
        if (dep_index_register(ins, context->resource) < 0) return IA64_DEP_MATCH_NO;
    }
    if (rules & (UINT32_C(1) << 16)) {
        /* SDM2 section5.8.3.3 pp2:123-124: only setting PSR.i, PSR.pp or
         * PSR.up depends on an earlier TPR write. ssm selects them with its
         * immediate; mov psr.l has a dynamic source. */
        uint64_t enable = ia64_dependency_psr_masks[IA64_DEP_RESOURCE_PSR_I] |
                          ia64_dependency_psr_masks[IA64_DEP_RESOURCE_PSR_PP] |
                          ia64_dependency_psr_masks[IA64_DEP_RESOURCE_PSR_UP];
        if (context->resource != IA64_DEP_RESOURCE_CR_TPR) return IA64_DEP_MATCH_PENDING;
        if (dep_name(form->name, "ssm") && !(ins->operand[0].value & enable)) return IA64_DEP_MATCH_NO;
    }
    /* Rule14 requires the same individual hidden RSE component on both sides.
     * SDM3 p3:388 / SDM-U p280. Generated, cited memberships are a positive
     * subset; generic rse-reader/writer membership alone never proves overlap. */
    if (rules & (UINT32_C(1) << 13)) {
        if (context->resource != IA64_DEP_RESOURCE_RSE) return IA64_DEP_MATCH_PENDING;
        if (dep_rse_component(ins, form, context->index, context->mode) != IA64_DEP_MATCH_YES)
            return IA64_DEP_MATCH_PENDING;
    }
    /* Rules apply only along the matching expression path (section5.3.5).
     * Rule1 selects an actual explicit register, never a containing file. */
    if (rules & UINT32_C(1)) {
        unsigned kind = context->resource == IA64_DEP_RESOURCE_DAHR ? ia64_dependency_dahr.direct_kind :
                        context->resource == IA64_DEP_RESOURCE_AR_K ||
                        context->resource == IA64_DEP_RESOURCE_AR_IGNORED ? CDISASM_IA64_OP_AR :
                        context->resource == IA64_DEP_RESOURCE_CR_IIB ||
                        context->resource == IA64_DEP_RESOURCE_CR_LRR ||
                        /* Only the DATA row IVR-read -> IRR-read carries Rule1 for IRR. */
                        (context->serial && context->resource == IA64_DEP_RESOURCE_CR_IRR) ? CDISASM_IA64_OP_CR : 0;
        int found = 0;
        if (!kind) return IA64_DEP_MATCH_PENDING;
        for (i = 0; i < ins->operand_count; ++i)
            if (ins->operand[i].kind == kind && ins->operand[i].value == context->index &&
                (i < form->destinations ? DEP_WRITE : DEP_READ) == context->mode) found = 1;
        /* DAHR RAW Rule1 applies to the actual selected source. M50 has an
         * immediate target; M43 selects GR[r3]{7:0}, not the encoded GR name
         * (SDM-U pp145,163-164,269,279). r0 proves index0. An unknown source
         * may select each enumerated resource; confidence is refined below. */
        if (context->resource == IA64_DEP_RESOURCE_DAHR && context->mode == DEP_READ)
            for (i = 0; i < ins->operand_count; ++i)
                if (ins->operand[i].kind == ia64_dependency_dahr.indirect_kind &&
                    (ins->operand[i].value || context->index == 0)) found = 1;
        if (!found) return IA64_DEP_MATCH_NO;
    }
    /* Rules3/6 select a dynamic register instance. The row-side program
     * establishes the access; pairwise identity below proves equality when
     * possible and otherwise reports possible overlap. A GR number is not
     * the selected resource number (SDM3 p3:388; SDM-U pp279-280). */
    if (rules & ((UINT32_C(1) << 2) | (UINT32_C(1) << 5))) {
        const ia64_dependency_indirect_selector *selector = &ia64_dependency_indirect_selectors[context->resource];
        uint32_t index_rule = rules & ((UINT32_C(1) << 2) | (UINT32_C(1) << 5));
        if (!selector->rule || index_rule != (UINT32_C(1) << (selector->rule - 1u)))
            return IA64_DEP_MATCH_PENDING;
        if (dep_index_register(ins, context->resource) < 0) return IA64_DEP_MATCH_NO;
    }
    /* Rule7 uses the immediate mask, not the dynamic GR value of mov psr.
     * PSR field positions are generated from SDM2 Table3-2 pp2:24-28. */
    if (rules & (UINT32_C(1) << 6)) {
        uint64_t mask = ia64_dependency_psr_masks[context->resource];
        int found = 0;
        if (!mask) return IA64_DEP_MATCH_PENDING;
        for (i = 0; i < ins->operand_count; ++i)
            if (ins->operand[i].kind == CDISASM_IA64_OP_IMMEDIATE && (ins->operand[i].value & mask)) found = 1;
        if (!found) return IA64_DEP_MATCH_NO;
    }
    /* Rules8/9 distinguish the low writable FP bank from the rotating high
     * bank. Rule8 includes sources and targets; Rule9 includes targets only.
     * FR0/FR1 never select either bit (SDM3 p3:388 / SDM-U p280). */
    if (rules & ((UINT32_C(1) << 7) | (UINT32_C(1) << 8))) {
        unsigned begin, end, limit;
        int found = 0;
        if (rules & (UINT32_C(1) << 7)) {
            if (context->resource != IA64_DEP_RESOURCE_PSR_DFL && context->resource != IA64_DEP_RESOURCE_PSR_DFH)
                return IA64_DEP_MATCH_PENDING;
            limit = ins->operand_count;
        } else {
            if (context->resource != IA64_DEP_RESOURCE_PSR_MFL && context->resource != IA64_DEP_RESOURCE_PSR_MFH)
                return IA64_DEP_MATCH_PENDING;
            limit = form->destinations;
        }
        begin = context->resource == IA64_DEP_RESOURCE_PSR_DFL || context->resource == IA64_DEP_RESOURCE_PSR_MFL ? 2u : 32u;
        end = begin == 2 ? 31u : 127u;
        for (i = 0; i < limit; ++i)
            if (ins->operand[i].kind == CDISASM_IA64_OP_FR && ins->operand[i].value >= begin &&
                ins->operand[i].value <= end) found = 1;
        if (!found) return IA64_DEP_MATCH_NO;
    }
    /* Rule11 inherited through fr-readers applies to .unc compares. Their
     * PR destinations are unconditional, but PSR.dfl/dfh are source resources
     * and retain the normal qualifying-predicate guard (SDM3 p3:388). */
    if ((rules & (UINT32_C(1) << 10)) &&
        (context->mode != DEP_READ || (context->resource != IA64_DEP_RESOURCE_PSR_DFL &&
                                      context->resource != IA64_DEP_RESOURCE_PSR_DFH)))
        return IA64_DEP_MATCH_PENDING;
    /* Rule10 includes encoded GR operands used as addresses and indices. */
    if (rules & (UINT32_C(1) << 9)) {
        int found = 0;
        if (context->resource != IA64_DEP_RESOURCE_PSR_BN) return IA64_DEP_MATCH_PENDING;
        for (i = 0; i < ins->operand_count; ++i) {
            unsigned kind = ins->operand[i].kind;
            if ((kind == CDISASM_IA64_OP_GR || kind == CDISASM_IA64_OP_MEMORY ||
                 (kind >= CDISASM_IA64_OP_RR && kind <= CDISASM_IA64_OP_DAHR_INDIRECT)) &&
                ins->operand[i].value >= 16 && ins->operand[i].value <= 31) found = 1;
        }
        if (!found) return IA64_DEP_MATCH_NO;
    }
    return IA64_DEP_MATCH_YES;
}

static int dep_table_expression(uint32_t expression, const dep_node *node,
                             uint32_t resource, uint32_t index, unsigned mode)
{
    dep_table_rule_context context = {resource, index, mode, 0};
    /* Section5.3.1 p3:374 / SDM-U p266: rum/sum read PSR.sp only
     * when their encoded user mask selects PSR.up (bit2). */
    if (resource == IA64_DEP_RESOURCE_PSR_SP && mode == DEP_READ &&
        (dep_name(node->form->name, "rum") || dep_name(node->form->name, "sum")) &&
        !(node->instruction->operand[0].value & ia64_dependency_psr_masks[IA64_DEP_RESOURCE_PSR_UP]))
        return 0;
    return ia64_dep_expression_evaluate(expression, node->instruction, node->form,
                                        dep_table_rule, &context) == IA64_DEP_MATCH_YES;
}

static void dep_table_accesses(const dep_node *node, dep_access *access, size_t *count, dep_guard guard)
{
    size_t i;
    for (i = 0; i < IA64_DEPENDENCY_ROW_COUNT; ++i) {
        const ia64_dependency_row *row = &ia64_dependency_rows[i];
        uint32_t n, instances = row->resource == IA64_DEP_RESOURCE_RSE ? IA64_DEPENDENCY_RSE_COMPONENT_COUNT :
                                row->resource == IA64_DEP_RESOURCE_DAHR ? ia64_dependency_dahr.count :
                                row->resource == IA64_DEP_RESOURCE_AR_K ? 8u :
                                row->resource == IA64_DEP_RESOURCE_AR_IGNORED ? 32u :
                                row->resource == IA64_DEP_RESOURCE_CR_IIB || row->resource == IA64_DEP_RESOURCE_CR_LRR ? 2u :
                                row->resource == IA64_DEP_RESOURCE_CR_IRR ? 4u : 1u;
        unsigned second_mode = row->kind == CDISASM_IA64_DEP_RAW ? DEP_READ : DEP_WRITE;
        unsigned flags = row->resource == IA64_DEP_RESOURCE_AR_UNAT &&
                         (dep_name(node->form->name, "st8.spill") || dep_name(node->form->name, "ld8.fill")) ? DEP_UNAT_PART : 0;
        dep_guard condition = guard;
        if (!dep_is_table_resource(row->resource) || row->semantics > CDISASM_IA64_DEP_IMPLIED_F) continue;
        /* Section5.3.1 p3:374: modulo branches access EC even when qp is
         * false; counted branches always access LC. Other AR accesses,
         * including FPSR effects of .unc compares, remain predicated. */
        if ((row->resource == IA64_DEP_RESOURCE_AR_EC && node->loop) ||
            (row->resource == IA64_DEP_RESOURCE_AR_LC && node->counted)) condition = dep_always();
        for (n = 0; n < instances; ++n) {
            uint32_t index = row->resource == IA64_DEP_RESOURCE_RSE || row->resource == IA64_DEP_RESOURCE_DAHR ? n :
                             row->resource == IA64_DEP_RESOURCE_AR_K ? n :
                             row->resource == IA64_DEP_RESOURCE_AR_IGNORED ? n < 16 ? n + 48 : n + 96 :
                             row->resource == IA64_DEP_RESOURCE_AR_UNAT ? UINT32_MAX :
                             row->resource == IA64_DEP_RESOURCE_CR_IIB ? n + 26u :
                             row->resource == IA64_DEP_RESOURCE_CR_IRR ? n + 68u :
                             row->resource == IA64_DEP_RESOURCE_CR_LRR ? n + 80u :
                             ia64_dependency_indirect_selectors[row->resource].kind ? UINT32_MAX : 0;
            if (dep_table_expression(row->first_expression, node, row->resource, index, DEP_WRITE))
                dep_add(access, count, row->resource, index, DEP_WRITE, flags, condition);
            if (dep_table_expression(row->second_expression, node, row->resource, index, second_mode))
                dep_add(access, count, row->resource, index, second_mode, flags, condition);
        }
    }
}

static unsigned dep_table_semantics(const dep_node *first, const dep_node *second,
                                  uint32_t resource, uint32_t index, unsigned kind)
{
    size_t i;
    unsigned semantics = CDISASM_IA64_DEP_NONE;
    unsigned second_mode = kind == CDISASM_IA64_DEP_RAW ? DEP_READ : DEP_WRITE;
    for (i = 0; i < IA64_DEPENDENCY_ROW_COUNT; ++i) {
        const ia64_dependency_row *row = &ia64_dependency_rows[i];
        if (row->resource != resource || row->kind != kind || row->semantics > CDISASM_IA64_DEP_IMPLIED_F) continue;
        /* Split WAW subcolumns denote unordered pairs (section5.3.3 p3:383).
         * This preserves PFS call/move and FPSR accumulation exceptions. */
        if ((dep_table_expression(row->first_expression, first, resource, index, DEP_WRITE) &&
             dep_table_expression(row->second_expression, second, resource, index, second_mode)) ||
            (kind == CDISASM_IA64_DEP_WAW &&
             dep_table_expression(row->second_expression, first, resource, index, DEP_WRITE) &&
             dep_table_expression(row->first_expression, second, resource, index, DEP_WRITE))) {
            if (row->semantics > semantics) semantics = row->semantics;
        }
    }
    return semantics;
}

/* CFM keeps Rule2 local to the modulo-branch reader subrow. In particular,
 * mov-to/from-PR use only qp for this rule, even when their GR operand is
 * stacked. Rule11 effects are represented by separate captured guards below.
 * SDM3 Tables5-2/5-3 pp3:376,384; Rules2/11 p3:388; SDM-U pp268,276,279-280. */
static int dep_cfm_rule(uint32_t rules, const cdisasm_ia64_instruction *ins,
                        const cdisasm_ia64_form *form, void *user)
{
    const unsigned *flags = (const unsigned *)user;
    (void)ins;
    (void)form;
    if (rules & ~((UINT32_C(1) << 1) | (UINT32_C(1) << 10))) return IA64_DEP_MATCH_PENDING;
    if ((rules & (UINT32_C(1) << 1)) && !(*flags & (DEP_CFM_ROTATING | DEP_CFM_MAY_ROTATE)))
        return IA64_DEP_MATCH_NO;
    return IA64_DEP_MATCH_YES;
}

static int dep_cfm_expression(uint32_t expression, const dep_node *node, unsigned flags)
{
    return ia64_dep_expression_evaluate(expression, node->instruction, node->form,
                                        dep_cfm_rule, &flags) == IA64_DEP_MATCH_YES;
}

static void dep_cfm_accesses(const dep_node *node, dep_access *access, size_t *count,
                             dep_guard guard, unsigned flags)
{
    size_t i;
    for (i = 0; i < IA64_DEPENDENCY_ROW_COUNT; ++i) {
        const ia64_dependency_row *row = &ia64_dependency_rows[i];
        if (row->resource != IA64_DEP_RESOURCE_CFM || !row->semantics ||
            row->semantics > CDISASM_IA64_DEP_IMPLIED_F) continue;
        if (dep_cfm_expression(row->first_expression, node, flags))
            dep_add(access, count, row->resource, 0, DEP_WRITE, 0, guard);
        if (dep_cfm_expression(row->second_expression, node, flags))
            dep_add(access, count, row->resource, 0,
                    row->kind == CDISASM_IA64_DEP_RAW ? DEP_READ : DEP_WRITE, flags, guard);
    }
}

static unsigned dep_cfm_semantics(const dep_node *first, const dep_access *a,
                                  const dep_node *second, const dep_access *b,
                                  unsigned kind, int *uncertain)
{
    size_t i;
    unsigned semantics = CDISASM_IA64_DEP_NONE;
    int definite = 0;
    for (i = 0; i < IA64_DEPENDENCY_ROW_COUNT; ++i) {
        const ia64_dependency_row *row = &ia64_dependency_rows[i];
        if (row->resource != IA64_DEP_RESOURCE_CFM || row->kind != kind || !row->semantics) continue;
        if (!dep_cfm_expression(row->first_expression, first, a->flags) ||
            !dep_cfm_expression(row->second_expression, second, b->flags)) continue;
        semantics = row->semantics;
        /* Re-evaluate without MAY_ROTATE: another matching subrow (for
         * alloc/call/etc.) can prove the dependency without knowing GR sor. */
        if (dep_cfm_expression(row->second_expression, second, b->flags & ~DEP_CFM_MAY_ROTATE)) definite = 1;
    }
    if (semantics && !definite) *uncertain = 1;
    return semantics;
}

static size_t dep_accesses(dep_node *node, const dep_predicates *entry, const dep_predicates *pending,
                           dep_access *access)
{
    const cdisasm_ia64_instruction *ins = node->instruction;
    const cdisasm_ia64_form *form = node->form;
    const char *name = form->name;
    dep_guard guard = dep_condition(node->branch_reader ? pending : entry, form->predicated && !node->unpredicatable ? ins->qp : 0);
    dep_guard always = dep_always();
    size_t count = 0;
    unsigned j, rotating = 0, may_rotate = 0, unconditional_rotation = 0, unconditional_pr = 0;
    int pr_transfer = 0;
    int from_pr = !strcmp(form->format, "I25") && form->operand_count == 2 && form->operand[1].kind == CDISASM_IA64_OP_PR_FILE;
    int unc = dep_has(name, ".unc") || dep_name(name, "frcpa") || dep_name(name, "frsqrta") ||
              dep_name(name, "fprcpa") || dep_name(name, "fprsqrta");
    int checkload = !strncmp(name, "ld", 2) && (dep_has(name, ".c.clr") || dep_has(name, ".c.nc"));
    /* These register names select an ALAT entry; they do not read register
     * payloads (Table5-5 gr/fr-readers pp3:389-390). CFM still maps the name. */
    int alat_selector = dep_name(name, "chk.a") || dep_name(name, "invala.e");
    /* The dependency class includes FP-pair M12 as well as M2/M3/M7/M8.
     * Its base write is not a loaded result, even for check loads (SDM3
     * Table5-5 p3:390, ldfp p3:161 and Rule13 p3:388). Encoder legality
     * flags alone do not describe every postincrement resource effect. */
    int load_postinc = ia64_dep_class_applies(ia64_dep_class_id("ld-all-postinc"), ins, form) == IA64_DEP_MATCH_YES;
    uint32_t rules = cdisasm_ia64_form_operand_rules(form->id);
    dep_classify(node);
    if (form->predicated && !node->unpredicatable && ins->qp) {
        dep_add(access, &count, dep_pr(ins->qp), ins->qp, DEP_READ, 0, from_pr ? always : guard);
        if (ins->qp >= 16) rotating = 1;
    }
    for (j = 0; j < ins->operand_count; ++j) {
        unsigned kind = ins->operand[j].kind, value = (unsigned)ins->operand[j].value;
        unsigned mode = j < form->destinations ? DEP_WRITE : DEP_READ;
        switch (kind) {
        case CDISASM_IA64_OP_GR:
            if (value && !alat_selector) dep_add(access, &count, IA64_DEP_RESOURCE_GR, value, mode,
                               checkload && mode == DEP_WRITE ? DEP_CHECKLOAD : 0, guard);
            if (value >= 32) may_rotate = 1;
            break;
        case CDISASM_IA64_OP_FR:
            if (value >= 2 && !alat_selector) dep_add(access, &count, IA64_DEP_RESOURCE_FR, value, mode,
                                    checkload && mode == DEP_WRITE ? DEP_CHECKLOAD : 0, guard);
            if (value >= 32) rotating = 1;
            break;
        case CDISASM_IA64_OP_PR:
            if (value) dep_add(access, &count, dep_pr(value), value, mode,
                               mode == DEP_WRITE ? dep_pr_style(name, j) : 0,
                               mode == DEP_WRITE && unc ? always : guard);
            if (mode == DEP_WRITE && unc && value) {
                unconditional_pr = 1;
                if (value >= 16) unconditional_rotation = 1;
            } else if (value >= 16) rotating = 1;
            break;
        case CDISASM_IA64_OP_BR:
            dep_add(access, &count, IA64_DEP_RESOURCE_BR, value, mode, 0, guard);
            break;
        case CDISASM_IA64_OP_MEMORY:
            if (value) {
                dep_add(access, &count, IA64_DEP_RESOURCE_GR, value, DEP_READ, 0, guard);
                if (load_postinc || (rules & (CDISASM_IA64_OPERANDS_LOAD_UPDATE | CDISASM_IA64_OPERANDS_BASE_UPDATE)))
                    dep_add(access, &count, IA64_DEP_RESOURCE_GR, value, DEP_WRITE, 0, guard);
            }
            if (value >= 32) may_rotate = 1;
            break;
        case CDISASM_IA64_OP_PR_FILE:
        case CDISASM_IA64_OP_PR_ROT: {
            unsigned p;
            uint64_t mask = UINT64_MAX;
            pr_transfer = 1;
            if (mode == DEP_WRITE && kind == CDISASM_IA64_OP_PR_FILE) mask = ins->operand[2].value;
            if (kind == CDISASM_IA64_OP_PR_ROT) mask = UINT64_MAX << 16;
            for (p = 1; p < 64; ++p)
                if (mask & (UINT64_C(1) << p)) dep_add(access, &count, dep_pr(p), p, mode, 0, guard);
            break;
        }
        case CDISASM_IA64_OP_AR:
            /* Explicit and implicit AR accesses share the compiled table path. */
            break;
        default:
            /* Indirect-system-register operands still read their GR index.
             * Group requirements use compiled resource rows below. */
            if (kind >= CDISASM_IA64_OP_RR && kind <= CDISASM_IA64_OP_DAHR_INDIRECT && value) {
                dep_add(access, &count, IA64_DEP_RESOURCE_GR, value, DEP_READ, 0, guard);
                if (value >= 32) may_rotate = 1;
            }
            break;
        }
    }
    dep_table_accesses(node, access, &count, guard);
    if (node->loop) dep_add(access, &count, IA64_DEP_RESOURCE_PR63, 63, DEP_WRITE, 0, always);
    /* Rule2 excludes the GR and whole-PR-file operands of PR transfers.
     * A false .unc qualifier suppresses rotating source reads but still
     * writes its destination predicates; do not merge their guards. */
    if (pr_transfer) {
        rotating = ins->qp >= 16;
        may_rotate = 0;
    }
    dep_cfm_accesses(node, access, &count, node->loop ? always : guard,
                     rotating ? DEP_CFM_ROTATING : may_rotate ? DEP_CFM_MAY_ROTATE : 0);
    if (unconditional_pr || (from_pr && ins->qp >= 16))
        dep_cfm_accesses(node, access, &count, always,
                         unconditional_rotation || (from_pr && ins->qp >= 16) ? DEP_CFM_ROTATING : 0);
    return count;
}

static void dep_forget(dep_predicates *predicates, unsigned p)
{
    unsigned q;
    uint64_t bit = UINT64_C(1) << p;
    predicates->known &= ~bit;
    predicates->value &= ~bit;
    predicates->disjoint[p] = 0;
    for (q = 0; q < 64; ++q) predicates->disjoint[q] &= ~bit;
}

static void dep_predicate_effect(const dep_node *node, const dep_predicates *entry,
                                 dep_predicates *pending, uint64_t contaminated)
{
    size_t n;
    const cdisasm_ia64_instruction *ins = node->instruction;
    const cdisasm_ia64_form *form = node->form;
    int changed = 0;
    dep_guard guard = dep_condition(node->branch_reader ? pending : entry, form->predicated && !node->unpredicatable ? ins->qp : 0);
    int unc = dep_has(form->name, ".unc");
    for (n = 0; n < node->count; ++n) {
        const dep_access *a = &node->access[n];
        if (a->mode == DEP_WRITE && dep_is_pr(a->resource)) {
            dep_forget(pending, a->index);
            changed = 1;
        }
    }
    if (!changed) return;
    ++pending->epoch;
    for (n = 0; n < node->count; ++n)
        if (node->access[n].mode == DEP_WRITE && dep_is_pr(node->access[n].resource))
            pending->version[node->access[n].index] = pending->epoch;
    if (!strcmp(form->format, "I24") && guard.enabled == CDISASM_IA64_EFFECT_TRUE) {
        uint64_t mask = (UINT64_MAX << 16) & ~contaminated;
        pending->known |= mask;
        pending->value = (pending->value & ~mask) | (ins->operand[1].value & mask);
    }
    /* Ordinary and .unc compare pairs are disjoint after execution, unlike
     * AND/OR parallel compares. A false normal compare preserves old PRs. */
    if (form->destinations >= 2 && ins->operand[0].kind == CDISASM_IA64_OP_PR &&
        ins->operand[1].kind == CDISASM_IA64_OP_PR && !dep_pr_style(form->name, 0) &&
        (unc || guard.enabled == CDISASM_IA64_EFFECT_TRUE)) {
        unsigned p = (unsigned)ins->operand[0].value, q = (unsigned)ins->operand[1].value;
        uint64_t bits = (UINT64_C(1) << p) | (UINT64_C(1) << q);
        if (p && q && !(bits & contaminated)) {
            pending->disjoint[p] |= UINT64_C(1) << q;
            pending->disjoint[q] |= UINT64_C(1) << p;
            if (unc && guard.enabled == CDISASM_IA64_EFFECT_FALSE) {
                pending->known |= bits;
                pending->value &= ~bits;
            }
        }
    }
}

static unsigned dep_semantics(const dep_node *first, const dep_access *a, const dep_node *second,
                               const dep_access *b, unsigned kind, int *uncertain)
{
    uint32_t r = a->resource;
    if (kind == CDISASM_IA64_DEP_WAR)
        return r == IA64_DEP_RESOURCE_PR63 && first->branch_reader && second->loop ? CDISASM_IA64_DEP_STOP : 0;
    if (first->group != second->group) return 0;
    /* A later member of the same group executes only when this conditional
     * short branch falls through, that is, when its qualifying predicate was
     * zero and none of its predicated writes happened. This holds on every
     * path, whether or not the caller supplied the branch outcome. */
    if (first->taken_only && a->mode == DEP_WRITE && a->guard.predicate == first->instruction->qp) return 0;
    if (r == IA64_DEP_RESOURCE_CFM) return dep_cfm_semantics(first, a, second, b, kind, uncertain);
    if (dep_is_table_resource(r)) {
        /* Section5.3.1 p3:374 identifies UNAT bits through address[8:3].
         * Without runtime address values, two partial accesses may name
         * different bits; a whole-register transfer necessarily overlaps. */
        if (r == IA64_DEP_RESOURCE_AR_UNAT && (a->flags & DEP_UNAT_PART) && (b->flags & DEP_UNAT_PART)) *uncertain = 1;
        /* DAHR's % entries are independent (SDM-U p265). RAW uses Rule1
         * and its indirect M43 source may select any one of them. WAW row268
         * p277 deliberately lacks Rule1: even differing direct M50 targets
         * have a definite dependency on every listed instance. */
        if (r == IA64_DEP_RESOURCE_DAHR && kind == CDISASM_IA64_DEP_RAW) {
            unsigned j;
            for (j = 0; j < second->instruction->operand_count; ++j)
                if (second->instruction->operand[j].kind == ia64_dependency_dahr.indirect_kind &&
                    second->instruction->operand[j].value) *uncertain = 1;
        }
        if (ia64_dependency_indirect_selectors[r].kind) {
            int left = dep_index_register(first->instruction, r);
            int right = dep_index_register(second->instruction, r);
            /* r0 is always zero. The same unmodified logical GR has the same
             * selected bits, even when their numeric value is unknown. A GR
             * write or bank/frame remapping invalidates that identity proof.
             * Different GRs may hold equal values; never treat them as disjoint. */
            if (left < 0 || right < 0 || left != right ||
                (left && first->index_version != second->index_version)) *uncertain = 1;
        }
        return dep_table_semantics(first, second, r, a->index, kind);
    }
    if (kind == CDISASM_IA64_DEP_RAW) {
        if ((r == IA64_DEP_RESOURCE_GR || r == IA64_DEP_RESOURCE_FR) && (a->flags & DEP_CHECKLOAD)) return 0;
        if (r == IA64_DEP_RESOURCE_BR && first->move_br && strcmp(second->form->format, "B7") &&
            (second->call || second->ret || dep_name(second->form->name, "br.cond") || dep_name(second->form->name, "br.ia"))) return 0;
        if (dep_is_pr(r) && second->branch_reader && first->form->units != CDISASM_IA64_UNIT_F && !first->loop) return 0;

    } else {
        if (r == IA64_DEP_RESOURCE_BR && first->call && second->call) return 0;
        if (dep_is_pr(r) && (a->flags & (DEP_AND | DEP_OR)) &&
            (a->flags & (DEP_AND | DEP_OR)) == (b->flags & (DEP_AND | DEP_OR))) return 0;
    }
    return CDISASM_IA64_DEP_IMPLIED_F;
}

static unsigned dep_confidence(const dep_node *first, const dep_access *a,
                                const dep_node *second, const dep_access *b, int uncertain)
{
    if (a->guard.enabled == CDISASM_IA64_EFFECT_FALSE || b->guard.enabled == CDISASM_IA64_EFFECT_FALSE) return 0;
    /* The first guard was captured when its access occurred. Overwriting that
     * predicate afterwards cannot retroactively enable it; only the second
     * guard's predicate must still denote the value used by the earlier proof. */
    if (a->guard.predicate && b->guard.predicate &&
        first->predicate_version[b->guard.predicate] == second->predicate_version[b->guard.predicate] &&
        (a->guard.disjoint & (UINT64_C(1) << b->guard.predicate))) return 0;
    return uncertain || a->guard.enabled != CDISASM_IA64_EFFECT_TRUE || b->guard.enabled != CDISASM_IA64_EFFECT_TRUE ?
           CDISASM_IA64_DEP_POSSIBLE : CDISASM_IA64_DEP_DEFINITE;
}

static void dep_source(cdisasm_ia64_dependency *dependency)
{
    size_t n;
    for (n = 0; n < IA64_DEPENDENCY_ROW_COUNT; ++n) {
        const ia64_dependency_row *row = &ia64_dependency_rows[n];
        if (row->resource == dependency->resource_id && row->kind == dependency->kind && row->semantics == dependency->semantics) {
            dependency->manual_page = row->manual_page;
            dependency->source_update = row->source_update;
            return;
        }
    }
}

static uint64_t dep_compare(const dep_node *first, const dep_node *second,
                            cdisasm_ia64_dependency_callback callback, void *user,
                            cdisasm_ia64_dependency_report *report)
{
    size_t i, j;
    uint64_t contaminated = 0;
    /* A resource may appear both as qp and as an explicit operand. Deduplicate
     * reports by the externally visible tuple, preserving definite over possible. */
    cdisasm_ia64_dependency found[DEP_MAX_ACCESS * 3];
    size_t found_count = 0;
    for (i = 0; i < first->count; ++i) for (j = 0; j < second->count; ++j) {
        const dep_access *a = &first->access[i], *b = &second->access[j];
        unsigned kind, semantics, confidence;
        size_t k;
        int uncertain = 0;
        cdisasm_ia64_dependency d;
        if (a->resource != b->resource || a->index != b->index) continue;
        if (a->mode == DEP_READ && b->mode == DEP_READ) continue;
        kind = a->mode == DEP_READ ? CDISASM_IA64_DEP_WAR : b->mode == DEP_READ ? CDISASM_IA64_DEP_RAW : CDISASM_IA64_DEP_WAW;
        semantics = dep_semantics(first, a, second, b, kind, &uncertain);
        if (!semantics || (semantics == CDISASM_IA64_DEP_STOP && first->stop != second->stop)) continue;
        confidence = dep_confidence(first, a, second, b, uncertain);
        if (!confidence) continue;
        if (kind == CDISASM_IA64_DEP_WAW && dep_is_pr(a->resource)) contaminated |= UINT64_C(1) << a->index;
        memset(&d, 0, sizeof(d));
        d.first = first->location;
        d.second = second->location;
        d.resource_id = a->resource;
        d.resource_index = a->index;
        /* RSE is one public resource row. Private component indices prove
         * overlap but are not architectural register numbers; merge witnesses
         * for the same pair/kind into the singleton public index. */
        if (a->resource == IA64_DEP_RESOURCE_RSE) d.resource_index = 0;
        if (ia64_dependency_indirect_selectors[a->resource].kind &&
            (!dep_index_register(first->instruction, a->resource) ||
             !dep_index_register(second->instruction, a->resource))) d.resource_index = 0;
        d.kind = (uint8_t)kind;
        d.semantics = (uint8_t)semantics;
        d.confidence = (uint8_t)confidence;
        d.remedy = CDISASM_IA64_DEP_REMEDY_GROUP;
        dep_source(&d);
        for (k = 0; k < found_count; ++k)
            if (found[k].resource_id == d.resource_id && found[k].resource_index == d.resource_index && found[k].kind == d.kind) break;
        if (k == found_count) found[found_count++] = d;
        else if (confidence == CDISASM_IA64_DEP_DEFINITE) found[k].confidence = CDISASM_IA64_DEP_DEFINITE;
    }
    for (i = 0; i < found_count; ++i) {
        if (found[i].confidence == CDISASM_IA64_DEP_DEFINITE) ++report->definite;
        else ++report->possible;
        if (callback) callback(&found[i], user);
    }
    return contaminated;
}

/* ---- DATA/INSTR serialization (SDM2 section3.2 pp2:17-19; SDM3 section5.2
 * and Table5-1 pp3:371-374). A stop or taken branch never serializes. The
 * rows are the literal compiled Table5-2/5-3 rows; only the special cases
 * individually resolved below are evaluated among the SC rows. ---- */

static int dep_cr_operand(const dep_node *node, unsigned cr, int destination)
{
    unsigned j;
    for (j = 0; j < node->instruction->operand_count; ++j)
        if (node->instruction->operand[j].kind == CDISASM_IA64_OP_CR && node->instruction->operand[j].value == cr &&
            (j < node->form->destinations) == (destination != 0)) return 1;
    return 0;
}

/* Returns the requirement a row places between its two sides, or zero when
 * this evaluator does not check the row. SC rows are resolved only where a
 * primary section states the serialization:
 * - InService WAW (Table5-3 p3:385): an IVR read needs data serialization
 *   before the next IVR read or EOI write, and an EOI write before the next
 *   IVR read (SDM2 sections5.8.3.2/5.8.3.4 pp2:123-124). EOI after EOI has no
 *   stated requirement and is excluded pairwise.
 * - CR[TPR] with Rule17 (Table5-2 p3:378): data serialization before PSR.i,
 *   PSR.pp or PSR.up is set (SDM2 section5.8.3.3 pp2:123-124).
 * CPUID (implementation specific), CR[EOI], CR[IVR], CR[LID] and PMC#->PMD
 * special cases are not evaluated. */
static unsigned dep_serial_requirement(const ia64_dependency_row *row)
{
    if (!dep_is_table_resource(row->resource)) return 0;
    if (row->semantics == CDISASM_IA64_DEP_DATA) return DEP_SERIALIZE_DATA;
    if (row->semantics == CDISASM_IA64_DEP_INSTR) return DEP_SERIALIZE_INSTR;
    if (row->semantics == CDISASM_IA64_DEP_SPECIAL &&
        ((row->resource == IA64_DEP_RESOURCE_INSERVICE && row->kind == CDISASM_IA64_DEP_WAW) ||
         (row->resource == IA64_DEP_RESOURCE_CR_TPR && row->kind == CDISASM_IA64_DEP_RAW)))
        return DEP_SERIALIZE_DATA;
    return 0;
}

static int dep_serial_expression(uint32_t expression, const dep_node *node,
                                 uint32_t resource, uint32_t index, unsigned mode)
{
    dep_table_rule_context context = {resource, index, mode, 1};
    if (resource == IA64_DEP_RESOURCE_PSR_SP && mode == DEP_READ &&
        (dep_name(node->form->name, "rum") || dep_name(node->form->name, "sum")) &&
        !(node->instruction->operand[0].value & ia64_dependency_psr_masks[IA64_DEP_RESOURCE_PSR_UP]))
        return 0;
    return ia64_dep_expression_evaluate(expression, node->instruction, node->form,
                                        dep_table_rule, &context) == IA64_DEP_MATCH_YES;
}

static void dep_serial_add(dep_access *serial, size_t *count, size_t row, uint32_t index, unsigned side, dep_guard guard)
{
    if (guard.enabled == CDISASM_IA64_EFFECT_FALSE || *count >= DEP_MAX_SERIAL) return;
    serial[*count].resource = (uint32_t)row;
    serial[*count].index = index;
    serial[*count].mode = (uint8_t)side;
    serial[*count].flags = 0;
    serial[*count].guard = guard;
    ++*count;
}

static size_t dep_serial_accesses(dep_node *node, dep_access *serial)
{
    size_t i, count = 0;
    for (i = 0; i < IA64_DEPENDENCY_ROW_COUNT; ++i) {
        const ia64_dependency_row *row = &ia64_dependency_rows[i];
        unsigned requirement = dep_serial_requirement(row);
        unsigned second_mode = row->kind == CDISASM_IA64_DEP_RAW ? DEP_READ : DEP_WRITE;
        uint32_t n, instances = row->resource == IA64_DEP_RESOURCE_CR_IIB || row->resource == IA64_DEP_RESOURCE_CR_LRR ? 2u :
                                row->resource == IA64_DEP_RESOURCE_CR_IRR ? 4u : 1u;
        if (!requirement) continue;
        for (n = 0; n < instances; ++n) {
            uint32_t index = row->resource == IA64_DEP_RESOURCE_CR_IIB ? n + 26u :
                             row->resource == IA64_DEP_RESOURCE_CR_IRR ? n + 68u :
                             row->resource == IA64_DEP_RESOURCE_CR_LRR ? n + 80u :
                             ia64_dependency_indirect_selectors[row->resource].kind ? UINT32_MAX : 0;
            if (dep_serial_expression(row->first_expression, node, row->resource, index, DEP_WRITE)) {
                dep_serial_add(serial, &count, i, index, DEP_SIDE_FIRST, node->guard);
                if (node->guard.enabled != CDISASM_IA64_EFFECT_FALSE) {
                    node->serial_first = 1;
                    if (requirement == DEP_SERIALIZE_INSTR) node->serial_instr = 1;
                }
            }
            if (dep_serial_expression(row->second_expression, node, row->resource, index, second_mode))
                dep_serial_add(serial, &count, i, index, DEP_SIDE_SECOND, node->guard);
        }
    }
    return count;
}

/* A serializing operation discharges a requirement only on executions where
 * it runs: srlz.d/srlz.i are predicated (SDM3 p3:249). An unknown qualifier
 * suffices when it is the unchanged qualifier of the writer or of the reader. */
static int dep_serializer_runs(const dep_node *event, const dep_node *first, const dep_access *a,
                               const dep_node *second, const dep_access *b)
{
    unsigned p = event->guard.predicate;
    if (event->guard.enabled == CDISASM_IA64_EFFECT_TRUE) return 1;
    if (event->guard.enabled == CDISASM_IA64_EFFECT_FALSE || !p) return 0;
    if (a->guard.predicate == p && first->predicate_version[p] == event->predicate_version[p]) return 1;
    if (b->guard.predicate == p && second->predicate_version[p] == event->predicate_version[p]) return 1;
    return 0;
}

/* SDM2 section3.2.1 p2:18: the writer, srlz.i/rfi and the dependent
 * instruction occupy three separate groups. Section3.2.2 pp2:18-19: srlz.d
 * must be in a later group than the writer and precede the dependent
 * instruction, whose group it may share. Instruction serialization also
 * performs data serialization, under its own three-group contract.
 * Returns 1 when a serialization is proven, 2 when a correctly placed
 * serializer has an unresolved qualifying predicate, else 0. */
static int dep_serialized(const dep_node *nodes, const size_t *events, size_t event_count,
                          const dep_node *first, const dep_access *a,
                          const dep_node *second, const dep_access *b, unsigned requirement)
{
    size_t i;
    int maybe = 0;
    for (i = event_count; i-- > 0;) {
        const dep_node *event = &nodes[events[i]];
        if (event <= first) break;
        if (event->group <= first->group) continue;
        if (event->serializer == DEP_SERIALIZE_DATA) {
            if (requirement == DEP_SERIALIZE_INSTR) continue;
        } else if (second->group <= event->group) continue;
        if (dep_serializer_runs(event, first, a, second, b)) return 1;
        /* Correctly placed, but its qualifying predicate is not known. */
        if (event->guard.enabled != CDISASM_IA64_EFFECT_FALSE) maybe = 2;
    }
    return maybe;
}

static void dep_serial_compare(const dep_node *nodes, const size_t *events, size_t event_count,
                               const dep_node *first, const dep_node *second,
                               cdisasm_ia64_dependency_callback callback, void *user,
                               cdisasm_ia64_dependency_report *report)
{
    size_t i, j, k;
    cdisasm_ia64_dependency found[DEP_MAX_SERIAL];
    size_t found_count = 0;
    for (i = 0; i < first->serial_count; ++i) for (j = 0; j < second->serial_count; ++j) {
        const dep_access *a = &first->serial[i], *b = &second->serial[j];
        const ia64_dependency_row *row;
        unsigned requirement, confidence;
        int uncertain = 0;
        cdisasm_ia64_dependency d;
        if (a->mode != DEP_SIDE_FIRST || b->mode != DEP_SIDE_SECOND || a->resource != b->resource || a->index != b->index) continue;
        row = &ia64_dependency_rows[a->resource];
        requirement = dep_serial_requirement(row);
        if (row->resource == IA64_DEP_RESOURCE_INSERVICE && row->semantics == CDISASM_IA64_DEP_SPECIAL &&
            dep_cr_operand(first, 67, 1) && dep_cr_operand(second, 67, 1)) continue;
        /* Rule17 with a dynamic mov psr.l source: the enabling bits are unknown. */
        if (row->resource == IA64_DEP_RESOURCE_CR_TPR && row->semantics == CDISASM_IA64_DEP_SPECIAL &&
            !dep_name(second->form->name, "ssm")) uncertain = 1;
        if (ia64_dependency_indirect_selectors[row->resource].kind) {
            int left = dep_index_register(first->instruction, row->resource);
            int right = dep_index_register(second->instruction, row->resource);
            if (right >= 0) {
                /* PKR Rule4: a read of the written index belongs to the
                 * same-index impliedF row instead. r0 selects entry zero and
                 * the same unmodified GR the same entry; otherwise unknown. */
                if (left >= 0 && left == right && (!left || first->index_version == second->index_version)) continue;
                uncertain = 1;
            } else if (ia64_dependency_indirect_selectors[row->resource].rule == 6u) {
                /* RR Rule6: only the region selected by address bits63:61. */
                uncertain = 1;
            }
        }
        {
            int serialized = dep_serialized(nodes, events, event_count, first, a, second, b, requirement);
            if (serialized == 1) continue;
            if (serialized) uncertain = 1;
        }
        confidence = dep_confidence(first, a, second, b, uncertain);
        if (!confidence) continue;
        memset(&d, 0, sizeof(d));
        {
            /* srlz.i/rfi already present: only the reader's own group is wrong. */
            dep_node later = *second;
            later.group = second->group + 1u;
            d.remedy = dep_serialized(nodes, events, event_count, first, a, &later, b, requirement) == 1 ?
                       CDISASM_IA64_DEP_REMEDY_GROUP : CDISASM_IA64_DEP_REMEDY_SERIALIZE;
        }
        d.first = first->location;
        d.second = second->location;
        d.resource_id = row->resource;
        d.resource_index = a->index;
        if (ia64_dependency_indirect_selectors[row->resource].kind &&
            (!dep_index_register(first->instruction, row->resource) ||
             !dep_index_register(second->instruction, row->resource))) d.resource_index = 0;
        d.kind = row->kind;
        d.semantics = row->semantics;
        d.confidence = (uint8_t)confidence;
        d.manual_page = row->manual_page;
        d.source_update = row->source_update;
        for (k = 0; k < found_count; ++k)
            if (found[k].resource_id == d.resource_id && found[k].resource_index == d.resource_index &&
                found[k].kind == d.kind && found[k].semantics == d.semantics) break;
        if (k == found_count) found[found_count++] = d;
        else if (confidence == CDISASM_IA64_DEP_DEFINITE) found[k].confidence = CDISASM_IA64_DEP_DEFINITE;
    }
    for (i = 0; i < found_count; ++i) {
        if (found[i].confidence == CDISASM_IA64_DEP_DEFINITE) ++report->definite;
        else ++report->possible;
        if (callback) callback(&found[i], user);
    }
}

static const cdisasm_ia64_form *dep_validate_instruction(const cdisasm_ia64_instruction *ins)
{
    const cdisasm_ia64_form *form;
    unsigned j;
    if (ins->status != CDISASM_STATUS_OK || !ins->form_id || ins->form_id > cdisasm_ia64_form_count() ||
        ins->qp > 63 || ins->slot_index > 2 || !ins->slot_span || ins->slot_span > 2 ||
        ins->slot_index + ins->slot_span > 3 || ins->stop_after > 1) return NULL;
    form = &cdisasm_ia64_forms()[ins->form_id - 1];
    if (ins->operand_count != form->operand_count) return NULL;
    for (j = 0; j < ins->operand_count; ++j) {
        unsigned kind = ins->operand[j].kind;
        uint64_t v = ins->operand[j].value;
        if (kind != form->operand[j].kind) return NULL;
        if ((kind == CDISASM_IA64_OP_GR || kind == CDISASM_IA64_OP_FR || kind == CDISASM_IA64_OP_MEMORY ||
             kind == CDISASM_IA64_OP_AR || kind == CDISASM_IA64_OP_CR ||
             (kind >= CDISASM_IA64_OP_RR && kind <= CDISASM_IA64_OP_DAHR_INDIRECT)) && v > 127) return NULL;
        if ((kind == CDISASM_IA64_OP_PR && v > 63) || (kind == CDISASM_IA64_OP_BR && v > 7)) return NULL;
        if (kind == ia64_dependency_dahr.direct_kind && v >= ia64_dependency_dahr.count) return NULL;
    }
    return form;
}

uint32_t CDISASM_CALL cdisasm_ia64_analyze_dependencies(const cdisasm_ia64_bundle *bundles, size_t bundle_count,
                                                       const cdisasm_ia64_dependency_options *options,
                                                       cdisasm_ia64_dependency_callback callback, void *user,
                                                       cdisasm_ia64_dependency_report *report)
{
    cdisasm_ia64_dependency_report out = {0, 0, 0, 0, 0, 0};
    dep_predicates entry, pending;
    size_t gr_version[128] = {0};
    dep_node *nodes = NULL;
    size_t *inflight = NULL, *events = NULL;
    size_t inflight_count = 0, event_count = 0, instr_group = SIZE_MAX;
    size_t b, i, n = 0, capacity = 0, group = 0, stop = 0, stop_start = 0;
    unsigned p, q;
    int new_group = 1;
    int advice = options && (options->flags & CDISASM_IA64_DEP_OPTION_SERIALIZER_ADVICE);
    if (options && (options->flags & ~CDISASM_IA64_DEP_OPTION_SERIALIZER_ADVICE)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    if (!report || (bundle_count && !bundles) || bundle_count > SIZE_MAX / 3) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    memset(&entry, 0, sizeof(entry));
    entry.known = options ? options->predicate_known : 0;
    entry.value = options ? options->predicate_value & options->predicate_known : 0;
    if ((entry.known & 1u) && !(entry.value & 1u)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    entry.known |= 1;
    entry.value |= 1;
    if (options && options->predicate_disjoint) {
        for (p = 0; p < 64; ++p) {
            uint64_t mask = options->predicate_disjoint[p];
            if (mask & ((UINT64_C(1) << p) | 1u)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
            if (!p && mask) return CDISASM_IA64_DEP_BAD_ARGUMENT;
            for (q = 1; q < 64; ++q)
                if (((mask >> q) & 1u) != ((options->predicate_disjoint[q] >> p) & 1u)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
            if ((entry.value & (UINT64_C(1) << p)) && (mask & entry.value)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
            entry.disjoint[p] = mask;
        }
    }
    /* Validate the entire input before callbacks or report writes. Analysis
     * accepts ordered projections of decoded bundles, without re-decoding bytes. */
    for (b = 0; b < bundle_count; ++b) {
        unsigned next_slot = 0;
        if (bundles[b].status != CDISASM_STATUS_OK || !bundles[b].logical_count || bundles[b].logical_count > 3)
            return CDISASM_IA64_DEP_BAD_INSTRUCTION;
        capacity += bundles[b].logical_count;
        for (i = 0; i < bundles[b].logical_count; ++i) {
            const cdisasm_ia64_instruction *ins = &bundles[b].instruction[i];
            const cdisasm_ia64_form *form = dep_validate_instruction(ins);
            if (!form || ins->slot_index < next_slot) return CDISASM_IA64_DEP_BAD_INSTRUCTION;
            next_slot = ins->slot_index + ins->slot_span;
        }
        if (options && options->branch_taken) for (p = 0; p < 3; ++p) {
            unsigned taken = options->branch_taken[b * 3 + p];
            const cdisasm_ia64_form *form = NULL;
            if (taken > CDISASM_IA64_EFFECT_UNKNOWN) return CDISASM_IA64_DEP_BAD_ARGUMENT;
            for (i = 0; i < bundles[b].logical_count; ++i)
                if (bundles[b].instruction[i].slot_index == p) form = &cdisasm_ia64_forms()[bundles[b].instruction[i].form_id - 1];
            if (taken != CDISASM_IA64_EFFECT_UNKNOWN && (!form || !dep_name(form->name, "br")))
                return CDISASM_IA64_DEP_BAD_ARGUMENT;
        }
    }
    if (capacity > SIZE_MAX / sizeof(*nodes)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    if (capacity) {
        nodes = (dep_node *)calloc(capacity, sizeof(*nodes));
        inflight = (size_t *)malloc(DEP_MAX_PENDING * sizeof(*inflight));
        events = (size_t *)malloc(capacity * sizeof(*events));
        if (!nodes || !inflight || !events) {
            free(nodes); free(inflight); free(events);
            return CDISASM_IA64_DEP_NO_MEMORY;
        }
    }
    pending = entry;
    for (b = 0; b < bundle_count; ++b) for (i = 0; i < bundles[b].logical_count; ++i) {
        dep_access accesses[DEP_MAX_ACCESS], serial[DEP_MAX_SERIAL];
        const cdisasm_ia64_instruction *ins = &bundles[b].instruction[i];
        dep_node *node = &nodes[n];
        size_t previous;
        uint64_t contaminated = 0;
        int taken = options && options->branch_taken && options->branch_taken[b * 3 + ins->slot_index] == CDISASM_IA64_EFFECT_TRUE;
        if (new_group) {
            ++out.groups;
            new_group = 0;
        }
        node->instruction = ins;
        node->form = &cdisasm_ia64_forms()[ins->form_id - 1];
        node->location.bundle_index = b;
        node->location.slot = ins->slot_index;
        node->group = group;
        node->stop = stop;
        dep_classify(node);
        memcpy(node->predicate_version, node->branch_reader ? pending.version : entry.version,
               sizeof(node->predicate_version));
        node->count = dep_accesses(node, &entry, &pending, accesses);
        for (p = 0; p < ins->operand_count; ++p) {
            unsigned resource;
            for (resource = 1; resource <= IA64_DEPENDENCY_RESOURCE_COUNT; ++resource)
                if (ia64_dependency_indirect_selectors[resource].kind == ins->operand[p].kind) {
                    node->index_register = (uint8_t)ins->operand[p].value;
                    node->index_version = gr_version[node->index_register];
                }
        }
        if (node->count) {
            node->access = (dep_access *)malloc(node->count * sizeof(*node->access));
            if (!node->access) {
                out.issues |= CDISASM_IA64_DEP_NO_MEMORY;
                goto done;
            }
            memcpy(node->access, accesses, node->count * sizeof(*accesses));
        }
        for (previous = stop_start; previous < n; ++previous)
            contaminated |= dep_compare(&nodes[previous], node, callback, user, &out);
        /* In-flight system resources persist across stops and taken branches
         * until the required serialization has executed. */
        node->guard = dep_condition(node->branch_reader ? &pending : &entry,
                                    node->form->predicated && !node->unpredicatable ? ins->qp : 0);
        node->serial_count = dep_serial_accesses(node, serial);
        if (node->serial_count) {
            node->serial = (dep_access *)malloc(node->serial_count * sizeof(*node->serial));
            if (!node->serial) {
                out.issues |= CDISASM_IA64_DEP_NO_MEMORY;
                goto done;
            }
            memcpy(node->serial, serial, node->serial_count * sizeof(*serial));
            for (previous = 0; previous < inflight_count; ++previous)
                dep_serial_compare(nodes, events, event_count, &nodes[inflight[previous]], node, callback, user, &out);
        }
        if (dep_name(node->form->name, "srlz.d")) node->serializer = DEP_SERIALIZE_DATA;
        else if (dep_name(node->form->name, "srlz.i") || dep_name(node->form->name, "rfi")) node->serializer = DEP_SERIALIZE_INSTR;
        if (node->serializer && node->guard.enabled != CDISASM_IA64_EFFECT_FALSE) {
            /* Optional layout advice: srlz cannot serialize a writer of its
             * own group (SDM2 sections3.2.1/3.2.2 pp2:18-19). Not a violation
             * by itself and not counted; a boundary before srlz resolves it. */
            if (advice && callback && !dep_name(node->form->name, "rfi"))
                for (previous = 0; previous < inflight_count; ++previous) {
                    const dep_node *writer = &nodes[inflight[previous]];
                    cdisasm_ia64_dependency d;
                    size_t k;
                    if (writer->group != group) continue;
                    for (k = 0; k < writer->serial_count; ++k) if (writer->serial[k].mode == DEP_SIDE_FIRST) break;
                    if (k == writer->serial_count) continue;
                    memset(&d, 0, sizeof(d));
                    d.first = writer->location;
                    d.second = node->location;
                    d.resource_id = ia64_dependency_rows[writer->serial[k].resource].resource;
                    d.resource_index = writer->serial[k].index;
                    d.manual_page = ia64_dependency_rows[writer->serial[k].resource].manual_page;
                    d.source_update = ia64_dependency_rows[writer->serial[k].resource].source_update;
                    d.kind = CDISASM_IA64_DEP_SERIALIZER;
                    d.semantics = ia64_dependency_rows[writer->serial[k].resource].semantics;
                    d.confidence = writer->serial[k].guard.enabled == CDISASM_IA64_EFFECT_TRUE &&
                                   node->guard.enabled == CDISASM_IA64_EFFECT_TRUE ?
                                   CDISASM_IA64_DEP_DEFINITE : CDISASM_IA64_DEP_POSSIBLE;
                    d.remedy = CDISASM_IA64_DEP_REMEDY_GROUP;
                    callback(&d, user);
                }
            events[event_count++] = n;
            if (node->guard.enabled == CDISASM_IA64_EFFECT_TRUE) {
                size_t kept = 0;
                /* An executed srlz.d completes every earlier-group writer
                 * that has only data requirements. Instruction serialization
                 * completes earlier-group writers once its group has ended. */
                if (node->serializer == DEP_SERIALIZE_DATA) {
                    for (previous = 0; previous < inflight_count; ++previous)
                        if (nodes[inflight[previous]].group >= group || nodes[inflight[previous]].serial_instr)
                            inflight[kept++] = inflight[previous];
                    inflight_count = kept;
                } else instr_group = group;
            }
        }
        if (node->serial_first) {
            /* Bounded history: the oldest in-flight writer is forgotten first. */
            if (inflight_count == DEP_MAX_PENDING) {
                memmove(inflight, inflight + 1, (DEP_MAX_PENDING - 1u) * sizeof(*inflight));
                --inflight_count;
            }
            inflight[inflight_count++] = n;
        }
        dep_predicate_effect(node, &entry, &pending, contaminated);
        /* Capture each index before writes of that instruction. Any possibly
         * enabled write invalidates identity, even an already-invalid same-
         * group RAW. Frame and bank changes may rename logical GRs. */
        for (previous = 0; previous < node->count; ++previous) {
            const dep_access *access = &node->access[previous];
            if (access->mode != DEP_WRITE) continue;
            if (access->resource == IA64_DEP_RESOURCE_GR) gr_version[access->index] = n + 1;
            if (access->resource == IA64_DEP_RESOURCE_CFM)
                for (p = 32; p < 128; ++p) gr_version[p] = n + 1;
            if (access->resource == IA64_DEP_RESOURCE_PSR_BN)
                for (p = 16; p < 32; ++p) gr_version[p] = n + 1;
        }
        ++n;
        ++out.instructions;
        /* All instructions can interact with as-yet-unimplemented implicit
         * system resources. Do not equate no modeled reports with DV freedom. */
        ++out.unsupported;
        out.issues |= CDISASM_IA64_DEP_INCOMPLETE;
        if (ins->stop_after || taken) {
            if (instr_group == group) {
                size_t kept = 0;
                for (previous = 0; previous < inflight_count; ++previous)
                    if (nodes[inflight[previous]].group >= group) inflight[kept++] = inflight[previous];
                inflight_count = kept;
            }
            instr_group = SIZE_MAX;
            ++group;
            new_group = 1;
            entry = pending;
            if (ins->stop_after) { ++stop; stop_start = n; }
            if (taken) break; /* remaining slots are unreachable on this path */
        }
    }
done:
    for (b = 0; b < n; ++b) { free(nodes[b].access); free(nodes[b].serial); }
    free(nodes);
    free(inflight);
    free(events);
    *report = out;
    return out.issues;
}
