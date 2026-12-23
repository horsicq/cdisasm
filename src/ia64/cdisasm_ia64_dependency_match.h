/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 * Private evaluator for the primary-table expression compiler. Include after
 * generated/cdisasm_ia64_dependencies.inc and cdisasm/cdisasm_ia64.h.
 * SDM3 Rev2.3 sections5.3,5.3.5: class membership and resource-rule evaluation
 * are distinct. A rule callback is required to resolve matching superscripts.
 * No matching result here certifies an instruction group dependency-free.
 */
#ifndef CDISASM_IA64_DEPENDENCY_MATCH_H
#define CDISASM_IA64_DEPENDENCY_MATCH_H
#include <string.h>

#define IA64_DEP_MATCH_NO 0
#define IA64_DEP_MATCH_YES 1
#define IA64_DEP_MATCH_PENDING (-1)

/* The mask is the union of rules inherited along this matching expression
 * path, bit(n-1) for manual rule n. The callback evaluates only this term and
 * returns NO, YES or PENDING. It must not infer resource semantics from class
 * membership alone. Exclusion terms receive their own inherited masks. */
typedef int (*ia64_dep_rule_match_fn)(uint32_t rules,
                                    const cdisasm_ia64_instruction *instruction,
                                    const cdisasm_ia64_form *form, void *user);

static inline int ia64_dep_match_and(int left, int right)
{
    if (left == IA64_DEP_MATCH_NO || right == IA64_DEP_MATCH_NO) return IA64_DEP_MATCH_NO;
    return left == IA64_DEP_MATCH_YES && right == IA64_DEP_MATCH_YES ?
           IA64_DEP_MATCH_YES : IA64_DEP_MATCH_PENDING;
}

static inline int ia64_dep_match_rules(uint32_t rules, const cdisasm_ia64_instruction *instruction,
                                      const cdisasm_ia64_form *form, ia64_dep_rule_match_fn evaluate, void *user)
{
    int result;
    if (!rules) return IA64_DEP_MATCH_YES;
    if (!evaluate) return IA64_DEP_MATCH_PENDING;
    result = evaluate(rules, instruction, form, user);
    return result == IA64_DEP_MATCH_NO || result == IA64_DEP_MATCH_YES ? result : IA64_DEP_MATCH_PENDING;
}

static inline int ia64_dep_expression_walk(uint32_t expression_id,
                                           const cdisasm_ia64_instruction *instruction,
                                           const cdisasm_ia64_form *form, uint32_t rules,
                                           ia64_dep_rule_match_fn evaluate, void *user)
{
    const ia64_dependency_expression *expression = &ia64_dependency_expressions[expression_id];
    int left, right;
    size_t i;
    switch (expression->op) {
    case IA64_DEP_EXPR_EMPTY:
        return IA64_DEP_MATCH_NO;
    case IA64_DEP_EXPR_FORMS:
        if (!(ia64_dependency_formsets[expression->value][form->id / 64u] &
              (UINT64_C(1) << (form->id % 64u)))) return IA64_DEP_MATCH_NO;
        return ia64_dep_match_rules(rules, instruction, form, evaluate, user);
    case IA64_DEP_EXPR_UNION:
        left = ia64_dep_expression_walk(expression->left, instruction, form, rules, evaluate, user);
        if (left == IA64_DEP_MATCH_YES) return left;
        right = ia64_dep_expression_walk(expression->right, instruction, form, rules, evaluate, user);
        return right == IA64_DEP_MATCH_YES ? right : left == IA64_DEP_MATCH_PENDING ? left : right;
    case IA64_DEP_EXPR_INTERSECTION:
        /* Selector filters carry no inherited resource rules. Apply inherited
         * rules to the class term only, after the selector has matched. */
        right = ia64_dep_expression_walk(expression->right, instruction, form, 0, NULL, NULL);
        if (right == IA64_DEP_MATCH_NO) return right;
        left = ia64_dep_expression_walk(expression->left, instruction, form, rules, evaluate, user);
        return ia64_dep_match_and(left, right);
    case IA64_DEP_EXPR_DIFFERENCE:
        left = ia64_dep_expression_walk(expression->left, instruction, form, rules, evaluate, user);
        if (left == IA64_DEP_MATCH_NO) return left;
        right = ia64_dep_expression_walk(expression->right, instruction, form, rules, evaluate, user);
        return ia64_dep_match_and(left, right == IA64_DEP_MATCH_PENDING ? right : !right);
    case IA64_DEP_EXPR_OPERAND: {
        const ia64_dependency_operand_selector *selector = &ia64_dependency_operand_selectors[expression->value];
        for (i = 0; i < instruction->operand_count; ++i) {
            uint64_t value = instruction->operand[i].value;
            if (instruction->operand[i].kind == selector->kind && value < 128u &&
                ((value < 64u ? selector->low : selector->high) & (UINT64_C(1) << (value % 64u))))
                return ia64_dep_match_rules(rules, instruction, form, evaluate, user);
        }
        return IA64_DEP_MATCH_NO;
    }
    case IA64_DEP_EXPR_RULES:
        return ia64_dep_expression_walk(expression->left, instruction, form, rules | expression->value, evaluate, user);
    case IA64_DEP_EXPR_ALIAS: {
        const ia64_dependency_alias_selector *selector = &ia64_dependency_alias_selectors[expression->value];
        if (form->id != selector->form_id) return IA64_DEP_MATCH_NO;
        for (i = 0; i < selector->count; ++i) {
            const ia64_dependency_alias_test *test = &ia64_dependency_alias_tests[(size_t)selector->start + i];
            uint64_t value = (uint64_t)(int64_t)test->offset;
            if (test->other >= 0) {
                uint64_t other = instruction->operand[(unsigned)test->other].value;
                value += test->scale < 0 ? UINT64_C(0) - other : other;
            }
            if (instruction->operand[(unsigned)test->operand].value != value) return IA64_DEP_MATCH_NO;
        }
        return ia64_dep_match_rules(rules, instruction, form, evaluate, user);
    }
    default:
        return IA64_DEP_MATCH_PENDING;
    }
}

/* All instructions/forms must be canonical and mutually consistent. Rejected
 * inputs are PENDING, never a successful dependency-free classification. The
 * dependency API performs stronger decoded-record validation before use. */
static inline int ia64_dep_expression_evaluate(uint32_t expression_id,
                                               const cdisasm_ia64_instruction *instruction,
                                               const cdisasm_ia64_form *form,
                                               ia64_dep_rule_match_fn evaluate, void *user)
{
    if (!instruction || !form || !form->id || form->id > IA64_DEPENDENCY_FORM_COUNT ||
        instruction->form_id != form->id || instruction->operand_count != form->operand_count ||
        instruction->operand_count > CDISASM_IA64_MAX_OPERANDS || expression_id >= IA64_DEPENDENCY_EXPRESSION_COUNT)
        return IA64_DEP_MATCH_PENDING;
    return ia64_dep_expression_walk(expression_id, instruction, form, 0, evaluate, user);
}

/* 0=no membership, 1=proven membership, -1=unresolved rule or selector/input.
 * Never use a truthiness test: compare with IA64_DEP_MATCH_YES explicitly. */
static inline int ia64_dep_expression_applies(uint32_t expression_id,
                                              const cdisasm_ia64_instruction *instruction,
                                              const cdisasm_ia64_form *form)
{
    return ia64_dep_expression_evaluate(expression_id, instruction, form, NULL, NULL);
}

/* Class identity is the descriptor's one-based ID; zero means unknown. */
static inline uint32_t ia64_dep_class_id(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < IA64_DEPENDENCY_CLASS_COUNT; ++i)
        if (!strcmp(ia64_dependency_classes[i].name, name)) return i + 1u;
    return 0;
}

static inline int ia64_dep_class_applies(uint32_t class_id, const cdisasm_ia64_instruction *instruction,
                                        const cdisasm_ia64_form *form)
{
    if (!class_id || class_id > IA64_DEPENDENCY_CLASS_COUNT) return IA64_DEP_MATCH_PENDING;
    return ia64_dep_expression_applies(ia64_dependency_classes[class_id - 1u].expression_id, instruction, form);
}
#endif
