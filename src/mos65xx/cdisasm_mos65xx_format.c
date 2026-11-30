/* Copyright (c) 2026 hors<horsicq@gmail.com> */
/* Lossless MOS syntax; exact selectors preserve duplicate encodings including opt-in NMOS forms. */
#include "cdisasm/cdisasm_mos65xx.h"
#include <stdio.h>
#include <string.h>

typedef struct mos_text { char data[192]; size_t used; int ok; } mos_text;
static void put(mos_text *s, const char *value)
{
    size_t n=strlen(value);
    if (!s->ok) return;
    if (n>=sizeof(s->data)-s->used) { s->ok=0;return; }
    memcpy(s->data+s->used,value,n+1);s->used+=n;
}
static void number(mos_text *s, uint64_t value, unsigned digits)
{
    char b[32];
    if (digits>6 || value>UINT64_C(0xffffff)) { s->ok=0;return; }
    snprintf(b,sizeof(b),"$%0*llx",(int)digits,(unsigned long long)value);put(s,b);
}
static int valid(const cdisasm_mos65xx_instruction *ins, uint32_t options)
{
    cdisasm_mos65xx_instruction check;
    cdisasm_decode_flags flags=CDISASM_DECODE_FLAGS_NONE_INITIALIZER;
    if (!ins || options&~CDISASM_MOS65XX_FORMAT_EXACT_ENCODING || ins->status!=CDISASM_STATUS_OK || !ins->length ||
        ins->length>CDISASM_MOS65XX_MAX_LENGTH || ins->operand_count>CDISASM_MOS65XX_MAX_OPERANDS) return 0;
    flags.bitmap[0]=ins->state;
    if (!cdisasm_mos65xx_decode(ins->cpu_id,ins->mode,ins->bytes,ins->length,ins->address,&flags,&check)) return 0;
    /* Reject fabricated/mutated field values; only the result's meaningful
     * fields are compared so caller-owned structure padding is irrelevant. */
    if (check.length!=ins->length || check.form_id!=ins->form_id || check.name_id!=ins->name_id || check.flags!=ins->flags ||
        check.operand_count!=ins->operand_count || check.e!=ins->e || check.m!=ins->m || check.x!=ins->x || check.branch_target!=ins->branch_target) return 0;
    {
        uint32_t i;
        for (i=0;i<ins->operand_count;++i) {
            const cdisasm_mos65xx_operand *a=&check.operand[i], *b=&ins->operand[i];
            if (a->raw!=b->raw || a->value!=b->value || a->target!=b->target || a->pc_base!=b->pc_base || a->type!=b->type ||
                a->bits!=b->bits || a->size!=b->size || a->reg!=b->reg || a->index!=b->index || a->indirect!=b->indirect ||
                a->address_mode!=b->address_mode || a->flags!=b->flags) return 0;
        }
    }
    return 1;
}
static void operand(mos_text *s, const cdisasm_mos65xx_instruction *ins, uint32_t index, uint32_t options)
{
    const cdisasm_mos65xx_operand *o=&ins->operand[index];
    unsigned am=o->address_mode, bracket=0, digits=o->bits/4;
    const char *qualifier="";
    (void)options;
    if (o->type==CDISASM_MOS65XX_OP_REGISTER) { put(s,"a");return; }
    if (o->flags&CDISASM_MOS65XX_OPERAND_RELATIVE) { number(s,o->target,ins->mode==24?6:4);return; }
    if (o->type==CDISASM_MOS65XX_OP_IMMEDIATE) { put(s,"#");number(s,o->raw,digits);return; }
    if (o->type==CDISASM_MOS65XX_OP_BANK) { number(s,o->raw,2);return; }
    /* Width qualifiers preserve addressing semantics even in readable mode:
     * DP/DBR are unknown on816/802 and classic indexed DP wraps differently. */
    {
        if (o->flags&CDISASM_MOS65XX_OPERAND_DIRECT) qualifier="z:";
        else if (o->bits==16) qualifier="a:";
        else if (o->bits==24) qualifier="f:";
    }
    if (o->indirect) {
        bracket=o->indirect==24;
        put(s,bracket?"[":"(");
    }
    put(s,qualifier);number(s,o->raw,digits);
    if (am==CDISASM_MOS65XX_AM_INDX || am==CDISASM_MOS65XX_AM_ABSINDX) put(s,",x");
    else if (am==CDISASM_MOS65XX_AM_STACKINDY) put(s,",s");
    if (o->indirect) put(s,bracket?"]":")");
    if (am==CDISASM_MOS65XX_AM_DPX || am==CDISASM_MOS65XX_AM_ABSX || am==CDISASM_MOS65XX_AM_LONGX) put(s,",x");
    else if (am==CDISASM_MOS65XX_AM_DPY || am==CDISASM_MOS65XX_AM_ABSY || am==CDISASM_MOS65XX_AM_INDY ||
        am==CDISASM_MOS65XX_AM_LINDY || am==CDISASM_MOS65XX_AM_STACKINDY) put(s,",y");
    else if (am==CDISASM_MOS65XX_AM_STACK) put(s,",s");
    else if (am==CDISASM_MOS65XX_AM_INDZ) put(s,",z");
    else if (am==CDISASM_MOS65XX_AM_TSTDPX || am==CDISASM_MOS65XX_AM_TSTABSX) put(s,",x");
}
static size_t finish(const mos_text *s, char *text, size_t capacity)
{
    if (!s->ok || s->used>=capacity) return 0;
    memcpy(text,s->data,s->used+1);return s->used;
}
size_t CDISASM_CALL cdisasm_mos65xx_format_operand(const cdisasm_mos65xx_instruction *ins, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    mos_text s={{0},0,1};
    if (text && capacity) text[0]=0;
    if (!text || !capacity || !valid(ins,options) || index>=ins->operand_count) return 0;
    operand(&s,ins,index,options);return finish(&s,text,capacity);
}
size_t CDISASM_CALL cdisasm_mos65xx_format(const cdisasm_mos65xx_instruction *ins, uint32_t options, char *text, size_t capacity)
{
    mos_text s={{0},0,1};
    const cdisasm_mos65xx_form *form;
    uint32_t i;
    if (text && capacity) text[0]=0;
    if (!text || !capacity || !valid(ins,options)) return 0;
    form=&cdisasm_mos65xx_forms()[ins->form_id];put(&s,cdisasm_mos65xx_name(ins->name_id));
    if (((options&CDISASM_MOS65XX_FORMAT_EXACT_ENCODING) || (ins->cpu_id==CDISASM_MOS65XX_CPU_65CE02 && form->address_mode==CDISASM_MOS65XX_AM_REL16)) && form->exact_selector) {
        char op[8];snprintf(op,sizeof(op),".op%02x",form->opcode);put(&s,op);
    }
    for (i=0;i<ins->operand_count;++i) { put(&s,i?",":" ");operand(&s,ins,i,options); }
    return finish(&s,text,capacity);
}
