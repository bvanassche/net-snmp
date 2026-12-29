/*
 * DisMan Expression MIB:
 *    Core implementation of expression evaluation
 */

#include <net-snmp/net-snmp-config.h>
#ifdef HAVE_INTTYPES_H
#include <inttypes.h>
#endif
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include "disman/expr/expExpression.h"
#include "disman/expr/expObject.h"
#include "disman/expr/expValue.h"

#include <ctype.h>
#include <limits.h>

void _expValue_setError( struct expExpression *exp, int reason,
                         oid *suffix, size_t suffix_len,
                         netsnmp_variable_list *var);
static void _expValue_sampleTemporal(struct expExpression *exp);
static netsnmp_variable_list *
_expValue_evaluateExpression_opts_internal(struct expExpression *exp,
                                           oid *suffix, size_t suffix_len,
                                           int gather, int record_err);


#define ASN_PRIV_OPERATOR    (ASN_PRIVATE | 0x0f)
#define ASN_PRIV_FUNCTION    (ASN_PRIVATE | 0x0e)
#define ASN_PRIV_UNARY       (ASN_PRIVATE | 0x0d)
#define ASN_PRIV_MISSING     (ASN_PRIVATE | 0x0c)
#define EXP_OPERATOR_NEGATE  21
#define MAX_EXPR_DEPTH       32
#define EXP_ERR_POS(base, p) ((void *)((uintptr_t)((p) - (base)) + 1))

int ops[160];   /* mapping from operator characters to numeric
                   tokens (ordered by priority). */

static void
_expValue_freeVarbind(netsnmp_variable_list *var)
{
    netsnmp_variable_list *vp;

    for (vp = var; vp; vp = vp->next_variable)
        vp->data = NULL;
    snmp_free_varbind(var);
}

/*
 * Build an error varbind, allocating one if the caller does not have a
 * spare varbind on hand.
 */
static netsnmp_variable_list *
_expValue_errorVar(netsnmp_variable_list *var, int code, void *pos)
{
    if (!var) {
        var = SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
        if (!var)
            return NULL;
    } else if (var->next_variable) {
        _expValue_freeVarbind(var->next_variable);
        var->next_variable = NULL;
    }
    snmp_set_var_typed_integer(var, ASN_INTEGER, code);
    var->type = ASN_NULL;
    var->data = pos;
    return var;
}

void
init_expValue(void)
{
DEBUGMSGTL(("disman:expr:eval", "Init expValue"));
    expExpression_set_temporal_hook(_expValue_sampleTemporal);
        /* Single-character operators */
    ops['+'] = EXP_OPERATOR_ADD;
    ops['-'] = EXP_OPERATOR_SUBTRACT;
    ops['*'] = EXP_OPERATOR_MULTIPLY;
    ops['/'] = EXP_OPERATOR_DIVIDE;
    ops['%'] = EXP_OPERATOR_REMAINDER;
    ops['^'] = EXP_OPERATOR_BITXOR;
    ops['~'] = EXP_OPERATOR_BITNEGATE;
    ops['|'] = EXP_OPERATOR_BITOR;
    ops['&'] = EXP_OPERATOR_BITAND;
    ops['!'] = EXP_OPERATOR_NOT;
    ops['<'] = EXP_OPERATOR_LESS;
    ops['>'] = EXP_OPERATOR_GREAT;

                                         /*
                                          * Arbitrary offsets, chosen so
                                          * the three blocks don't overlap.
                                          */
        /* "X=" operators */
    ops['='+20] = EXP_OPERATOR_EQUAL;
    ops['!'+20] = EXP_OPERATOR_NOTEQ;
    ops['<'+20] = EXP_OPERATOR_LESSEQ;
    ops['>'+20] = EXP_OPERATOR_GREATEQ;

        /* "XX" operators */
    ops['|'-10] = EXP_OPERATOR_OR;
    ops['&'-10] = EXP_OPERATOR_AND;
    ops['<'-10] = EXP_OPERATOR_LSHIFT;
    ops['>'-10] = EXP_OPERATOR_RSHIFT;
}

/*
 * Looks up the instance with the given suffix. If *hint is not NULL, start
 * searching there. Upon success, *hint is set to the element after the one that
 * has been found. That makes looking up all instances in list order fast.
 */
static netsnmp_variable_list *
_expValue_findSuffixVar(netsnmp_variable_list *list, size_t base_len,
                        const oid *suffix, size_t suffix_len,
                        netsnmp_variable_list **hint)
{
    netsnmp_variable_list *start = hint && *hint ? *hint : list;
    netsnmp_variable_list *vp = start;

    while (vp) {
        if (vp->name_length >= base_len &&
            vp->name_length - base_len == suffix_len &&
            snmp_oid_compare(vp->name + base_len, vp->name_length - base_len,
                             suffix, suffix_len) == 0) {
            if (hint)
                *hint = vp->next_variable;
            return vp;
        }
        vp = vp->next_variable;
        if (!vp && start != list)
            vp = list;
        if (vp == start)
            break;
    }
    return NULL;
}

/* Search positions in the lists with the values of a wildcarded object */
struct expParamHints {
    netsnmp_variable_list *vars;
    netsnmp_variable_list *old_vars;
    netsnmp_variable_list *dvars;
    netsnmp_variable_list *old_dvars;
    netsnmp_variable_list *cvars;
};

static int
_expValue_isZeroOid(const oid *o, size_t len)
{
    return len == 0 || (len == 2 && o[0] == 0 && o[1] == 0);
}

static int
_expValue_condIsTrue(const netsnmp_variable_list *cond_var)
{
    if (!cond_var || !cond_var->type || cond_var->type == ASN_NULL ||
        cond_var->type >= SNMP_NOSUCHOBJECT)
        return 0;

    switch (cond_var->type) {
    case ASN_INTEGER:
        return cond_var->val.integer && cond_var->val_len >= sizeof(long) &&
               *cond_var->val.integer != 0;
    case ASN_UNSIGNED:
    case ASN_COUNTER:
    case ASN_TIMETICKS:
    case ASN_UINTEGER:
        return cond_var->val.integer && cond_var->val_len >= sizeof(u_long) &&
               (uint32_t)(unsigned long)*cond_var->val.integer != 0;
    case ASN_COUNTER64:
#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES
    case ASN_OPAQUE_COUNTER64:
    case ASN_OPAQUE_U64:
    case ASN_OPAQUE_I64:
#endif
        return cond_var->val.counter64 &&
               cond_var->val_len >= sizeof(struct counter64) &&
               (cond_var->val.counter64->high != 0 ||
                cond_var->val.counter64->low != 0);
    default:
        return 0;
    }
}

    /*
     * Insert the value of the specified object parameter,
     * using the instance 'suffix' for wildcarded objects.
     */
static netsnmp_variable_list *
_expValue_evalParamHints( netsnmp_variable_list *expIdx, u_long param,
                          const oid *suffix, size_t suffix_len,
                          struct expParamHints *hints )
{
    netsnmp_variable_list *var = NULL;
    struct expObject  *obj;
    netsnmp_variable_list *val_var  = NULL, *oval_var = NULL;  /* values  */
    netsnmp_variable_list *dd_var   = NULL,  *odd_var = NULL;  /* deltaDs */
    netsnmp_variable_list *cond_var = NULL;               /* conditionals */
    int n;

    /*
     * Retrieve the expObject entry for the requested parameter.
     */
    if (!expIdx || !expIdx->next_variable ||
                 !expIdx->next_variable->next_variable ) {
        return NULL;
    }
    var = SNMP_MALLOC_TYPEDEF( netsnmp_variable_list );
    if (!var) {
        return NULL;
    }

    memcpy(expIdx->next_variable->next_variable->val.integer,
           &param, sizeof(param));
    obj = (struct expObject *)
               netsnmp_tdata_row_entry(
                   netsnmp_tdata_row_get_byidx( expObject_table_data, expIdx ));
    if (!obj || (obj->flags & (EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID)) !=
                (EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID)) {
        /*
         * No such parameter configured for this expression
         */
        snmp_set_var_typed_integer( var, ASN_INTEGER, EXPERRCODE_INDEX );
        var->type = ASN_NULL;
        var->index = 1;
        return var;
    }
    if ( obj->expObjectSampleType != EXPSAMPLETYPE_ABSOLUTE &&
         obj->old_vars == NULL ) {
        /*
         * Can't calculate delta values until the second pass
         */
        snmp_set_var_typed_integer( var, ASN_INTEGER, EXPERRCODE_RESOURCE );
        var->type = ASN_NULL;
        var->index = 2;
        return var;
    }


    /*
     * For a wildcarded object, match each sample/auxiliary list by suffix so
     * missing rows or NULL old_dvars never misalign or dereference NULL.
     */
    if ( obj->flags & EXP_OBJ_FLAG_OWILD ) {
        if ( !suffix || suffix_len == 0 ) {
            snmp_set_var_typed_integer( var, ASN_INTEGER, EXPERRCODE_INDEX );
            var->type = ASN_NULL;
            var->index = 2;
            return var;
        }
        val_var = _expValue_findSuffixVar(obj->vars, obj->expObjectID_len,
                                          suffix, suffix_len,
                                          hints ? &hints->vars : NULL);
        if ( obj->expObjectSampleType != EXPSAMPLETYPE_ABSOLUTE )
            oval_var = _expValue_findSuffixVar(obj->old_vars,
                                               obj->expObjectID_len,
                                               suffix, suffix_len,
                                               hints ? &hints->old_vars : NULL);
    } else {
        val_var = obj->vars;
        if ( obj->expObjectSampleType != EXPSAMPLETYPE_ABSOLUTE )
            oval_var = obj->old_vars;
    }
    if (!val_var) {
        /*
         * No matching entry
         */
        snmp_set_var_typed_integer( var, ASN_INTEGER, EXPERRCODE_INDEX );
        var->type = ASN_NULL;
        var->index = 2;
        return var;
    }

    if ( obj->flags & EXP_OBJ_FLAG_DWILD ) {
        if ( suffix && suffix_len > 0 ) {
            dd_var  = _expValue_findSuffixVar(obj->dvars, obj->expObjDeltaD_len,
                                              suffix, suffix_len,
                                              hints ? &hints->dvars : NULL);
            odd_var = _expValue_findSuffixVar(obj->old_dvars,
                                              obj->expObjDeltaD_len,
                                              suffix, suffix_len,
                                              hints ? &hints->old_dvars : NULL);
        }
    } else {
        dd_var  = obj->dvars;
        odd_var = obj->old_dvars;
    }

    if ( obj->flags & EXP_OBJ_FLAG_CWILD ) {
        if ( suffix && suffix_len > 0 )
            cond_var = _expValue_findSuffixVar(obj->cvars, obj->expObjCond_len,
                                               suffix, suffix_len,
                                               hints ? &hints->cvars : NULL);
        else if (obj->cvars &&
                 snmp_oidtree_compare(obj->expObjCond, obj->expObjCond_len,
                                      obj->cvars->name,
                                      obj->cvars->name_length) == 0)
            cond_var = obj->cvars;
    } else {
        cond_var = obj->cvars;
    }

    /*
     * Per RFC 2982 (expObjectConditional), 0 or uninstantiated excludes the
     * object while any non-zero numeric value permits evaluation.
     */
    if (!_expValue_isZeroOid(obj->expObjCond, obj->expObjCond_len) &&
        !_expValue_condIsTrue(cond_var)) {
        /*
         * expObjectConditional says no
         */
        snmp_set_var_typed_integer( var, ASN_INTEGER, EXPERRCODE_INDEX );
        var->type = ASN_NULL;
        var->index = 2;
        return var;
    }
    if (obj->expObjectSampleType != EXPSAMPLETYPE_ABSOLUTE) {
        struct expExpression *exp_parent =
            expExpression_getEntry(obj->expOwner, obj->expName);

        if (exp_parent && (exp_parent->flags & EXP_FLAG_SYSUT)) {
            snmp_set_var_typed_integer(var, ASN_INTEGER, EXPERRCODE_DELTA);
            var->type = ASN_NULL;
            return var;
        }
    }
    if (obj->expObjectSampleType != EXPSAMPLETYPE_ABSOLUTE &&
        dd_var && odd_var &&
        dd_var->type && dd_var->type != ASN_NULL &&
        dd_var->type < SNMP_NOSUCHOBJECT &&
        odd_var->type && odd_var->type != ASN_NULL &&
        odd_var->type < SNMP_NOSUCHOBJECT) {
        int discont = 0;

        switch (obj->expObjDiscontinuityType) {
        case 0:
        case EXPDISCID_TIMETICKS:
            if (dd_var->val.integer && odd_var->val.integer &&
                (dd_var->type == ASN_TIMETICKS || dd_var->type == ASN_UNSIGNED ||
                 dd_var->type == ASN_COUNTER || dd_var->type == ASN_INTEGER) &&
                (odd_var->type == ASN_TIMETICKS || odd_var->type == ASN_UNSIGNED ||
                 odd_var->type == ASN_COUNTER || odd_var->type == ASN_INTEGER) &&
                (uint32_t)*dd_var->val.integer < (uint32_t)*odd_var->val.integer)
                discont = 1;
            break;
        case EXPDISCID_TIMESTAMP:
            if (dd_var->val.integer && odd_var->val.integer &&
                (dd_var->type == ASN_TIMETICKS || dd_var->type == ASN_UNSIGNED ||
                 dd_var->type == ASN_COUNTER || dd_var->type == ASN_INTEGER) &&
                (odd_var->type == ASN_TIMETICKS || odd_var->type == ASN_UNSIGNED ||
                 odd_var->type == ASN_COUNTER || odd_var->type == ASN_INTEGER) &&
                (uint32_t)*dd_var->val.integer != (uint32_t)*odd_var->val.integer)
                discont = 1;
            break;
        case EXPDISCID_DATETIME:
            if (dd_var->type == ASN_OCTET_STR && odd_var->type == ASN_OCTET_STR &&
                (dd_var->val_len != odd_var->val_len ||
                 (dd_var->val_len > 0 &&
                  (!dd_var->val.string || !odd_var->val.string ||
                   memcmp(dd_var->val.string, odd_var->val.string,
                          dd_var->val_len) != 0))))
                discont = 1;
            break;
        }
        if (discont) {
            snmp_set_var_typed_integer( var, ASN_INTEGER, EXPERRCODE_DELTA );
            var->type = ASN_NULL;
            return var;
        }
    }

    if (!val_var->type || val_var->type == ASN_NULL ||
        val_var->type >= SNMP_NOSUCHOBJECT ||
        (obj->expObjectSampleType != EXPSAMPLETYPE_ABSOLUTE &&
         (!oval_var || !oval_var->type || oval_var->type == ASN_NULL ||
          oval_var->type >= SNMP_NOSUCHOBJECT))) {
        snmp_set_var_typed_integer(var, ASN_INTEGER, EXPERRCODE_RESOURCE);
        var->type = ASN_NULL;
        var->index = 2;
        return var;
    }

    switch ( obj->expObjectSampleType ) {
    case EXPSAMPLETYPE_ABSOLUTE:
        if (snmp_clone_var(val_var, var) != 0) {
            _expValue_freeVarbind(var);
            return NULL;
        }
        break;
    case EXPSAMPLETYPE_DELTA:
        if (val_var->type != oval_var->type) {
            snmp_set_var_typed_integer(var, ASN_INTEGER, EXPERRCODE_TYPE);
            var->type = ASN_NULL;
            return var;
        }
        switch (val_var->type) {
        case ASN_COUNTER64: {
            uint64_t cur, prev, diff;
            struct counter64 c64;

            if (!val_var->val.counter64 || !oval_var->val.counter64) {
                snmp_set_var_typed_integer(var, ASN_INTEGER, EXPERRCODE_RESOURCE);
                var->type = ASN_NULL;
                return var;
            }
            cur = ((uint64_t)val_var->val.counter64->high << 32) |
                  val_var->val.counter64->low;
            prev = ((uint64_t)oval_var->val.counter64->high << 32) |
                   oval_var->val.counter64->low;
            diff = cur - prev;
            c64.high = (u_long)(diff >> 32);
            c64.low  = (u_long)(diff & 0xffffffffUL);
            snmp_set_var_typed_value(var, ASN_COUNTER64, &c64, sizeof(c64));
            break;
        }
        case ASN_COUNTER: {
            uint32_t diff;

            if (!val_var->val.integer || !oval_var->val.integer) {
                snmp_set_var_typed_integer(var, ASN_INTEGER, EXPERRCODE_RESOURCE);
                var->type = ASN_NULL;
                return var;
            }
            diff = (uint32_t)*val_var->val.integer -
                   (uint32_t)*oval_var->val.integer;
            snmp_set_var_typed_integer(var, ASN_UNSIGNED, (u_long)diff);
            break;
        }
        case ASN_UNSIGNED:
        case ASN_TIMETICKS: {
            int64_t diff;

            if (!val_var->val.integer || !oval_var->val.integer) {
                snmp_set_var_typed_integer(var, ASN_INTEGER, EXPERRCODE_RESOURCE);
                var->type = ASN_NULL;
                return var;
            }
            diff = (int64_t)(uint32_t)*val_var->val.integer -
                   (int64_t)(uint32_t)*oval_var->val.integer;
            if (diff >= 0) {
                snmp_set_var_typed_integer(var, ASN_UNSIGNED,
                                           (u_long)(uint32_t)diff);
            } else if (diff >= INT32_MIN) {
                snmp_set_var_typed_integer(var, ASN_INTEGER, (long)diff);
            } else {
                snmp_set_var_typed_integer(var, ASN_INTEGER, EXPERRCODE_TYPE);
                var->type = ASN_NULL;
                return var;
            }
            break;
        }
        case ASN_INTEGER: {
            int64_t diff;

            if (!val_var->val.integer || !oval_var->val.integer) {
                snmp_set_var_typed_integer(var, ASN_INTEGER, EXPERRCODE_RESOURCE);
                var->type = ASN_NULL;
                return var;
            }
            diff = (int64_t)(int32_t)*val_var->val.integer -
                   (int64_t)(int32_t)*oval_var->val.integer;
            snmp_set_var_typed_integer(var, ASN_INTEGER,
                                       (long)(int32_t)(uint32_t)diff);
            break;
        }
        default:
            snmp_set_var_typed_integer(var, ASN_INTEGER, EXPERRCODE_TYPE);
            var->type = ASN_NULL;
            return var;
        }
        break;
    case EXPSAMPLETYPE_CHANGED:
        if (val_var->type != oval_var->type) {
            n = 1;
        } else if (val_var->type == ASN_COUNTER64
#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES
                   || val_var->type == ASN_OPAQUE_COUNTER64
                   || val_var->type == ASN_OPAQUE_U64
                   || val_var->type == ASN_OPAQUE_I64
#endif
                   ) {
            if (!val_var->val.counter64 || !oval_var->val.counter64)
                n = 1;
            else
                n = (val_var->val.counter64->high !=
                     oval_var->val.counter64->high ||
                     val_var->val.counter64->low !=
                     oval_var->val.counter64->low);
        } else if (val_var->type == ASN_INTEGER) {
            if (!val_var->val.integer || !oval_var->val.integer ||
                val_var->val_len < sizeof(long) ||
                oval_var->val_len < sizeof(long))
                n = 1;
            else
                n = ((int32_t)*val_var->val.integer !=
                     (int32_t)*oval_var->val.integer);
        } else if (val_var->type == ASN_UNSIGNED ||
                   val_var->type == ASN_COUNTER ||
                   val_var->type == ASN_TIMETICKS ||
                   val_var->type == ASN_UINTEGER) {
            if (!val_var->val.integer || !oval_var->val.integer ||
                val_var->val_len < sizeof(u_long) ||
                oval_var->val_len < sizeof(u_long))
                n = 1;
            else
                n = ((uint32_t)(u_long)*val_var->val.integer !=
                     (uint32_t)(u_long)*oval_var->val.integer);
        } else if (val_var->val_len != oval_var->val_len) {
            n = 1;
        } else if (val_var->val_len == 0) {
            n = 0;
        } else if (!val_var->val.string || !oval_var->val.string ||
                   memcmp(val_var->val.string, oval_var->val.string,
                          val_var->val_len) != 0) {
            n = 1;
        } else {
            n = 0;
        }
        snmp_set_var_typed_integer( var, ASN_UNSIGNED, n );
        break;
    }
    return var;
}

netsnmp_variable_list *
_expValue_evalParam( netsnmp_variable_list *expIdx, u_long param,
                     oid *suffix, size_t suffix_len )
{
    return _expValue_evalParamHints(expIdx, param, suffix, suffix_len, NULL);
}


    /*
     * Utility routine to parse (and skip over) an unsigned 32-bit integer
     */
static int
_expParse_u32(const char *start, char **end, uint32_t *val_out, int *saturated)
{
    uint64_t acc = 0;
    const char *cp = start;
    int sat = 0;

    for (; isdigit((unsigned char)*cp); cp++) {
        int d = *cp - '0';
        if (!sat) {
            if (acc > ((uint64_t)UINT32_MAX - (uint64_t)d) / 10) {
                acc = UINT32_MAX;
                sat = 1;
            } else {
                acc = acc * 10 + (uint64_t)d;
            }
        }
    }
    *end = (char *)(uintptr_t)cp;
    if (val_out)
        *val_out = (uint32_t)acc;
    if (saturated)
        *saturated = sat;
    return cp != start;
}

/* Parses an unsigned decimal number. Returns 0 if it does not fit in 64 bits. */
static int
_expParse_u64(const char *cp, uint64_t *val)
{
    uint64_t acc = 0;

    for (; isdigit((unsigned char)*cp); cp++) {
        unsigned d = *cp - '0';

        if (acc > (UINT64_MAX - d) / 10)
            return 0;
        acc = acc * 10 + d;
    }
    *val = acc;
    return 1;
}

/* Appends an integer constant, using the smallest type that can hold it */
static netsnmp_variable_list *
_expValue_addConstant(netsnmp_variable_list **list, int neg, uint64_t val)
{
    if (neg || val <= (uint64_t)INT32_MAX) {
        long s = neg ? (long)-(int64_t)val : (long)val;

        return snmp_varlist_add_variable(list, NULL, 0, ASN_INTEGER,
                                         (u_char *)&s, sizeof(s));
    } else if (val <= (uint64_t)UINT32_MAX) {
        u_long u = (u_long)val;

        return snmp_varlist_add_variable(list, NULL, 0, ASN_UNSIGNED,
                                         (u_char *)&u, sizeof(u));
    } else {
        struct counter64 c64;

        c64.high = (u_long)(val >> 32);
        c64.low  = (u_long)(val & 0xffffffffUL);
        return snmp_varlist_add_variable(list, NULL, 0, ASN_COUNTER64,
                                         (u_char *)&c64, sizeof(c64));
    }
}

static int
_expParse_escape(const char *start, const char **end, u_char *ch_out)
{
    unsigned int val;
    const char *p = start;

    if (!p || !*p)
        return 0;

    switch (*p) {
    case 'a':  val = '\a'; p++; break;
    case 'b':  val = '\b'; p++; break;
    case 'f':  val = '\f'; p++; break;
    case 'n':  val = '\n'; p++; break;
    case 'r':  val = '\r'; p++; break;
    case 't':  val = '\t'; p++; break;
    case 'v':  val = '\v'; p++; break;
    case '\\': val = '\\'; p++; break;
    case '"':  val = '"';  p++; break;
    case '\'': val = '\''; p++; break;
    case '?':  val = '?';  p++; break;
    case 'x':
    case 'X':
        p++;
        if (!isxdigit((unsigned char)*p))
            return 0;
        val = 0;
        while (isxdigit((unsigned char)*p)) {
            unsigned int d;
            if (*p >= '0' && *p <= '9')
                d = (unsigned int)(*p - '0');
            else if (*p >= 'a' && *p <= 'f')
                d = (unsigned int)(*p - 'a' + 10);
            else
                d = (unsigned int)(*p - 'A' + 10);
            val = (val << 4) | d;
            p++;
        }
        val &= 0xffU;
        break;
    default:
        if (*p >= '0' && *p <= '7') {
            int n = 0;

            val = 0;
            while (n < 3 && *p >= '0' && *p <= '7') {
                val = (val << 3) | (unsigned int)(*p - '0');
                p++;
                n++;
            }
            val &= 0xffU;
        } else {
            val = (unsigned char)*p++;
        }
        break;
    }

    *end = p;
    *ch_out = (u_char)val;
    return 1;
}

static int
_expValue_numRank(u_char type)
{
    switch (type) {
    case ASN_INTEGER:   return 0;
    case ASN_UNSIGNED:  return 1;
    case ASN_COUNTER:   return 2;
    case ASN_TIMETICKS: return 3;
    case ASN_IPADDRESS: return 4;
    case ASN_COUNTER64: return 5;
    default:            return -1;
    }
}

static int
_expValue_extractU32(const netsnmp_variable_list *vp, uint32_t *out)
{
    if (!vp)
        return 0;
    if (vp->type == ASN_IPADDRESS) {
        if (vp->val_len != 4 || !vp->val.string)
            return 0;
        *out = ((uint32_t)vp->val.string[0] << 24) |
               ((uint32_t)vp->val.string[1] << 16) |
               ((uint32_t)vp->val.string[2] << 8) |
               (uint32_t)vp->val.string[3];
        return 1;
    }
    if (!vp->val.integer)
        return 0;
    *out = (uint32_t)*vp->val.integer;
    return 1;
}

static int
_expValue_extractU64(const netsnmp_variable_list *vp, uint64_t *out)
{
    uint32_t u32;

    if (!vp)
        return 0;
    if (vp->type == ASN_COUNTER64) {
        if (!vp->val.counter64)
            return 0;
        *out = ((uint64_t)vp->val.counter64->high << 32) |
               vp->val.counter64->low;
        return 1;
    }
    if (vp->type == ASN_INTEGER) {
        if (!vp->val.integer)
            return 0;
        *out = (uint64_t)(int64_t)*vp->val.integer;
        return 1;
    }
    if (!_expValue_extractU32(vp, &u32))
        return 0;
    *out = (uint64_t)u32;
    return 1;
}

static void
_expValue_storeU32(netsnmp_variable_list *vp, u_char type, uint32_t val)
{
    vp->data = NULL;
    if (type == ASN_IPADDRESS) {
        uint8_t ip4[4];

        ip4[0] = (uint8_t)((val >> 24) & 0xff);
        ip4[1] = (uint8_t)((val >> 16) & 0xff);
        ip4[2] = (uint8_t)((val >> 8) & 0xff);
        ip4[3] = (uint8_t)(val & 0xff);
        snmp_set_var_typed_value(vp, ASN_IPADDRESS, ip4, sizeof(ip4));
    } else if (type == ASN_INTEGER) {
        snmp_set_var_typed_integer(vp, ASN_INTEGER, (long)(int32_t)val);
    } else {
        snmp_set_var_typed_integer(vp, type, (u_long)val);
    }
}

static int
_expValue_typeCompatible(long expValueType, u_char val_type)
{
    switch (expValueType) {
    case EXPVALTYPE_COUNTER:
    case EXPVALTYPE_UNSIGNED:
    case EXPVALTYPE_TIMETICKS:
    case EXPVALTYPE_INTEGER:
        return val_type == ASN_INTEGER || val_type == ASN_UNSIGNED ||
               val_type == ASN_COUNTER || val_type == ASN_TIMETICKS;
    case EXPVALTYPE_IPADDRESS:
        return val_type == ASN_IPADDRESS || val_type == ASN_UNSIGNED ||
               val_type == ASN_COUNTER || val_type == ASN_TIMETICKS ||
               val_type == ASN_INTEGER;
    case EXPVALTYPE_STRING:
        return val_type == ASN_OCTET_STR;
    case EXPVALTYPE_OID:
        return val_type == ASN_OBJECT_ID;
    case EXPVALTYPE_COUNTER64:
        return val_type == ASN_COUNTER64 || val_type == ASN_COUNTER ||
               val_type == ASN_UNSIGNED || val_type == ASN_TIMETICKS ||
               val_type == ASN_INTEGER;
    default:
        return 0;
    }
}

static void
_expValue_freeOperands(netsnmp_variable_list *a, netsnmp_variable_list *b)
{
    if (a) {
        a->next_variable = NULL;
        _expValue_freeVarbind(a);
    }
    if (b) {
        b->next_variable = NULL;
        _expValue_freeVarbind(b);
    }
}

netsnmp_variable_list *
_expValue_evalOperator(netsnmp_variable_list *left, 
                       netsnmp_variable_list *op, 
                       netsnmp_variable_list *right) {
    void *pos = op ? op->data : NULL;
    long op_code;
    int lrank, rrank;

    if (!left || !op || !right || !op->val.integer ||
        !left->type || !right->type ||
        left->type == ASN_NULL || right->type == ASN_NULL) {
        _expValue_freeOperands(left, op);
        return _expValue_errorVar(right, EXPERRCODE_SYNTAX, pos);
    }
    if (left->type == ASN_PRIV_MISSING || right->type == ASN_PRIV_MISSING) {
        _expValue_freeOperands(left, op);
        snmp_reset_var_buffers(right);
        right->type = ASN_PRIV_MISSING;
        right->data = NULL;
        return right;
    }
    if (left->type >= SNMP_NOSUCHOBJECT || right->type >= SNMP_NOSUCHOBJECT) {
        _expValue_freeOperands(left, op);
        return _expValue_errorVar(right, EXPERRCODE_SYNTAX, pos);
    }
    op_code = *op->val.integer;

    if (left->type == ASN_OCTET_STR && right->type == ASN_OCTET_STR) {
        size_t llen = left->val_len;
        size_t rlen = right->val_len;
        size_t minlen = llen < rlen ? llen : rlen;
        int cmp;

        switch (op_code) {
        case EXP_OPERATOR_ADD: {
            size_t total;
            u_char *buf;

            if (llen > SIZE_MAX - rlen) {
                _expValue_freeOperands(left, op);
                return _expValue_errorVar(right, EXPERRCODE_RESOURCE, pos);
            }
            total = llen + rlen;
            buf = (u_char *)malloc(total > 0 ? total : 1);
            if (!buf) {
                _expValue_freeOperands(left, op);
                return _expValue_errorVar(right, EXPERRCODE_RESOURCE, pos);
            }
            if (llen > 0 && left->val.string)
                memcpy(buf, left->val.string, llen);
            if (rlen > 0 && right->val.string)
                memcpy(buf + llen, right->val.string, rlen);
            _expValue_freeOperands(left, op);
            right->data = NULL;
            snmp_set_var_typed_value(right, ASN_OCTET_STR, buf, total);
            free(buf);
            return right;
        }
        case EXP_OPERATOR_BITAND:
        case EXP_OPERATOR_BITOR:
        case EXP_OPERATOR_BITXOR: {
            u_char *buf;
            size_t i;

            if (llen != rlen) {
                _expValue_freeOperands(left, op);
                return _expValue_errorVar(right, EXPERRCODE_TYPE, pos);
            }
            buf = (u_char *)malloc(llen > 0 ? llen : 1);
            if (!buf) {
                _expValue_freeOperands(left, op);
                return _expValue_errorVar(right, EXPERRCODE_RESOURCE, pos);
            }
            for (i = 0; i < llen; i++) {
                u_char lb = left->val.string ? left->val.string[i] : 0;
                u_char rb = right->val.string ? right->val.string[i] : 0;
                if (op_code == EXP_OPERATOR_BITAND)
                    buf[i] = (u_char)(lb & rb);
                else if (op_code == EXP_OPERATOR_BITOR)
                    buf[i] = (u_char)(lb | rb);
                else
                    buf[i] = (u_char)(lb ^ rb);
            }
            _expValue_freeOperands(left, op);
            right->data = NULL;
            snmp_set_var_typed_value(right, ASN_OCTET_STR, buf, llen);
            free(buf);
            return right;
        }
        case EXP_OPERATOR_EQUAL:
        case EXP_OPERATOR_NOTEQ:
        case EXP_OPERATOR_LESS:
        case EXP_OPERATOR_LESSEQ:
        case EXP_OPERATOR_GREAT:
        case EXP_OPERATOR_GREATEQ:
            if (minlen > 0 && (!left->val.string || !right->val.string)) {
                _expValue_freeOperands(left, op);
                return _expValue_errorVar(right, EXPERRCODE_SYNTAX, pos);
            }
            cmp = (minlen > 0) ?
                  memcmp(left->val.string, right->val.string, minlen) : 0;
            if (cmp == 0)
                cmp = (llen < rlen) ? -1 : (llen > rlen ? 1 : 0);
            _expValue_freeOperands(left, op);
            right->data = NULL;
            if (op_code == EXP_OPERATOR_EQUAL)
                snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmp == 0);
            else if (op_code == EXP_OPERATOR_NOTEQ)
                snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmp != 0);
            else if (op_code == EXP_OPERATOR_LESS)
                snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmp < 0);
            else if (op_code == EXP_OPERATOR_LESSEQ)
                snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmp <= 0);
            else if (op_code == EXP_OPERATOR_GREAT)
                snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmp > 0);
            else
                snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmp >= 0);
            return right;
        default:
            _expValue_freeOperands(left, op);
            return _expValue_errorVar(right, EXPERRCODE_TYPE, pos);
        }
    }

    if (left->type == ASN_OCTET_STR &&
        (op_code == EXP_OPERATOR_LSHIFT || op_code == EXP_OPERATOR_RSHIFT) &&
        _expValue_numRank(right->type) >= 0 &&
        right->type != ASN_IPADDRESS &&
        (right->type == ASN_COUNTER64 ? right->val.counter64 != NULL :
                                        right->val.integer != NULL)) {
        size_t llen = left->val_len;
        uint64_t shift = 0;
        u_char *buf;
        size_t byte_shift, bit_shift, i;

        if ((right->type == ASN_INTEGER && *right->val.integer < 0) ||
            !_expValue_extractU64(right, &shift)) {
            _expValue_freeOperands(left, op);
            return _expValue_errorVar(right, EXPERRCODE_TYPE, pos);
        }
        buf = (u_char *)calloc(llen > 0 ? llen : 1, 1);
        if (!buf) {
            _expValue_freeOperands(left, op);
            return _expValue_errorVar(right, EXPERRCODE_RESOURCE, pos);
        }
        if (llen > 0 && left->val.string && shift / 8 < llen) {
            byte_shift = (size_t)(shift / 8);
            bit_shift  = (size_t)(shift % 8);
            if (op_code == EXP_OPERATOR_LSHIFT) {
                for (i = 0; i + byte_shift < llen; i++) {
                    u_char hi = left->val.string[i + byte_shift];
                    u_char lo = (i + byte_shift + 1 < llen) ?
                                left->val.string[i + byte_shift + 1] : 0;
                    buf[i] = (u_char)((hi << bit_shift) |
                                      (bit_shift ? (lo >> (8 - bit_shift)) : 0));
                }
            } else {
                for (i = byte_shift; i < llen; i++) {
                    u_char cur = left->val.string[i - byte_shift];
                    u_char prev = (i > byte_shift) ?
                                  left->val.string[i - byte_shift - 1] : 0;
                    buf[i] = (u_char)((cur >> bit_shift) |
                                      (bit_shift ? (prev << (8 - bit_shift)) : 0));
                }
            }
        }
        _expValue_freeOperands(left, op);
        right->data = NULL;
        snmp_set_var_typed_value(right, ASN_OCTET_STR, buf, llen);
        free(buf);
        return right;
    }

    if (left->type == ASN_OBJECT_ID && right->type == ASN_OBJECT_ID) {
        size_t llen = left->val_len / sizeof(oid);
        size_t rlen = right->val_len / sizeof(oid);
        int cmp;

        if ((llen > 0 && !left->val.objid) || (rlen > 0 && !right->val.objid)) {
            _expValue_freeOperands(left, op);
            return _expValue_errorVar(right, EXPERRCODE_SYNTAX, pos);
        }
        switch (op_code) {
        case EXP_OPERATOR_ADD: {
            oid oidbuf[MAX_OID_LEN];

            if (llen > MAX_OID_LEN || rlen > MAX_OID_LEN - llen) {
                _expValue_freeOperands(left, op);
                return _expValue_errorVar(right, EXPERRCODE_RESOURCE, pos);
            }
            if (llen > 0)
                memcpy(oidbuf, left->val.objid, llen * sizeof(oid));
            if (rlen > 0)
                memcpy(oidbuf + llen, right->val.objid, rlen * sizeof(oid));
            _expValue_freeOperands(left, op);
            right->data = NULL;
            snmp_set_var_typed_value(right, ASN_OBJECT_ID, oidbuf,
                                     (llen + rlen) * sizeof(oid));
            return right;
        }
        case EXP_OPERATOR_EQUAL:
        case EXP_OPERATOR_NOTEQ:
        case EXP_OPERATOR_LESS:
        case EXP_OPERATOR_LESSEQ:
        case EXP_OPERATOR_GREAT:
        case EXP_OPERATOR_GREATEQ:
            cmp = snmp_oid_compare(left->val.objid, llen,
                                   right->val.objid, rlen);
            _expValue_freeOperands(left, op);
            right->data = NULL;
            if (op_code == EXP_OPERATOR_EQUAL)
                snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmp == 0);
            else if (op_code == EXP_OPERATOR_NOTEQ)
                snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmp != 0);
            else if (op_code == EXP_OPERATOR_LESS)
                snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmp < 0);
            else if (op_code == EXP_OPERATOR_LESSEQ)
                snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmp <= 0);
            else if (op_code == EXP_OPERATOR_GREAT)
                snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmp > 0);
            else
                snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmp >= 0);
            return right;
        default:
            _expValue_freeOperands(left, op);
            return _expValue_errorVar(right, EXPERRCODE_TYPE, pos);
        }
    }

    lrank = _expValue_numRank(left->type);
    rrank = _expValue_numRank(right->type);
    if (lrank < 0 || rrank < 0) {
        _expValue_freeOperands(left, op);
        return _expValue_errorVar(right, EXPERRCODE_TYPE, pos);
    }

    if (lrank == 5 || rrank == 5) {
        uint64_t l64, r64, res64 = 0;
        uint32_t lu32 = 0;
        int lneg = (left->type == ASN_INTEGER && left->val.integer &&
                    *left->val.integer < 0);
        int rneg = (right->type == ASN_INTEGER && right->val.integer &&
                    *right->val.integer < 0);
        int is_shift32 = (op_code == EXP_OPERATOR_LSHIFT ||
                          op_code == EXP_OPERATOR_RSHIFT) &&
                         left->type != ASN_COUNTER64;
        u_char ltype = (u_char)left->type;
        struct counter64 c64;
        long cmpval = 0;
        int is_bool = 0;

        if (!_expValue_extractU64(left, &l64) ||
            !_expValue_extractU64(right, &r64) ||
            (is_shift32 && !_expValue_extractU32(left, &lu32))) {
            _expValue_freeOperands(left, op);
            return _expValue_errorVar(right, EXPERRCODE_SYNTAX, pos);
        }
        switch (op_code) {
        case EXP_OPERATOR_ADD:       res64 = l64 + r64; break;
        case EXP_OPERATOR_SUBTRACT:  res64 = l64 - r64; break;
        case EXP_OPERATOR_MULTIPLY:  res64 = l64 * r64; break;
        case EXP_OPERATOR_DIVIDE:
        case EXP_OPERATOR_REMAINDER:
            if (r64 == 0) {
                _expValue_freeOperands(left, op);
                return _expValue_errorVar(right, EXPERRCODE_DIVZERO, pos);
            }
            res64 = (op_code == EXP_OPERATOR_DIVIDE) ? (l64 / r64) : (l64 % r64);
            break;
        case EXP_OPERATOR_BITXOR:    res64 = l64 ^ r64; break;
        case EXP_OPERATOR_BITOR:     res64 = l64 | r64; break;
        case EXP_OPERATOR_BITAND:    res64 = l64 & r64; break;
        case EXP_OPERATOR_LSHIFT:
            res64 = (!rneg && r64 < 64) ? (l64 << r64) : 0;
            break;
        case EXP_OPERATOR_RSHIFT:
            res64 = (!rneg && r64 < 64) ? (l64 >> r64) : 0;
            break;
        case EXP_OPERATOR_OR:
            is_bool = 1; cmpval = (l64 != 0 || r64 != 0); break;
        case EXP_OPERATOR_AND:
            is_bool = 1; cmpval = (l64 != 0 && r64 != 0); break;
        case EXP_OPERATOR_EQUAL:
            is_bool = 1;
            cmpval = (!lneg && !rneg && l64 == r64);
            break;
        case EXP_OPERATOR_NOTEQ:
            is_bool = 1;
            cmpval = (lneg || rneg || l64 != r64);
            break;
        case EXP_OPERATOR_LESS:
            is_bool = 1;
            cmpval = lneg ? 1 : (rneg ? 0 : (l64 < r64));
            break;
        case EXP_OPERATOR_LESSEQ:
            is_bool = 1;
            cmpval = lneg ? 1 : (rneg ? 0 : (l64 <= r64));
            break;
        case EXP_OPERATOR_GREAT:
            is_bool = 1;
            cmpval = rneg ? 1 : (lneg ? 0 : (l64 > r64));
            break;
        case EXP_OPERATOR_GREATEQ:
            is_bool = 1;
            cmpval = rneg ? 1 : (lneg ? 0 : (l64 >= r64));
            break;
        default:
            _expValue_freeOperands(left, right);
            return _expValue_errorVar(op, EXPERRCODE_OPERATOR, pos);
        }
        _expValue_freeOperands(left, op);
        right->data = NULL;
        if (is_bool) {
            snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmpval);
        } else if (is_shift32) {
            uint32_t sres = (!rneg && r64 < 32) ?
                            ((op_code == EXP_OPERATOR_LSHIFT) ?
                             (lu32 << r64) : (lu32 >> r64)) : 0;
            _expValue_storeU32(right, ltype, sres);
        } else {
            c64.high = (u_long)(res64 >> 32);
            c64.low  = (u_long)(res64 & 0xffffffffUL);
            snmp_set_var_typed_value(right, ASN_COUNTER64, &c64, sizeof(c64));
        }
        return right;
    }

    if (lrank == 0 && rrank == 0) {
        int32_t lval, rval;
        long n = 0;
        u_char rtype = ASN_INTEGER;

        if (!left->val.integer || !right->val.integer) {
            _expValue_freeOperands(left, op);
            return _expValue_errorVar(right, EXPERRCODE_SYNTAX, pos);
        }
        lval = (int32_t)*left->val.integer;
        rval = (int32_t)*right->val.integer;
        switch (op_code) {
        case EXP_OPERATOR_ADD:
            n = (long)(int32_t)((uint32_t)lval + (uint32_t)rval); break;
        case EXP_OPERATOR_SUBTRACT:
            n = (long)(int32_t)((uint32_t)lval - (uint32_t)rval); break;
        case EXP_OPERATOR_MULTIPLY:
            n = (long)(int32_t)((uint32_t)lval * (uint32_t)rval); break;
        case EXP_OPERATOR_DIVIDE:
            if (rval == 0) {
                _expValue_freeOperands(left, op);
                return _expValue_errorVar(right, EXPERRCODE_DIVZERO, pos);
            }
            n = (lval == INT32_MIN && rval == -1) ? (long)INT32_MIN :
                                                    (long)(lval / rval);
            break;
        case EXP_OPERATOR_REMAINDER:
            if (rval == 0) {
                _expValue_freeOperands(left, op);
                return _expValue_errorVar(right, EXPERRCODE_DIVZERO, pos);
            }
            n = (lval == INT32_MIN && rval == -1) ? 0L : (long)(lval % rval);
            break;
        case EXP_OPERATOR_BITXOR:
            n = (long)(int32_t)((uint32_t)lval ^ (uint32_t)rval); break;
        case EXP_OPERATOR_BITOR:
            n = (long)(int32_t)((uint32_t)lval | (uint32_t)rval); break;
        case EXP_OPERATOR_BITAND:
            n = (long)(int32_t)((uint32_t)lval & (uint32_t)rval); break;
        case EXP_OPERATOR_LESS:
            rtype = ASN_UNSIGNED; n = lval < rval; break;
        case EXP_OPERATOR_GREAT:
            rtype = ASN_UNSIGNED; n = lval > rval; break;
        case EXP_OPERATOR_EQUAL:
            rtype = ASN_UNSIGNED; n = lval == rval; break;
        case EXP_OPERATOR_NOTEQ:
            rtype = ASN_UNSIGNED; n = lval != rval; break;
        case EXP_OPERATOR_LESSEQ:
            rtype = ASN_UNSIGNED; n = lval <= rval; break;
        case EXP_OPERATOR_GREATEQ:
            rtype = ASN_UNSIGNED; n = lval >= rval; break;
        case EXP_OPERATOR_OR:
            rtype = ASN_UNSIGNED; n = (lval || rval); break;
        case EXP_OPERATOR_AND:
            rtype = ASN_UNSIGNED; n = (lval && rval); break;
        case EXP_OPERATOR_LSHIFT:
            n = (rval >= 0 && rval < 32) ?
                (long)(int32_t)((uint32_t)lval << rval) : 0L;
            break;
        case EXP_OPERATOR_RSHIFT:
            n = (rval >= 0 && rval < 32) ?
                (long)(int32_t)((uint32_t)lval >> rval) : 0L;
            break;
        default:
            _expValue_freeOperands(left, right);
            return _expValue_errorVar(op, EXPERRCODE_OPERATOR, pos);
        }
        _expValue_freeOperands(left, op);
        right->data = NULL;
        snmp_set_var_typed_integer(right, rtype, n);
        return right;
    }

    {
        uint32_t lu, ru, res = 0;
        int64_t lcmp, rcmp;
        u_char rtype = (op_code == EXP_OPERATOR_LSHIFT ||
                        op_code == EXP_OPERATOR_RSHIFT) ?
                       (u_char)left->type :
                       (u_char)(lrank >= rrank ? left->type : right->type);
        long cmpval = 0;
        int is_bool = 0;

        if (!_expValue_extractU32(left, &lu) ||
            !_expValue_extractU32(right, &ru)) {
            _expValue_freeOperands(left, op);
            return _expValue_errorVar(right, EXPERRCODE_SYNTAX, pos);
        }
        lcmp = (left->type == ASN_INTEGER) ?
               (int64_t)(int32_t)*left->val.integer : (int64_t)lu;
        rcmp = (right->type == ASN_INTEGER) ?
               (int64_t)(int32_t)*right->val.integer : (int64_t)ru;
        switch (op_code) {
        case EXP_OPERATOR_ADD:       res = lu + ru; break;
        case EXP_OPERATOR_SUBTRACT:  res = lu - ru; break;
        case EXP_OPERATOR_MULTIPLY:  res = lu * ru; break;
        case EXP_OPERATOR_DIVIDE:
        case EXP_OPERATOR_REMAINDER:
            if (ru == 0) {
                _expValue_freeOperands(left, op);
                return _expValue_errorVar(right, EXPERRCODE_DIVZERO, pos);
            }
            res = (op_code == EXP_OPERATOR_DIVIDE) ? (lu / ru) : (lu % ru);
            break;
        case EXP_OPERATOR_BITXOR:    res = lu ^ ru; break;
        case EXP_OPERATOR_BITOR:     res = lu | ru; break;
        case EXP_OPERATOR_BITAND:    res = lu & ru; break;
        case EXP_OPERATOR_LSHIFT:
            res = (right->type == ASN_INTEGER &&
                   (int32_t)*right->val.integer < 0) ||
                  ru >= 32 ? 0 : (lu << ru);
            break;
        case EXP_OPERATOR_RSHIFT:
            res = (right->type == ASN_INTEGER &&
                   (int32_t)*right->val.integer < 0) ||
                  ru >= 32 ? 0 : (lu >> ru);
            break;
        case EXP_OPERATOR_OR:
            is_bool = 1; cmpval = (lcmp != 0 || rcmp != 0); break;
        case EXP_OPERATOR_AND:
            is_bool = 1; cmpval = (lcmp != 0 && rcmp != 0); break;
        case EXP_OPERATOR_EQUAL:
            is_bool = 1; cmpval = (lcmp == rcmp); break;
        case EXP_OPERATOR_NOTEQ:
            is_bool = 1; cmpval = (lcmp != rcmp); break;
        case EXP_OPERATOR_LESS:
            is_bool = 1; cmpval = (lcmp < rcmp); break;
        case EXP_OPERATOR_LESSEQ:
            is_bool = 1; cmpval = (lcmp <= rcmp); break;
        case EXP_OPERATOR_GREAT:
            is_bool = 1; cmpval = (lcmp > rcmp); break;
        case EXP_OPERATOR_GREATEQ:
            is_bool = 1; cmpval = (lcmp >= rcmp); break;
        default:
            _expValue_freeOperands(left, right);
            return _expValue_errorVar(op, EXPERRCODE_OPERATOR, pos);
        }
        _expValue_freeOperands(left, op);
        right->data = NULL;
        if (is_bool)
            snmp_set_var_typed_integer(right, ASN_UNSIGNED, cmpval);
        else
            _expValue_storeU32(right, rtype, res);
        return right;
    }
}

static int
_expValue_opPrec(long op)
{
    switch (op) {
    case EXP_OPERATOR_OR:        return 1;
    case EXP_OPERATOR_AND:       return 2;
    case EXP_OPERATOR_BITOR:     return 3;
    case EXP_OPERATOR_BITXOR:    return 4;
    case EXP_OPERATOR_BITAND:    return 5;
    case EXP_OPERATOR_EQUAL:
    case EXP_OPERATOR_NOTEQ:     return 6;
    case EXP_OPERATOR_LESS:
    case EXP_OPERATOR_LESSEQ:
    case EXP_OPERATOR_GREAT:
    case EXP_OPERATOR_GREATEQ:   return 7;
    case EXP_OPERATOR_LSHIFT:
    case EXP_OPERATOR_RSHIFT:    return 8;
    case EXP_OPERATOR_ADD:
    case EXP_OPERATOR_SUBTRACT:  return 9;
    case EXP_OPERATOR_MULTIPLY:
    case EXP_OPERATOR_DIVIDE:
    case EXP_OPERATOR_REMAINDER: return 10;
    default:                     return 0;
    }
}

static netsnmp_variable_list *
_expValue_applyUnary(netsnmp_variable_list *op, netsnmp_variable_list *val)
{
    void *pos = op ? op->data : NULL;
    long v, n, op_code;
    u_char rtype = ASN_INTEGER;

    if (!op || !val || !op->val.integer || val->type == ASN_NULL ||
        !val->type) {
        if (op) {
            op->next_variable = NULL;
            _expValue_freeVarbind(op);
        }
        return _expValue_errorVar(val, EXPERRCODE_SYNTAX, pos);
    }
    op_code = *op->val.integer;
    op->next_variable = NULL;
    _expValue_freeVarbind(op);

    if (val->type == ASN_PRIV_MISSING) {
        snmp_reset_var_buffers(val);
        val->type = ASN_PRIV_MISSING;
        val->data = NULL;
        return val;
    }
    if (val->type >= SNMP_NOSUCHOBJECT)
        return _expValue_errorVar(val, EXPERRCODE_SYNTAX, pos);

    if (val->type == ASN_COUNTER64) {
        struct counter64 c64;

        if (!val->val.counter64)
            return _expValue_errorVar(val, EXPERRCODE_SYNTAX, pos);
        c64 = *val->val.counter64;
        switch (op_code) {
        case EXP_OPERATOR_BITNEGATE:
            c64.high = (u_long)(~(uint32_t)c64.high);
            c64.low  = (u_long)(~(uint32_t)c64.low);
            snmp_set_var_typed_value(val, ASN_COUNTER64, &c64, sizeof(c64));
            val->data = NULL;
            return val;
        case EXP_OPERATOR_NOT:
            snmp_set_var_typed_integer(val, ASN_UNSIGNED,
                                       (c64.high == 0 && c64.low == 0) ? 1 : 0);
            val->data = NULL;
            return val;
        case EXP_OPERATOR_NEGATE: {
            uint64_t u64 = ((uint64_t)(uint32_t)c64.high << 32) |
                           (uint32_t)c64.low;

            snmp_set_var_typed_integer(val, ASN_INTEGER,
                                       (long)(int32_t)(uint32_t)(0ULL - u64));
            val->data = NULL;
            return val;
        }
        default:
            return _expValue_errorVar(val, EXPERRCODE_OPERATOR, pos);
        }
    }

    if (val->type == ASN_IPADDRESS) {
        uint32_t u32;

        if (!_expValue_extractU32(val, &u32))
            return _expValue_errorVar(val, EXPERRCODE_SYNTAX, pos);
        switch (op_code) {
        case EXP_OPERATOR_NEGATE:
            _expValue_storeU32(val, ASN_INTEGER, (uint32_t)(0U - u32));
            return val;
        case EXP_OPERATOR_BITNEGATE:
            _expValue_storeU32(val, ASN_IPADDRESS, ~u32);
            return val;
        case EXP_OPERATOR_NOT:
            snmp_set_var_typed_integer(val, ASN_UNSIGNED, u32 == 0 ? 1 : 0);
            val->data = NULL;
            return val;
        default:
            return _expValue_errorVar(val, EXPERRCODE_OPERATOR, pos);
        }
    }

    if ((val->type != ASN_INTEGER && val->type != ASN_UNSIGNED &&
         val->type != ASN_COUNTER && val->type != ASN_TIMETICKS) ||
        !val->val.integer) {
        return _expValue_errorVar(val, EXPERRCODE_TYPE, pos);
    }
    v = *val->val.integer;
    switch (op_code) {
    case EXP_OPERATOR_NEGATE:
        n = (long)(int32_t)(0U - (uint32_t)v);
        rtype = ASN_INTEGER;
        break;
    case EXP_OPERATOR_BITNEGATE:
        if (val->type == ASN_INTEGER) {
            n = (int32_t)~(uint32_t)v;
            rtype = ASN_INTEGER;
        } else {
            n = (u_long)(~(uint32_t)v);
            rtype = (u_char)val->type;
        }
        break;
    case EXP_OPERATOR_NOT:
        n = ((val->type == ASN_INTEGER) ?
             ((int32_t)v == 0) : ((uint32_t)v == 0)) ? 1 : 0;
        rtype = ASN_UNSIGNED;
        break;
    default:
        return _expValue_errorVar(val, EXPERRCODE_OPERATOR, pos);
    }
    val->data = NULL;
    snmp_set_var_typed_integer(val, rtype, n);
    return val;
}

static int
_expValue_isFuncName(const char *name, size_t len)
{
    static const char *const funcs[] = {
        "arraySection",
        "average",
        "counter32",
        "counter64",
        "exists",
        "maximum",
        "minimum",
        "oidBegins",
        "oidContains",
        "oidEnds",
        "stringBegins",
        "stringContains",
        "stringEnds",
        "sum",
    };
    size_t i;

    for (i = 0; i < sizeof(funcs) / sizeof(funcs[0]); i++) {
        if (strlen(funcs[i]) == len && strncmp(name, funcs[i], len) == 0)
            return 1;
    }
    return 0;
}

static void
_expValue_magAdd(uint64_t *hi, uint64_t *lo, uint64_t u)
{
    uint64_t prev = *lo;

    *lo += u;
    if (*lo < prev)
        (*hi)++;
}

static void
_expValue_magSub(uint64_t *hi, uint64_t *lo, uint64_t u)
{
    uint64_t prev = *lo;

    *lo -= u;
    if (prev < u)
        (*hi)--;
}

static void
_expValue_aggAddU64(int *acc_neg, uint64_t *acc_hi, uint64_t *acc_lo,
                    uint64_t u)
{
    if (!*acc_neg) {
        _expValue_magAdd(acc_hi, acc_lo, u);
    } else if (*acc_hi == 0 && u >= *acc_lo) {
        *acc_lo = u - *acc_lo;
        *acc_neg = 0;
    } else {
        _expValue_magSub(acc_hi, acc_lo, u);
    }
}

static void
_expValue_aggAddS64(int *acc_neg, uint64_t *acc_hi, uint64_t *acc_lo,
                    int64_t sval)
{
    if (sval >= 0) {
        _expValue_aggAddU64(acc_neg, acc_hi, acc_lo, (uint64_t)sval);
    } else {
        uint64_t u = (uint64_t)(-(sval + 1)) + 1ULL;

        if (*acc_neg) {
            _expValue_magAdd(acc_hi, acc_lo, u);
        } else if (*acc_hi == 0 && u > *acc_lo) {
            *acc_lo = u - *acc_lo;
            *acc_neg = 1;
        } else {
            _expValue_magSub(acc_hi, acc_lo, u);
        }
    }
}

static uint64_t
_expValue_div128by64(uint64_t hi, uint64_t lo, uint64_t d)
{
    uint64_t rem = hi % d;
    uint64_t q = 0;
    int      i;

    for (i = 63; i >= 0; i--) {
        int carry = (rem >> 63) != 0;

        rem = (rem << 1) | ((lo >> i) & 1ULL);
        if (carry || rem >= d) {
            rem -= d;
            q |= 1ULL << i;
        }
    }
    return q;
}

static void
_expValue_aggReset(struct expTempSample *acc)
{
    acc->count = 0;
    acc->uacc = 0;
    acc->uacc_hi = 0;
    acc->sbest = 0;
    acc->is_c64 = 0;
    acc->is_signed = 0;
    acc->has_unsigned = 0;
    acc->uacc_neg = 0;
    acc->has_neg_best = 0;
    acc->neg_best = 0;
}

static int
_expValue_aggStep(struct expTempSample *acc, const char *fname,
                  const netsnmp_variable_list *pvar)
{
    int64_t sval;

    if (!pvar)
        return EXPERRCODE_TYPE;

    if (pvar->type == ASN_COUNTER64 && pvar->val.counter64) {
        uint64_t v64 = ((uint64_t)pvar->val.counter64->high << 32) |
                       (uint32_t)pvar->val.counter64->low;

        if (!acc->is_c64) {
            acc->is_c64 = 1;
            if (acc->count == 0) {
                acc->uacc = v64;
                acc->uacc_hi = 0;
                acc->uacc_neg = 0;
            } else if (strcmp(fname, "minimum") == 0) {
                acc->uacc_hi = 0;
                acc->uacc_neg = 0;
                if (acc->sbest < 0) {
                    acc->has_neg_best = 1;
                    acc->neg_best = acc->sbest;
                    acc->uacc = v64;
                } else {
                    acc->uacc = ((uint64_t)acc->sbest < v64) ?
                                (uint64_t)acc->sbest : v64;
                }
            } else if (strcmp(fname, "maximum") == 0) {
                acc->uacc_hi = 0;
                acc->uacc_neg = 0;
                acc->uacc = (acc->sbest >= 0 && (uint64_t)acc->sbest > v64) ?
                            (uint64_t)acc->sbest : v64;
            } else {
                _expValue_aggAddU64(&acc->uacc_neg, &acc->uacc_hi, &acc->uacc,
                                    v64);
            }
        } else {
            if (strcmp(fname, "minimum") == 0) {
                if (v64 < acc->uacc)
                    acc->uacc = v64;
            } else if (strcmp(fname, "maximum") == 0) {
                if (v64 > acc->uacc)
                    acc->uacc = v64;
            } else {
                _expValue_aggAddU64(&acc->uacc_neg, &acc->uacc_hi, &acc->uacc,
                                    v64);
            }
        }
        acc->count++;
        return 0;
    }

    if ((pvar->type != ASN_INTEGER && pvar->type != ASN_UNSIGNED &&
         pvar->type != ASN_COUNTER && pvar->type != ASN_TIMETICKS) ||
        !pvar->val.integer)
        return EXPERRCODE_TYPE;

    if (pvar->type == ASN_INTEGER) {
        acc->is_signed = 1;
        sval = (int64_t)(int32_t)*pvar->val.integer;
    } else {
        acc->has_unsigned = 1;
        sval = (int64_t)(uint32_t)(u_long)*pvar->val.integer;
    }
    if (acc->is_c64) {
        if (strcmp(fname, "minimum") == 0) {
            if (sval < 0) {
                if (!acc->has_neg_best || sval < acc->neg_best) {
                    acc->has_neg_best = 1;
                    acc->neg_best = sval;
                }
            } else if (!acc->has_neg_best && (uint64_t)sval < acc->uacc) {
                acc->uacc = (uint64_t)sval;
            }
        } else if (strcmp(fname, "maximum") == 0) {
            if (sval >= 0 && (uint64_t)sval > acc->uacc)
                acc->uacc = (uint64_t)sval;
        } else {
            _expValue_aggAddS64(&acc->uacc_neg, &acc->uacc_hi, &acc->uacc,
                                sval);
        }
    } else if (acc->count == 0) {
        _expValue_aggAddS64(&acc->uacc_neg, &acc->uacc_hi, &acc->uacc, sval);
        acc->sbest = sval;
    } else if (strcmp(fname, "minimum") == 0) {
        if (sval < acc->sbest)
            acc->sbest = sval;
    } else if (strcmp(fname, "maximum") == 0) {
        if (sval > acc->sbest)
            acc->sbest = sval;
    } else {
        _expValue_aggAddS64(&acc->uacc_neg, &acc->uacc_hi, &acc->uacc, sval);
    }
    acc->count++;
    return 0;
}

static netsnmp_variable_list *
_expValue_aggResult(const struct expTempSample *acc, const char *fname, void *pos)
{
    netsnmp_variable_list *res;
    uint64_t out64;
    int64_t sval;

    res = SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
    if (!res)
        return NULL;
    if (acc->count == 0) {
        _expValue_errorVar(res, EXPERRCODE_RESOURCE, pos);
        res->index = 2;
        return res;
    }

    if (acc->is_c64) {
        if (acc->has_neg_best && strcmp(fname, "minimum") == 0) {
            snmp_set_var_typed_integer(res, ASN_INTEGER,
                                       (long)(int32_t)acc->neg_best);
            return res;
        }
        out64 = (strcmp(fname, "average") == 0) ?
                _expValue_div128by64(acc->uacc_hi, acc->uacc, acc->count) :
                acc->uacc;
        if (acc->uacc_neg) {
            if ((strcmp(fname, "average") == 0 ?
                 acc->uacc_hi / acc->count : acc->uacc_hi) != 0 ||
                out64 > 0x80000000ULL)
                return _expValue_errorVar(res, EXPERRCODE_TYPE, pos);
            if (out64 == 0) {
                snmp_set_var_typed_integer(res, ASN_INTEGER, 0);
                return res;
            }
            snmp_set_var_typed_integer(res, ASN_INTEGER,
                                       (out64 == 0x80000000ULL) ?
                                       INT32_MIN : -(long)out64);
            return res;
        }
        {
            struct counter64 c64;

            c64.high = (u_long)(out64 >> 32);
            c64.low  = (u_long)(out64 & 0xffffffffUL);
            snmp_set_var_typed_value(res, ASN_COUNTER64,
                                     &c64, sizeof(c64));
            return res;
        }
    }

    if (strcmp(fname, "minimum") == 0 || strcmp(fname, "maximum") == 0) {
        sval = acc->sbest;
    } else {
        out64 = (strcmp(fname, "average") == 0) ?
                _expValue_div128by64(acc->uacc_hi, acc->uacc, acc->count) :
                acc->uacc;
        sval = acc->uacc_neg ? (int64_t)(0ULL - out64) : (int64_t)out64;
    }

    if (acc->is_signed && (!acc->has_unsigned || sval < 0))
        snmp_set_var_typed_integer(res, ASN_INTEGER,
                                   (long)(int32_t)(uint64_t)sval);
    else
        snmp_set_var_typed_integer(res, ASN_UNSIGNED,
                                   (u_long)(uint32_t)(uint64_t)sval);
    return res;
}

static struct expTempSample *
_expValue_findTemp(struct expExpression *exp, size_t expr_offset,
                   const oid *suffix, size_t suffix_len,
                   struct expTempSample ***prev_out)
{
    struct expTempSample **pp, *ts;

    for (pp = &exp->temp_samples; (ts = *pp) != NULL; pp = &ts->next) {
        if (ts->expr_offset == expr_offset &&
            ts->suffix_len == suffix_len &&
            (suffix_len == 0 ||
             memcmp(ts->suffix, suffix, suffix_len * sizeof(oid)) == 0)) {
            if (prev_out)
                *prev_out = pp;
            return ts;
        }
    }
    if (prev_out)
        *prev_out = pp;
    return NULL;
}

static void
_expValue_removeTemp(struct expExpression *exp, size_t expr_offset,
                     const oid *suffix, size_t suffix_len)
{
    struct expTempSample **pp = NULL, *ts;

    if (!exp)
        return;
    ts = _expValue_findTemp(exp, expr_offset, suffix, suffix_len, &pp);
    if (ts) {
        *pp = ts->next;
        SNMP_FREE(ts);
    }
}

static netsnmp_variable_list *
_expValue_evalTemporal(struct expExpression *exp, const char *fname,
                       size_t expr_offset, const oid *suffix,
                       size_t suffix_len, netsnmp_variable_list *args,
                       void *pos)
{
    netsnmp_variable_list *a1 = args;
    netsnmp_variable_list *a2 = a1 ? a1->next_variable : NULL;
    struct expTempSample local_acc, *ts;
    int concurrent = exp && expExpression_concurrent(exp);
    int err;

    if (!a1 || a2) {
        _expValue_freeVarbind(args);
        return _expValue_errorVar(NULL, EXPERRCODE_FUNCTION, pos);
    }
    if (a1->type == ASN_PRIV_MISSING) {
        if (!concurrent)
            _expValue_removeTemp(exp, expr_offset, suffix, suffix_len);
        snmp_reset_var_buffers(a1);
        a1->type = ASN_PRIV_MISSING;
        a1->data = NULL;
        return a1;
    }
    if ((a1->type != ASN_INTEGER && a1->type != ASN_UNSIGNED &&
         a1->type != ASN_COUNTER && a1->type != ASN_TIMETICKS &&
         a1->type != ASN_COUNTER64) ||
        (a1->type == ASN_COUNTER64 ? !a1->val.counter64 : !a1->val.integer)) {
        _expValue_freeVarbind(args);
        return _expValue_errorVar(NULL, EXPERRCODE_TYPE, pos);
    }

    ts = exp && suffix_len <= MAX_OID_LEN ?
        _expValue_findTemp(exp, expr_offset, suffix, suffix_len, NULL) : NULL;
    if (concurrent) {
        if (ts) {
            _expValue_freeVarbind(args);
            return _expValue_aggResult(ts, fname, pos);
        }
        snmp_reset_var_buffers(a1);
        a1->type = ASN_PRIV_MISSING;
        a1->index = 0;
        a1->data = NULL;
        return a1;
    }
    if (!exp || suffix_len > MAX_OID_LEN ||
        (!ts && exp->expPrefix_len > 0 &&
         !_expValue_findSuffixVar(exp->pvars, exp->expPrefix_len,
                                  suffix, suffix_len, NULL))) {
        /*
         * Do not allocate memory if a manager requests an instance that does
         * not exist.
         */
        memset(&local_acc, 0, sizeof(local_acc));
        err = _expValue_aggStep(&local_acc, fname, a1);
        _expValue_freeVarbind(args);
        if (err)
            return _expValue_errorVar(NULL, err, pos);
        return _expValue_aggResult(&local_acc, fname, pos);
    }
    if (!ts) {
        ts = SNMP_MALLOC_TYPEDEF(struct expTempSample);
        if (!ts) {
            _expValue_freeVarbind(args);
            return NULL;
        }
        ts->expr_offset = expr_offset;
        ts->suffix_len = suffix_len;
        if (suffix_len > 0)
            memcpy(ts->suffix, suffix, suffix_len * sizeof(oid));
        ts->next = exp->temp_samples;
        exp->temp_samples = ts;
    } else if (ts->count > 0 && ts->last_gen != exp->sample_gen &&
               ts->last_gen + 1 != exp->sample_gen) {
        _expValue_aggReset(ts);
    }

    if (ts->count == 0 || ts->last_gen != exp->sample_gen) {
        err = _expValue_aggStep(ts, fname, a1);
        if (err) {
            _expValue_freeVarbind(args);
            return _expValue_errorVar(NULL, err, pos);
        }
        ts->last_gen = exp->sample_gen;
    }
    _expValue_freeVarbind(args);
    return _expValue_aggResult(ts, fname, pos);
}

static void
_expValue_sampleTemporal(struct expExpression *exp)
{
    struct expTempSample **pp, *ts;

    if (!exp || exp->deleted)
        return;
    if (exp->expPrefix_len == 0) {
        netsnmp_variable_list *res =
            _expValue_evaluateExpression_opts_internal(exp, NULL, 0, 0, 0);
        snmp_free_varbind(res);
    } else {
        netsnmp_variable_list *vp;

        for (vp = exp->pvars; vp && !exp->deleted &&
             !(exp->flags & EXP_FLAG_REC_HIT); vp = vp->next_variable) {
            netsnmp_variable_list *res;

            if (vp->name_length <= exp->expPrefix_len ||
                vp->name_length - exp->expPrefix_len > MAX_OID_LEN)
                continue;
            res = _expValue_evaluateExpression_opts_internal(
                exp, vp->name + exp->expPrefix_len,
                vp->name_length - exp->expPrefix_len, 0, 0);
            snmp_free_varbind(res);
        }
    }
    if (exp->deleted || (exp->flags & EXP_FLAG_REC_HIT))
        return;
    for (pp = &exp->temp_samples; (ts = *pp) != NULL; ) {
        if (ts->last_gen != exp->sample_gen) {
            *pp = ts->next;
            SNMP_FREE(ts);
        } else {
            pp = &ts->next;
        }
    }
}

static netsnmp_variable_list *
_expValue_evalAggregate(const char *fname, netsnmp_variable_list *expIdx,
                        u_long param)
{
    struct expObject *obj;
    netsnmp_variable_list *vp;
    struct expTempSample acc;
    struct expParamHints hints;

    memset(&acc, 0, sizeof(acc));
    memset(&hints, 0, sizeof(hints));
    if (!expIdx || !expIdx->next_variable ||
        !expIdx->next_variable->next_variable ||
        !expIdx->next_variable->next_variable->val.integer)
        return _expValue_errorVar(NULL, EXPERRCODE_RESOURCE, NULL);

    memcpy(expIdx->next_variable->next_variable->val.integer,
           &param, sizeof(param));
    obj = (struct expObject *)
        netsnmp_tdata_row_entry(
            netsnmp_tdata_row_get_byidx(expObject_table_data, expIdx));
    if (!obj || (obj->flags & (EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID)) !=
                (EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID))
        return _expValue_errorVar(NULL, EXPERRCODE_INDEX, NULL);

    for (vp = obj->vars; vp; vp = vp->next_variable) {
        netsnmp_variable_list *pvar;
        int err;

        if (!vp->type || vp->type == ASN_NULL ||
            vp->type >= SNMP_NOSUCHOBJECT) {
            if (!(obj->flags & EXP_OBJ_FLAG_OWILD))
                break;
            continue;
        }
        if (obj->flags & EXP_OBJ_FLAG_OWILD) {
            if (vp->name_length <= obj->expObjectID_len)
                continue;
            pvar = _expValue_evalParamHints(expIdx, param,
                                       vp->name + obj->expObjectID_len,
                                       vp->name_length - obj->expObjectID_len,
                                       &hints);
        } else {
            pvar = _expValue_evalParam(expIdx, param, NULL, 0);
        }
        if (!pvar)
            return NULL;
        if (pvar->type == ASN_NULL) {
            int ec = pvar->val.integer ? (int)*pvar->val.integer :
                                         EXPERRCODE_RESOURCE;
            _expValue_freeVarbind(pvar);
            if (ec == EXPERRCODE_INDEX || ec == EXPERRCODE_RESOURCE) {
                if (!(obj->flags & EXP_OBJ_FLAG_OWILD))
                    break;
                continue;
            }
            return _expValue_errorVar(NULL, ec, NULL);
        }
        err = _expValue_aggStep(&acc, fname, pvar);
        _expValue_freeVarbind(pvar);
        if (err)
            return _expValue_errorVar(NULL, err, NULL);
        if (!(obj->flags & EXP_OBJ_FLAG_OWILD))
            break;
    }
    return _expValue_aggResult(&acc, fname, NULL);
}

static netsnmp_variable_list *
_expValue_evalFuncArgs(struct expExpression *exp, const char *fname,
                       size_t expr_offset, const oid *suffix,
                       size_t suffix_len, netsnmp_variable_list *args,
                       void *pos)
{
    netsnmp_variable_list *a1 = args;
    netsnmp_variable_list *a2 = a1 ? a1->next_variable : NULL;
    netsnmp_variable_list *a3 = a2 ? a2->next_variable : NULL;
    netsnmp_variable_list *res;

    if (!a1)
        return _expValue_errorVar(NULL, EXPERRCODE_FUNCTION, pos);

    if (strcmp(fname, "average") == 0 ||
        strcmp(fname, "minimum") == 0 ||
        strcmp(fname, "maximum") == 0)
        return _expValue_evalTemporal(exp, fname, expr_offset, suffix,
                                      suffix_len, args, pos);

    if (strcmp(fname, "counter32") == 0) {
        u_long v;
        if (a2) {
            _expValue_freeVarbind(args);
            return _expValue_errorVar(NULL, EXPERRCODE_FUNCTION, pos);
        }
        if (a1->type == ASN_PRIV_MISSING) {
            _expValue_freeVarbind(a2);
            snmp_reset_var_buffers(a1);
            a1->type = ASN_PRIV_MISSING;
            a1->data = NULL;
            return a1;
        }
        if ((a1->type != ASN_INTEGER && a1->type != ASN_UNSIGNED &&
             a1->type != ASN_COUNTER && a1->type != ASN_TIMETICKS &&
             a1->type != ASN_COUNTER64) ||
            (a1->type == ASN_COUNTER64 ? !a1->val.counter64 : !a1->val.integer)) {
            _expValue_freeVarbind(args);
            return _expValue_errorVar(NULL, EXPERRCODE_TYPE, pos);
        }
        v = (a1->type == ASN_COUNTER64) ?
            (u_long)(a1->val.counter64->low & 0xffffffffUL) :
            (u_long)(uint32_t)*a1->val.integer;
        a1->next_variable = NULL;
        a1->data = NULL;
        snmp_set_var_typed_integer(a1, ASN_COUNTER, v);
        return a1;
    }

    if (strcmp(fname, "counter64") == 0) {
        struct counter64 c64;
        uint64_t v64;

        if (a2) {
            _expValue_freeVarbind(args);
            return _expValue_errorVar(NULL, EXPERRCODE_FUNCTION, pos);
        }
        if (a1->type == ASN_PRIV_MISSING) {
            snmp_reset_var_buffers(a1);
            a1->type = ASN_PRIV_MISSING;
            a1->data = NULL;
            return a1;
        }
        if ((a1->type != ASN_INTEGER && a1->type != ASN_UNSIGNED &&
             a1->type != ASN_COUNTER && a1->type != ASN_TIMETICKS &&
             a1->type != ASN_COUNTER64) ||
            (a1->type == ASN_COUNTER64 ? !a1->val.counter64 : !a1->val.integer)) {
            _expValue_freeVarbind(args);
            return _expValue_errorVar(NULL, EXPERRCODE_TYPE, pos);
        }
        if (a1->type == ASN_COUNTER64)
            c64 = *a1->val.counter64;
        else {
            v64 = (a1->type == ASN_INTEGER) ?
                  (uint64_t)(int64_t)*a1->val.integer :
                  (uint64_t)(uint32_t)(u_long)*a1->val.integer;
            c64.high = (u_long)(v64 >> 32);
            c64.low  = (u_long)(v64 & 0xffffffffUL);
        }
        _expValue_freeVarbind(args);
        res = SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
        if (!res)
            return NULL;
        snmp_set_var_typed_value(res, ASN_COUNTER64, &c64, sizeof(c64));
        return res;
    }

    if (strcmp(fname, "exists") == 0) {
        int is_present;

        if (a2) {
            _expValue_freeVarbind(args);
            return _expValue_errorVar(NULL, EXPERRCODE_FUNCTION, pos);
        }
        is_present = (a1->type != ASN_PRIV_MISSING);
        _expValue_freeVarbind(args);
        res = SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
        if (!res)
            return NULL;
        snmp_set_var_typed_integer(res, ASN_UNSIGNED, is_present ? 1 : 0);
        return res;
    }

    if (strcmp(fname, "average") == 0 || strcmp(fname, "minimum") == 0 ||
        strcmp(fname, "maximum") == 0 || strcmp(fname, "sum") == 0) {
        _expValue_freeVarbind(args);
        return _expValue_errorVar(NULL, EXPERRCODE_FUNCTION, pos);
    }

    if (strcmp(fname, "arraySection") == 0) {
        uint64_t s64, e64;
        size_t len, s, e;

        if (!a2 || !a3 || a3->next_variable) {
            _expValue_freeVarbind(args);
            return _expValue_errorVar(NULL, EXPERRCODE_FUNCTION, pos);
        }
        if ((a1->type != ASN_PRIV_MISSING &&
             a1->type != ASN_OCTET_STR && a1->type != ASN_OBJECT_ID) ||
            (a2->type != ASN_PRIV_MISSING &&
             (!a2->val.integer ||
              (a2->type != ASN_INTEGER && a2->type != ASN_UNSIGNED &&
               a2->type != ASN_COUNTER && a2->type != ASN_TIMETICKS &&
               a2->type != ASN_COUNTER64) ||
              (a2->type == ASN_INTEGER && *a2->val.integer < 0) ||
              (a2->type == ASN_COUNTER64 &&
               (!a2->val.counter64 || a2->val.counter64->high != 0)))) ||
            (a3->type != ASN_PRIV_MISSING &&
             (!a3->val.integer ||
              (a3->type != ASN_INTEGER && a3->type != ASN_UNSIGNED &&
               a3->type != ASN_COUNTER && a3->type != ASN_TIMETICKS &&
               a3->type != ASN_COUNTER64) ||
              (a3->type == ASN_INTEGER && *a3->val.integer < 0) ||
              (a3->type == ASN_COUNTER64 &&
               (!a3->val.counter64 || a3->val.counter64->high != 0))))) {
            _expValue_freeVarbind(args);
            return _expValue_errorVar(NULL, EXPERRCODE_TYPE, pos);
        }
        if (a1->type == ASN_PRIV_MISSING || a2->type == ASN_PRIV_MISSING ||
            a3->type == ASN_PRIV_MISSING) {
            _expValue_freeVarbind(args);
            res = SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
            if (!res)
                return NULL;
            res->type = ASN_PRIV_MISSING;
            return res;
        }
        if (a2->type == ASN_COUNTER64) {
            if (!a2->val.counter64 || a2->val.counter64->high != 0) {
                _expValue_freeVarbind(args);
                return _expValue_errorVar(NULL, EXPERRCODE_TYPE, pos);
            }
            s64 = (uint64_t)(a2->val.counter64->low & 0xffffffffUL);
        } else {
            s64 = (uint64_t)(uint32_t)(u_long)*a2->val.integer;
        }
        if (a3->type == ASN_COUNTER64) {
            if (!a3->val.counter64 || a3->val.counter64->high != 0) {
                _expValue_freeVarbind(args);
                return _expValue_errorVar(NULL, EXPERRCODE_TYPE, pos);
            }
            e64 = (uint64_t)(a3->val.counter64->low & 0xffffffffUL);
        } else {
            e64 = (uint64_t)(uint32_t)(u_long)*a3->val.integer;
        }

        len = (a1->type == ASN_OBJECT_ID) ?
              (a1->val_len / sizeof(oid)) : a1->val_len;
        s = (s64 == 0) ? 1 : (s64 > len ? len + 1 : (size_t)s64);
        e = (e64 == 0 || e64 > len) ? len : (size_t)e64;

        res = SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
        if (!res) {
            _expValue_freeVarbind(args);
            return NULL;
        }
        if (len == 0 || s > len || (e64 != 0 && e64 <= (uint64_t)s)) {
            if (a1->type == ASN_OBJECT_ID)
                snmp_set_var_typed_value(res, ASN_OBJECT_ID, NULL, 0);
            else
                snmp_set_var_typed_value(res, ASN_OCTET_STR,
                                         (const u_char *)"", 0);
        } else {
            size_t cnt = e - s + 1;
            if (a1->type == ASN_OBJECT_ID)
                snmp_set_var_typed_value(res, ASN_OBJECT_ID,
                                         (const u_char *)(a1->val.objid +
                                                          (s - 1)),
                                         cnt * sizeof(oid));
            else
                snmp_set_var_typed_value(res, ASN_OCTET_STR,
                                         a1->val.string + (s - 1), cnt);
        }
        _expValue_freeVarbind(args);
        return res;
    }

    if (strncmp(fname, "string", 6) == 0) {
        size_t len1, len2, k, match = 0;

        if (!a2 || a3) {
            _expValue_freeVarbind(args);
            return _expValue_errorVar(NULL, EXPERRCODE_FUNCTION, pos);
        }
        if ((a1->type != ASN_PRIV_MISSING && a1->type != ASN_OCTET_STR) ||
            (a2->type != ASN_PRIV_MISSING && a2->type != ASN_OCTET_STR)) {
            _expValue_freeVarbind(args);
            return _expValue_errorVar(NULL, EXPERRCODE_TYPE, pos);
        }
        if (a1->type == ASN_PRIV_MISSING || a2->type == ASN_PRIV_MISSING) {
            _expValue_freeVarbind(args);
            res = SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
            if (!res)
                return NULL;
            res->type = ASN_PRIV_MISSING;
            return res;
        }
        len1 = a1->val_len;
        len2 = a2->val_len;
        if (len2 > 0 && len2 <= len1) {
            if (strcmp(fname, "stringBegins") == 0) {
                if (memcmp(a1->val.string, a2->val.string, len2) == 0)
                    match = 1;
            } else if (strcmp(fname, "stringEnds") == 0) {
                if (memcmp(a1->val.string + len1 - len2,
                           a2->val.string, len2) == 0)
                    match = len1 - len2 + 1;
            } else if (strcmp(fname, "stringContains") == 0) {
                for (k = 0; k <= len1 - len2; k++) {
                    if (memcmp(a1->val.string + k,
                               a2->val.string, len2) == 0) {
                        match = k + 1;
                        break;
                    }
                }
            }
        }
        _expValue_freeVarbind(args);
        res = SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
        if (!res)
            return NULL;
        snmp_set_var_typed_integer(res, ASN_UNSIGNED, (u_long)match);
        return res;
    }

    if (strncmp(fname, "oid", 3) == 0) {
        size_t len1, len2, k, match = 0;

        if (!a2 || a3) {
            _expValue_freeVarbind(args);
            return _expValue_errorVar(NULL, EXPERRCODE_FUNCTION, pos);
        }
        if ((a1->type != ASN_PRIV_MISSING && a1->type != ASN_OBJECT_ID) ||
            (a2->type != ASN_PRIV_MISSING && a2->type != ASN_OBJECT_ID)) {
            _expValue_freeVarbind(args);
            return _expValue_errorVar(NULL, EXPERRCODE_TYPE, pos);
        }
        if (a1->type == ASN_PRIV_MISSING || a2->type == ASN_PRIV_MISSING) {
            _expValue_freeVarbind(args);
            res = SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
            if (!res)
                return NULL;
            res->type = ASN_PRIV_MISSING;
            return res;
        }
        len1 = a1->val_len / sizeof(oid);
        len2 = a2->val_len / sizeof(oid);
        if (len2 > 0 && len2 <= len1) {
            if (strcmp(fname, "oidBegins") == 0) {
                if (snmp_oid_compare(a1->val.objid, len2,
                                     a2->val.objid, len2) == 0)
                    match = 1;
            } else if (strcmp(fname, "oidEnds") == 0) {
                if (snmp_oid_compare(a1->val.objid + len1 - len2, len2,
                                     a2->val.objid, len2) == 0)
                    match = len1 - len2 + 1;
            } else if (strcmp(fname, "oidContains") == 0) {
                for (k = 0; k <= len1 - len2; k++) {
                    if (snmp_oid_compare(a1->val.objid + k, len2,
                                         a2->val.objid, len2) == 0) {
                        match = k + 1;
                        break;
                    }
                }
            }
        }
        _expValue_freeVarbind(args);
        res = SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
        if (!res)
            return NULL;
        snmp_set_var_typed_integer(res, ASN_UNSIGNED, (u_long)match);
        return res;
    }

    _expValue_freeVarbind(args);
    return _expValue_errorVar(NULL, EXPERRCODE_FUNCTION, pos);
}

netsnmp_variable_list *_expValue_evalExpr2(netsnmp_variable_list *exprAlDente);

static u_char
_expValue_hexVal(char c)
{
    if (c >= '0' && c <= '9')
        return (u_char)(c - '0');
    if (c >= 'a' && c <= 'f')
        return (u_char)(c - 'a' + 10);
    return (u_char)(c - 'A' + 10);
}

static int
_expValue_applyMissing(netsnmp_variable_list *var, int allow_missing)
{
    if (!var || var->type != ASN_NULL || !allow_missing || var->index != 2)
        return 0;
    snmp_reset_var_buffers(var);
    var->type = ASN_PRIV_MISSING;
    var->index = 0;
    var->data = NULL;
    return 1;
}

static netsnmp_variable_list *
_expValue_evalExpr_impl(struct expExpression *exp,
                        netsnmp_variable_list *expIdx,
                        const char *rootExpr,
                        char *exprRaw, char **exprEnd,
                        oid *suffix, size_t suffix_len,
                        int depth, int allow_missing)
{
    netsnmp_variable_list *exprAlDente = NULL;
    netsnmp_variable_list *vtail = NULL;
    char *cp1, *cp2 = NULL;
    netsnmp_variable_list *var = NULL;
    int   i, n;
    int   neg = 0;
    oid   oid_buf[MAX_OID_LEN];

    DEBUGMSGTL(("disman:expr:eval1", "Evaluating '%s'\n", exprRaw));
    if (exprEnd)
        *exprEnd = exprRaw;
    if (!expIdx || !exprRaw || !exprEnd)
        return NULL;

    /*
     * The expression is evaluated in two stages.
     * First, we simplify ("parboil") the raw expression,
     *   tokenizing it into a sequence of varbind values, inserting
     *   object parameters, and (recursively) evaluating any
     *   parenthesised sub-expressions or function arguments.
     */

    for (cp1=exprRaw; cp1 && *cp1; ) {
        if (vtail && vtail->type != ASN_PRIV_OPERATOR &&
            vtail->type != ASN_PRIV_UNARY &&
            (*cp1 == '$' || *cp1 == '(' || *cp1 == '.' ||
             isdigit((unsigned char)*cp1) || *cp1 == '\'' || *cp1 == '"')) {
            DEBUGMSGTL(("disman:expr:eval", "Adjacent operand without operator\n"));
            _expValue_freeVarbind(exprAlDente);
            var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                     EXP_ERR_POS(exprRaw, cp1));
            *exprEnd = cp1;
            return var;
        }
        switch (*cp1) {
        case '$':
            /*
             * Locate the appropriate instance of the specified
             * parameter, and insert the corresponding value.
             */
            {
                char *param_pos = cp1;
                uint32_t param_idx = 0;
                int sat = 0;

                if (!isdigit((unsigned char)cp1[1])) {
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                             EXP_ERR_POS(exprRaw, param_pos));
                    *exprEnd = cp1;
                    return var;
                }
                _expParse_u32(cp1 + 1, &cp1, &param_idx, &sat);
                if (sat || param_idx == 0) {
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar(NULL, EXPERRCODE_INDEX,
                                             EXP_ERR_POS(exprRaw, param_pos));
                    if (var)
                        var->index = 1;
                    *exprEnd = cp1;
                    return var;
                }
                var = _expValue_evalParam(expIdx, (u_long)param_idx,
                                          suffix, suffix_len);
                if ( !var ) {
                    _expValue_freeVarbind(exprAlDente);
                    *exprEnd = cp1;
                    return NULL;
                } else if ( var->type == ASN_NULL ) {
                    if (_expValue_applyMissing(var, allow_missing)) {
                        if (vtail)
                            vtail->next_variable = var;
                        else
                            exprAlDente = var;
                        vtail = var;
                        var   = NULL;
                        break;
                    }
                    DEBUGMSGTL(("disman:expr:eval",
                                "Invalid parameter '%lu'\n",
                                (unsigned long)param_idx));
                    /* Note position of failure in expression */
                    var->data = EXP_ERR_POS(exprRaw, param_pos);
                    _expValue_freeVarbind(exprAlDente);
                    *exprEnd = cp1;
                    return var;
                } else {
                    if (vtail)
                       vtail->next_variable = var;
                    else
                       exprAlDente = var;
                    vtail = var;
                    var   = NULL;
                }
            }
            break;
        case '(':
            /*
             * Recursively evaluate the sub-expression
             */
            if (depth >= MAX_EXPR_DEPTH) {
                _expValue_freeVarbind(exprAlDente);
                var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                         EXP_ERR_POS(exprRaw, cp1));
                *exprEnd = cp1;
                return var;
            }
            var = _expValue_evalExpr_impl(exp, expIdx, rootExpr, cp1+1, &cp2,
                                          suffix, suffix_len, depth + 1,
                                          allow_missing);
            if ( var && var->type == ASN_NULL ) {
                /* Adjust position of failure */
                _expValue_freeVarbind(exprAlDente);
                var->data = (void *)((uintptr_t)(cp1 + 1 - exprRaw) +
                                     (var->data ? (uintptr_t)var->data - 1 : 0) +
                                     1);
                *exprEnd = cp2;
                return var;
            } else if (!cp2 || *cp2 != ')') {
                _expValue_freeVarbind(exprAlDente);
                DEBUGMSGTL(("disman:expr:eval", "Unbalanced parenthesis\n"));
                var = _expValue_errorVar( var, EXPERRCODE_PARENTHESIS,
                                          EXP_ERR_POS(exprRaw, cp2 ? cp2 : cp1) );
                *exprEnd = cp1;
                return var;
            } else if (!var) {
                _expValue_freeVarbind(exprAlDente);
                var = _expValue_errorVar( NULL, EXPERRCODE_SYNTAX,
                                          EXP_ERR_POS(exprRaw, cp2) );
                *exprEnd = cp1;
                return var;
            } else {
                if (vtail)
                   vtail->next_variable = var;
                else
                   exprAlDente = var;
                vtail = var;
                var   = NULL;
                cp1   = cp2+1;   /* Skip to end of sub-expression */
            }
            break;
        case ')':
        case ',':
            /*
             * End of current (sub-)expression
             * Note the end-position, and evaluate
             *  the parboiled list of tokens.
             */
            *exprEnd = cp1;
            var = _expValue_evalExpr2( exprAlDente );
            return var;

            /* === Constants === */
        case '.':   /* OID */
            i = 0;
            memset( oid_buf, 0, sizeof(oid_buf));
            if (!isdigit((unsigned char)cp1[1])) {
                _expValue_freeVarbind(exprAlDente);
                var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                         EXP_ERR_POS(exprRaw, cp1));
                *exprEnd = cp1;
                return var;
            }
            while (cp1 && *cp1 == '.') {
                uint32_t sub = 0;
                int sub_sat = 0;

                if (!isdigit((unsigned char)cp1[1]) ||
                    !_expParse_u32(cp1 + 1, &cp2, &sub, &sub_sat) ||
                    sub_sat ||
#ifdef EIGHTBIT_SUBIDS
                    sub > MAX_SUBID ||
#endif
                    i >= MAX_OID_LEN) {
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                             EXP_ERR_POS(exprRaw, cp1));
                    *exprEnd = cp1;
                    return var;
                }
                oid_buf[i++] = (oid)sub;
                cp1 = cp2;
            }
OID_DONE:
            var = snmp_varlist_add_variable( &exprAlDente, NULL, 0,
                                             ASN_OBJECT_ID,
                                             (u_char*)oid_buf, i*sizeof(oid));
            if ( !var ) {
                _expValue_freeVarbind(exprAlDente);
                *exprEnd = cp1;
                return NULL;
            }
            vtail = var;
            var   = NULL;
            break;
DIGIT:
        case '0':
        case '1':
        case '2':
        case '3':
        case '4':
        case '5':
        case '6':
        case '7':
        case '8':
        case '9':
            if (cp1[0] == '0' && (cp1[1] == 'x' || cp1[1] == 'X')) {
                const char *hex_start = cp1 + 2;
                const char *hp = hex_start;
                size_t hex_len;

                if (!isxdigit((unsigned char)*hp)) {
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                             EXP_ERR_POS(exprRaw, cp1));
                    *exprEnd = cp1;
                    return var;
                }
                while (isxdigit((unsigned char)*hp))
                    hp++;
                hex_len = (size_t)(hp - hex_start);
                if (hex_len > 16) {
                    size_t byte_len = (hex_len + 1) / 2;
                    u_char *obuf = (u_char *)calloc(byte_len, 1);
                    size_t hi = 0, bi = 0;

                    if (!obuf) {
                        _expValue_freeVarbind(exprAlDente);
                        *exprEnd = cp1;
                        return NULL;
                    }
                    if (hex_len & 1)
                        obuf[bi++] = _expValue_hexVal(hex_start[hi++]);
                    while (hi + 1 < hex_len) {
                        obuf[bi++] = (u_char)(
                            (_expValue_hexVal(hex_start[hi]) << 4) |
                            _expValue_hexVal(hex_start[hi + 1]));
                        hi += 2;
                    }
                    var = snmp_varlist_add_variable(&exprAlDente, NULL, 0,
                                                    ASN_OCTET_STR,
                                                    obuf, byte_len);
                    free(obuf);
                } else {
                    uint64_t hval = 0;
                    const char *p;

                    for (p = hex_start; p < hp; p++)
                        hval = (hval << 4) | _expValue_hexVal(*p);
                    var = _expValue_addConstant(&exprAlDente, 0, hval);
                }
                if (!var) {
                    _expValue_freeVarbind(exprAlDente);
                    *exprEnd = cp1;
                    return NULL;
                }
                vtail = var;
                var   = NULL;
                cp1   = (char *)(uintptr_t)hp;
                break;
            }
            {
                uint32_t uval = 0;
                uint64_t u64 = 0;
                int sat = 0;

                _expParse_u32(cp1, &cp2, &uval, &sat);
                if (!neg && cp2 && *cp2 == '.') {
                    if (sat
#ifdef EIGHTBIT_SUBIDS
                        || uval > MAX_SUBID
#endif
                        ) {
                        _expValue_freeVarbind(exprAlDente);
                        var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                                 EXP_ERR_POS(exprRaw, cp1));
                        *exprEnd = cp1;
                        return var;
                    }
                    i = 0;
                    memset(oid_buf, 0, sizeof(oid_buf));
                    oid_buf[i++] = (oid)uval;
                    cp1 = cp2 + 1;
                    if (*cp1 == '.') {
                        _expValue_freeVarbind(exprAlDente);
                        var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                                 EXP_ERR_POS(exprRaw, cp2));
                        *exprEnd = cp2;
                        return var;
                    }
                    if (isdigit((unsigned char)*cp1)) {
                        while (1) {
                            uint32_t sub = 0;
                            int sub_sat = 0;

                            if (!_expParse_u32(cp1, &cp2, &sub, &sub_sat) ||
                                sub_sat ||
#ifdef EIGHTBIT_SUBIDS
                                sub > MAX_SUBID ||
#endif
                                i >= MAX_OID_LEN) {
                                _expValue_freeVarbind(exprAlDente);
                                var = _expValue_errorVar(
                                    NULL, EXPERRCODE_SYNTAX,
                                    EXP_ERR_POS(exprRaw, cp1));
                                *exprEnd = cp1;
                                return var;
                            }
                            oid_buf[i++] = (oid)sub;
                            cp1 = cp2;
                            if (*cp1 != '.')
                                break;
                            cp1++;
                            if (!isdigit((unsigned char)*cp1)) {
                                _expValue_freeVarbind(exprAlDente);
                                var = _expValue_errorVar(
                                    NULL, EXPERRCODE_SYNTAX,
                                    EXP_ERR_POS(exprRaw, cp1 - 1));
                                *exprEnd = cp1 - 1;
                                return var;
                            }
                        }
                    } else if (uval != 0) {
                        _expValue_freeVarbind(exprAlDente);
                        var = _expValue_errorVar(
                            NULL, EXPERRCODE_SYNTAX,
                            EXP_ERR_POS(exprRaw, cp1 - 1));
                        *exprEnd = cp1 - 1;
                        return var;
                    }
                    goto OID_DONE;
                }
                if (!_expParse_u64(cp1, &u64) ||
                    (neg && u64 > (uint64_t)INT32_MAX + 1)) {
                    /* Too large for any of the supported data types */
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                             EXP_ERR_POS(exprRaw, cp1));
                    *exprEnd = cp1;
                    return var;
                }
                var = _expValue_addConstant(&exprAlDente, neg, u64);
            }
            if ( !var ) {
                _expValue_freeVarbind(exprAlDente);
                *exprEnd = cp1;
                return NULL;
            }
            vtail = var;
            var   = NULL;
            neg   = 0;
            cp1   = cp2;
            break;

        case '\'':  /* Character Constant */
            {
                u_char ch = 0;
                const char *ep = cp1 + 1;
                long cval;

                if (!*ep || *ep == '\'') {
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                             EXP_ERR_POS(exprRaw, cp1));
                    *exprEnd = cp1;
                    return var;
                }
                if (*ep == '\\') {
                    if (!_expParse_escape(ep + 1, &ep, &ch)) {
                        _expValue_freeVarbind(exprAlDente);
                        var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                                 EXP_ERR_POS(exprRaw, cp1));
                        *exprEnd = cp1;
                        return var;
                    }
                } else {
                    ch = (u_char)*ep++;
                }
                if (*ep != '\'') {
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                             EXP_ERR_POS(exprRaw, cp1));
                    *exprEnd = cp1;
                    return var;
                }
                cval = (long)ch;
                var = snmp_varlist_add_variable(&exprAlDente, NULL, 0,
                                                ASN_INTEGER,
                                                (u_char *)&cval, sizeof(cval));
                if (!var) {
                    _expValue_freeVarbind(exprAlDente);
                    *exprEnd = cp1;
                    return NULL;
                }
                vtail = var;
                var   = NULL;
                cp1   = (char *)(uintptr_t)(ep + 1);
            }
            break;

        case '"':   /* String Constant */
            {
                u_char strbuf[EXP_STR3_LEN + 1];
                size_t slen = 0;
                const char *sp = cp1 + 1;

                while (*sp && *sp != '"') {
                    if (*sp == '\\') {
                        u_char ch = 0;
                        if (!_expParse_escape(sp + 1, &sp, &ch)) {
                            _expValue_freeVarbind(exprAlDente);
                            var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                                     EXP_ERR_POS(exprRaw, cp1));
                            *exprEnd = cp1;
                            return var;
                        }
                        if (slen < sizeof(strbuf))
                            strbuf[slen++] = ch;
                    } else {
                        if (slen < sizeof(strbuf))
                            strbuf[slen++] = (u_char)*sp;
                        sp++;
                    }
                }
                if (*sp != '"') {
                    /*
                     * Unterminated string
                     */
                    DEBUGMSGTL(("disman:expr:eval", "Unterminated string\n"));
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar(var, EXPERRCODE_SYNTAX,
                                             EXP_ERR_POS(exprRaw, cp1));
                    *exprEnd = cp1;
                    return var;
                }
                var = snmp_varlist_add_variable(&exprAlDente, NULL, 0,
                                                ASN_OCTET_STR, strbuf, slen);
                if (!var) {
                    _expValue_freeVarbind(exprAlDente);
                    *exprEnd = cp1;
                    return NULL;
                }
                vtail = var;
                var   = NULL;
                cp1   = (char *)(uintptr_t)(sp + 1);
            }
            break;


            /* === Operators === */
        case '-':
            /*
             * Could be a unary minus....
             */
            if (!vtail || vtail->type == ASN_PRIV_OPERATOR ||
                vtail->type == ASN_PRIV_UNARY) {
                if (isdigit((unsigned char)cp1[1]) &&
                    !(cp1[1] == '0' && (cp1[2] == 'x' || cp1[2] == 'X'))) {
                    neg = 1;
                    cp1++;
                    goto DIGIT;
                }
                n = EXP_OPERATOR_NEGATE;
                var = snmp_varlist_add_variable(&exprAlDente, NULL, 0,
                                                ASN_INTEGER,
                                                (u_char *)&n, sizeof(n));
                if (!var) {
                    _expValue_freeVarbind(exprAlDente);
                    *exprEnd = cp1;
                    return NULL;
                }
                var->type = ASN_PRIV_UNARY;
                var->data = EXP_ERR_POS(exprRaw, cp1);
                vtail = var;
                var = NULL;
                cp1++;
                break;
            }
            /*
             * ... or a (single-character) binary operator.
             */
            NETSNMP_FALLTHROUGH;
        case '+':
        case '*':
        case '/':
        case '%':
        case '^':
            if (!vtail || vtail->type == ASN_PRIV_OPERATOR ||
                vtail->type == ASN_PRIV_UNARY) {
                /*
                 * Can't start an expression with a binary operator
                 */
                DEBUGMSGTL(("disman:expr:eval", "Initial binary operator\n"));
                _expValue_freeVarbind(exprAlDente);
                var = _expValue_errorVar( var, EXPERRCODE_SYNTAX,
                                          EXP_ERR_POS(exprRaw, cp1) );
                *exprEnd = cp1;
                return var;
            }
            n = ops[ *cp1 & 0x7F ];
            DEBUGMSGTL(("disman:expr:eval", "Binary operator %c (%d)\n", *cp1, n));
            var = snmp_varlist_add_variable( &exprAlDente, NULL, 0,
                                             ASN_INTEGER,
                                             (u_char*)&n, sizeof(n));
            if ( !var ) {
                _expValue_freeVarbind(exprAlDente);
                *exprEnd = cp1;
                return NULL;
            }
            var->type = ASN_PRIV_OPERATOR;
            var->data = EXP_ERR_POS(exprRaw, cp1);
            vtail = var;
            var   = NULL;
            cp1++;
            break;

        case '~':
            if (vtail && vtail->type != ASN_PRIV_OPERATOR &&
                vtail->type != ASN_PRIV_UNARY) {
                DEBUGMSGTL(("disman:expr:eval", "Unary ~ after operand\n"));
                _expValue_freeVarbind(exprAlDente);
                var = _expValue_errorVar(var, EXPERRCODE_SYNTAX,
                                         EXP_ERR_POS(exprRaw, cp1));
                *exprEnd = cp1;
                return var;
            }
            n = EXP_OPERATOR_BITNEGATE;
            var = snmp_varlist_add_variable(&exprAlDente, NULL, 0,
                                            ASN_INTEGER,
                                            (u_char *)&n, sizeof(n));
            if (!var) {
                _expValue_freeVarbind(exprAlDente);
                *exprEnd = cp1;
                return NULL;
            }
            var->type = ASN_PRIV_UNARY;
            var->data = EXP_ERR_POS(exprRaw, cp1);
            vtail = var;
            var = NULL;
            cp1++;
            break;

            /*
             * Multi-character binary / unary ! operators
             */
        case '!':
            if (*(cp1 + 1) != '=') {
                if (vtail && vtail->type != ASN_PRIV_OPERATOR &&
                    vtail->type != ASN_PRIV_UNARY) {
                    DEBUGMSGTL(("disman:expr:eval", "Unary ! after operand\n"));
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar(var, EXPERRCODE_SYNTAX,
                                             EXP_ERR_POS(exprRaw, cp1));
                    *exprEnd = cp1;
                    return var;
                }
                n = EXP_OPERATOR_NOT;
                var = snmp_varlist_add_variable(&exprAlDente, NULL, 0,
                                                ASN_INTEGER,
                                                (u_char *)&n, sizeof(n));
                if (!var) {
                    _expValue_freeVarbind(exprAlDente);
                    *exprEnd = cp1;
                    return NULL;
                }
                var->type = ASN_PRIV_UNARY;
                var->data = EXP_ERR_POS(exprRaw, cp1);
                vtail = var;
                var = NULL;
                cp1++;
                break;
            }
            NETSNMP_FALLTHROUGH;
        case '&':
        case '|':
        case '>':
        case '<':
        case '=':
            {
                char *op_pos = cp1;

                if (!vtail || vtail->type == ASN_PRIV_OPERATOR ||
                    vtail->type == ASN_PRIV_UNARY) {
                    /*
                     * Can't start an expression with a binary operator
                     */
                    DEBUGMSGTL(("disman:expr:eval", "Initial binary operator\n"));
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar( var, EXPERRCODE_SYNTAX,
                                              EXP_ERR_POS(exprRaw, op_pos) );
                    *exprEnd = op_pos;
                    return var;
                }
                if ( *(cp1+1) == '=' )
                    n = ops[ (*cp1++ & 0x7F) + 20];
                else if ( *(cp1+1) == *cp1 )
                    n = ops[ (*cp1++ & 0x7F) - 10];
                else
                    n = ops[ *cp1 & 0x7F ];
                if ( n == 0 ) {
                    DEBUGMSGTL(("disman:expr:eval", "Unrecognised operator\n"));
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar( var, EXPERRCODE_OPERATOR,
                                              EXP_ERR_POS(exprRaw, op_pos) );
                    *exprEnd = op_pos;
                    return var;
                }
                var = snmp_varlist_add_variable( &exprAlDente, NULL, 0,
                                                 ASN_INTEGER,
                                                 (u_char*)&n, sizeof(n));
                if ( !var ) {
                    _expValue_freeVarbind(exprAlDente);
                    *exprEnd = op_pos;
                    return NULL;
                }
                var->type = ASN_PRIV_OPERATOR;
                var->data = EXP_ERR_POS(exprRaw, op_pos);
                vtail = var;
                var   = NULL;
                cp1++;
            }
            break;

        default:
            if (isalpha( *cp1 & 0xFF )) {
                char fname[32];
                char *tok_end = cp1;
                char *after_ws;
                size_t flen;
                const char *fn_pos = cp1;

                while (isalnum((unsigned char)*tok_end) || *tok_end == '_')
                    tok_end++;
                flen = (size_t)(tok_end - cp1);
                if (vtail && vtail->type != ASN_PRIV_OPERATOR &&
                    vtail->type != ASN_PRIV_UNARY) {
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar(var, EXPERRCODE_SYNTAX,
                                             EXP_ERR_POS(exprRaw, cp1));
                    *exprEnd = cp1;
                    return var;
                }
                if (flen >= sizeof(fname) ||
                    !_expValue_isFuncName(cp1, flen)) {
                    DEBUGMSGTL(("disman:expr:eval", "Unrecognised function '%s'\n", cp1));
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar( var, EXPERRCODE_FUNCTION,
                                              EXP_ERR_POS(exprRaw, cp1) );
                    *exprEnd = cp1;
                    return var;
                }
                memcpy(fname, cp1, flen);
                fname[flen] = '\0';
                after_ws = tok_end;
                while (*after_ws && isspace((unsigned char)*after_ws))
                    after_ws++;
                if (*after_ws != '(') {
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar(var, EXPERRCODE_FUNCTION,
                                             EXP_ERR_POS(exprRaw, cp1));
                    *exprEnd = cp1;
                    return var;
                }
                if (depth >= MAX_EXPR_DEPTH) {
                    _expValue_freeVarbind(exprAlDente);
                    var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                             EXP_ERR_POS(exprRaw, cp1));
                    *exprEnd = cp1;
                    return var;
                }
                cp1 = after_ws + 1;
                if (strcmp(fname, "sum") == 0 ||
                    strcmp(fname, "exists") == 0) {
                    char *ap = cp1;

                    while (*ap && isspace((unsigned char)*ap))
                        ap++;
                    if (*ap == '$') {
                        char *ep;
                        uint32_t uidx = 0;
                        int sat = 0;

                        if (!isdigit((unsigned char)ap[1])) {
                            _expValue_freeVarbind(exprAlDente);
                            var = _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                                     EXP_ERR_POS(exprRaw, ap));
                            *exprEnd = ap;
                            return var;
                        }
                        _expParse_u32(ap + 1, &ep, &uidx, &sat);
                        if (!sat && uidx > 0) {
                    char *tp = ep;

                    while (*tp && isspace((unsigned char)*tp))
                        tp++;
                    if (*tp == ')') {
                        if (strcmp(fname, "exists") == 0) {
                            struct expObject *obj;
                            u_long uidx_long = (u_long)uidx;

                            memcpy(expIdx->next_variable->next_variable->val.integer,
                                   &uidx_long, sizeof(uidx_long));
                            obj = (struct expObject *)
                                netsnmp_tdata_row_entry(
                                    netsnmp_tdata_row_get_byidx(
                                        expObject_table_data, expIdx));
                            if (!obj ||
                                (obj->flags & (EXP_OBJ_FLAG_ACTIVE |
                                               EXP_OBJ_FLAG_VALID)) !=
                                (EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID)) {
                                _expValue_freeVarbind(exprAlDente);
                                var = _expValue_errorVar(
                                    NULL, EXPERRCODE_INDEX,
                                    EXP_ERR_POS(exprRaw, ap));
                                *exprEnd = ap;
                                return var;
                            }
                            var = _expValue_evalParam(expIdx, (u_long)uidx,
                                                      suffix, suffix_len);
                            if (!var) {
                                _expValue_freeVarbind(exprAlDente);
                                *exprEnd = ap;
                                return NULL;
                            }
                            if (var->type == ASN_NULL) {
                                int ec = var->val.integer ?
                                         *var->val.integer :
                                         EXPERRCODE_RESOURCE;
                                snmp_set_var_typed_integer(
                                    var, ASN_UNSIGNED,
                                    (ec == EXPERRCODE_RESOURCE ||
                                     ec == EXPERRCODE_INDEX) ? 0 : 1);
                                if (ec != EXPERRCODE_RESOURCE &&
                                    ec != EXPERRCODE_INDEX) {
                                    _expValue_freeVarbind(exprAlDente);
                                    *exprEnd = ap;
                                    return _expValue_errorVar(
                                        var, ec, EXP_ERR_POS(exprRaw, ap));
                                }
                            } else {
                                snmp_set_var_typed_integer(
                                    var, ASN_UNSIGNED, 1);
                            }
                        } else {
                            var = _expValue_evalAggregate(fname, expIdx,
                                                          (u_long)uidx);
                            if ((!var || var->type == ASN_NULL) &&
                                !_expValue_applyMissing(var, allow_missing)) {
                                _expValue_freeVarbind(exprAlDente);
                                if (var)
                                    var->data = EXP_ERR_POS(exprRaw, ap);
                                *exprEnd = ap;
                                return var;
                            }
                        }
                        if (vtail)
                            vtail->next_variable = var;
                        else
                            exprAlDente = var;
                        vtail = var;
                        var = NULL;
                        cp1 = tp + 1;
                        break;
                    }
                    }
                    }
                }
                {
                    netsnmp_variable_list *fargs = NULL, *fatail = NULL;
                    int fn_allow_missing = allow_missing ||
                        (strcmp(fname, "exists") == 0) ||
                        (strcmp(fname, "average") == 0) ||
                        (strcmp(fname, "minimum") == 0) ||
                        (strcmp(fname, "maximum") == 0);

                    while (1) {
                        netsnmp_variable_list *arg;

                        arg = _expValue_evalExpr_impl(exp, expIdx, rootExpr,
                                                      cp1, &cp2,
                                                      suffix, suffix_len,
                                                      depth + 1,
                                                      fn_allow_missing);
                        if (arg && arg->type == ASN_NULL) {
                            _expValue_freeVarbind(fargs);
                            _expValue_freeVarbind(exprAlDente);
                            arg->data = (void *)(
                                (uintptr_t)(cp1 - exprRaw) +
                                (arg->data ? (uintptr_t)arg->data - 1 : 0) +
                                1);
                            *exprEnd = cp2 ? cp2 : cp1;
                            return arg;
                        }
                        if (!arg) {
                            _expValue_freeVarbind(fargs);
                            _expValue_freeVarbind(exprAlDente);
                            var = _expValue_errorVar(
                                NULL, EXPERRCODE_SYNTAX,
                                EXP_ERR_POS(exprRaw, cp2 ? cp2 : cp1));
                            *exprEnd = cp2 ? cp2 : cp1;
                            return var;
                        }
                        if (fatail)
                            fatail->next_variable = arg;
                        else
                            fargs = arg;
                        fatail = arg;
                        if (cp2 && *cp2 == ',') {
                            cp1 = cp2 + 1;
                            continue;
                        }
                        if (!cp2 || *cp2 != ')') {
                            _expValue_freeVarbind(fargs);
                            _expValue_freeVarbind(exprAlDente);
                            var = _expValue_errorVar(
                                NULL, EXPERRCODE_PARENTHESIS,
                                EXP_ERR_POS(exprRaw, cp2 ? cp2 : cp1));
                            *exprEnd = cp1;
                            return var;
                        }
                        cp1 = cp2 + 1;
                        break;
                    }
                    var = _expValue_evalFuncArgs(
                        exp, fname, (size_t)(fn_pos - rootExpr),
                        suffix, suffix_len, fargs,
                        EXP_ERR_POS(exprRaw, after_ws));
                    if (!var || var->type == ASN_NULL) {
                        _expValue_freeVarbind(exprAlDente);
                        *exprEnd = cp1;
                        return var;
                    }
                    if (var->type == ASN_PRIV_MISSING && !allow_missing) {
                        _expValue_freeVarbind(exprAlDente);
                        snmp_set_var_typed_integer(var, ASN_INTEGER,
                                                   EXPERRCODE_RESOURCE);
                        var->type = ASN_NULL;
                        var->index = 2;
                        var->data = EXP_ERR_POS(exprRaw, after_ws);
                        *exprEnd = cp1;
                        return var;
                    }
                    if (vtail)
                        vtail->next_variable = var;
                    else
                        exprAlDente = var;
                    vtail = var;
                    var = NULL;
                }
                break;
            }
            else if (!isspace( *cp1 & 0xFF )) {
                /*
                 * Unrecognised operator ?
                 */
                DEBUGMSGTL(("disman:expr:eval", "Unrecognised operator '%c'\n", *cp1));
                _expValue_freeVarbind(exprAlDente);
                var = _expValue_errorVar( var, EXPERRCODE_OPERATOR,
                                          EXP_ERR_POS(exprRaw, cp1) );
                *exprEnd = cp1;
                return var;
            }
            cp1++;
            break;
        }
    }

    /*
     * ... then we evaluate the resulting simplified ("al dente")
     *   expression, in the usual manner.
     */
    *exprEnd = cp1;
    if (!exprAlDente)
        return _expValue_errorVar(NULL, EXPERRCODE_SYNTAX,
                                  EXP_ERR_POS(exprRaw, cp1));
    var = _expValue_evalExpr2( exprAlDente );
    DEBUGMSGTL(( "disman:expr:eval1", "Evaluated to "));
    DEBUGMSGVAR(("disman:expr:eval1", var));
    DEBUGMSG((   "disman:expr:eval1", "\n"));
/*  snmp_free_var(exprAlDente); XXX - Crashes */
    return var;
}

netsnmp_variable_list *
_expValue_evalExpr(  netsnmp_variable_list *expIdx,
                     char *exprRaw, char **exprEnd,
                     oid *suffix, size_t suffix_len )
{
    return _expValue_evalExpr_impl(NULL, expIdx, exprRaw, exprRaw, exprEnd,
                                   suffix, suffix_len, 0, 0);
}

netsnmp_variable_list *
_expValue_evalExpr2( netsnmp_variable_list *exprAlD )
{
    netsnmp_variable_list *stack = NULL;
    netsnmp_variable_list *lval, *rval, *op;
    netsnmp_variable_list *vp, *vp1  = NULL;

    DEBUGIF(( "disman:expr:eval2")) {
        for (vp = exprAlD; vp; vp=vp->next_variable) {
            if ( vp->type == ASN_PRIV_OPERATOR )
                DEBUGMSGTL(( "disman:expr:eval2", "Operator %ld\n",
                                                  *vp->val.integer));
            else if ( vp->type == ASN_PRIV_FUNCTION )
                DEBUGMSGTL(( "disman:expr:eval2", "Function %s\n",
                                                   vp->val.string));
            else {
                DEBUGMSGTL(( "disman:expr:eval2", "Operand "));
                DEBUGMSGVAR(("disman:expr:eval2", vp));
                DEBUGMSG((   "disman:expr:eval2", "\n"));
            }
        }
    }
    
    for (vp = exprAlD; vp; vp=vp1) {
        vp1 = vp->next_variable;
        if ( vp->type == ASN_PRIV_OPERATOR ) {
            /* Must *always* follow a value */
            if ( !stack || stack->type == ASN_PRIV_OPERATOR ||
                 stack->type == ASN_PRIV_UNARY ) {
                void *pos = vp->data;

                _expValue_freeVarbind( vp1 );
                vp->next_variable = NULL;
                _expValue_freeVarbind( stack );
                return _expValue_errorVar( vp, EXPERRCODE_SYNTAX, pos );
            }
            /*
             * Evaluate any higher or equal priority left-associative
             *  operators already on the stack....
             */
            while ( stack->next_variable &&
                    stack->next_variable->type == ASN_PRIV_OPERATOR &&
                    _expValue_opPrec(*stack->next_variable->val.integer) >=
                    _expValue_opPrec(*vp->val.integer)) {
                 rval = stack;
                 op   = stack->next_variable;
                 lval = op->next_variable;
                 if ( !lval || lval->type == ASN_PRIV_OPERATOR ||
                      lval->type == ASN_PRIV_UNARY ) {
                     void *pos = op->data;

                     _expValue_freeVarbind( vp1 );
                     vp->next_variable = NULL;
                     _expValue_freeVarbind( vp );
                     _expValue_freeVarbind( stack );
                     return _expValue_errorVar( NULL, EXPERRCODE_SYNTAX, pos );
                 }
                 stack = lval->next_variable;
                 rval->next_variable = NULL;
                 op->next_variable   = NULL;
                 lval->next_variable = NULL;

                 rval = _expValue_evalOperator( lval, op, rval );
                 if ( !rval || rval->type == ASN_NULL ) {
                     _expValue_freeVarbind( vp1 );
                     vp->next_variable = NULL;
                     _expValue_freeVarbind( vp );
                     _expValue_freeVarbind( stack );
                     return rval;
                 }
                 rval->next_variable = stack;
                 stack = rval;
            }
            /*
             * ... and then push this operator onto the stack.
             */
            vp->next_variable = stack;
            stack = vp;
        } else if ( vp->type == ASN_PRIV_UNARY ) {
            /* Must be first, or follow an operator or another unary op */
            if ( stack && stack->type != ASN_PRIV_OPERATOR &&
                 stack->type != ASN_PRIV_UNARY ) {
                void *pos = vp->data;

                _expValue_freeVarbind( vp1 );
                vp->next_variable = NULL;
                _expValue_freeVarbind( stack );
                return _expValue_errorVar( vp, EXPERRCODE_SYNTAX, pos );
            }
            vp->next_variable = stack;
            stack = vp;
        } else {
            /* Must be first, or follow an operator or unary op */
            if ( stack && stack->type != ASN_PRIV_OPERATOR &&
                 stack->type != ASN_PRIV_UNARY ) {
                void *pos = vp->data;

                _expValue_freeVarbind( vp1 );
                vp->next_variable = NULL;
                _expValue_freeVarbind( stack );
                return _expValue_errorVar( vp, EXPERRCODE_SYNTAX, pos );
            }
            vp->next_variable = NULL;
            while ( stack && stack->type == ASN_PRIV_UNARY ) {
                op = stack;
                stack = op->next_variable;
                op->next_variable = NULL;
                vp = _expValue_applyUnary( op, vp );
                if ( !vp || vp->type == ASN_NULL ) {
                    _expValue_freeVarbind( vp1 );
                    _expValue_freeVarbind( stack );
                    return vp;
                }
            }
            /*
             * Push this value onto the stack
             */
            vp->next_variable = stack;
            stack = vp;
        }
    }

    /*
     * Now evaluate whatever's left on the stack
     *   and return the final result.
     */
    while ( stack && stack->next_variable ) {
        rval = stack;
        op   = stack->next_variable;
        lval = op->next_variable;
        if ( rval->type == ASN_PRIV_OPERATOR ||
             rval->type == ASN_PRIV_UNARY ||
             op->type != ASN_PRIV_OPERATOR ||
             !lval || lval->type == ASN_PRIV_OPERATOR ||
             lval->type == ASN_PRIV_UNARY ) {
            void *pos = (rval->type == ASN_PRIV_OPERATOR ||
                         rval->type == ASN_PRIV_UNARY) ? rval->data : op->data;

            /*
             * Malformed token sequence - e.g. a trailing binary
             * operator with no left-hand operand.
             */
            return _expValue_errorVar( rval, EXPERRCODE_SYNTAX, pos );
        }
        stack = lval->next_variable;
        rval->next_variable = NULL;
        op->next_variable   = NULL;
        lval->next_variable = NULL;

        rval = _expValue_evalOperator( lval, op, rval );
        if ( !rval || rval->type == ASN_NULL ) {
            _expValue_freeVarbind( stack );
            return rval;
        }
        rval->next_variable = stack;
        stack = rval;
    }
    if ( stack && (stack->type == ASN_PRIV_OPERATOR ||
                   stack->type == ASN_PRIV_UNARY) ) {
        netsnmp_variable_list *rest = stack->next_variable;
        void *pos = stack->data;

        stack->next_variable = NULL;
        _expValue_freeVarbind( rest );
        return _expValue_errorVar( stack, EXPERRCODE_SYNTAX, pos );
    }
    return stack;
}

/* =============
 *  Main API 
 * ============= */
static netsnmp_variable_list *
_expValue_evaluateExpression_opts_internal(struct expExpression *exp,
                                           oid *suffix, size_t suffix_len,
                                           int gather, int record_err)
{
    char exprRaw[     EXP_STR3_LEN+1 ];
    netsnmp_variable_list *var;
    netsnmp_variable_list owner_var, name_var, param_var;
    u_long idx;
    char *cp = NULL;
    int concurrent;

    if (!exp || exp->deleted || (exp->flags & EXP_FLAG_NO_OWNER))
        return NULL;
    concurrent = expExpression_concurrent(exp);
    if (concurrent) {
        /*
         * This expression is being evaluated for another request. Use the
         * most recent sample if there is one.
         */
        if (!exp->alarm)
            return NULL;
        gather = 0;
        record_err = 0;
    } else if (exp->flags & EXP_FLAG_EVALUATING) {
        if (!(exp->flags & EXP_FLAG_REC_HIT)) {
            exp->flags |= EXP_FLAG_REC_HIT;
            if (record_err)
                _expValue_setError(exp, EXPERRCODE_RECURSION, suffix, suffix_len, NULL);
        }
        return NULL;
    }

    exp->in_use++;
    if (!concurrent)
        expExpression_startEval(exp);

    /*
     * Gather data for evaluating expressions with no regular delta-value
     * sampling, i.e. expressions with sampling/delta interval of 0
     */
    if (gather) {
        uint64_t pre_gen = exp->sample_gen;
        u_int pre_config_gen = exp->config_gen;
        int pre_aborted = expExpression_aborted(exp, pre_config_gen);

        expExpression_getData(0, exp);
        if (exp->deleted || exp->config_gen != pre_config_gen ||
            (exp->flags & EXP_FLAG_NO_OWNER) ||
            (!pre_aborted && expExpression_aborted(exp, pre_config_gen)) ||
            (exp->flags & EXP_FLAG_REC_HIT)) {
            exp->flags &= ~(EXP_FLAG_EVALUATING | EXP_FLAG_REC_HIT);
            expExpression_release(exp);
            return NULL;
        }
        if (!exp->alarm && exp->sample_gen == pre_gen) {
            if (++exp->sample_gen == 0)
                exp->sample_gen = 1;
        }
    }

    /* 
     * Set up a varbind list containing the various index values
     *   (including a placeholder for expObjectIndex).
     *
     * This saves having to construct the same index list repeatedly
     */
    memset(&owner_var, 0, sizeof(netsnmp_variable_list));
    memset(&name_var,  0, sizeof(netsnmp_variable_list));
    memset(&param_var, 0, sizeof(netsnmp_variable_list));
    snmp_set_var_typed_value( &owner_var, ASN_OCTET_STR,
                  (u_char*)exp->expOwner, strlen(exp->expOwner));
    snmp_set_var_typed_value( &name_var,  ASN_OCTET_STR,
                  (u_char*)exp->expName,  strlen(exp->expName));
    idx = 99; /* dummy value */
    snmp_set_var_typed_value( &param_var, ASN_UNSIGNED,
                             (u_char*)&idx, sizeof(idx));
    owner_var.next_variable = &name_var;
    name_var.next_variable  = &param_var;

    /*
     * Make a working copy of the expression, and evaluate it.
     */
    memset(exprRaw, 0,                  sizeof(exprRaw));
    memcpy(exprRaw, exp->expExpression, sizeof(exprRaw));
    exprRaw[EXP_STR3_LEN] = '\0';

    var = _expValue_evalExpr_impl(exp, &owner_var, exprRaw, exprRaw, &cp,
                                  suffix, suffix_len, 0, 0);
    snmp_reset_var_buffers(&owner_var);
    if (!concurrent)
        exp->flags &= ~(EXP_FLAG_EVALUATING | EXP_FLAG_REC_HIT);
    /*
     * Check for any problems, and record the appropriate error
     */
    if (var && var->type == ASN_NULL) {
        /*
         * Uninstantiated, inaccessible, or conditional-excluded object
         * instances (var->index == 2) are not expression evaluation errors per
         * RFC 2982: do not increment expErrorCount or overwrite existing
         * expErrorTable state.
         */
        if (record_err && var->index == 2) {
            if (exp->expErrorCount == 0 && var->val.integer)
                exp->expErrorCode = *(var->val.integer);
            _expValue_freeVarbind(var);
        } else if (record_err) {
            _expValue_setError( exp, *(var->val.integer), suffix, suffix_len, var );
        } else {
            _expValue_freeVarbind(var);
        }
        expExpression_release(exp);
        return NULL;
    }
    if (!cp || *cp != '\0') {
        /*
         * When we had finished, there was a lot
         * of bricks^Wcharacters left over....
         */
        if (var && !var->data && cp && cp >= exprRaw &&
            cp <= exprRaw + EXP_STR3_LEN)
            var->data = EXP_ERR_POS(exprRaw, cp);
        if (record_err)
            _expValue_setError( exp,
                                (cp && *cp == ')') ? EXPERRCODE_PARENTHESIS
                                                   : EXPERRCODE_SYNTAX,
                                suffix, suffix_len, var );
        else
            _expValue_freeVarbind(var);
        expExpression_release(exp);
        return NULL;
    }
    if (!var) {
        /* Shouldn't happen */
        if (record_err)
            _expValue_setError( exp, EXPERRCODE_RESOURCE, suffix, suffix_len, NULL );
        expExpression_release(exp);
        return NULL;
    }
    if (!_expValue_typeCompatible(exp->expValueType, var->type)) {
        /* Result type does not match expExpressionValueType. */
        var->data = NULL;
        if (record_err)
            _expValue_setError( exp, EXPERRCODE_TYPE, suffix, suffix_len, var );
        else
            _expValue_freeVarbind(var);
        expExpression_release(exp);
        return NULL;
    }
    expExpression_release(exp);
    return var;
}

netsnmp_variable_list *
expValue_evaluateExpression(struct expExpression *exp,
                            oid *suffix, size_t suffix_len)
{
    return _expValue_evaluateExpression_opts_internal(exp, suffix, suffix_len, 1, 1);
}

netsnmp_variable_list *
expValue_evaluateExpressionCached(struct expExpression *exp,
                                  oid *suffix, size_t suffix_len)
{
    return _expValue_evaluateExpression_opts_internal(exp, suffix, suffix_len, 0, 1);
}

void
_expValue_setError( struct expExpression *exp, int reason,
                    oid *suffix, size_t suffix_len,
                    netsnmp_variable_list *var)
{
    if (!exp) {
        _expValue_freeVarbind( var );
        return;
    }
    exp->expErrorCount++;
    exp->expErrorTime  = netsnmp_get_agent_uptime();
    exp->expErrorIndex = ( var && var->data ? (long)(uintptr_t)var->data : 0 );
    exp->expErrorCode  = reason;
    memset( exp->expErrorInstance, 0, sizeof(exp->expErrorInstance));
    if (suffix && suffix_len > 0) {
        if (suffix_len > MAX_OID_LEN)
            suffix_len = MAX_OID_LEN;
        memcpy( exp->expErrorInstance, suffix, suffix_len * sizeof(oid));
    } else {
        suffix_len = 0;
    }
    exp->expErrorInst_len = suffix_len;
    _expValue_freeVarbind( var );
}
