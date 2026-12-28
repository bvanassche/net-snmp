/*
 * DisMan Expression MIB:
 *    Core implementation of the expression handling behaviour
 */

#include <net-snmp/net-snmp-config.h>
#include <ctype.h>
#include <errno.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include "agent_global_vars.h"
#include "disman/expr/expExpression.h"
#include "disman/expr/expObject.h"
#include "utilities/iquery.h"

netsnmp_feature_require(iquery);
netsnmp_feature_require(table_tdata);
netsnmp_feature_require(table_tdata_delete_table);

netsnmp_tdata *expr_table_data;
static int     _expr_table_refs;
static oid     _expr_sysUT_oid[] = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
long           _expExpression_MaxCount = 0;
static exp_temporal_hook_fn _exp_temporal_hook;

    /*
     * Initializes the container for the expExpression table,
     * regardless of which module initialisation routine is called first.
     */
void
init_expr_table_data(void)
{
    DEBUGMSGTL(("disman:expr:init", "init expression container\n"));
    if (!expr_table_data) {
         _expExpression_MaxCount = 0;
         expr_table_data = netsnmp_tdata_create_table("expExpressionTable", 0);
         if (!expr_table_data) {
             snmp_log(LOG_ERR, "failed to create expExpressionTable\n");
             return;
         }
         DEBUGMSGTL(("disman:expr:init", "create expression container (%p)\n",
                                          expr_table_data));
    }
}

void
expExpression_register_table(void)
{
    _expr_table_refs++;
}

void
expExpression_cleanup_table(void)
{
    if (_expr_table_refs == 0 && expr_table_data) {
        netsnmp_tdata_row *row;

        while ((row = netsnmp_tdata_row_first(expr_table_data)) != NULL)
            expExpression_removeEntry(row);
        netsnmp_tdata_delete_table(expr_table_data);
        expr_table_data = NULL;
    }
}

void
expExpression_unregister_table(void)
{
    if (_expr_table_refs > 0)
        _expr_table_refs--;
    expExpression_cleanup_table();
}

void
shutdown_expExpression(void)
{
    expExpression_cleanup_table();
}

/** Initialize the expExpression module */
void
init_expExpression(void)
{
    init_expr_table_data();
}


    /* ===================================================
     *
     * APIs for maintaining the contents of the
     *    expression table container.
     *
     * =================================================== */

void
_mteExpr_dump(void)
{
    struct expExpression *entry;
    netsnmp_tdata_row *row;
    int i = 0;

    if (!expr_table_data)
        return;

    for (row = netsnmp_tdata_row_first(expr_table_data);
         row;
         row = netsnmp_tdata_row_next(expr_table_data, row)) {
        entry = (struct expExpression *)row->data;
        DEBUGMSGTL(("disman:expr:dump", "ExpressionTable entry %d: ", i));
        DEBUGMSGOID(("disman:expr:dump", row->oid_index.oids, row->oid_index.len));
        DEBUGMSG(("disman:expr:dump", "(%s, %s)",
                                         row->indexes->val.string,
                                         row->indexes->next_variable->val.string));
        DEBUGMSG(("disman:expr:dump", ": %p, %p\n", row, entry));
        i++;
    }
    DEBUGMSGTL(("disman:expr:dump", "ExpressionTable %d entries\n", i));
}



/*
 * Create a new row in the expression table 
 */
struct expExpression *
expExpression_createEntry(const char *expOwner, const char *expName, int fixed)
{
    netsnmp_tdata_row    *row;

    row = expExpression_createRow(expOwner, expName, fixed);
    return row ? (struct expExpression *)row->data : NULL;
}
 

netsnmp_tdata_row *
expExpression_createRow(const char *expOwner, const char *expName, int fixed)
{
    struct expExpression *entry;
    netsnmp_tdata_row    *row;
    size_t expOwner_len = (expOwner) ? strlen(expOwner) : 0;
    size_t expName_len  = (expName)  ? strlen(expName)  : 0;

    if (!expr_table_data ||
        expOwner_len >= sizeof(entry->expOwner) ||
        expName_len >= sizeof(entry->expName))
        return NULL;

    /*
     * Create the expExpression entry, and the
     * (table-independent) row wrapper structure...
     */
    entry = SNMP_MALLOC_TYPEDEF(struct expExpression);
    if (!entry)
        return NULL;

    row = netsnmp_tdata_create_row();
    if (!row) {
        SNMP_FREE(entry);
        return NULL;
    }
    row->data = entry;

    /*
     * ... initialize this row with the indexes supplied
     *     and the default values for the row...
     */
    if (expOwner)
        memcpy(entry->expOwner, expOwner, expOwner_len);
    netsnmp_tdata_row_add_index(row, ASN_OCTET_STR,
                                entry->expOwner, expOwner_len);
    if (expName)
        memcpy(entry->expName,  expName,  expName_len);
    netsnmp_tdata_row_add_index(row, ASN_OCTET_STR,
                                entry->expName, expName_len);

    entry->expValueType  = EXPVALTYPE_COUNTER;
    entry->expErrorCount = 0;
    if (fixed)
        entry->flags |= EXP_FLAG_FIXED;

    /*
     * ... and insert the row into the table container.
     */
    if (netsnmp_tdata_add_row(expr_table_data, row) != SNMPERR_SUCCESS) {
        netsnmp_tdata_delete_row(row);
        SNMP_FREE(entry);
        return NULL;
    }
    DEBUGMSGTL(("disman:expr:table", "Expression entry created (%s, %s)\n",
                                      expOwner, expName));
    return row;
}

static void
_expExpression_freeEntry(struct expExpression *entry)
{
    if (!entry)
        return;

    netsnmp_assert(entry->in_use == 0);
    expExpression_disable(entry);
    expExpression_resetTemporal(entry);
    if (entry->flags & EXP_FLAG_OWN_SESSION)
        netsnmp_iquery_close_session(&entry->session);
    else
        entry->session = NULL;
    if (entry->pvars) {
        snmp_free_varbind(entry->pvars);
        entry->pvars = NULL;
    }
    SNMP_FREE(entry);
}

void
expExpression_release(struct expExpression *entry)
{
    if (!entry)
        return;
    netsnmp_assert(entry->in_use > 0);
    if (--entry->in_use == 0 && entry->deleted)
        _expExpression_freeEntry(entry);
}

/*
 * Remove a row from the expression table 
 */
void
expExpression_removeEntry(netsnmp_tdata_row *row)
{
    struct expExpression *entry;

    if (!row)
        return;                 /* Nothing to remove */
    entry = (struct expExpression *)
        netsnmp_tdata_remove_and_delete_row(expr_table_data, row);
    if (entry) {
        expExpression_disable(entry);
        if (entry->in_use > 0)
            entry->deleted = 1;
        else
            _expExpression_freeEntry(entry);
    }
}


struct expExpression *
expExpression_getFirstEntry( void )
{
    if (!expr_table_data)
        return NULL;
    return (struct expExpression *)
        netsnmp_tdata_row_entry(netsnmp_tdata_row_first(expr_table_data));
}

struct expExpression *
expExpression_getNextEntry(const  char *owner, const char *name )
{
    netsnmp_variable_list owner_var, name_var;
    netsnmp_tdata_row *row;

    if (!expr_table_data || !owner || !name)
        return NULL;

    memset(&owner_var, 0, sizeof(netsnmp_variable_list));
    memset(&name_var,  0, sizeof(netsnmp_variable_list));
    snmp_set_var_typed_value( &owner_var, ASN_OCTET_STR,
                          (const u_char*)owner, strlen(owner));
    snmp_set_var_typed_value( &name_var,  ASN_OCTET_STR,
                          (const u_char*)name,  strlen(name));
    owner_var.next_variable = &name_var;

    row = netsnmp_tdata_row_next_byidx(expr_table_data, &owner_var);
    snmp_reset_var_buffers(&owner_var);
    return (struct expExpression *)netsnmp_tdata_row_entry(row);
}

static int
_expExpression_hasTemporal(const char *expr)
{
    if (!expr || !expr[0])
        return 0;
    return strstr(expr, "average") != NULL ||
           strstr(expr, "minimum") != NULL ||
           strstr(expr, "maximum") != NULL;
}

void
expExpression_set_temporal_hook(exp_temporal_hook_fn fn)
{
    _exp_temporal_hook = fn;
}

void
expExpression_resetTemporal(struct expExpression *entry)
{
    struct expTempSample *ts, *next;

    if (!entry)
        return;
    for (ts = entry->temp_samples; ts; ts = next) {
        next = ts->next;
        SNMP_FREE(ts);
    }
    entry->temp_samples = NULL;
    entry->sample_gen = 0;
}

static void
_expExpression_scanObjUsage(const char *expr, u_long idx,
                            int *in_sum, int *outside_sum)
{
    const char *p = expr;
    char in_quote = '\0';

    if (in_sum)
        *in_sum = 0;
    if (outside_sum)
        *outside_sum = 0;
    if (!expr || !expr[0]) {
        if (outside_sum)
            *outside_sum = 1;
        return;
    }

    while (*p) {
        if (in_quote) {
            if (*p == '\\' && p[1])
                p += 2;
            else if (*p == in_quote) {
                in_quote = '\0';
                p++;
            } else {
                p++;
            }
            continue;
        }
        if (*p == '"' || *p == '\'') {
            in_quote = *p;
            p++;
            continue;
        }
        if (strncmp(p, "sum", 3) == 0 &&
            (p == expr || (!isalnum((unsigned char)p[-1]) &&
                           p[-1] != '_' && p[-1] != '$'))) {
            const char *q = p + 3;

            while (*q && isspace((unsigned char)*q))
                q++;
            if (*q == '(') {
                q++;
                while (*q && isspace((unsigned char)*q))
                    q++;
                if (*q == '$' && isdigit((unsigned char)q[1])) {
                    char *ep = NULL;
                    u_long n;

                    errno = 0;
                    n = strtoul(q + 1, &ep, 10);
                    q = ep;
                    while (*q && isspace((unsigned char)*q))
                        q++;
                    if (*q == ')') {
                        if (!errno && n == idx && in_sum)
                            *in_sum = 1;
                        p = q + 1;
                        continue;
                    }
                }
            }
        }
        if (*p == '$' && isdigit((unsigned char)p[1])) {
            char *ep = NULL;
            u_long n;

            errno = 0;
            n = strtoul(p + 1, &ep, 10);
            if (ep > p + 1) {
                if (!errno && n == idx && outside_sum)
                    *outside_sum = 1;
                p = ep;
                continue;
            }
        }
        p++;
    }
}

int
expExpression_objUsedOutsideSum(const char *expr, u_long idx)
{
    int outside_sum = 0;

    _expExpression_scanObjUsage(expr, idx, NULL, &outside_sum);
    return outside_sum;
}

int
expExpression_objUsedInSum(const char *expr, u_long idx)
{
    int in_sum = 0;

    _expExpression_scanObjUsage(expr, idx, &in_sum, NULL);
    return in_sum;
}

void
expExpression_updatePrefix(const char *owner, const char *name)
{
    struct expExpression *exp;
    struct expObject *obj, *chosen = NULL;
    netsnmp_tdata_row *row;

    exp = expExpression_getEntry(owner, name);
    if (!exp)
        return;

    for (row = expObject_getFirst(owner, name);
         row;
         row = expObject_getNext(row)) {
        obj = (struct expObject *)row->data;
        if (!obj)
            continue;
        if ((obj->flags & (EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                           EXP_OBJ_FLAG_OWILD)) ==
            (EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID | EXP_OBJ_FLAG_OWILD) &&
            obj->expObjectID_len > 0 &&
            expExpression_objUsedOutsideSum(exp->expExpression,
                                            obj->expObjectIndex)) {
            if (obj->flags & EXP_OBJ_FLAG_PREFIX) {
                chosen = obj;
                break;
            }
            if (!chosen)
                chosen = obj;
        }
    }

    for (row = expObject_getFirst(owner, name);
         row;
         row = expObject_getNext(row)) {
        obj = (struct expObject *)row->data;
        if (obj && obj != chosen)
            obj->flags &= ~EXP_OBJ_FLAG_PREFIX;
    }

    if (chosen) {
        chosen->flags |= EXP_OBJ_FLAG_PREFIX;
        if (exp->expPrefix_len != chosen->expObjectID_len ||
            snmp_oid_compare(exp->expPrefix, exp->expPrefix_len,
                             chosen->expObjectID,
                             chosen->expObjectID_len) != 0) {
            memset(exp->expPrefix, 0, sizeof(exp->expPrefix));
            memcpy(exp->expPrefix, chosen->expObjectID,
                   chosen->expObjectID_len * sizeof(oid));
            exp->expPrefix_len = chosen->expObjectID_len;
            exp->config_gen++;
            if (exp->pvars) {
                snmp_free_varbind(exp->pvars);
                exp->pvars = NULL;
            }
        }
    } else {
        if (exp->expPrefix_len)
            exp->config_gen++;
        memset(exp->expPrefix, 0, sizeof(exp->expPrefix));
        exp->expPrefix_len = 0;
        if (exp->pvars) {
            snmp_free_varbind(exp->pvars);
            exp->pvars = NULL;
        }
    }
}

struct expExpression *
expExpression_getEntry(const char *owner, const char *name )
{
    netsnmp_variable_list owner_var, name_var;
    netsnmp_tdata_row *row;

    if (!expr_table_data || !owner || !name)
        return NULL;

    memset(&owner_var, 0, sizeof(netsnmp_variable_list));
    memset(&name_var,  0, sizeof(netsnmp_variable_list));
    snmp_set_var_typed_value( &owner_var, ASN_OCTET_STR,
                          (const u_char*)owner, strlen(owner));
    snmp_set_var_typed_value( &name_var,  ASN_OCTET_STR,
                          (const u_char*)name,  strlen(name));
    owner_var.next_variable = &name_var;

    row = netsnmp_tdata_row_get_byidx(expr_table_data, &owner_var);
    snmp_reset_var_buffers(&owner_var);
    return (struct expExpression *)netsnmp_tdata_row_entry(row);
}


    /* ===================================================
     *
     * APIs for evaluating an expression - data gathering
     *
     * =================================================== */



/*
 * Whether sampling must be abandoned after having run a query because, while
 * that query was in progress, the expression has been deleted or modified or
 * lost its owner session. In the latter case no further queries may be sent
 * because these would use the default session.
 */
int
expExpression_aborted(const struct expExpression *entry, u_int config_gen)
{
    return entry->deleted || entry->config_gen != config_gen ||
        (entry->flags & EXP_FLAG_NO_OWNER) ||
        (!(entry->flags & (EXP_FLAG_FIXED | EXP_FLAG_DEF_SESSION)) &&
         !entry->session);
}

/*
 * While a query is in progress, the agent processes other requests. Such a
 * request may read the expression that is being evaluated. That is only a
 * recursion if the request has been sent by the evaluation itself. An epoch
 * identifies all work that is performed on behalf of a single external
 * request or a single alarm.
 */
static u_int    _exp_epoch;
static u_int    _exp_last_epoch;

/* Starts a new epoch and returns the current epoch */
u_int
expExpression_enterEpoch(void)
{
    u_int saved_epoch = _exp_epoch;

    if (++_exp_last_epoch == 0)
        _exp_last_epoch = 1;
    _exp_epoch = _exp_last_epoch;
    return saved_epoch;
}

void
expExpression_leaveEpoch(u_int saved_epoch)
{
    _exp_epoch = saved_epoch;
}

/* Marks an expression as being evaluated */
void
expExpression_startEval(struct expExpression *entry)
{
    entry->flags &= ~EXP_FLAG_REC_HIT;
    entry->flags |= EXP_FLAG_EVALUATING;
    entry->epoch = _exp_epoch;
}

/* Whether an expression is being evaluated on behalf of another request */
int
expExpression_concurrent(const struct expExpression *entry)
{
    return (entry->flags & EXP_FLAG_EVALUATING) && entry->epoch != _exp_epoch;
}

/*
 *  Gather the data necessary for evaluating an expression.
 *
 *  This will retrieve *all* the data relevant for all
 *    instances of this expression, rather than just the
 *    just the values needed for expanding a given instance.
 */
void
expExpression_getData( unsigned int reg, void *clientarg )
{
    struct expExpression  *entry = (struct expExpression *)clientarg;
    netsnmp_tdata_row     *row;
    netsnmp_variable_list *var;
    long inst_count = 0;
    int ret;
    int own_eval = 0;
    u_int config_gen;
    u_int saved_epoch = _exp_epoch;

    if ( !entry ) {
        if ( reg )
            snmp_alarm_unregister( reg );
        return;
    }
    if (reg && reg == entry->oneshot_reg)
        entry->oneshot_reg = 0;

    if (entry->deleted ||
        (entry->flags & EXP_FLAG_NO_OWNER) ||
        (!(entry->flags & (EXP_FLAG_FIXED | EXP_FLAG_DEF_SESSION)) &&
         !entry->session) ||
        ( entry->expExpression[0] == '\0' ) ||
        !(entry->flags & EXP_FLAG_ACTIVE)   ||
        !(entry->flags & EXP_FLAG_VALID))
        return;

    if (reg && netsnmp_processing_set) {
        if (!entry->oneshot_reg && entry->expDeltaInterval)
            entry->oneshot_reg =
                snmp_alarm_register(1, 0, expExpression_getData, entry);
        return;
    }

    DEBUGMSGTL(("disman:expr:run", "Gathering expression data (%s, %s)\n",
                                    entry->expOwner, entry->expName));

    /*
     *  This routine can be called in two situations:
     *    - regularly by 'snmp_alarm'  (reg != 0)
     *         (as part of ongoing delta-value sampling)
     *    - on-demand                  (reg == 0)
     *         (for evaluating a particular entry)
     *
     *  If a regularly sampled expression (entry->alarm != 0)
     *    is invoked on-demand (reg == 0), then use the most
     *    recent sampled values, rather than retrieving them again.
     */
    if ( !reg && entry->alarm && !entry->oneshot_reg )
        return;

    if (entry->oneshot_reg) {
        snmp_alarm_unregister(entry->oneshot_reg);
        entry->oneshot_reg = 0;
    }

    if (reg && (entry->flags & EXP_FLAG_EVALUATING))
        return;

    own_eval = !(entry->flags & EXP_FLAG_EVALUATING);
    if (reg)
        saved_epoch = expExpression_enterEpoch();
    if (own_eval)
        expExpression_startEval(entry);

    entry->in_use++;
    config_gen = entry->config_gen;

    /*
     * XXX - may want to implement caching for on-demand evaluation
     *       of non-regularly sampled expressions.
     */

    /*
     * For a wildcarded expression, expExpressionPrefix is used
     *   to determine which object instances to retrieve.
     * (For a non-wildcarded expression, we already know
     *   explicitly which object instances will be needed).
     *
     * If we walk this object here, then the results can be
     *   used to build the necessary GET requests for each
     *   individual parameter object (within expObject_getData)
     *
     * This will probably be simpler (and definitely more efficient)
     *   than walking the object instances separately and merging
     *   merging the results).
     *
     * NB: Keep the previous results during the walk because these are
     *     used for requests that are processed during the walk.
     */
    if ( entry->expPrefix_len ) {
        var = (netsnmp_variable_list *)
                   SNMP_MALLOC_TYPEDEF( netsnmp_variable_list );
        if (!var)
            goto out;
        snmp_set_var_objid( var, entry->expPrefix, entry->expPrefix_len);
        ret = netsnmp_query_walk( var, entry->session );
        DEBUGMSGTL(("disman:expr:run", "Walk returned %d\n", ret ));
        if (expExpression_aborted(entry, config_gen) ||
            (entry->flags & EXP_FLAG_REC_HIT)) {
            snmp_free_varbind(var);
            snmp_free_varbind(entry->pvars);
            entry->pvars = NULL;
            goto out;
        }
        if ((ret != SNMP_ERR_NOERROR && ret != SNMP_ERR_NOSUCHNAME) ||
            !var->type || var->type == ASN_NULL ||
            var->type >= SNMP_NOSUCHOBJECT) {
            snmp_free_varbind(var);
            var = NULL;
        }
        if (entry->pvars)
            snmp_free_varbind(entry->pvars);
        entry->pvars = var;
    }

    entry->flags &= ~EXP_FLAG_SYSUT;
    for (row = expObject_getFirst(entry->expOwner, entry->expName);
         row;
         row = expObject_getNext(row)) {
        struct expObject *obj = (struct expObject *)row->data;
        if (obj &&
            (obj->flags & (EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID)) ==
            (EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID) &&
            obj->expObjectSampleType != EXPSAMPLETYPE_ABSOLUTE) {
            var = (netsnmp_variable_list *)
                SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
            if (!var)
                goto out;
            snmp_set_var_objid(var, _expr_sysUT_oid,
                               OID_LENGTH(_expr_sysUT_oid));
            ret = netsnmp_query_get(var, entry->session);
            if (expExpression_aborted(entry, config_gen) ||
                (entry->flags & EXP_FLAG_REC_HIT)) {
                snmp_free_varbind(var);
                snmp_free_varbind(entry->pvars);
                entry->pvars = NULL;
                goto out;
            }
            if (ret == SNMP_ERR_NOERROR && var->val.integer &&
                (var->type == ASN_TIMETICKS || var->type == ASN_UNSIGNED ||
                 var->type == ASN_COUNTER || var->type == ASN_INTEGER)) {
                if ((entry->flags & EXP_FLAG_HAS_SYSUT) &&
                    (uint32_t)*var->val.integer < (uint32_t)entry->sysUpTime)
                    entry->flags |= EXP_FLAG_SYSUT;
                entry->sysUpTime = *var->val.integer;
                entry->flags |= EXP_FLAG_HAS_SYSUT;
            }
            snmp_free_varbind(var);
            var = NULL;
            break;
        }
    }

    /*
     * Loop through the list of relevant objects,
     *   and retrieve the corresponding values.
     */
    for ( row = expObject_getFirst(  entry->expOwner, entry->expName );
          row && !expExpression_aborted(entry, config_gen) &&
          !(entry->flags & EXP_FLAG_REC_HIT); ) {
        struct expObject *obj = (struct expObject *)row->data;
        u_long cur_idx;
        netsnmp_variable_list owner_var, name_var, idx_var;

        if (!obj)
            break;
        cur_idx = obj->expObjectIndex;
        if ((obj->flags & (EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID)) ==
            (EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID)) {
            obj->in_use++;
            expObject_getData(entry, obj);
            if (!entry->deleted && !obj->deleted &&
                obj->expObjectSampleType != EXPSAMPLETYPE_ABSOLUTE &&
                (obj->flags & EXP_OBJ_FLAG_OWILD)) {
                netsnmp_variable_list *vp;

                for (vp = obj->vars; vp; vp = vp->next_variable) {
                    if (vp->type && vp->type != ASN_NULL &&
                        vp->type < SNMP_NOSUCHOBJECT)
                        inst_count++;
                }
            }
            expObject_release(obj);
            if (entry->deleted)
                break;
        }

        memset(&owner_var, 0, sizeof(owner_var));
        memset(&name_var,  0, sizeof(name_var));
        memset(&idx_var,   0, sizeof(idx_var));
        snmp_set_var_typed_value(&owner_var, ASN_OCTET_STR,
                                 (const u_char *)entry->expOwner,
                                 strlen(entry->expOwner));
        snmp_set_var_typed_value(&name_var, ASN_OCTET_STR,
                                 (const u_char *)entry->expName,
                                 strlen(entry->expName));
        snmp_set_var_typed_value(&idx_var, ASN_UNSIGNED,
                                 (const u_char *)&cur_idx,
                                 sizeof(cur_idx));
        owner_var.next_variable = &name_var;
        name_var.next_variable = &idx_var;
        row = netsnmp_tdata_row_next_byidx(expObject_table_data, &owner_var);
        snmp_reset_var_buffers(&owner_var);
        if (row && row->data) {
            struct expObject *next_obj = (struct expObject *)row->data;
            if (strcmp(next_obj->expOwner, entry->expOwner) != 0 ||
                strcmp(next_obj->expName, entry->expName) != 0)
                row = NULL;
        }
    }
    if (!expExpression_aborted(entry, config_gen) &&
        !(entry->flags & EXP_FLAG_REC_HIT)) {
        entry->count = inst_count;
        (void)expExpression_getNumEntries(0);
        if (++entry->sample_gen == 0)
            entry->sample_gen = 1;
        if (_exp_temporal_hook && !(entry->flags & EXP_FLAG_TEMP_SYNC) &&
            _expExpression_hasTemporal(entry->expExpression) &&
            (own_eval || entry->expPrefix_len > 0)) {
            long saved_eval = entry->flags & EXP_FLAG_EVALUATING;

            entry->flags |= EXP_FLAG_TEMP_SYNC;
            entry->flags &= ~EXP_FLAG_EVALUATING;
            _exp_temporal_hook(entry);
            entry->flags |= saved_eval;
            entry->flags &= ~EXP_FLAG_TEMP_SYNC;
        }
    } else {
        snmp_free_varbind(entry->pvars);
        entry->pvars = NULL;
    }

out:
    if (own_eval)
        entry->flags &= ~(EXP_FLAG_EVALUATING | EXP_FLAG_REC_HIT);
    expExpression_leaveEpoch(saved_epoch);
    expExpression_release(entry);
}


static void
_expExpression_enable(struct expExpression *entry, int defer)
{
    if (!entry || entry->deleted || (entry->flags & EXP_FLAG_NO_OWNER) ||
        (!(entry->flags & (EXP_FLAG_FIXED | EXP_FLAG_DEF_SESSION)) &&
         !entry->session))
        return;

    DEBUGMSGTL(("disman:expr:run", "Enabling %s\n", entry->expName));

    if (entry->oneshot_reg) {
        snmp_alarm_unregister(entry->oneshot_reg);
        entry->oneshot_reg = 0;
    }
    if (entry->alarm) {
        /* or explicitly call expExpression_disable ?? */
        snmp_alarm_unregister( entry->alarm );
        entry->alarm = 0;
    }

    if (entry->expDeltaInterval) {
        if (defer)
            entry->oneshot_reg =
                snmp_alarm_register(0, 0, expExpression_getData, entry);
        entry->alarm = snmp_alarm_register(
                           entry->expDeltaInterval, SA_REPEAT,
                           expExpression_getData, entry );
        if (!defer)
            expExpression_getData( entry->alarm, (void*)entry );
    }
}

void
expExpression_enable( struct expExpression *entry )
{
    _expExpression_enable(entry, netsnmp_processing_set != NULL);
}

void
expExpression_enable_deferred(struct expExpression *entry)
{
    _expExpression_enable(entry, 1);
}

/*
 * Forgets all samples of an expression, e.g. because the next delta must not
 * include the time during which the expression was not sampled.
 */
void
expExpression_clearSamples(struct expExpression *entry)
{
    netsnmp_tdata_row *row;

    if (!entry)
        return;

    entry->config_gen++;    /* also discard a sample that is in progress */
    snmp_free_varbind(entry->pvars);
    entry->pvars = NULL;
    entry->flags &= ~(EXP_FLAG_SYSUT | EXP_FLAG_HAS_SYSUT);
    entry->sysUpTime = 0;
    entry->count = 0;
    expExpression_resetTemporal(entry);
    for (row = expObject_getFirst(entry->expOwner, entry->expName); row;
         row = expObject_getNext(row)) {
        if (row->data)
            expObject_clearSamples((struct expObject *)row->data);
    }
}

void
expExpression_disable( struct expExpression *entry )
{
    if (!entry)
        return;

    if (entry->oneshot_reg) {
        snmp_alarm_unregister(entry->oneshot_reg);
        entry->oneshot_reg = 0;
    }
    if (entry->alarm) {
        snmp_alarm_unregister( entry->alarm );
        entry->alarm = 0;
    }
    entry->flags &= ~(EXP_FLAG_SYSUT | EXP_FLAG_HAS_SYSUT);
    entry->sysUpTime = 0;
    entry->count = 0;
    expExpression_resetTemporal(entry);
}


long _expExpression_countEntries(void)
{
    struct expExpression *entry;
    netsnmp_tdata_row *row;
    long count = 0;

    if (!expr_table_data)
        return 0;

    for (row = netsnmp_tdata_row_first(expr_table_data);
         row;
         row = netsnmp_tdata_row_next(expr_table_data, row)) {
        entry  = (struct expExpression *)row->data;
        if (entry)
            count += entry->count;
    }

    return count;
}

long expExpression_getNumEntries(int max)
{
    long count;
    /* XXX - implement some form of caching ??? */
    count = _expExpression_countEntries();
    if ( count > _expExpression_MaxCount )
        _expExpression_MaxCount = count;
    
    return ( max ?  _expExpression_MaxCount : count);
}
