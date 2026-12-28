/*
 * DisMan Event MIB:
 *     Core implementation of the trigger handling behaviour
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include "agent_global_vars.h"
#include "disman/event/mteTrigger.h"
#include "disman/event/mteEvent.h"
#include "utilities/iquery.h"

netsnmp_feature_child_of(disman_debugging, libnetsnmpmibs);
netsnmp_feature_child_of(mtetrigger, libnetsnmpmibs);
netsnmp_feature_child_of(mtetrigger_removeentry, mtetrigger);
netsnmp_feature_require(mtetrigger_removeentry);
netsnmp_feature_require(table_tdata_delete_table);
netsnmp_feature_require(iquery);

netsnmp_tdata *trigger_table_data;
static int     _trigger_table_refs;

oid    _sysUpTime_instance[] = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
size_t _sysUpTime_inst_len   = OID_LENGTH(_sysUpTime_instance);

long mteTriggerFailures;

    /*
     * Initialize the container for the (combined) mteTrigger*Table,
     * regardless of which table initialisation routine is called first.
     */

void
init_trigger_table_data(void)
{
    DEBUGMSGTL(("disman:event:init", "init trigger container\n"));
    if (!trigger_table_data) {
        trigger_table_data = netsnmp_tdata_create_table("mteTriggerTable", 0);
        if (!trigger_table_data) {
            snmp_log(LOG_ERR, "failed to create mteTriggerTable");
            return;
        }
        DEBUGMSGTL(("disman:event:init", "create trigger container (%p)\n",
                                          trigger_table_data));
    }
    mteTriggerFailures = 0;
}


/** Initializes the mteTrigger module */
void
init_mteTrigger(void)
{
    init_trigger_table_data();

}

void
mteTrigger_register_table(void)
{
    _trigger_table_refs++;
}

void
mteTrigger_cleanup_table(void)
{
    if (_trigger_table_refs == 0 && trigger_table_data) {
        netsnmp_tdata_row *row;

        while ((row = netsnmp_tdata_row_first(trigger_table_data)) != NULL)
            mteTrigger_removeEntry(row);
        netsnmp_tdata_delete_table(trigger_table_data);
        trigger_table_data = NULL;
    }
}

void
mteTrigger_unregister_table(void)
{
    if (_trigger_table_refs > 0)
        _trigger_table_refs--;
    mteTrigger_cleanup_table();
}

void
shutdown_mteTrigger(void)
{
    mteTrigger_cleanup_table();
}

    /* ===================================================
     *
     * APIs for maintaining the contents of the (combined)
     *    mteTrigger*Table container.
     *
     * =================================================== */

#ifndef NETSNMP_FEATURE_REMOVE_DISMAN_DEBUGGING
void
_mteTrigger_dump(void)
{
    struct mteTrigger *entry;
    netsnmp_tdata_row *row;
    int i = 0;

    if (!trigger_table_data) {
        DEBUGMSGTL(("disman:event:dump", "TriggerTable not initialized\n"));
        return;
    }

    for (row = netsnmp_tdata_row_first(trigger_table_data);
         row;
         row = netsnmp_tdata_row_next(trigger_table_data, row)) {
        entry = (struct mteTrigger *)row->data;
        DEBUGMSGTL(("disman:event:dump", "TriggerTable entry %d: ", i));
        DEBUGMSGOID(("disman:event:dump", row->oid_index.oids, row->oid_index.len));
        DEBUGMSG(("disman:event:dump", "(%s, %s)",
                                         row->indexes->val.string,
                                         row->indexes->next_variable->val.string));
        DEBUGMSG(("disman:event:dump", ": %p, %p\n", row, entry));
        i++;
    }
    DEBUGMSGTL(("disman:event:dump", "TriggerTable %d entries\n", i));
}
#endif /* NETSNMP_FEATURE_REMOVE_DISMAN_DEBUGGING */

/*
 * Create a new row in the trigger table 
 */
netsnmp_tdata_row *
mteTrigger_createEntry(const char *mteOwner, const char *mteTName, int fixed)
{
    struct mteTrigger *entry;
    netsnmp_tdata_row *row;
    size_t mteOwner_len = (mteOwner) ? strlen(mteOwner) : 0;
    size_t mteTName_len = (mteTName) ? strlen(mteTName) : 0;

    if (!trigger_table_data)
        return NULL;

    DEBUGMSGTL(("disman:event:table", "Create trigger entry (%s, %s)\n",
                                       mteOwner ? mteOwner : "",
                                       mteTName ? mteTName : ""));
    /*
     * Create the mteTrigger entry, and the
     * (table-independent) row wrapper structure...
     */
    entry = SNMP_MALLOC_TYPEDEF(struct mteTrigger);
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
    if (mteOwner) {
        if (mteOwner_len >= sizeof(entry->mteOwner))
            mteOwner_len = sizeof(entry->mteOwner) - 1;
        memcpy(entry->mteOwner, mteOwner, mteOwner_len);
    }
    netsnmp_table_row_add_index(row, ASN_OCTET_STR,
                                entry->mteOwner, mteOwner_len);
    if (mteTName) {
        if (mteTName_len >= sizeof(entry->mteTName))
            mteTName_len = sizeof(entry->mteTName) - 1;
        memcpy(entry->mteTName, mteTName, mteTName_len);
    }
    netsnmp_table_row_add_index(row, ASN_PRIV_IMPLIED_OCTET_STR,
                                entry->mteTName, mteTName_len);

  /* entry->mteTriggerTest         = MTE_TRIGGER_BOOLEAN; */
    entry->mteTriggerValueID_len  = 2;  /* .0.0 */
    entry->mteTriggerFrequency    = 600;
    memcpy(entry->mteDeltaDiscontID, _sysUpTime_instance,
                              sizeof(_sysUpTime_instance));
    entry->mteDeltaDiscontID_len  =  _sysUpTime_inst_len;
    entry->mteDeltaDiscontIDType  = MTE_DELTAD_TTICKS;
    entry->flags                 |= MTE_TRIGGER_FLAG_SYSUPT;
    entry->mteTExTest             = (MTE_EXIST_PRESENT | MTE_EXIST_ABSENT);
    entry->mteTExStartup          = (MTE_EXIST_PRESENT | MTE_EXIST_ABSENT);
    entry->mteTBoolComparison     = MTE_BOOL_UNEQUAL;
    entry->flags                 |= MTE_TRIGGER_FLAG_BSTART;
    entry->mteTThStartup          = MTE_THRESH_START_RISEFALL;

    if (fixed)
        entry->flags |= MTE_TRIGGER_FLAG_FIXED;

    /*
     * ... and insert the row into the (common) table container
     */
    if (netsnmp_tdata_add_row(trigger_table_data, row) != SNMPERR_SUCCESS) {
        netsnmp_tdata_delete_row(row);
        SNMP_FREE(entry);
        return NULL;
    }
    DEBUGMSGTL(("disman:event:table", "Trigger entry created\n"));
    return row;
}

static void
_mteTrigger_freeEntry(struct mteTrigger *entry)
{
    netsnmp_assert(entry->in_use == 0);
    mteTrigger_disable(entry);
    if (entry->enable_cb) {
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_POST_READ_CONFIG,
                                 entry->enable_cb, entry, 1);
        entry->enable_cb = NULL;
    }
    if (entry->flags & MTE_TRIGGER_FLAG_OWN_SESSION)
        netsnmp_iquery_close_session(&entry->session);
    else
        entry->session = NULL;
    snmp_free_varbind(entry->old_results);
    snmp_free_varbind(entry->old_deltaDs);
    SNMP_FREE(entry);
}

void
mteTrigger_release(struct mteTrigger *entry)
{
    if (!entry)
        return;

    mteTrigger_disable(entry);
    if (entry->enable_cb) {
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_POST_READ_CONFIG,
                                 entry->enable_cb, entry, 1);
        entry->enable_cb = NULL;
    }
    if (entry->in_use > 0)
        entry->deleted = 1;
    else
        _mteTrigger_freeEntry(entry);
}

#ifndef NETSNMP_FEATURE_REMOVE_MTETRIGGER_REMOVEENTRY
/*
 * Remove a row from the trigger table 
 */
void
mteTrigger_removeEntry(netsnmp_tdata_row *row)
{
    struct mteTrigger *entry;

    if (!row)
        return;                 /* Nothing to remove */
    entry = (struct mteTrigger *)
        netsnmp_tdata_remove_and_delete_row(trigger_table_data, row);
    mteTrigger_release(entry);
}
#endif /* NETSNMP_FEATURE_REMOVE_MTETRIGGER_REMOVEENTRY */

    /* ===================================================
     *
     * APIs for evaluating a trigger,
     *   and firing the appropriate event
     *
     * =================================================== */
const char *_ops[] = { "",
                "!=", /* MTE_BOOL_UNEQUAL      */
                "==", /* MTE_BOOL_EQUAL        */
                "<",  /* MTE_BOOL_LESS         */
                "<=", /* MTE_BOOL_LESSEQUAL    */
                ">",  /* MTE_BOOL_GREATER      */
                ">="  /* MTE_BOOL_GREATEREQUAL */  };

void
_mteTrigger_failure( /* int error, */ const char *msg )
{
    /*
     * XXX - Send an mteTriggerFailure trap
     *           (if configured to do so)
     */
    mteTriggerFailures++;
    snmp_log(LOG_ERR, "%s\n", msg );
    return;
}

static int
_mteTrigger_reconcile_deltaDs(struct mteTrigger *entry,
                              netsnmp_variable_list *var,
                              netsnmp_variable_list **dvar)
{
    netsnmp_variable_list *vp1 = var;
    netsnmp_variable_list *vp2 = *dvar;
    netsnmp_variable_list *vp2_prev = NULL, *vtmp;
    size_t n = entry->mteTriggerValueID_len;
    size_t n2 = entry->mteDeltaDiscontID_len;
    int cmp;

    while (vp1) {
        if (!vp2)
            cmp = -1;
        else
            cmp = snmp_oid_compare(
                vp1->name_length >= n ? vp1->name + n : NULL,
                vp1->name_length >= n ? vp1->name_length - n : 0,
                vp2->name_length >= n2 ? vp2->name + n2 : NULL,
                vp2->name_length >= n2 ? vp2->name_length - n2 : 0);
        if (cmp < 0) {
            vtmp = (netsnmp_variable_list *)
                SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
            if (!vtmp) {
                _mteTrigger_failure(
                    "failed to create mteTrigger discontinuity varbind");
                return -1;
            }
            vtmp->type = ASN_NULL;
            snmp_set_var_objid(vtmp, entry->mteDeltaDiscontID,
                               entry->mteDeltaDiscontID_len);
            vtmp->next_variable = vp2;
            if (vp2_prev)
                vp2_prev->next_variable = vtmp;
            else
                *dvar = vtmp;
            vp2_prev = vtmp;
            vp1 = vp1->next_variable;
        } else if (cmp == 0) {
            vp2_prev = vp2;
            vp2 = vp2->next_variable;
            vp1 = vp1->next_variable;
        } else {
            vtmp = vp2;
            if (vp2_prev)
                vp2_prev->next_variable = vp2->next_variable;
            else
                *dvar = vp2->next_variable;
            vp2 = vp2->next_variable;
            vtmp->next_variable = NULL;
            snmp_free_varbind(vtmp);
        }
    }
    if (vp2) {
        if (vp2_prev)
            vp2_prev->next_variable = NULL;
        else
            *dvar = NULL;
        snmp_free_varbind(vp2);
    }
    return 0;
}

static int
_mteTrigger_cmp_value(int cmp_range, int64_t val, int op, long target)
{
    if (cmp_range > 0) {
        switch (op) {
        case MTE_BOOL_UNEQUAL:
        case MTE_BOOL_GREATER:
        case MTE_BOOL_GREATEREQUAL:
            return 1;
        default:
            return 0;
        }
    }
    if (cmp_range < 0) {
        switch (op) {
        case MTE_BOOL_UNEQUAL:
        case MTE_BOOL_LESS:
        case MTE_BOOL_LESSEQUAL:
            return 1;
        default:
            return 0;
        }
    }
    switch (op) {
    case MTE_BOOL_UNEQUAL:
        return val != target;
    case MTE_BOOL_EQUAL:
        return val == target;
    case MTE_BOOL_LESS:
        return val < target;
    case MTE_BOOL_LESSEQUAL:
        return val <= target;
    case MTE_BOOL_GREATER:
        return val > target;
    case MTE_BOOL_GREATEREQUAL:
        return val >= target;
    default:
        return 0;
    }
}

static int
_mteTrigger_decode_var(const netsnmp_variable_list *vp,
                       int64_t *sval, uint64_t *uval, int *is_unsigned)
{
    if (!vp || vp->type == ASN_NULL)
        return -1;

    switch (vp->type) {
    case ASN_INTEGER:
        if (!vp->val.integer || vp->val_len < sizeof(long))
            return -1;
        *sval = *vp->val.integer;
        *uval = (uint64_t)(*vp->val.integer);
        *is_unsigned = 0;
        return 0;
    case ASN_COUNTER:
    case ASN_GAUGE:
    case ASN_TIMETICKS:
    case ASN_UINTEGER:
        if (!vp->val.integer || vp->val_len < sizeof(u_long))
            return -1;
        *uval = (uint32_t)(unsigned long)*vp->val.integer;
        *sval = (int64_t)*uval;
        *is_unsigned = 1;
        return 0;
    case ASN_COUNTER64:
#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES
    case ASN_OPAQUE_COUNTER64:
    case ASN_OPAQUE_U64:
#endif
        if (!vp->val.counter64 || vp->val_len < sizeof(struct counter64))
            return -1;
        *uval = (((uint64_t)(uint32_t)vp->val.counter64->high) << 32) |
                (uint32_t)vp->val.counter64->low;
        *sval = (int64_t)*uval;
        *is_unsigned = 1;
        return 0;
#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES
    case ASN_OPAQUE_I64:
        if (!vp->val.counter64 || vp->val_len < sizeof(struct counter64))
            return -1;
        *uval = (((uint64_t)(uint32_t)vp->val.counter64->high) << 32) |
                (uint32_t)vp->val.counter64->low;
        *sval = (int64_t)*uval;
        *is_unsigned = 0;
        return 0;
#endif
    default:
        return -1;
    }
}

static int
_mteTrigger_sample_val(const netsnmp_variable_list *vp1,
                       const netsnmp_variable_list *vp2,
                       int delta, int64_t *val_out, int *gt_max)
{
    int64_t s1, s2;
    uint64_t u1, u2;
    int unsig1, unsig2;

    *gt_max = 0;
    if (_mteTrigger_decode_var(vp1, &s1, &u1, &unsig1) < 0)
        return -1;

    if (!delta) {
        if (unsig1 && u1 > (uint64_t)INT64_MAX)
            *gt_max = 1;
        *val_out = s1;
        return 0;
    }

    /* A delta between values of different types is meaningless. */
    if (vp1->type != vp2->type)
        return -1;
    if (_mteTrigger_decode_var(vp2, &s2, &u2, &unsig2) < 0)
        return -1;

    if (vp1->type == ASN_COUNTER || vp1->type == ASN_GAUGE ||
        vp1->type == ASN_TIMETICKS || vp1->type == ASN_UINTEGER) {
        *val_out = (int64_t)(uint32_t)((uint32_t)u1 - (uint32_t)u2);
    } else if (vp1->type == ASN_COUNTER64
#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES
               || vp1->type == ASN_OPAQUE_COUNTER64
               || vp1->type == ASN_OPAQUE_U64
#endif
              ) {
        uint64_t diff = u1 - u2;
        if (diff > (uint64_t)INT64_MAX)
            *gt_max = 1;
        *val_out = (int64_t)diff;
    } else {
#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES
        if (vp1->type == ASN_OPAQUE_I64) {
            if (s2 < 0 && s1 > INT64_MAX + s2)
                *gt_max = 1;
            else if (s2 > 0 && s1 < INT64_MIN + s2)
                *gt_max = -1;
        }
#endif
        *val_out = (int64_t)((uint64_t)s1 - (uint64_t)s2);
    }
    return 0;
}

static int
_mteTrigger_discont_changed(const struct mteTrigger *entry,
                            const netsnmp_variable_list *dv1,
                            const netsnmp_variable_list *dv2)
{
    if (!dv1 || !dv2)
        return 1;
    switch (dv1->type) {
    case 0:
    case ASN_NULL:
    case SNMP_NOSUCHINSTANCE:
    case SNMP_NOSUCHOBJECT:
    case SNMP_ENDOFMIBVIEW:
        return 1;
    }
    if (dv1->type != dv2->type)
        return 1;

    if (entry->mteDeltaDiscontIDType == MTE_DELTAD_DATETIME) {
        if (dv1->type != ASN_OCTET_STR || dv1->val_len != dv2->val_len ||
            (dv1->val_len != 8 && dv1->val_len != 11))
            return 1;
        if (!dv1->val.string || !dv2->val.string)
            return 1;
        return memcmp(dv1->val.string, dv2->val.string, dv1->val_len) != 0;
    }

    if (dv1->type == ASN_OCTET_STR) {
        if (dv1->val_len != dv2->val_len)
            return 1;
        if (dv1->val_len == 0)
            return 0;
        if (!dv1->val.string || !dv2->val.string)
            return 1;
        return memcmp(dv1->val.string, dv2->val.string, dv1->val_len) != 0;
    }

    if (dv1->type == ASN_COUNTER64
#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES
        || dv1->type == ASN_OPAQUE_COUNTER64
        || dv1->type == ASN_OPAQUE_U64
        || dv1->type == ASN_OPAQUE_I64
#endif
       ) {
        if (!dv1->val.counter64 || !dv2->val.counter64 ||
            dv1->val_len < sizeof(struct counter64) ||
            dv2->val_len < sizeof(struct counter64))
            return 1;
        return dv1->val.counter64->high != dv2->val.counter64->high ||
               dv1->val.counter64->low != dv2->val.counter64->low;
    }

    if (!dv1->val.integer || !dv2->val.integer ||
        dv1->val_len < sizeof(long) || dv2->val_len < sizeof(long))
        return 1;
    return *dv1->val.integer != *dv2->val.integer;
}

static int
_mteTrigger_run_aborted(const struct mteTrigger *entry)
{
    return !entry || entry->deleted ||
        (entry->flags & MTE_TRIGGER_FLAG_NO_OWNER) ||
        (!(entry->flags & (MTE_TRIGGER_FLAG_FIXED |
                           MTE_TRIGGER_FLAG_DEF_SESSION)) && !entry->session) ||
        (entry->flags & (MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                         MTE_TRIGGER_FLAG_VALID)) !=
        (MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
         MTE_TRIGGER_FLAG_VALID);
}

static void
_mteTrigger_run_entry(struct mteTrigger *entry)
{
    netsnmp_variable_list *var = NULL, *vtmp;
    netsnmp_variable_list *vp1, *vp1_prev;
    netsnmp_variable_list *vp2, *vp2_prev;
    netsnmp_variable_list *dvar = NULL;
    netsnmp_variable_list *dv1  = NULL, *dv2 = NULL;
    netsnmp_variable_list *dv2_prev = NULL, *dtmp;
    netsnmp_variable_list sysUT_var;
    int  cmp = 0, n;
    int64_t value = 0;
    int  gt_max = 0;
    const char *reason;
    netsnmp_variable_list  *orig_old_res, *orig_old_dd;
    int is_startup;

    memset(&sysUT_var, 0, sizeof(netsnmp_variable_list));

    if (_mteTrigger_run_aborted(entry)) {
        return;
    }

    {
	if (netsnmp_processing_set) {
	    /*
	     * netsnmp_handle_request will not be responsive to our efforts to
	     *	Retrieve the requested MIB value(s)...
	     * so we will skip it.
	     * https://sourceforge.net/tracker/
	     *	index.php?func=detail&aid=1557406&group_id=12694&atid=112694
	     */
	    DEBUGMSGTL(("disman:event:trigger:monitor",
		"Skipping trigger (%s) while netsnmp_processing_set\n",
		entry->mteTName));
	    return;
	}
    }

    /*
     * Retrieve the requested MIB value(s)...
     */
    DEBUGMSGTL(( "disman:event:trigger:monitor", "Running trigger (%s)\n", entry->mteTName));
    var = (netsnmp_variable_list *)SNMP_MALLOC_TYPEDEF( netsnmp_variable_list );
    if (!var) {
        _mteTrigger_failure("failed to create mteTrigger query varbind");
        return;
    }
    snmp_set_var_objid( var, entry->mteTriggerValueID,
                             entry->mteTriggerValueID_len );
    if ( entry->flags & MTE_TRIGGER_FLAG_VWILD ) {
        n = netsnmp_query_walk( var, entry->session );
    } else {
        n = netsnmp_query_get(  var, entry->session );
    }
    if (_mteTrigger_run_aborted(entry))
        goto out;
    if ( n != SNMP_ERR_NOERROR ) {
        DEBUGMSGTL(( "disman:event:trigger:monitor", "Trigger query (%s) failed: %d\n",
                           (( entry->flags & MTE_TRIGGER_FLAG_VWILD ) ? "walk" : "get"), n));
        _mteTrigger_failure( "failed to run mteTrigger query" );
        goto out;
    }

    /*
     * netsnmp_query_walk() leaves var->type == 0 when the subtree is empty.
     * Release the placeholder so trailing old_results entries are marked
     * disappeared rather than treating an empty walk as an existing value.
     */
    if ((entry->flags & MTE_TRIGGER_FLAG_VWILD) && var->type == 0 &&
        !var->next_variable) {
        snmp_free_varbind(var);
        var = NULL;
    }

    /*
     * Flatten exception/placeholder varbind types and count returned entries
     * before merging disappeared entries from entry->old_results.
     */
    entry->count = 0;
    for (vp1 = var; vp1; vp1 = vp1->next_variable) {
        switch (vp1->type) {
        case 0:
        case SNMP_NOSUCHINSTANCE:
        case SNMP_NOSUCHOBJECT:
        case SNMP_ENDOFMIBVIEW:
        case ASN_PRIV_RETRY:   /* Internal only ? */
            vp1->type = ASN_NULL;
            break;
        }
        entry->count++;
    }

    /*
     * Retrieve sysUpTime.0 and any delta discontinuity markers before
     * reconciling old_results/old_deltaDs or firing existence triggers, so
     * a failed query preserves previous trigger history intact.
     */
    if (entry->flags & MTE_TRIGGER_FLAG_DELTA) {
        DEBUGMSGTL(("disman:event:delta", "retrieve sysUpTime.0\n"));
        snmp_set_var_objid(&sysUT_var, _sysUpTime_instance,
                           _sysUpTime_inst_len);
        n = netsnmp_query_get(&sysUT_var, entry->session);
        if (_mteTrigger_run_aborted(entry))
            goto out;
        if (n != SNMP_ERR_NOERROR || sysUT_var.type != ASN_TIMETICKS ||
            !sysUT_var.val.integer || sysUT_var.val_len < sizeof(u_long)) {
            _mteTrigger_failure("failed to retrieve mteTrigger sysUpTime");
            goto out;
        }

        if (((entry->mteTriggerTest & MTE_TRIGGER_BOOLEAN) ||
             (entry->mteTriggerTest & MTE_TRIGGER_THRESHOLD)) &&
            !(entry->flags & MTE_TRIGGER_FLAG_SYSUPT)) {
            DEBUGMSGTL(("disman:event:delta",
                        "retrieve discontinuity marker(s): "));
            DEBUGMSGOID(("disman:event:delta", entry->mteDeltaDiscontID,
                         entry->mteDeltaDiscontID_len));
            DEBUGMSG(("disman:event:delta", " %s\n",
                      (entry->flags & MTE_TRIGGER_FLAG_DWILD ?
                       " (wild)" : "")));

            dvar = (netsnmp_variable_list *)
                SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
            if (!dvar) {
                _mteTrigger_failure(
                    "failed to create mteTrigger delta query varbind");
                goto out;
            }
            snmp_set_var_objid(dvar, entry->mteDeltaDiscontID,
                               entry->mteDeltaDiscontID_len);
            if (entry->flags & MTE_TRIGGER_FLAG_DWILD) {
                n = netsnmp_query_walk(dvar, entry->session);
            } else {
                n = netsnmp_query_get(dvar, entry->session);
            }
            if (_mteTrigger_run_aborted(entry))
                goto out;
            if (n != SNMP_ERR_NOERROR) {
                _mteTrigger_failure("failed to run mteTrigger delta query");
                goto out;
            }
        }
    }

    /*
     * ... canonicalise the results (to simplify later comparisons)...
     */

    is_startup = (!entry->old_results &&
                  !(entry->flags & MTE_TRIGGER_FLAG_SAMPLED));
    vp1 = var;                vp1_prev = NULL;
    vp2 = entry->old_results; vp2_prev = NULL;
    dv2 = (entry->flags & MTE_TRIGGER_FLAG_DWILD) ? entry->old_deltaDs : NULL;
    dv2_prev = NULL;
    while (vp1 || vp2) {
        /*
         * Ensure previous and current results match
         *  (with corresponding entries in both lists)
         * and set the flags indicating which triggers are armed
         */
        if (vp1 && vp2)
            cmp = snmp_oid_compare(vp1->name, vp1->name_length,
                                   vp2->name, vp2->name_length);
        else if (vp1)
            cmp = -1;
        else
            cmp = 1;

        if (vp2) {
            if ( cmp < 0 ) {
                /*
                 * If a new value has appeared, insert a matching
                 * dummy entry into the previous result list (and
                 * into old_deltaDs when DWILD is active).
                 */
                vtmp = SNMP_MALLOC_TYPEDEF( netsnmp_variable_list );
                if (!vtmp) {
                    _mteTrigger_failure(
                          "failed to create mteTrigger temp varbind");
                    goto out;
                }
                dtmp = NULL;
                if (dv2) {
                    dtmp = SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
                    if (!dtmp) {
                        free(vtmp);
                        _mteTrigger_failure(
                            "failed to create mteTrigger temp varbind");
                        goto out;
                    }
                    dtmp->type = ASN_NULL;
                    snmp_set_var_objid(dtmp, entry->mteDeltaDiscontID,
                                       entry->mteDeltaDiscontID_len);
                }
                vtmp->type = ASN_NULL;
                snmp_set_var_objid( vtmp, vp1->name, vp1->name_length );
                vtmp->next_variable = vp2;
                if (vp2_prev) {
                    vp2_prev->next_variable = vtmp;
                } else {
                    entry->old_results      = vtmp;
                }
                vp2_prev   = vtmp;
                if (dtmp) {
                    dtmp->next_variable = dv2;
                    if (dv2_prev)
                        dv2_prev->next_variable = dtmp;
                    else
                        entry->old_deltaDs = dtmp;
                    dv2_prev = dtmp;
                }
                vp1->index = MTE_ARMED_ALL;	/* XXX - plus a new flag */
                vp1_prev   = vp1;
                vp1        = vp1->next_variable;
            }
            else if ( cmp == 0 ) {
                /*
                 * If it's a continuing entry, copy across the armed flags;
                 * if the previous sample was ASN_NULL, re-arm all triggers.
                 */
                vp1->index = (vp2->type == ASN_NULL) ?
                             MTE_ARMED_ALL : vp2->index;
                vp1_prev   = vp1;
                vp1        = vp1->next_variable;
                vp2_prev   = vp2;
                vp2        = vp2->next_variable;
                if (dv2) {
                    dv2_prev = dv2;
                    dv2      = dv2->next_variable;
                }
            } else {
                /*
                 * If a value has just disappeared (either in the middle of
                 * var or past the end of var), insert a matching dummy entry
                 * into the current result list.
                 */
                if ( vp2->type != ASN_NULL ) {
                    vtmp = SNMP_MALLOC_TYPEDEF( netsnmp_variable_list );
                    if (!vtmp) {
                        _mteTrigger_failure(
                                 "failed to create mteTrigger temp varbind");
                        goto out;
                    }
                    vtmp->type = ASN_NULL;
                    snmp_set_var_objid( vtmp, vp2->name, vp2->name_length );
                    vtmp->next_variable = vp1;
                    if (vp1_prev) {
                        vp1_prev->next_variable = vtmp;
                    } else {
                        var                     = vtmp;
                    }
                    vp1_prev = vtmp;
                    vp2_prev = vp2;
                    vp2      = vp2->next_variable;
                    if (dv2) {
                        dv2_prev = dv2;
                        dv2      = dv2->next_variable;
                    }
                } else {
                    /*
                     * But only if this entry has *just* disappeared.  If the
                     * entry from the last run was a dummy too, then remove it.
                     *   (leaving vp2_prev unchanged)
                     */
                    vtmp = vp2;
                    if (vp2_prev) {
                        vp2_prev->next_variable = vp2->next_variable;
                    } else {
                        entry->old_results      = vp2->next_variable;
                    }
                    vp2  = vp2->next_variable;
                    vtmp->next_variable = NULL;
                    snmp_free_varbind( vtmp );
                    if (dv2) {
                        dtmp = dv2;
                        if (dv2_prev)
                            dv2_prev->next_variable = dv2->next_variable;
                        else
                            entry->old_deltaDs = dv2->next_variable;
                        dv2 = dv2->next_variable;
                        dtmp->next_variable = NULL;
                        snmp_free_varbind(dtmp);
                    }
                }
            }
        } else {
            /*
             * No more old results to compare.
             * Either all remaining values have only just been created
             * (including when poll 1 returned empty and SAMPLED is set),
             * and we need to create dummy 'old' entries for them.
             */
            if ( vp2_prev || !is_startup ) {
                vtmp = SNMP_MALLOC_TYPEDEF( netsnmp_variable_list );
                if (!vtmp) {
                    _mteTrigger_failure(
                             "failed to create mteTrigger temp varbind");
                    goto out;
                }
                dtmp = NULL;
                if (dv2_prev ||
                    (!is_startup && (entry->flags & MTE_TRIGGER_FLAG_DWILD))) {
                    dtmp = SNMP_MALLOC_TYPEDEF(netsnmp_variable_list);
                    if (!dtmp) {
                        free(vtmp);
                        _mteTrigger_failure(
                            "failed to create mteTrigger temp varbind");
                        goto out;
                    }
                    dtmp->type = ASN_NULL;
                    snmp_set_var_objid(dtmp, entry->mteDeltaDiscontID,
                                       entry->mteDeltaDiscontID_len);
                }
                vtmp->type = ASN_NULL;
                snmp_set_var_objid( vtmp, vp1->name, vp1->name_length );
                if (vp2_prev) {
                    vtmp->next_variable     = vp2_prev->next_variable;
                    vp2_prev->next_variable = vtmp;
                } else {
                    vtmp->next_variable = entry->old_results;
                    entry->old_results  = vtmp;
                }
                vp2_prev                = vtmp;
                if (dtmp) {
                    if (dv2_prev) {
                        dtmp->next_variable     = dv2_prev->next_variable;
                        dv2_prev->next_variable = dtmp;
                    } else {
                        dtmp->next_variable = entry->old_deltaDs;
                        entry->old_deltaDs  = dtmp;
                    }
                    dv2_prev                = dtmp;
                }
            }
            /*
             * ... or this is the first run through
             *   (and there were no old results at all)
             *
             * In either case, mark the current entry as armed and new.
             */
            vp1->index = MTE_ARMED_ALL;	/* XXX - plus a new flag */
            vp1_prev   = vp1;
            vp1        = vp1->next_variable;
        }
    }

    /*
     * ... and then work through these result(s), deciding
     *     whether or not to trigger the corresponding event.
     *
     *  Note that there's no point in evaluating Existence or
     *    Boolean tests if there's no corresponding event.
     *   (Even if the trigger matched, nothing would be done anyway).
     */
#define _MTE_ENTRY_ABORTED(e, res, dd)                              \
    (_mteTrigger_run_aborted(e) || !(e)->mteTriggerFired ||          \
     (e)->old_results != (res) || (e)->old_deltaDs != (dd))

    orig_old_res = entry->old_results;
    orig_old_dd = entry->old_deltaDs;

    if ((entry->mteTriggerTest & MTE_TRIGGER_EXISTENCE) &&
        (entry->mteTExEvent[0] != '\0' )) {
        /*
         * If we don't have a record of previous results,
         * this must be the first time through, so consider
         * the mteTriggerExistenceStartup tests.
         */
        if ( is_startup ) {
            /*
             * With the 'present(0)' test, the trigger should fire
             *   for each value in the varbind list returned
             *   (whether the monitored value is wildcarded or not).
             */
            if (entry->mteTExTest & entry->mteTExStartup & MTE_EXIST_PRESENT) {
                for (vp1 = var; vp1; vp1=vp1->next_variable) {
                    if (vp1->type == ASN_NULL)
                        continue;
                    DEBUGMSGTL(( "disman:event:trigger:fire",
                                 "Firing initial existence test: "));
                    DEBUGMSGOID(("disman:event:trigger:fire",
                                 vp1->name, vp1->name_length));
                    DEBUGMSG((   "disman:event:trigger:fire",
                                 " (present)\n"));
                    entry->mteTriggerXOwner   = entry->mteTExObjOwner;
                    entry->mteTriggerXObjects = entry->mteTExObjects;
                    entry->mteTriggerFired    = vp1;
                    n = entry->mteTriggerValueID_len;
                    mteEvent_fire(entry->mteTExEvOwner, entry->mteTExEvent,
                                  entry,
                                  vp1->name_length >= (size_t)n ?
                                      vp1->name + n : NULL,
                                  vp1->name_length >= (size_t)n ?
                                      vp1->name_length - n : 0);
                    if (_MTE_ENTRY_ABORTED(entry, orig_old_res, orig_old_dd))
                        goto out;
                }
            }
            /*
             * An initial 'absent(1)' test only makes sense when
             *   monitoring a non-wildcarded OID (how would we know
             *   which rows of the table "ought" to exist, but don't?)
             */
            if (entry->mteTExTest & entry->mteTExStartup & MTE_EXIST_ABSENT) {
                if (!(entry->flags & MTE_TRIGGER_FLAG_VWILD) &&
                    var && var->type == ASN_NULL ) {
                    DEBUGMSGTL(( "disman:event:trigger:fire",
                                 "Firing initial existence test: "));
                    DEBUGMSGOID(("disman:event:trigger:fire",
                                 var->name, var->name_length));
                    DEBUGMSG((   "disman:event:trigger:fire",
                                 " (absent)\n"));
                    entry->mteTriggerXOwner   = entry->mteTExObjOwner;
                    entry->mteTriggerXObjects = entry->mteTExObjects;
                    /*
                     * It's unclear what value the 'mteHotValue' payload
                     *  should take when a monitored instance does not
                     *  exist on startup. The only sensible option is
                     *  to report a NULL value, but this clashes with
                     * the syntax of the mteHotValue MIB object.
                     */
                    entry->mteTriggerFired    = var;
                    n = entry->mteTriggerValueID_len;
                    mteEvent_fire(entry->mteTExEvOwner, entry->mteTExEvent,
                                  entry,
                                  var->name_length >= (size_t)n ?
                                      var->name + n : NULL,
                                  var->name_length >= (size_t)n ?
                                      var->name_length - n : 0);
                    if (_MTE_ENTRY_ABORTED(entry, orig_old_res, orig_old_dd))
                        goto out;
                }
            }
        } /* !old_results */
            /*
             * Otherwise, compare the current set of results with
             * the previous ones, looking for changes.  We can
             * assume that the two lists match (see above).
             */
        else {
            for (vp1 = var, vp2 = entry->old_results;
                 vp1 && vp2;
                 vp1=vp1->next_variable, vp2=vp2->next_variable) {

                /* Use this field to indicate that the trigger should fire */
                entry->mteTriggerFired = NULL;
                reason                 = NULL;

                if ((entry->mteTExTest & MTE_EXIST_PRESENT) &&
                    (vp1->type != ASN_NULL) &&
                    (vp2->type == ASN_NULL)) {
                    /* A new instance has appeared */
                    entry->mteTriggerFired = vp1;
                    reason = "(present)";

                } else if ((entry->mteTExTest & MTE_EXIST_ABSENT) &&
                    (vp1->type == ASN_NULL) &&
                    (vp2->type != ASN_NULL)) {

                    /*
                     * A previous instance has disappeared.
                     *
                     * It's unclear what value the 'mteHotValue' payload
                     *  should take when this happens - the previous
                     *  value (vp2), or a NULL value (vp1) ?
                     * NULL makes more sense logically, but clashes
                     *  with the syntax of the mteHotValue MIB object.
                     */
                    entry->mteTriggerFired = vp2;
                    reason = "(absent)";

                } else if ((entry->mteTExTest & MTE_EXIST_CHANGED) &&
                    (vp1->type != ASN_NULL) &&
                    (vp2->type != ASN_NULL) &&
                    ((vp1->type != vp2->type) ||
                     (vp1->val_len != vp2->val_len) ||
                     (vp1->val_len > 0 && vp1->val.string && vp2->val.string &&
                      memcmp(vp1->val.string, vp2->val.string,
                             vp1->val_len) != 0))) {
                    /*
                     * This comparison detects changes in *any* type
                     *  of value, numeric or string (or even OID).
                     *
                     * Unfortunately, the default 'mteTriggerFired'
                     *  notification payload can't report non-numeric
                     *  changes properly (see syntax of 'mteHotValue')
                     */
                    entry->mteTriggerFired = vp1;
                    reason = "(changed)";
                }
                if ( entry->mteTriggerFired ) {
                    /*
                     * One of the above tests has matched,
                     *   so fire the trigger.
                     */
                    DEBUGMSGTL(( "disman:event:trigger:fire",
                                 "Firing existence test: "));
                    DEBUGMSGOID(("disman:event:trigger:fire",
                                 vp1->name, vp1->name_length));
                    DEBUGMSG((   "disman:event:trigger:fire",
                                 " %s\n", reason));
                    entry->mteTriggerXOwner   = entry->mteTExObjOwner;
                    entry->mteTriggerXObjects = entry->mteTExObjects;
                    n = entry->mteTriggerValueID_len;
                    mteEvent_fire(entry->mteTExEvOwner, entry->mteTExEvent,
                                  entry,
                                  vp1->name_length >= (size_t)n ?
                                      vp1->name + n : NULL,
                                  vp1->name_length >= (size_t)n ?
                                      vp1->name_length - n : 0);
                    if (_MTE_ENTRY_ABORTED(entry, orig_old_res, orig_old_dd))
                        goto out;
                }
            }
        } /* !old_results - end of else block */
    } /* MTE_TRIGGER_EXISTENCE */

    if (( entry->mteTriggerTest & MTE_TRIGGER_BOOLEAN   ) ||
        ( entry->mteTriggerTest & MTE_TRIGGER_THRESHOLD )) {
        /*
         * Although Existence tests can work with any syntax values,
         * Boolean and Threshold tests are integer-only.  Ensure that
         * the returned value(s) are appropriate, ignoring ASN_NULL
         * placeholders for missing/disappeared instances.
         */
        for (vp1 = var; vp1 && vp1->type == ASN_NULL; vp1 = vp1->next_variable)
            ;
        if (vp1) {
            switch (vp1->type) {
            case ASN_INTEGER:
            case ASN_COUNTER:
            case ASN_GAUGE:
            case ASN_TIMETICKS:
            case ASN_UINTEGER:
            case ASN_COUNTER64:
#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES
            case ASN_OPAQUE_COUNTER64:
            case ASN_OPAQUE_U64:
            case ASN_OPAQUE_I64:
#endif
                /* OK */
                break;
            default:
                /*
                 * Other syntax values can't be used for Boolean/Theshold
                 * tests. Report this as an error, and then rotate the
                 * results ready for the next run, (which will presumably
                 * also detect this as an error once again!)
                 */
                DEBUGMSGTL(( "disman:event:trigger:fire",
                             "Returned non-integer result(s): "));
                DEBUGMSGOID(("disman:event:trigger:fire",
                             vp1->name, vp1->name_length));
                DEBUGMSG((   "disman:event:trigger:fire",
                             " (boolean/threshold) %d\n", vp1->type));
                snmp_free_varbind( entry->old_results );
                entry->old_results = var;
                var = NULL;
                snmp_free_varbind(entry->old_deltaDs);
                entry->old_deltaDs = NULL;
                entry->flags |= MTE_TRIGGER_FLAG_SAMPLED;
                goto out;
            }
        }


        /*
         * Retrieve the discontinuity markers for delta-valued samples.
         * (including sysUpTime.0 if not specified explicitly).
         */
        if ( entry->flags & MTE_TRIGGER_FLAG_DELTA ) {

            /*
             * Reconcile wildcarded discontinuity markers before storing or
             * comparing against entry->old_deltaDs so Run 1 and resets save
             * an aligned list matching var / entry->old_results.
             */
            if (entry->flags & MTE_TRIGGER_FLAG_DWILD) {
                if (_mteTrigger_reconcile_deltaDs(entry, var, &dvar) < 0)
                    goto out;
            }

            /*
             * We can't calculate delta values the first time through,
             *  so there's no point in evaluating the remaining tests.
             *
             * Save the results (and discontinuity markers),
             *   ready for the next run.
             */
            if ( is_startup ) {
                entry->old_results =  var;
                entry->old_deltaDs = dvar;
                var = NULL;
                dvar = NULL;
                entry->sysUpTime   = *sysUT_var.val.integer;
                entry->flags      |= MTE_TRIGGER_FLAG_SAMPLED;
                goto out;
            }
            /*
             * If the sysUpTime marker has been reset (or strictly,
             *   has advanced by less than the monitor frequency),
             *  there's no point in trying the remaining tests.
             */

            if ((uint32_t)(unsigned long)*sysUT_var.val.integer <
                (uint32_t)(unsigned long)entry->sysUpTime) {
                DEBUGMSGTL(( "disman:event:delta",
                             "single discontinuity: (sysUT)\n"));
                snmp_free_varbind( entry->old_results );
                snmp_free_varbind( entry->old_deltaDs );
                entry->old_results =  var;
                entry->old_deltaDs = dvar;
                var = NULL;
                dvar = NULL;
                entry->sysUpTime   = *sysUT_var.val.integer;
                goto out;
            }
            /*
             * Similarly if a separate (non-wildcarded) discontinuity
             *  marker has changed, then there's no
             *  point in trying to evaluate these tests either.
             */
            if (!(entry->flags & MTE_TRIGGER_FLAG_DWILD)  &&
                !(entry->flags & MTE_TRIGGER_FLAG_SYSUPT) &&
                _mteTrigger_discont_changed(entry, dvar, entry->old_deltaDs)) {
                DEBUGMSGTL((  "disman:event:delta", "single discontinuity: ("));
                DEBUGMSGOID(( "disman:event:delta", entry->mteDeltaDiscontID,
                                           entry->mteDeltaDiscontID_len));
                DEBUGMSG((    "disman:event:delta", ")\n"));
                snmp_free_varbind( entry->old_results );
                snmp_free_varbind( entry->old_deltaDs );
                entry->old_results =  var;
                entry->old_deltaDs = dvar;
                var = NULL;
                dvar = NULL;
                entry->sysUpTime   = *sysUT_var.val.integer;
                goto out;
            }
        } /* delta samples */
    } /* Boolean/Threshold test checks */



    /*
     * Only run the Boolean tests if there's an event to be triggered
     */
    if ((entry->mteTriggerTest & MTE_TRIGGER_BOOLEAN) &&
        (entry->mteTBoolEvent[0] != '\0' )) {

        if (entry->flags & MTE_TRIGGER_FLAG_DELTA) {
            vp2 = entry->old_results;
            if (entry->flags & MTE_TRIGGER_FLAG_DWILD) {
                dv1 = dvar;
                dv2 = entry->old_deltaDs;
            }
        }
        for ( vp1 = var; vp1; vp1=vp1->next_variable ) {
            /*
             * Determine the value to be monitored...
             */
            if (vp1->type == ASN_NULL) {
                if (vp2)
                    vp2 = vp2->next_variable;
                if (dv1)
                    dv1 = dv1->next_variable;
                if (dv2)
                    dv2 = dv2->next_variable;
                continue;
            }
            if (entry->flags & MTE_TRIGGER_FLAG_DELTA) {
                if (entry->flags & MTE_TRIGGER_FLAG_DWILD) {
                    /*
                     * We've already checked any non-wildcarded
                     *   discontinuity markers (inc. sysUpTime.0).
                     * Validate this particular sample against
                     *   the relevant wildcarded marker...
                     */
                    if (_mteTrigger_discont_changed(entry, dv1, dv2)) {
                        /*
                         * Bogus or changed discontinuity marker.
                         * Need to skip this sample.
                         */
    DEBUGMSGTL(( "disman:event:delta", "discontinuity occurred: "));
    DEBUGMSGOID(("disman:event:delta", vp1->name,
                                       vp1->name_length ));
    DEBUGMSG((   "disman:event:delta", " \n" ));
                        if (vp2)
                            vp2 = vp2->next_variable;
                        if (dv1)
                            dv1 = dv1->next_variable;
                        if (dv2)
                            dv2 = dv2->next_variable;
                        continue;
                    }
                    if (dv1)
                        dv1 = dv1->next_variable;
                    if (dv2)
                        dv2 = dv2->next_variable;
                }
                /*
                 * ... and check there is a previous sample to calculate
                 *   the delta value against (regardless of whether the
                 *   discontinuity marker was wildcarded or not).
                 */
                if (!vp2 || _mteTrigger_sample_val(vp1, vp2, 1, &value,
                                                   &gt_max) < 0) {
    DEBUGMSGTL(( "disman:event:delta", "missing sample: "));
    DEBUGMSGOID(("disman:event:delta", vp1->name,
                                       vp1->name_length ));
    DEBUGMSG((   "disman:event:delta", " \n" ));
                    if (vp2)
                        vp2 = vp2->next_variable;
                    continue;
                }
    DEBUGMSGTL(( "disman:event:delta", "delta sample: "));
    DEBUGMSGOID(("disman:event:delta", vp1->name,
                                       vp1->name_length ));
    DEBUGMSG((   "disman:event:delta", " = %lld\n", (long long)value));
                vp2 = vp2->next_variable;
            } else if (_mteTrigger_sample_val(vp1, NULL, 0, &value,
                                              &gt_max) < 0) {
                continue;
            }

            /*
             * ... evaluate the comparison ...
             */
            cmp = _mteTrigger_cmp_value(gt_max, value,
                                        entry->mteTBoolComparison,
                                        entry->mteTBoolValue);
    DEBUGMSGTL(( "disman:event:delta", "Bool comparison: (%lld %s %ld) %d\n",
                          (long long)value,
                          (entry->mteTBoolComparison >= 0 &&
                           (size_t)entry->mteTBoolComparison <
                           sizeof(_ops) / sizeof(_ops[0])) ?
                              _ops[entry->mteTBoolComparison] : "?",
                          entry->mteTBoolValue, cmp));

            /*
             * ... and decide whether to trigger the event.
             *    (using the 'index' field of the varbind structure
             *     to remember whether the trigger has already fired)
             */
            if ( cmp ) {
              if (vp1->index & MTE_ARMED_BOOLEAN ) {
                vp1->index &= ~MTE_ARMED_BOOLEAN;
                /*
                 * NB: Clear the trigger armed flag even if the
                 *   (starting) event doesn't actually fire.
                 *   Otherwise initially true (but suppressed)
                 *   triggers will fire on the *second* probe.
                 */
                if ( !is_startup ||
                    (entry->flags & MTE_TRIGGER_FLAG_BSTART)) {
                    DEBUGMSGTL(( "disman:event:trigger:fire",
                                 "Firing boolean test: "));
                    DEBUGMSGOID(("disman:event:trigger:fire",
                                 vp1->name, vp1->name_length));
                    DEBUGMSG((   "disman:event:trigger:fire", "%s\n",
                                  (is_startup ? " (startup)" : "")));
                    entry->mteTriggerXOwner   = entry->mteTBoolObjOwner;
                    entry->mteTriggerXObjects = entry->mteTBoolObjects;
                    /*
                     * XXX - when firing a delta-based trigger, should
                     *   'mteHotValue' report the actual value sampled
                     *   (as here), or the delta that triggered the event ?
                     */
                    entry->mteTriggerFired    = vp1;
                    n = entry->mteTriggerValueID_len;
                    mteEvent_fire(entry->mteTBoolEvOwner, entry->mteTBoolEvent,
                                  entry,
                                  vp1->name_length >= (size_t)n ?
                                      vp1->name + n : NULL,
                                  vp1->name_length >= (size_t)n ?
                                      vp1->name_length - n : 0);
                    if (_MTE_ENTRY_ABORTED(entry, orig_old_res, orig_old_dd))
                        goto out;
                }
              }
            } else {
                vp1->index |= MTE_ARMED_BOOLEAN;
            }
        }
    }


    /*
     * Only run the basic threshold tests if there's an event to
     *    be triggered.  (Either rising or falling will do)
     */
    if (( entry->mteTriggerTest & MTE_TRIGGER_THRESHOLD ) &&
        ((entry->mteTThRiseEvent[0] != '\0' ) ||
         (entry->mteTThFallEvent[0] != '\0' ))) {

        /*
         * The same delta-sample validation from Boolean
         *   tests also applies here too.
         */
        if (entry->flags & MTE_TRIGGER_FLAG_DELTA) {
            vp2 = entry->old_results;
            if (entry->flags & MTE_TRIGGER_FLAG_DWILD) {
                dv1 = dvar;
                dv2 = entry->old_deltaDs;
            }
        }
        for ( vp1 = var; vp1; vp1=vp1->next_variable ) {
            /*
             * Determine the value to be monitored...
             */
            if (vp1->type == ASN_NULL) {
                if (vp2)
                    vp2 = vp2->next_variable;
                if (dv1)
                    dv1 = dv1->next_variable;
                if (dv2)
                    dv2 = dv2->next_variable;
                continue;
            }
            if (entry->flags & MTE_TRIGGER_FLAG_DELTA) {
                if (entry->flags & MTE_TRIGGER_FLAG_DWILD) {
                    /*
                     * We've already checked any non-wildcarded
                     *   discontinuity markers (inc. sysUpTime.0).
                     * Validate this particular sample against
                     *   the relevant wildcarded marker...
                     */
                    if (_mteTrigger_discont_changed(entry, dv1, dv2)) {
                        /*
                         * Bogus or changed discontinuity marker.
                         * Need to skip this sample.
                         */
                        if (vp2)
                            vp2 = vp2->next_variable;
                        if (dv1)
                            dv1 = dv1->next_variable;
                        if (dv2)
                            dv2 = dv2->next_variable;
                        continue;
                    }
                    if (dv1)
                        dv1 = dv1->next_variable;
                    if (dv2)
                        dv2 = dv2->next_variable;
                }
                /*
                 * ... and check there is a previous sample to calculate
                 *   the delta value against (regardless of whether the
                 *   discontinuity marker was wildcarded or not).
                 */
                if (!vp2 || _mteTrigger_sample_val(vp1, vp2, 1, &value,
                                                   &gt_max) < 0) {
                    if (vp2)
                        vp2 = vp2->next_variable;
                    continue;
                }
                vp2 = vp2->next_variable;
            } else if (_mteTrigger_sample_val(vp1, NULL, 0, &value,
                                              &gt_max) < 0) {
                continue;
            }

            /*
             * ... evaluate the single-value comparisons,
             *     and decide whether to trigger the event.
             */
            cmp = vp1->index;   /* working copy of 'armed' flags */
            if (gt_max > 0 || (gt_max == 0 && value >= entry->mteTThRiseValue)) {
              if (cmp & MTE_ARMED_TH_RISE ) {
                cmp &= ~MTE_ARMED_TH_RISE;
                cmp |=  MTE_ARMED_TH_FALL;
                /*
                 * NB: Clear the trigger armed flag even if the
                 *   (starting) event doesn't actually fire.
                 *   Otherwise initially true (but suppressed)
                 *   triggers will fire on the *second* probe.
                 * Similarly for falling thresholds (see below).
                 */
                if ( !is_startup ||
                    (entry->mteTThStartup & MTE_THRESH_START_RISE)) {
                    DEBUGMSGTL(( "disman:event:trigger:fire",
                                 "Firing rising threshold test: "));
                    DEBUGMSGOID(("disman:event:trigger:fire",
                                 vp1->name, vp1->name_length));
                    DEBUGMSG((   "disman:event:trigger:fire", "%s\n",
                                 (is_startup ? " (startup)" : "")));
                    /*
                     * If no riseEvent is configured, we need still to
                     *  set the armed flags appropriately, but there's
                     *  no point in trying to fire the (missing) event.
                     */
                    if (entry->mteTThRiseEvent[0] != '\0' ) {
                        entry->mteTriggerXOwner   = entry->mteTThObjOwner;
                        entry->mteTriggerXObjects = entry->mteTThObjects;
                        entry->mteTriggerFired    = vp1;
                        n = entry->mteTriggerValueID_len;
                        mteEvent_fire(entry->mteTThRiseOwner,
                                      entry->mteTThRiseEvent,
                                      entry,
                                      vp1->name_length >= (size_t)n ?
                                          vp1->name + n : NULL,
                                      vp1->name_length >= (size_t)n ?
                                          vp1->name_length - n : 0);
                        if (_MTE_ENTRY_ABORTED(entry, orig_old_res, orig_old_dd))
                            goto out;
                    }
                }
              }
            }

            if (gt_max < 0 || (gt_max == 0 && value <= entry->mteTThFallValue)) {
              if (cmp & MTE_ARMED_TH_FALL ) {
                cmp &= ~MTE_ARMED_TH_FALL;
                cmp |=  MTE_ARMED_TH_RISE;
                /* Clear the trigger armed flag (see above) */
                if ( !is_startup ||
                    (entry->mteTThStartup & MTE_THRESH_START_FALL)) {
                    DEBUGMSGTL(( "disman:event:trigger:fire",
                                 "Firing falling threshold test: "));
                    DEBUGMSGOID(("disman:event:trigger:fire",
                                 vp1->name, vp1->name_length));
                    DEBUGMSG((   "disman:event:trigger:fire", "%s\n",
                                 (is_startup ? " (startup)" : "")));
                    /*
                     * Similarly, if no fallEvent is configured,
                     *  there's no point in trying to fire it either.
                     */
                    if (entry->mteTThFallEvent[0] != '\0' ) {
                        entry->mteTriggerXOwner   = entry->mteTThObjOwner;
                        entry->mteTriggerXObjects = entry->mteTThObjects;
                        entry->mteTriggerFired    = vp1;
                        n = entry->mteTriggerValueID_len;
                        mteEvent_fire(entry->mteTThFallOwner,
                                      entry->mteTThFallEvent,
                                      entry,
                                      vp1->name_length >= (size_t)n ?
                                          vp1->name + n : NULL,
                                      vp1->name_length >= (size_t)n ?
                                          vp1->name_length - n : 0);
                        if (_MTE_ENTRY_ABORTED(entry, orig_old_res, orig_old_dd))
                            goto out;
                    }
                }
              }
            }
            vp1->index = cmp;
        }
    }

    /*
     * The same processing also works for delta-threshold tests (if configured)
     */
    if (( entry->mteTriggerTest & MTE_TRIGGER_THRESHOLD ) &&
        ((entry->mteTThDRiseEvent[0] != '\0' ) ||
         (entry->mteTThDFallEvent[0] != '\0' ))) {

        /*
         * Delta-threshold tests can only be used with
         *   absolute valued samples.
         */
        vp2 = entry->old_results;
        if (entry->flags & MTE_TRIGGER_FLAG_DELTA) {
            DEBUGMSGTL(( "disman:event:trigger",
                         "Delta-threshold on delta-sample\n"));
        } else if ( vp2 != NULL ) {
          for ( vp1 = var; vp1; vp1=vp1->next_variable ) {
            /*
             * Determine the value to be monitored...
             *  (similar to previous delta-sample processing,
             *   but without the discontinuity marker checks)
             */
            if (!vp2) {
                break;   /* Run out of 'old' values */
            }
            if (_mteTrigger_sample_val(vp1, vp2, 1, &value, &gt_max) < 0) {
                vp2 = vp2->next_variable;
                continue;
            }
            vp2 = vp2->next_variable;

            /*
             * ... evaluate the single-value comparisons,
             *     and decide whether to trigger the event.
             */
            cmp = vp1->index;   /* working copy of 'armed' flags */
            if (gt_max > 0 || (gt_max == 0 && value >= entry->mteTThDRiseValue)) {
                if (cmp & MTE_ARMED_TH_DRISE ) {
                    DEBUGMSGTL(( "disman:event:trigger:fire",
                                 "Firing rising delta threshold test: "));
                    DEBUGMSGOID(("disman:event:trigger:fire",
                                 vp1->name, vp1->name_length));
                    DEBUGMSG((   "disman:event:trigger:fire", "\n"));
                    cmp &= ~MTE_ARMED_TH_DRISE;
                    cmp |=  MTE_ARMED_TH_DFALL;
                    /*
                     * If no riseEvent is configured, we need still to
                     *  set the armed flags appropriately, but there's
                     *  no point in trying to fire the (missing) event.
                     */
                    if (entry->mteTThDRiseEvent[0] != '\0' ) {
                        entry->mteTriggerXOwner   = entry->mteTThObjOwner;
                        entry->mteTriggerXObjects = entry->mteTThObjects;
                        entry->mteTriggerFired    = vp1;
                        n = entry->mteTriggerValueID_len;
                        mteEvent_fire(entry->mteTThDRiseOwner,
                                      entry->mteTThDRiseEvent,
                                      entry,
                                      vp1->name_length >= (size_t)n ?
                                          vp1->name + n : NULL,
                                      vp1->name_length >= (size_t)n ?
                                          vp1->name_length - n : 0);
                        if (_MTE_ENTRY_ABORTED(entry, orig_old_res, orig_old_dd))
                            goto out;
                    }
                }
            }

            if (gt_max < 0 || (gt_max == 0 && value <= entry->mteTThDFallValue)) {
                if (cmp & MTE_ARMED_TH_DFALL ) {
                    DEBUGMSGTL(( "disman:event:trigger:fire",
                                 "Firing falling delta threshold test: "));
                    DEBUGMSGOID(("disman:event:trigger:fire",
                                 vp1->name, vp1->name_length));
                    DEBUGMSG((   "disman:event:trigger:fire", "\n"));
                    cmp &= ~MTE_ARMED_TH_DFALL;
                    cmp |=  MTE_ARMED_TH_DRISE;
                    /*
                     * Similarly, if no fallEvent is configured,
                     *  there's no point in trying to fire it either.
                     */
                    if (entry->mteTThDFallEvent[0] != '\0' ) {
                        entry->mteTriggerXOwner   = entry->mteTThObjOwner;
                        entry->mteTriggerXObjects = entry->mteTThObjects;
                        entry->mteTriggerFired    = vp1;
                        n = entry->mteTriggerValueID_len;
                        mteEvent_fire(entry->mteTThDFallOwner,
                                      entry->mteTThDFallEvent,
                                      entry,
                                      vp1->name_length >= (size_t)n ?
                                          vp1->name + n : NULL,
                                      vp1->name_length >= (size_t)n ?
                                          vp1->name_length - n : 0);
                        if (_MTE_ENTRY_ABORTED(entry, orig_old_res, orig_old_dd))
                            goto out;
                    }
                }
            }
            vp1->index = cmp;
          }
        }
    }

    /*
     * Finally, rotate the results - ready for the next run.
     */
    snmp_free_varbind( entry->old_results );
    entry->old_results = var;
    var = NULL;
    entry->flags |= MTE_TRIGGER_FLAG_SAMPLED;
    if ( entry->flags & MTE_TRIGGER_FLAG_DELTA ) {
        snmp_free_varbind( entry->old_deltaDs );
        entry->old_deltaDs = dvar;
        dvar = NULL;
        entry->sysUpTime   = *sysUT_var.val.integer;
    }

out:
#undef _MTE_ENTRY_ABORTED
    entry->mteTriggerFired = NULL;
    snmp_free_varbind(var);
    snmp_free_varbind(dvar);
    snmp_reset_var_buffers(&sysUT_var);
}

void
mteTrigger_run(unsigned int reg, void *clientarg)
{
    struct mteTrigger *entry = (struct mteTrigger *)clientarg;

    if (!entry) {
        snmp_alarm_unregister(reg);
        return;
    }
    if (reg && reg == entry->oneshot_reg)
        entry->oneshot_reg = 0;
    if (entry->deleted)
        return;
    entry->in_use++;
    _mteTrigger_run_entry(entry);
    netsnmp_assert(entry->in_use > 0);
    if (--entry->in_use == 0 && entry->deleted)
        _mteTrigger_freeEntry(entry);
}

void
mteTrigger_enable( struct mteTrigger *entry )
{
    if (!entry)
        return;

    if ((entry->flags & MTE_TRIGGER_FLAG_NO_OWNER) ||
        (!(entry->flags & (MTE_TRIGGER_FLAG_FIXED |
                           MTE_TRIGGER_FLAG_DEF_SESSION)) && !entry->session) ||
        (entry->flags & (MTE_TRIGGER_FLAG_ENABLED |
                         MTE_TRIGGER_FLAG_ACTIVE |
                         MTE_TRIGGER_FLAG_VALID)) !=
        (MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
         MTE_TRIGGER_FLAG_VALID)) {
        mteTrigger_disable(entry);
        return;
    }

    if (entry->oneshot_reg) {
        snmp_alarm_unregister(entry->oneshot_reg);
        entry->oneshot_reg = 0;
    }
    if (entry->alarm) {
        snmp_alarm_unregister( entry->alarm );
        entry->alarm = 0;
    }

    if (entry->mteTriggerFrequency) {
        /*
         * register once to run ASAP, and another to run
         * at the trigger frequency
         */
        entry->oneshot_reg = snmp_alarm_register(0, 0, mteTrigger_run, entry);
        entry->alarm = snmp_alarm_register(
                           entry->mteTriggerFrequency, SA_REPEAT,
                           mteTrigger_run, entry );
    }
}

void
mteTrigger_disable( struct mteTrigger *entry )
{
    if (!entry)
        return;
    entry->flags &= ~MTE_TRIGGER_FLAG_SAMPLED;

    if (entry->oneshot_reg) {
        snmp_alarm_unregister(entry->oneshot_reg);
        entry->oneshot_reg = 0;
    }
    if (entry->alarm) {
        snmp_alarm_unregister( entry->alarm );
        entry->alarm = 0;
    }
    entry->mteTriggerFired = NULL;
    snmp_free_varbind(entry->old_results);
    entry->old_results = NULL;
    snmp_free_varbind(entry->old_deltaDs);
    entry->old_deltaDs = NULL;
    entry->sysUpTime = 0;
}

long _mteTrigger_MaxCount = 0;
long _mteTrigger_countEntries(void)
{
    struct mteTrigger *entry;
    netsnmp_tdata_row *row;
    long count = 0;

    if (!trigger_table_data)
        return 0;

    for (row = netsnmp_tdata_row_first(trigger_table_data);
         row;
         row = netsnmp_tdata_row_next(trigger_table_data, row)) {
        entry  = (struct mteTrigger *)row->data;
        if (entry)
            count += entry->count;
    }

    return count;
}

long mteTrigger_getNumEntries(int max)
{
    long count;
    /* XXX - implement some form of caching ??? */
    count = _mteTrigger_countEntries();
    if ( count > _mteTrigger_MaxCount )
        _mteTrigger_MaxCount = count;
    
    return ( max ?  _mteTrigger_MaxCount : count);
}
