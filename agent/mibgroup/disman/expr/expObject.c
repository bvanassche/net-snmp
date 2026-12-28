/*
 * DisMan Expression MIB:
 *    Core implementation of expression object handling
 */

#include <net-snmp/net-snmp-config.h>
#include <ctype.h>
#include <errno.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include "disman/expr/expObject.h"
#include "disman/expr/expExpression.h"

#include <limits.h>

netsnmp_feature_require(table_tdata);
netsnmp_feature_require(table_tdata_delete_table);
netsnmp_tdata *expObject_table_data;
static int     _expObject_table_refs;

static oid _exp_sysUpTime_inst[] = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };

    /*
     * Initializes the container for the expression object table,
     * regardless of which module is initialised first.
     */
void
init_expObject_table_data(void)
{
    DEBUGMSGTL(("disman:expr:init", "init expObject container\n"));
    if (!expObject_table_data) {
         expObject_table_data = netsnmp_tdata_create_table("expObjectTable", 0);
         if (!expObject_table_data) {
             snmp_log(LOG_ERR, "failed to create expObjectTable\n");
             return;
         }
         DEBUGMSGTL(("disman:expr:init", "create expObject container (%p)\n",
                                          expObject_table_data));
    }
}

/* Initialize the expObject module */
void
init_expObject(void)
{
    init_expObject_table_data();
}

void
expObject_register_table(void)
{
    _expObject_table_refs++;
}

void
expObject_cleanup_table(void)
{
    if (_expObject_table_refs == 0 && expObject_table_data) {
        netsnmp_tdata_row *row;

        while ((row = netsnmp_tdata_row_first(expObject_table_data)) != NULL)
            expObject_removeEntry(row);
        netsnmp_tdata_delete_table(expObject_table_data);
        expObject_table_data = NULL;
    }
}

void
expObject_unregister_table(void)
{
    if (_expObject_table_refs > 0)
        _expObject_table_refs--;
    expObject_cleanup_table();
}

void
shutdown_expObject(void)
{
    expObject_cleanup_table();
}


/*
 * Create a new row in the object table 
 */
struct expObject *
expObject_createEntry(const char *expOwner, const char *expName, u_long expIndex, int fixed)
{
    netsnmp_tdata_row *row;

    row = expObject_createRow(expOwner, expName, expIndex, fixed);
    return row ? (struct expObject *)row->data : NULL;
}

netsnmp_tdata_row *
expObject_createRow( const char *expOwner, const char *expName, u_long expIndex, int fixed)
{
    struct expObject  *entry;
    netsnmp_tdata_row *row;
    size_t expOwner_len = (expOwner) ? strlen(expOwner) : 0;
    size_t expName_len  = (expName)  ? strlen(expName)  : 0;

    if (!expObject_table_data ||
        expIndex < 1 ||
#if ULONG_MAX > 0xffffffffUL
        expIndex > 0xffffffffUL ||
#endif
        expOwner_len >= sizeof(entry->expOwner) ||
        expName_len >= sizeof(entry->expName))
        return NULL;

    /*
     * Create the expObject entry, and the
     * (table-independent) row wrapper structure...
     */
    entry = SNMP_MALLOC_TYPEDEF(struct expObject);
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
    entry->expObjectIndex = expIndex;
    netsnmp_tdata_row_add_index(row, ASN_UNSIGNED,
                               &entry->expObjectIndex,
                               sizeof(entry->expObjectIndex));

    memcpy(entry->expObjDeltaD, _exp_sysUpTime_inst,
           sizeof(_exp_sysUpTime_inst));
    entry->expObjDeltaD_len        = OID_LENGTH(_exp_sysUpTime_inst);
    entry->expObjCond[0]           = 0;
    entry->expObjCond[1]           = 0;
    entry->expObjCond_len          = 2;
    entry->expObjectSampleType     = 1;  /* absoluteValue */
    entry->expObjDiscontinuityType = 1;  /* timeTicks     */
    if (fixed)
        entry->flags |= EXP_OBJ_FLAG_FIXED;

    /*
     * ... and insert the row into the table container.
     */
    if (netsnmp_tdata_add_row(expObject_table_data, row) != SNMPERR_SUCCESS) {
        netsnmp_tdata_delete_row(row);
        SNMP_FREE(entry);
        return NULL;
    }
    return row;
}

static void
_expObject_freeEntry(struct expObject *entry)
{
    if (!entry)
        return;

    netsnmp_assert(entry->in_use == 0);
    if (entry->vars)
        snmp_free_varbind(entry->vars);
    if (entry->old_vars)
        snmp_free_varbind(entry->old_vars);
    if (entry->dvars)
        snmp_free_varbind(entry->dvars);
    if (entry->old_dvars)
        snmp_free_varbind(entry->old_dvars);
    if (entry->cvars)
        snmp_free_varbind(entry->cvars);
    if (entry->old_cvars)
        snmp_free_varbind(entry->old_cvars);
    SNMP_FREE(entry);
}

void
expObject_release(struct expObject *entry)
{
    if (!entry)
        return;
    netsnmp_assert(entry->in_use > 0);
    if (--entry->in_use == 0 && entry->deleted)
        _expObject_freeEntry(entry);
}

/*
 * Remove a row from the expression object table 
 */
void
expObject_removeEntry(netsnmp_tdata_row * row)
{
    struct expObject *entry;

    if (!row)
        return;                 /* Nothing to remove */
    entry = (struct expObject *)
        netsnmp_tdata_remove_and_delete_row(expObject_table_data, row);
    if (entry) {
        if (entry->in_use > 0)
            entry->deleted = 1;
        else
            _expObject_freeEntry(entry);
    }
}


netsnmp_tdata_row *
expObject_getFirst( const char *expOwner, const char *expName )
{
    netsnmp_tdata_row *row;
    struct expObject  *entry;
    netsnmp_variable_list owner_var;
    netsnmp_variable_list  name_var;

    if (!expObject_table_data || !expOwner || !expName)
        return NULL;

    /*
     * Find the first object entry that could potentially
     *   refer to the specified expression...
     */
    memset(&owner_var, 0, sizeof(netsnmp_variable_list));
    memset(&name_var,  0, sizeof(netsnmp_variable_list));
    snmp_set_var_typed_value( &owner_var, ASN_OCTET_STR,
                       (const u_char*)expOwner, strlen(expOwner));
    snmp_set_var_typed_value( &name_var,  ASN_OCTET_STR,
                       (const u_char*)expName,  strlen(expName));
    owner_var.next_variable = &name_var;
    row = netsnmp_tdata_row_next_byidx( expObject_table_data, &owner_var );
    snmp_reset_var_buffers(&owner_var);

    /*
     * ... and check that it does!
     */
    if (!row || !row->data)
        return NULL;
    entry = (struct expObject *)row->data;

    if ((strcmp( entry->expOwner, expOwner ) != 0) ||
        (strcmp( entry->expName,  expName  ) != 0))
        return NULL;

    return row;
}

netsnmp_tdata_row *
expObject_getNext( netsnmp_tdata_row *thisRow )
{
    struct expObject  *thisEntry;
    struct expObject  *nextEntry;
    netsnmp_tdata_row *nextRow;

    if (!expObject_table_data || !thisRow || !thisRow->data)
        return NULL;
    thisEntry = (struct expObject *)thisRow->data;

    /*
     * Retrieve the next row, and check whether this
     *   refers to the same expression too.
     */
    nextRow = netsnmp_tdata_row_next( expObject_table_data, thisRow );

    if (!nextRow || !nextRow->data)
        return NULL;
    nextEntry = (struct expObject *)nextRow->data;

    if ((strcmp( nextEntry->expOwner, thisEntry->expOwner ) != 0) ||
        (strcmp( nextEntry->expName,  thisEntry->expName  ) != 0))
        return NULL;

    return nextRow;
}


netsnmp_variable_list *
_expObject_buildList( oid *root, size_t root_len, size_t prefix_len,
                      netsnmp_variable_list *template_list )
{
    netsnmp_variable_list *query_list = NULL;
    netsnmp_variable_list *vp1,  *vp2 = NULL;
    oid    name[ MAX_OID_LEN ];

    if ( prefix_len ) {
        if ( root_len > MAX_OID_LEN )
            return NULL;
        /*
         * For wildcarded objects, build a list of all relevant
         *   instances, using the template_list to provide the
         *   necessary instance suffixes.
         */
        memset( name, 0, sizeof(name));
        if ( root_len > 0 )
            memcpy( name, root, root_len*sizeof(oid));
        for ( vp1 = template_list; vp1; vp1=vp1->next_variable ) {
            size_t sfx_len;

            if ( vp1->name_length < prefix_len )
                continue;
            sfx_len = vp1->name_length - prefix_len;
            if ( sfx_len > 0 &&
                 (root_len >= MAX_OID_LEN ||
                  sfx_len > MAX_OID_LEN - root_len) )
                continue;
            /*
             * Append a new varbind to the list for this object ...
             */
            if ( !query_list ) {
                query_list = (netsnmp_variable_list*)
                                 SNMP_MALLOC_TYPEDEF( netsnmp_variable_list );
                vp2 = query_list;
            } else {
                vp2->next_variable = (netsnmp_variable_list*)
                                 SNMP_MALLOC_TYPEDEF( netsnmp_variable_list );
                vp2 = vp2->next_variable;
            }
            if ( !vp2 ) {
                snmp_free_varbind( query_list );
                return NULL;
            }
            /*
             * ... and set the OID using the template suffix
             */
            if ( sfx_len > 0 )
                memcpy( name + root_len, vp1->name + prefix_len,
                        sfx_len * sizeof(oid) );
            if (snmp_set_var_objid(vp2, name, root_len + sfx_len)) {
                snmp_free_varbind(query_list);
                return NULL;
            }
        }
    } else {
        /*
         * Otherwise, just use the (single) OID provided.
         */
        query_list = (netsnmp_variable_list*)
                                 SNMP_MALLOC_TYPEDEF( netsnmp_variable_list );
        if (!query_list)
            return NULL;
        if (snmp_set_var_objid(query_list, root, root_len)) {
            snmp_free_varbind(query_list);
            return NULL;
        }
    }
    return query_list;
}


/*
 * Derives EXP_OBJ_FLAG_DDISC from the discontinuity OID.
 */
void
expObject_update_ddisc_flag(struct expObject *entry)
{
    if (entry->expObjDeltaD_len > 0 &&
        !(entry->expObjDeltaD_len == 2 &&
          entry->expObjDeltaD[0] == 0 && entry->expObjDeltaD[1] == 0) &&
        snmp_oid_compare(entry->expObjDeltaD, entry->expObjDeltaD_len,
                         _exp_sysUpTime_inst,
                         OID_LENGTH(_exp_sysUpTime_inst)) != 0)
        entry->flags |= EXP_OBJ_FLAG_DDISC;
    else
        entry->flags &= ~EXP_OBJ_FLAG_DDISC;
}

/* Forgets the current and the previous sample of an object */
void
expObject_clearSamples(struct expObject *obj)
{
    snmp_free_varbind(obj->vars);
    snmp_free_varbind(obj->old_vars);
    snmp_free_varbind(obj->dvars);
    snmp_free_varbind(obj->old_dvars);
    snmp_free_varbind(obj->cvars);
    snmp_free_varbind(obj->old_cvars);
    obj->vars = obj->old_vars = NULL;
    obj->dvars = obj->old_dvars = NULL;
    obj->cvars = obj->old_cvars = NULL;
}

void
expObject_getData( struct expExpression  *expr, struct expObject  *obj )
{
    netsnmp_variable_list *new_vars  = NULL;
    netsnmp_variable_list *new_dvars = NULL;
    netsnmp_variable_list *new_cvars = NULL;
    int need_dvars = 0;
    int need_cvars = 0;
    int use_prefix = 0;
    int aux_use_prefix = 0;
    u_int config_gen;
    int ret;

    if (!expr || !obj || expr->deleted || obj->deleted ||
        (!(expr->flags & (EXP_FLAG_FIXED | EXP_FLAG_DEF_SESSION)) &&
         !expr->session))
        return;

    obj->in_use++;
    config_gen = expr->config_gen;
    use_prefix = expr->expPrefix_len &&
        !expExpression_objUsedInSum(expr->expExpression,
                                    obj->expObjectIndex);
    aux_use_prefix = use_prefix ||
        (expr->expPrefix_len && !(obj->flags & EXP_OBJ_FLAG_OWILD) &&
         expExpression_objUsedOutsideSum(expr->expExpression,
                                         obj->expObjectIndex));

    /*
     * Retrieve and store the basic object value(s)
     *   (keeping the previous values if necessary)
     */
    if (expr->expPrefix_len && (obj->flags & EXP_OBJ_FLAG_PREFIX) &&
        (obj->flags & EXP_OBJ_FLAG_OWILD) &&
        expr->expPrefix_len == obj->expObjectID_len &&
        snmp_oid_compare(expr->expPrefix, expr->expPrefix_len,
                         obj->expObjectID, obj->expObjectID_len) == 0 &&
        expExpression_objUsedOutsideSum(expr->expExpression,
                                        obj->expObjectIndex)) {
        /*
         * If this is the expExpressionPrefix object, then
         *   we already have the necessary list of values.
         *   There's no need to retrieve it again.
         * This also takes care of releasing the prefix list
         *   once the results are no longer needed.
         */
        new_vars = expr->pvars ? snmp_clone_varbind(expr->pvars) : NULL;
    } else if (obj->expObjectID_len > 0) {
        if ((obj->flags & EXP_OBJ_FLAG_OWILD) && !use_prefix) {
            /*
             * Scalar expressions such as sum($1) have no expExpressionPrefix,
             * so walk the wildcarded object subtree directly.
             */
            new_vars = _expObject_buildList(obj->expObjectID,
                                            obj->expObjectID_len, 0, NULL);
            if (new_vars) {
                ret = netsnmp_query_walk(new_vars, expr->session);
                if (obj->deleted || expExpression_aborted(expr, config_gen))
                    goto out;
                if (ret != SNMP_ERR_NOERROR && ret != SNMP_ERR_NOSUCHNAME)
                    goto query_failed;
                if (!new_vars->type || new_vars->type == ASN_NULL ||
                    new_vars->type >= SNMP_NOSUCHOBJECT) {
                    snmp_free_varbind(new_vars);
                    new_vars = NULL;
                }
            }
        } else {
            if (!(obj->flags & EXP_OBJ_FLAG_OWILD))
                /*
                 * Set up the request 'list' for an
                 *   exact (non-wildcarded) object.
                 */
                new_vars = _expObject_buildList(obj->expObjectID,
                                                obj->expObjectID_len, 0, NULL);
            else
                /*
                 * Set up the request list for a wildcarded object
                 */
                new_vars = _expObject_buildList(obj->expObjectID,
                                                obj->expObjectID_len,
                                                expr->expPrefix_len,
                                                expr->pvars);
            if (new_vars) {
                ret = netsnmp_query_get(new_vars, expr->session);
                if (ret == SNMP_ERR_NOSUCHNAME) {
                    snmp_free_varbind(new_vars);
                    new_vars = NULL;
                } else if (ret != SNMP_ERR_NOERROR) {
                    goto query_failed;
                }
            }
        }
        if (obj->deleted || expExpression_aborted(expr, config_gen))
            goto out;
    }

    /*
     * For Delta samples, there may be a discontinuity marker
     *   (or set of wildcarded markers) to be sampled as well.
     *   This necessarily requires storing the previous marker(s).
     */
    if ((obj->expObjectSampleType != EXPSAMPLETYPE_ABSOLUTE) &&
        obj->expObjDeltaD_len > 0 &&
        !(obj->expObjDeltaD_len == 2 &&
          obj->expObjDeltaD[0] == 0 && obj->expObjDeltaD[1] == 0) &&
        ((obj->flags & EXP_OBJ_FLAG_DDISC) ||
         (obj->expObjDeltaD_len == OID_LENGTH(_exp_sysUpTime_inst) &&
          snmp_oid_compare(obj->expObjDeltaD, obj->expObjDeltaD_len,
                           _exp_sysUpTime_inst,
                           OID_LENGTH(_exp_sysUpTime_inst)) == 0)) &&
        (!(obj->flags & EXP_OBJ_FLAG_DWILD) || aux_use_prefix ||
         ((obj->flags & EXP_OBJ_FLAG_OWILD) && new_vars))) {
        need_dvars = 1;
        if ( obj->flags & EXP_OBJ_FLAG_DWILD ) {
            new_dvars = _expObject_buildList(obj->expObjDeltaD,
                                             obj->expObjDeltaD_len,
                                             aux_use_prefix ?
                                             expr->expPrefix_len :
                                             obj->expObjectID_len,
                                             aux_use_prefix ?
                                             expr->pvars : new_vars);
        } else {
            new_dvars = _expObject_buildList(obj->expObjDeltaD,
                                             obj->expObjDeltaD_len, 0, NULL);
        }
        if (new_dvars) {
            ret = netsnmp_query_get(new_dvars, expr->session);
            if (ret == SNMP_ERR_NOSUCHNAME) {
                snmp_free_varbind(new_dvars);
                new_dvars = NULL;
            } else if (ret != SNMP_ERR_NOERROR) {
                goto query_failed;
            }
        }
        if (obj->deleted || expExpression_aborted(expr, config_gen))
            goto out;
    }

    /*
     * If there's an expObjectConditional value specified
     *   (or set of wildcarded values) then add these to the
     *   ever-growing collection of retrieved values.
     */
    if (obj->expObjCond_len &&
        !(obj->expObjCond_len == 2 && obj->expObjCond[0] == 0 &&
          obj->expObjCond[1] == 0)) {
        need_cvars = 1;
        if ( obj->flags & EXP_OBJ_FLAG_CWILD ) {
            if (aux_use_prefix ||
                ((obj->flags & EXP_OBJ_FLAG_OWILD) && new_vars)) {
                new_cvars = _expObject_buildList(obj->expObjCond,
                                                 obj->expObjCond_len,
                                                 aux_use_prefix ?
                                                 expr->expPrefix_len :
                                                 obj->expObjectID_len,
                                                 aux_use_prefix ?
                                                 expr->pvars : new_vars);
                if (new_cvars) {
                    ret = netsnmp_query_get(new_cvars, expr->session);
                    if (ret == SNMP_ERR_NOSUCHNAME) {
                        snmp_free_varbind(new_cvars);
                        new_cvars = NULL;
                    } else if (ret != SNMP_ERR_NOERROR) {
                        goto query_failed;
                    }
                }
            } else if (!(obj->flags & EXP_OBJ_FLAG_OWILD)) {
                new_cvars = _expObject_buildList(obj->expObjCond,
                                                 obj->expObjCond_len, 0, NULL);
                if (new_cvars) {
                    ret = netsnmp_query_getnext(new_cvars, expr->session);
                    if (ret == SNMP_ERR_NOSUCHNAME) {
                        snmp_free_varbind(new_cvars);
                        new_cvars = NULL;
                    } else if (ret != SNMP_ERR_NOERROR) {
                        goto query_failed;
                    }
                }
                if (new_cvars &&
                    snmp_oidtree_compare(obj->expObjCond, obj->expObjCond_len,
                                         new_cvars->name,
                                         new_cvars->name_length) != 0) {
                    snmp_free_varbind(new_cvars);
                    new_cvars = NULL;
                }
            }
        } else {
            new_cvars = _expObject_buildList(obj->expObjCond,
                                             obj->expObjCond_len, 0, NULL);
            if (new_cvars) {
                ret = netsnmp_query_get(new_cvars, expr->session);
                if (ret == SNMP_ERR_NOSUCHNAME) {
                    snmp_free_varbind(new_cvars);
                    new_cvars = NULL;
                } else if (ret != SNMP_ERR_NOERROR) {
                    goto query_failed;
                }
            }
        }
        if (obj->deleted || expExpression_aborted(expr, config_gen))
            goto out;
    }

    if ( obj->expObjectSampleType != EXPSAMPLETYPE_ABSOLUTE ) {
        /*
         * For Delta (and Changed) samples, we need
         *   to store the previous value as well.
         */
        if ( obj->old_vars )
            snmp_free_varbind( obj->old_vars );
        obj->old_vars = obj->vars;
    } else
        snmp_free_varbind( obj->vars );
    obj->vars = new_vars;
    new_vars  = NULL;

    if (need_dvars) {
        if ( obj->old_dvars )
            snmp_free_varbind( obj->old_dvars );
        obj->old_dvars = obj->dvars;
        obj->dvars     = new_dvars;
        new_dvars      = NULL;
    } else {
        if (obj->dvars) {
            snmp_free_varbind(obj->dvars);
            obj->dvars = NULL;
        }
        if (obj->old_dvars) {
            snmp_free_varbind(obj->old_dvars);
            obj->old_dvars = NULL;
        }
    }

    if (need_cvars) {
        if ( obj->cvars )
            snmp_free_varbind( obj->cvars );
        obj->cvars = new_cvars;
        new_cvars  = NULL;
    } else {
        if (obj->cvars) {
            snmp_free_varbind(obj->cvars);
            obj->cvars = NULL;
        }
        if (obj->old_cvars) {
            snmp_free_varbind(obj->old_cvars);
            obj->old_cvars = NULL;
        }
    }

out:
    snmp_free_varbind(new_vars);
    snmp_free_varbind(new_dvars);
    snmp_free_varbind(new_cvars);
    expObject_release(obj);
    return;

query_failed:
    /*
     * Do not report the values from a previous sample as current values if
     *   the current values could not be retrieved. Keep the previous values
     *   if this sample must be discarded.
     */
    if (!obj->deleted && !expExpression_aborted(expr, config_gen))
        expObject_clearSamples(obj);
    goto out;
}

/*
 * Reads one persistent string token into buf. Returns 1 upon success, 0 if
 * there is no token and -1 if the token is invalid, does not fit in buf or
 * includes a NUL byte.
 */
int
expObject_read_str(char **linep, char *buf, size_t buf_size)
{
    const char *tok = *linep ? skip_white_const(*linep) : NULL;
    u_char     *str = NULL;
    size_t      len = 0;
    int         ret = -1;

    if (!tok || !*tok)
        return 0;
    *linep = read_config_read_octet_string(tok, &str, &len);
    if (str && len < buf_size && !memchr(str, '\0', len)) {
        memcpy(buf, str, len);
        buf[len] = '\0';
        ret = 1;
    }
    free(str);
    return ret;
}

char *
expObject_read_uint(char *line, unsigned int *valp, int *errp)
{
    char         *tok, *endp = NULL;
    unsigned long parsed;

    *valp = 0;
    if (!line) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    tok = skip_white(line);
    if (!tok || !isdigit((unsigned char)*tok)) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    errno = 0;
    parsed = strtoul(tok, &endp, 10);
    if (errno != 0 || endp == tok ||
        (*endp != '\0' && !isspace((unsigned char)*endp)) ||
        parsed > UINT_MAX) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    *valp = (unsigned int)parsed;
    return skip_white(endp);
}
