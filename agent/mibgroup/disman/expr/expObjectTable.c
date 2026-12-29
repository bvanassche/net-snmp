/*
 * DisMan Expression MIB:
 *    Implementation of the expExpressionObjectTable MIB interface
 * See 'expObject.c' for active behaviour of this table.
 *
 *  (Based on mib2c.table_data.conf output)
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include "utilities/iquery.h"
#include "disman/expr/expObject.h"
#include "disman/expr/expObjectTable.h"

#include <limits.h>

netsnmp_feature_require(table_tdata);
netsnmp_feature_require(table_tdata_delete_table);
#ifndef NETSNMP_NO_WRITE_SUPPORT
netsnmp_feature_require(iquery);
netsnmp_feature_require(iquery_pdu_session);
netsnmp_feature_require(check_vb_oid);
netsnmp_feature_require(check_vb_truthvalue);
netsnmp_feature_require(table_tdata_insert_row);
netsnmp_feature_require(table_tdata_remove_row);
#endif /* NETSNMP_NO_WRITE_SUPPORT */

static netsnmp_handler_registration *object_table_reg;


#ifndef NETSNMP_NO_WRITE_SUPPORT

static void
_expObject_clear_vars(netsnmp_variable_list **cur,
                      netsnmp_variable_list **old)
{
    if (*cur) {
        snmp_free_varbind(*cur);
        *cur = NULL;
    }
    if (*old) {
        snmp_free_varbind(*old);
        *old = NULL;
    }
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

#ifndef NETSNMP_NO_WRITE_SUPPORT
static void
_expObjectTable_cleanup_new_row(netsnmp_request_info *requests)
{
    netsnmp_request_info *request;

    for (request = requests; request; request = request->next) {
        netsnmp_table_request_info *tinfo;
        struct expObject *entry;
        netsnmp_tdata_row *row;

        tinfo = netsnmp_extract_table_info(request);
        if (!tinfo || !request->requestvb ||
            request->requestvb->type != ASN_INTEGER ||
            !request->requestvb->val.integer)
            continue;

        if (tinfo->colnum != COLUMN_EXPOBJECTENTRYSTATUS)
            continue;

        switch (*request->requestvb->val.integer) {
        case RS_CREATEANDGO:
        case RS_CREATEANDWAIT:
            entry = (struct expObject *)
                netsnmp_tdata_extract_entry(request);
            if (entry && !(entry->flags & EXP_OBJ_FLAG_VALID)) {
                row = (netsnmp_tdata_row *)netsnmp_tdata_extract_row(request);
                if (row) {
                    netsnmp_remove_tdata_row(request, row);
                    expObject_removeEntry(row);
                }
            }
            break;
        }
    }
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

/* Initializes the expObjectTable module */
void
init_expObjectTable(void)
{
    static oid   expObjectTable_oid[]   = { 1, 3, 6, 1, 2, 1, 90, 1, 2, 3 };
    size_t       expObjectTable_oid_len = OID_LENGTH(expObjectTable_oid);
    netsnmp_handler_registration    *reg;
    netsnmp_table_registration_info *table_info;
    int          rc;

    if (object_table_reg)
        return;

    /*
     * Ensure the expObject table container is available...
     */
    init_expObject_table_data();
    if (!expObject_table_data)
        return;

    /*
     * ... then set up the MIB interface to the expObjectTable
     */
#ifndef NETSNMP_NO_WRITE_SUPPORT
    reg = netsnmp_create_handler_registration("expObjectTable",
                                            expObjectTable_handler,
                                            expObjectTable_oid,
                                            expObjectTable_oid_len,
                                            HANDLER_CAN_RWRITE);
#else /* !NETSNMP_NO_WRITE_SUPPORT */
    reg = netsnmp_create_handler_registration("expObjectTable",
                                            expObjectTable_handler,
                                            expObjectTable_oid,
                                            expObjectTable_oid_len,
                                            HANDLER_CAN_RONLY);
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
    if (!reg)
        return;

    table_info = SNMP_MALLOC_TYPEDEF(netsnmp_table_registration_info);
    if (!table_info) {
        netsnmp_handler_registration_free(reg);
        return;
    }
    netsnmp_table_helper_add_indexes(table_info,
                                          /* index: expExpressionOwner */
                                     ASN_OCTET_STR,
                                          /* index: expExpressionName */
                                     ASN_OCTET_STR,
                                          /* index: expObjectIndex */
                                     ASN_UNSIGNED,
                                     0);

    table_info->min_column = COLUMN_EXPOBJECTID;
    table_info->max_column = COLUMN_EXPOBJECTENTRYSTATUS;

    /* Register this using the common expObject_table_data container */
    rc = netsnmp_tdata_register(reg, expObject_table_data, table_info);
    if (rc != SNMPERR_SUCCESS) {
        snmp_log(LOG_ERR,
                 "init_expObjectTable: netsnmp_tdata_register() returned %d\n",
                 rc);
        netsnmp_table_registration_info_free(table_info);
        return;
    }
    netsnmp_handler_owns_table_info(
        netsnmp_find_handler_by_name(reg, TABLE_HANDLER_NAME));
    object_table_reg = reg;
    expObject_register_table();
    DEBUGMSGTL(("disman:expr:init", "Expression Object Table container (%p)\n",
                                     expObject_table_data));
}

void
shutdown_expObjectTable(void)
{
    if (object_table_reg) {
        netsnmp_unregister_table(object_table_reg);
        object_table_reg = NULL;
        expObject_unregister_table();
    }
}

/** handles requests for the expObjectTable table */
int
expObjectTable_handler(netsnmp_mib_handler *handler,
                       netsnmp_handler_registration *reginfo,
                       netsnmp_agent_request_info *reqinfo,
                       netsnmp_request_info *requests)
{

    netsnmp_request_info       *request;
    netsnmp_table_request_info *tinfo;
    struct expObject           *entry;
#ifndef NETSNMP_NO_WRITE_SUPPORT
    netsnmp_tdata_row          *row;
    struct expExpression       *exp;
    char   expOwner[EXP_STR1_LEN+1];
    char   expName[ EXP_STR1_LEN+1];
    u_long objIndex;
    netsnmp_variable_list *vp;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
    long   ret;

    DEBUGMSGTL(("disman:expr:mib", "Expression Object Table handler (%d)\n",
                                    reqinfo->mode));
    switch (reqinfo->mode) {
        /*
         * Read-support (also covers GetNext requests)
         */
    case MODE_GET:
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;

            entry = (struct expObject *)netsnmp_tdata_extract_entry(request);
            tinfo = netsnmp_extract_table_info(request);
            if (!tinfo) {
                netsnmp_set_request_error(reqinfo, request, SNMP_ERR_GENERR);
                continue;
            }
            if (!entry || !(entry->flags & EXP_OBJ_FLAG_VALID)) {
                netsnmp_set_request_error(reqinfo, request, SNMP_NOSUCHINSTANCE);
                continue;
            }

            switch (tinfo->colnum) {
            case COLUMN_EXPOBJECTID:
                snmp_set_var_typed_value(request->requestvb, ASN_OBJECT_ID,
                              (u_char *) entry->expObjectID,
                                         entry->expObjectID_len*sizeof(oid));
                break;
            case COLUMN_EXPOBJECTIDWILDCARD:
                ret = (entry->flags & EXP_OBJ_FLAG_OWILD) ?
                           TV_TRUE : TV_FALSE;
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER, ret);
                break;
            case COLUMN_EXPOBJECTSAMPLETYPE:
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER,
                                           entry->expObjectSampleType);
                break;
            case COLUMN_EXPOBJECTDELTADISCONTINUITYID:
                /*
                 * "This object [and the next two] are instantiated only if
                 *  expObjectSampleType is 'deltaValue' or 'changedValue'"
                 */
                if ( entry->expObjectSampleType == EXPSAMPLETYPE_ABSOLUTE ) {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_NOSUCHINSTANCE);
                    continue;
                }
                snmp_set_var_typed_value(request->requestvb, ASN_OBJECT_ID,
                              (u_char *) entry->expObjDeltaD,
                                         entry->expObjDeltaD_len*sizeof(oid));
                break;
            case COLUMN_EXPOBJECTDISCONTINUITYIDWILDCARD:
                if ( entry->expObjectSampleType == EXPSAMPLETYPE_ABSOLUTE ) {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_NOSUCHINSTANCE);
                    continue;
                }
                ret = (entry->flags & EXP_OBJ_FLAG_DWILD) ?
                           TV_TRUE : TV_FALSE;
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER, ret);
                break;
            case COLUMN_EXPOBJECTDISCONTINUITYIDTYPE:
                if ( entry->expObjectSampleType == EXPSAMPLETYPE_ABSOLUTE ) {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_NOSUCHINSTANCE);
                    continue;
                }
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER,
                                           entry->expObjDiscontinuityType);
                break;
            case COLUMN_EXPOBJECTCONDITIONAL:
                snmp_set_var_typed_value(request->requestvb, ASN_OBJECT_ID,
                              (u_char *) entry->expObjCond,
                                         entry->expObjCond_len*sizeof(oid));
                break;
            case COLUMN_EXPOBJECTCONDITIONALWILDCARD:
		ret = (entry->flags & EXP_OBJ_FLAG_CWILD) ?
                           TV_TRUE : TV_FALSE;
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER, ret);
                break;
            case COLUMN_EXPOBJECTENTRYSTATUS:
                /* What would indicate 'notReady' ? */
                ret = (entry->flags & EXP_OBJ_FLAG_ACTIVE) ?
                          RS_ACTIVE : RS_NOTINSERVICE;
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER, ret);
                break;
            }
        }
        break;

#ifndef NETSNMP_NO_WRITE_SUPPORT
        /*
         * Write-support
         */
    case MODE_SET_RESERVE1:
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;

            entry = (struct expObject *)
                netsnmp_tdata_extract_entry(request);
            tinfo = netsnmp_extract_table_info(request);
            if (!tinfo) {
                netsnmp_set_request_error(reqinfo, request, SNMP_ERR_GENERR);
                return SNMP_ERR_NOERROR;
            }
            if (!entry && tinfo->indexes && expObject_table_data) {
                row = netsnmp_tdata_row_get_byidx(expObject_table_data,
                                                  tinfo->indexes);
                entry = (struct expObject *)netsnmp_tdata_row_entry(row);
            }
            if (entry && (entry->flags & EXP_OBJ_FLAG_FIXED)) {
                netsnmp_set_request_error(reqinfo, request,
                                          SNMP_ERR_NOTWRITABLE);
                return SNMP_ERR_NOERROR;
            }
            if (tinfo->indexes && tinfo->indexes->next_variable &&
                tinfo->indexes->val_len <= EXP_STR1_LEN &&
                tinfo->indexes->next_variable->val_len <= EXP_STR1_LEN) {
                memset(expOwner, 0, sizeof(expOwner));
                if (tinfo->indexes->val_len > 0 && tinfo->indexes->val.string)
                    memcpy(expOwner, tinfo->indexes->val.string,
                           tinfo->indexes->val_len);
                memset(expName, 0, sizeof(expName));
                if (tinfo->indexes->next_variable->val_len > 0 &&
                    tinfo->indexes->next_variable->val.string)
                    memcpy(expName, tinfo->indexes->next_variable->val.string,
                           tinfo->indexes->next_variable->val_len);
                exp = expExpression_getEntry(expOwner, expName);
                if (exp && (exp->flags & EXP_FLAG_FIXED)) {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_ERR_NOTWRITABLE);
                    return SNMP_ERR_NOERROR;
                }
            }

            switch (tinfo->colnum) {
            case COLUMN_EXPOBJECTID:
            case COLUMN_EXPOBJECTDELTADISCONTINUITYID:
            case COLUMN_EXPOBJECTCONDITIONAL:
                ret = netsnmp_check_vb_oid(request->requestvb);
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;

            case COLUMN_EXPOBJECTIDWILDCARD:
            case COLUMN_EXPOBJECTDISCONTINUITYIDWILDCARD:
            case COLUMN_EXPOBJECTCONDITIONALWILDCARD:
                ret = netsnmp_check_vb_truthvalue(request->requestvb);
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;

            case COLUMN_EXPOBJECTSAMPLETYPE:
            case COLUMN_EXPOBJECTDISCONTINUITYIDTYPE:
                ret = netsnmp_check_vb_int_range(request->requestvb, 1, 3);
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;

            case COLUMN_EXPOBJECTENTRYSTATUS:
                ret = netsnmp_check_vb_rowstatus(request->requestvb,
                          (entry ? RS_ACTIVE : RS_NONEXISTENT));
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            default:
                netsnmp_set_request_error(reqinfo, request,
                                          SNMP_ERR_NOTWRITABLE);
                return SNMP_ERR_NOERROR;
            }
        }
        break;

    case MODE_SET_RESERVE2:
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;

            tinfo = netsnmp_extract_table_info(request);
            if (!tinfo) {
                netsnmp_set_request_error(reqinfo, request, SNMP_ERR_GENERR);
                return SNMP_ERR_NOERROR;
            }

            switch (tinfo->colnum) {
            case COLUMN_EXPOBJECTENTRYSTATUS:
                switch (*request->requestvb->val.integer) {
                case RS_CREATEANDGO:
                case RS_CREATEANDWAIT:
                    if (netsnmp_tdata_extract_entry(request))
                        break;
                    if (!tinfo || !tinfo->indexes ||
                        !tinfo->indexes->next_variable ||
                        !tinfo->indexes->next_variable->next_variable ||
                        !tinfo->indexes->next_variable->next_variable->val.integer ||
                        tinfo->indexes->val_len > EXP_STR1_LEN ||
                        tinfo->indexes->next_variable->val_len == 0 ||
                        tinfo->indexes->next_variable->val_len > EXP_STR1_LEN ||
                        (tinfo->indexes->val_len > 0 &&
                         (!tinfo->indexes->val.string ||
                          memchr(tinfo->indexes->val.string, '\0',
                                 tinfo->indexes->val_len) != NULL)) ||
                        !tinfo->indexes->next_variable->val.string ||
                        memchr(tinfo->indexes->next_variable->val.string, '\0',
                               tinfo->indexes->next_variable->val_len) != NULL) {
                        netsnmp_set_request_error(reqinfo, request,
                                                  SNMP_ERR_NOCREATION);
                        return SNMP_ERR_NOERROR;
                    }
                    vp = tinfo->indexes->next_variable->next_variable;
                    objIndex = (u_long)*vp->val.integer;
                    if (objIndex < 1
#if ULONG_MAX > 0xffffffffUL
                        || objIndex > 0xffffffffUL
#endif
                        ) {
                        netsnmp_set_request_error(reqinfo, request,
                                                  SNMP_ERR_NOCREATION);
                        return SNMP_ERR_NOERROR;
                    }
                    /*
                     * Create an (empty) new row structure
                     */
                    memset(expOwner, 0, sizeof(expOwner));
                    if (tinfo->indexes->val_len > 0)
                        memcpy(expOwner, tinfo->indexes->val.string,
                                         tinfo->indexes->val_len);
                    memset(expName,  0, sizeof(expName));
                    memcpy(expName,
                           tinfo->indexes->next_variable->val.string,
                           tinfo->indexes->next_variable->val_len);
                    if (strcmp(expOwner, "snmpd.conf") == 0 ||
                        strcmp(expOwner, "_snmpd") == 0) {
                        netsnmp_set_request_error(reqinfo, request,
                                                  SNMP_ERR_NOACCESS);
                        return SNMP_ERR_NOERROR;
                    }
                    exp = expExpression_getEntry(expOwner, expName);
                    if (exp && (exp->flags & EXP_FLAG_FIXED)) {
                        netsnmp_set_request_error(reqinfo, request,
                                                  SNMP_ERR_NOTWRITABLE);
                        return SNMP_ERR_NOERROR;
                    }

                    row = expObject_createRow(expOwner, expName, objIndex, 0);
                    if (!row) {
                        netsnmp_set_request_error(reqinfo, request,
                                                  SNMP_ERR_RESOURCEUNAVAILABLE);
                        return SNMP_ERR_NOERROR;
                    }
                    netsnmp_insert_tdata_row( request, row );
                }
            }
        }
        break;

    case MODE_SET_FREE:
        _expObjectTable_cleanup_new_row(requests);
        break;

    case MODE_SET_ACTION:
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;

            tinfo = netsnmp_extract_table_info(request);
            entry = (struct expObject *)
                    netsnmp_tdata_extract_entry(request);
            if (!entry && tinfo && tinfo->indexes) {
                row = netsnmp_tdata_row_get_byidx(expObject_table_data,
                                                  tinfo->indexes);
                entry = (struct expObject *)netsnmp_tdata_row_entry(row);
            }
            if (!entry && (!tinfo ||
                           tinfo->colnum != COLUMN_EXPOBJECTENTRYSTATUS ||
                           *request->requestvb->val.integer != RS_DESTROY)) {
                /*
                 * New rows must be created via the RowStatus column
                 */
                netsnmp_set_request_error(reqinfo, request,
                                          SNMP_ERR_NOCREATION);
                                      /* or inconsistentName? */
                return SNMP_ERR_NOERROR;

            }
        }
        netsnmp_iquery_stage_pdu_sessions(reqinfo, requests,
                                          COLUMN_EXPOBJECTENTRYSTATUS, 0);
        break;

    case MODE_SET_UNDO:
        _expObjectTable_cleanup_new_row(requests);
        break;

    case MODE_SET_COMMIT:
        /*
         * All these assignments are "unfailable", so it's
         *  (reasonably) safe to apply them in the Commit phase
         */
        ret = 0;  /* Flag to re-check expExpressionPrefix settings */
        for (request = requests; request; request = request->next) {
            int req_ret = 0;
            int was_active;

            if (request->processed)
                continue;

            /*
             * Sibling varbinds in the same SET (such as versionUpdateConfig)
             * can invoke free_expression() and delete rows before trailing
             * expObjectTable varbinds commit, so re-resolve by index instead
             * of dereferencing cached TABLE_TDATA_ROW pointers.
             */
            tinfo = netsnmp_extract_table_info(request);
            if (!tinfo || !tinfo->indexes)
                continue;
            row = netsnmp_tdata_row_get_byidx(expObject_table_data,
                                              tinfo->indexes);
            entry = (struct expObject *)netsnmp_tdata_row_entry(row);
            if (!entry)
                continue;
            was_active = (entry->flags & EXP_OBJ_FLAG_ACTIVE) != 0;

            if (tinfo->colnum != COLUMN_EXPOBJECTENTRYSTATUS ||
                *request->requestvb->val.integer != RS_DESTROY) {
                exp = expExpression_getEntry(entry->expOwner, entry->expName);
                if (exp && !(exp->flags & EXP_FLAG_FIXED)) {
                    netsnmp_session *prev_session = exp->session;
                    long             prev_flags = exp->flags;
                    int              same_caller =
                        (prev_session && reqinfo->asp && reqinfo->asp->pdu &&
                         netsnmp_iquery_pdu_matches_session(reqinfo->asp->pdu,
                                                            prev_session));

                    netsnmp_iquery_update_pdu_session(
                        request, &exp->session,
                        reqinfo->asp ? reqinfo->asp->pdu : NULL,
                        &exp->flags, EXP_FLAG_OWN_SESSION,
                        EXP_FLAG_NO_OWNER);
                    exp->flags &= ~EXP_FLAG_DEF_SESSION;
                    if (((exp->flags ^ prev_flags) & EXP_FLAG_NO_OWNER) ||
                        (exp->session != prev_session && !same_caller)) {
                        expExpression_clearSamples(exp);
                        if (exp->flags & EXP_FLAG_NO_OWNER) {
                            expExpression_disable(exp);
                        } else if ((exp->flags & (EXP_FLAG_ACTIVE | EXP_FLAG_VALID)) ==
                                   (EXP_FLAG_ACTIVE | EXP_FLAG_VALID) &&
                                   exp->expDeltaInterval > 0) {
                            expExpression_enable_deferred(exp);
                        }
                    } else if (!(tinfo->colnum == COLUMN_EXPOBJECTENTRYSTATUS &&
                                 *request->requestvb->val.integer == RS_CREATEANDWAIT) &&
                               (was_active ||
                                (tinfo->colnum == COLUMN_EXPOBJECTENTRYSTATUS &&
                                 (*request->requestvb->val.integer == RS_ACTIVE ||
                                  *request->requestvb->val.integer == RS_CREATEANDGO)))) {
                        exp->config_gen++;
                        expExpression_resetTemporal(exp);
                    }
                }
            }

            switch (tinfo->colnum) {
            case COLUMN_EXPOBJECTID:
                memset(entry->expObjectID, 0, sizeof(entry->expObjectID));
                memcpy(entry->expObjectID, request->requestvb->val.string,
                                           request->requestvb->val_len);
                entry->expObjectID_len = request->requestvb->val_len/sizeof(oid);
                _expObject_clear_vars(&entry->vars, &entry->old_vars);
                _expObject_clear_vars(&entry->dvars, &entry->old_dvars);
                _expObject_clear_vars(&entry->cvars, &entry->old_cvars);
                if (was_active) {
                    if (entry->flags & EXP_OBJ_FLAG_OWILD)
                        req_ret |= 1;
                    req_ret |= 2;
                }
                break;
            case COLUMN_EXPOBJECTIDWILDCARD:
                if (*request->requestvb->val.integer == TV_TRUE)
                    entry->flags |=  EXP_OBJ_FLAG_OWILD;
                else
                    entry->flags &= ~EXP_OBJ_FLAG_OWILD;
                _expObject_clear_vars(&entry->vars, &entry->old_vars);
                _expObject_clear_vars(&entry->dvars, &entry->old_dvars);
                _expObject_clear_vars(&entry->cvars, &entry->old_cvars);
                if (was_active)
                    req_ret |= 3;
                break;
            case COLUMN_EXPOBJECTSAMPLETYPE:
                entry->expObjectSampleType = *request->requestvb->val.integer;
                _expObject_clear_vars(&entry->vars, &entry->old_vars);
                _expObject_clear_vars(&entry->dvars, &entry->old_dvars);
                _expObject_clear_vars(&entry->cvars, &entry->old_cvars);
                if (was_active)
                    req_ret |= 2;
                break;
            case COLUMN_EXPOBJECTDELTADISCONTINUITYID:
                memset(entry->expObjDeltaD, 0, sizeof(entry->expObjDeltaD));
                memcpy(entry->expObjDeltaD, request->requestvb->val.string,
                                            request->requestvb->val_len);
                entry->expObjDeltaD_len = request->requestvb->val_len/sizeof(oid);
                expObject_update_ddisc_flag(entry);
                _expObject_clear_vars(&entry->vars, &entry->old_vars);
                _expObject_clear_vars(&entry->dvars, &entry->old_dvars);
                if (was_active)
                    req_ret |= 2;
                break;
            case COLUMN_EXPOBJECTDISCONTINUITYIDWILDCARD:
                if (*request->requestvb->val.integer == TV_TRUE)
                    entry->flags |=  EXP_OBJ_FLAG_DWILD;
                else
                    entry->flags &= ~EXP_OBJ_FLAG_DWILD;
                _expObject_clear_vars(&entry->vars, &entry->old_vars);
                _expObject_clear_vars(&entry->dvars, &entry->old_dvars);
                if (was_active)
                    req_ret |= 2;
                break;
            case COLUMN_EXPOBJECTDISCONTINUITYIDTYPE:
                entry->expObjDiscontinuityType =
                           *request->requestvb->val.integer;
                _expObject_clear_vars(&entry->vars, &entry->old_vars);
                _expObject_clear_vars(&entry->dvars, &entry->old_dvars);
                if (was_active)
                    req_ret |= 2;
                break;
            case COLUMN_EXPOBJECTCONDITIONAL:
                memset(entry->expObjCond, 0, sizeof(entry->expObjCond));
                memcpy(entry->expObjCond, request->requestvb->val.string,
                                          request->requestvb->val_len);
                entry->expObjCond_len = request->requestvb->val_len/sizeof(oid);
                _expObject_clear_vars(&entry->cvars, &entry->old_cvars);
                if (was_active)
                    req_ret |= 2;
                break;
            case COLUMN_EXPOBJECTCONDITIONALWILDCARD:
                if (*request->requestvb->val.integer == TV_TRUE)
                    entry->flags |=  EXP_OBJ_FLAG_CWILD;
                else
                    entry->flags &= ~EXP_OBJ_FLAG_CWILD;
                _expObject_clear_vars(&entry->cvars, &entry->old_cvars);
                if (was_active)
                    req_ret |= 2;
                break;
            case COLUMN_EXPOBJECTENTRYSTATUS:
                switch (*request->requestvb->val.integer) {
                case RS_ACTIVE:
                    entry->flags |= EXP_OBJ_FLAG_ACTIVE;
                    req_ret |= 3;
                    break;
                case RS_NOTINSERVICE:
                    entry->flags &= ~EXP_OBJ_FLAG_ACTIVE;
                    _expObject_clear_vars(&entry->vars, &entry->old_vars);
                    _expObject_clear_vars(&entry->dvars, &entry->old_dvars);
                    _expObject_clear_vars(&entry->cvars, &entry->old_cvars);
                    if (was_active)
                        req_ret |= 3;
                    break;
                case RS_CREATEANDGO:
                    entry->flags |= EXP_OBJ_FLAG_ACTIVE;
                    entry->flags |= EXP_OBJ_FLAG_VALID;
                    req_ret |= 3;
                    break;
                case RS_CREATEANDWAIT:
                    entry->flags |= EXP_OBJ_FLAG_VALID;
                    break;

                case RS_DESTROY:
                    if (entry->flags & EXP_OBJ_FLAG_PREFIX)
                        req_ret |= 3;
                    else if (was_active)
                        req_ret |= 2;
                    strlcpy(expOwner, entry->expOwner, sizeof(expOwner));
                    strlcpy(expName, entry->expName, sizeof(expName));
                    netsnmp_remove_tdata_row(request, row);
                    expObject_removeEntry(row);
                    exp = expExpression_getEntry(expOwner, expName);
                    if (was_active && exp) {
                        exp->config_gen++;
                        expExpression_resetTemporal(exp);
                    }
                    entry = NULL;
                }
            }
            if (req_ret) {
                netsnmp_data_list *node =
                    netsnmp_create_data_list("exp_obj_commit_ret",
                                             (void *)(uintptr_t)req_ret, NULL);

                if (node) {
                    netsnmp_request_add_list_data(request, node);
                    ret |= req_ret;
                } else if (tinfo->indexes && tinfo->indexes->next_variable &&
                           tinfo->indexes->val_len <= EXP_STR1_LEN &&
                           tinfo->indexes->next_variable->val_len <= EXP_STR1_LEN) {
                    memset(expOwner, 0, sizeof(expOwner));
                    if (tinfo->indexes->val_len > 0 &&
                        tinfo->indexes->val.string)
                        memcpy(expOwner, tinfo->indexes->val.string,
                               tinfo->indexes->val_len);
                    memset(expName, 0, sizeof(expName));
                    if (tinfo->indexes->next_variable->val_len > 0 &&
                        tinfo->indexes->next_variable->val.string)
                        memcpy(expName,
                               tinfo->indexes->next_variable->val.string,
                               tinfo->indexes->next_variable->val_len);
                    if (req_ret & 1)
                        expExpression_updatePrefix(expOwner, expName);
                    if (req_ret & 2) {
                        exp = expExpression_getEntry(expOwner, expName);
                        if (exp &&
                            (exp->flags & (EXP_FLAG_ACTIVE | EXP_FLAG_VALID)) ==
                            (EXP_FLAG_ACTIVE | EXP_FLAG_VALID) &&
                            !(exp->flags & EXP_FLAG_NO_OWNER) &&
                            exp->expDeltaInterval > 0)
                            expExpression_enable_deferred(exp);
                    }
                }
            }
        }

        if (ret) {
            for (request = requests; request; request = request->next) {
                uintptr_t pflag;

                if (request->processed)
                    continue;
                pflag = (uintptr_t)netsnmp_request_get_list_data(
                    request, "exp_obj_commit_ret");
                if (!pflag)
                    continue;
                tinfo = netsnmp_extract_table_info(request);
                if (!tinfo || !tinfo->indexes || !tinfo->indexes->next_variable ||
                    tinfo->indexes->val_len > EXP_STR1_LEN ||
                    tinfo->indexes->next_variable->val_len > EXP_STR1_LEN)
                    continue;
                memset(expOwner, 0, sizeof(expOwner));
                if (tinfo->indexes->val_len > 0 && tinfo->indexes->val.string)
                    memcpy(expOwner, tinfo->indexes->val.string,
                           tinfo->indexes->val_len);
                memset(expName, 0, sizeof(expName));
                if (tinfo->indexes->next_variable->val_len > 0 &&
                    tinfo->indexes->next_variable->val.string)
                    memcpy(expName, tinfo->indexes->next_variable->val.string,
                           tinfo->indexes->next_variable->val_len);
                if (pflag & 1)
                    expExpression_updatePrefix(expOwner, expName);
                if (pflag & 2) {
                    exp = expExpression_getEntry(expOwner, expName);
                    if (exp &&
                        (exp->flags & (EXP_FLAG_ACTIVE | EXP_FLAG_VALID)) ==
                        (EXP_FLAG_ACTIVE | EXP_FLAG_VALID) &&
                        !(exp->flags & EXP_FLAG_NO_OWNER) &&
                        exp->expDeltaInterval > 0)
                        expExpression_enable_deferred(exp);
                }
            }
        }
        snmp_store_needed(NULL);
        break;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
    }
    DEBUGMSGTL(("disman:expr:mib", "Expression Object handler - done \n"));
    return SNMP_ERR_NOERROR;
}
