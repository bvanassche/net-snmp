/*
 * DisMan Expression MIB:
 *    Implementation of the expExpressionTable MIB interface
 * See 'expExpression.c' for active behaviour of this table.
 *
 *  (Based on mib2c.table_data.conf output)
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include "utilities/iquery.h"
#include "disman/expr/expExpression.h"
#include "disman/expr/expExpressionTable.h"
#include "disman/expr/expObject.h"

netsnmp_feature_require(iquery);
netsnmp_feature_require(table_tdata);
netsnmp_feature_require(table_tdata_delete_table);
#ifndef NETSNMP_NO_WRITE_SUPPORT
netsnmp_feature_require(check_vb_type_and_max_size);
netsnmp_feature_require(table_tdata_insert_row);
netsnmp_feature_require(table_tdata_remove_row);
netsnmp_feature_require(iquery_pdu_session);
#endif /* NETSNMP_NO_WRITE_SUPPORT */

static Netsnmp_Node_Handler expExpressionTable_handler;

static netsnmp_handler_registration *expr_table_reg;

#ifndef NETSNMP_NO_WRITE_SUPPORT
static void
_expExpressionTable_cleanup_new_row(netsnmp_request_info *requests)
{
    netsnmp_request_info *request;

    for (request = requests; request; request = request->next) {
        netsnmp_table_request_info *tinfo;
        struct expExpression *entry;
        netsnmp_tdata_row *row;

        tinfo = netsnmp_extract_table_info(request);
        if (!tinfo || !request->requestvb ||
            request->requestvb->type != ASN_INTEGER ||
            !request->requestvb->val.integer)
            continue;

        if (tinfo->colnum != COLUMN_EXPEXPRESSIONENTRYSTATUS)
            continue;

        switch (*request->requestvb->val.integer) {
        case RS_CREATEANDGO:
        case RS_CREATEANDWAIT:
            entry = (struct expExpression *)
                netsnmp_tdata_extract_entry(request);
            if (entry && !(entry->flags & EXP_FLAG_VALID)) {
                row = (netsnmp_tdata_row *)netsnmp_tdata_extract_row(request);
                if (row) {
                    netsnmp_remove_tdata_row(request, row);
                    expExpression_removeEntry(row);
                }
            }
            break;
        }
    }
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

/* Initializes the expExpressionTable module */
void
init_expExpressionTable(void)
{
    static oid  expExpressionTable_oid[]   = { 1, 3, 6, 1, 2, 1, 90, 1, 2, 1 };
    size_t      expExpressionTable_oid_len = OID_LENGTH(expExpressionTable_oid);
    netsnmp_handler_registration    *reg;
    netsnmp_table_registration_info *table_info;
    int         rc;

    if (expr_table_reg)
        return;

    /*
     * Ensure the expression table container is available...
     */
    init_expr_table_data();
    if (!expr_table_data)
        return;

    /*
     * ... then set up the MIB interface to the expExpressionTable slice
     */
#ifndef NETSNMP_NO_WRITE_SUPPORT
    reg = netsnmp_create_handler_registration("expExpressionTable",
                                            expExpressionTable_handler,
                                            expExpressionTable_oid,
                                            expExpressionTable_oid_len,
                                            HANDLER_CAN_RWRITE);
#else /* !NETSNMP_NO_WRITE_SUPPORT */
    reg = netsnmp_create_handler_registration("expExpressionTable",
                                            expExpressionTable_handler,
                                            expExpressionTable_oid,
                                            expExpressionTable_oid_len,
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
                                     0);

    table_info->min_column = COLUMN_EXPEXPRESSION;
    table_info->max_column = COLUMN_EXPEXPRESSIONENTRYSTATUS;

    /* Register this using the (common) expr_table_data container */
    rc = netsnmp_tdata_register(reg, expr_table_data, table_info);
    if (rc != SNMPERR_SUCCESS) {
        snmp_log(LOG_ERR,
                 "init_expExpressionTable: netsnmp_tdata_register() returned %d\n",
                 rc);
        netsnmp_table_registration_info_free(table_info);
        return;
    }
    netsnmp_handler_owns_table_info(
        netsnmp_find_handler_by_name(reg, TABLE_HANDLER_NAME));
    expr_table_reg = reg;
    expExpression_register_table();
    DEBUGMSGTL(("disman:expr:init", "Expression Table container (%p)\n",
                                     expr_table_data));
}

void
shutdown_expExpressionTable(void)
{
    if (expr_table_reg) {
        netsnmp_unregister_table(expr_table_reg);
        expr_table_reg = NULL;
        expExpression_unregister_table();
    }
}

/** handles requests for the expExpressionTable table */
int
expExpressionTable_handler(netsnmp_mib_handler *handler,
                           netsnmp_handler_registration *reginfo,
                           netsnmp_agent_request_info *reqinfo,
                           netsnmp_request_info *requests)
{

    netsnmp_request_info       *request;
    netsnmp_table_request_info *tinfo;
    struct expExpression       *entry;
#ifndef NETSNMP_NO_WRITE_SUPPORT
    netsnmp_tdata_row          *row;
    char   expOwner[EXP_STR1_LEN+1];
    char   expName[ EXP_STR1_LEN+1];
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
    long   ret;

    DEBUGMSGTL(("disman:expr:mib", "Expression Table handler (%d)\n",
                                    reqinfo->mode));

    switch (reqinfo->mode) {
        /*
         * Read-support (also covers GetNext requests)
         */
    case MODE_GET:
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;

            entry = (struct expExpression *)
                    netsnmp_tdata_extract_entry(request);
            tinfo = netsnmp_extract_table_info(request);
            if (!tinfo) {
                netsnmp_set_request_error(reqinfo, request, SNMP_ERR_GENERR);
                continue;
            }
            if (!entry || !(entry->flags & EXP_FLAG_VALID)) {
                netsnmp_set_request_error(reqinfo, request, SNMP_NOSUCHINSTANCE);
                continue;
            }

            switch (tinfo->colnum) {
            case COLUMN_EXPEXPRESSION:
                snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                (u_char*)entry->expExpression,
                                  strlen(entry->expExpression));
                break;
            case COLUMN_EXPEXPRESSIONVALUETYPE:
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER,
                                           entry->expValueType);
                break;
            case COLUMN_EXPEXPRESSIONCOMMENT:
                snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                (u_char*)entry->expComment,
                                  strlen(entry->expComment));
                break;
            case COLUMN_EXPEXPRESSIONDELTAINTERVAL:
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER,
                                           entry->expDeltaInterval);
                break;
            case COLUMN_EXPEXPRESSIONPREFIX:
                /*
                 * XXX - Need to search expObjectTable for a suitable OID
                 */
                /*
                 * Empty OIDs (len=0) are converted into .0.0
                 *   by the SNMP library automatically :-(
                 */
                if ( entry->expPrefix_len ) {
                    snmp_set_var_typed_value(request->requestvb, ASN_OBJECT_ID,
                              (u_char *) entry->expPrefix,
                                         entry->expPrefix_len*sizeof(oid));
                } else {
                    /* XXX - possibly not needed */
                    request->requestvb->type    = ASN_OBJECT_ID;
                    request->requestvb->val_len = 0;
                }
                break;
            case COLUMN_EXPEXPRESSIONERRORS:
                snmp_set_var_typed_integer(request->requestvb, ASN_COUNTER,
                                           entry->expErrorCount);
                break;
            case COLUMN_EXPEXPRESSIONENTRYSTATUS:
                /* What would indicate 'notReady' ? */
                ret = (entry->flags & EXP_FLAG_ACTIVE) ?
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

            entry = (struct expExpression *)
                netsnmp_tdata_extract_entry(request);
            tinfo = netsnmp_extract_table_info(request);
            if (!tinfo) {
                netsnmp_set_request_error(reqinfo, request, SNMP_ERR_GENERR);
                return SNMP_ERR_NOERROR;
            }
            if (!entry && tinfo->indexes && expr_table_data) {
                row = netsnmp_tdata_row_get_byidx(expr_table_data,
                                                  tinfo->indexes);
                entry = (struct expExpression *)netsnmp_tdata_row_entry(row);
            }
            if (entry && (entry->flags & EXP_FLAG_FIXED)) {
                netsnmp_set_request_error(reqinfo, request,
                                          SNMP_ERR_NOTWRITABLE);
                return SNMP_ERR_NOERROR;
            }

            switch (tinfo->colnum) {
            case COLUMN_EXPEXPRESSION:
                ret = netsnmp_check_vb_type_and_max_size(
                          request->requestvb, ASN_OCTET_STR, EXP_STR3_LEN);
                /* XXX - check new expression is syntactically valid */
                if (ret == SNMP_ERR_NOERROR && request->requestvb->val_len == 0)
                    ret = SNMP_ERR_WRONGLENGTH;
                if (ret == SNMP_ERR_NOERROR &&
                    request->requestvb->val_len > 0 &&
                    (!request->requestvb->val.string ||
                     memchr(request->requestvb->val.string, '\0',
                            request->requestvb->val_len) != NULL))
                    ret = SNMP_ERR_WRONGVALUE;
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_EXPEXPRESSIONVALUETYPE:
                ret = netsnmp_check_vb_int_range(request->requestvb, 1, 8);
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_EXPEXPRESSIONCOMMENT:
                ret = netsnmp_check_vb_type_and_max_size(
                          request->requestvb, ASN_OCTET_STR, EXP_STR2_LEN);
                if (ret == SNMP_ERR_NOERROR &&
                    request->requestvb->val_len > 0 &&
                    (!request->requestvb->val.string ||
                     memchr(request->requestvb->val.string, '\0',
                            request->requestvb->val_len) != NULL))
                    ret = SNMP_ERR_WRONGVALUE;
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_EXPEXPRESSIONDELTAINTERVAL:
                ret = netsnmp_check_vb_int_range(request->requestvb, 0, 86400);
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_EXPEXPRESSIONENTRYSTATUS:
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
            case COLUMN_EXPEXPRESSIONENTRYSTATUS:
                switch (*request->requestvb->val.integer) {
                case RS_CREATEANDGO:
                case RS_CREATEANDWAIT:
                    if (netsnmp_tdata_extract_entry(request))
                        break;
                    if (!tinfo || !tinfo->indexes ||
                        !tinfo->indexes->next_variable ||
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

                    row = expExpression_createRow(expOwner, expName, 0);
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
        _expExpressionTable_cleanup_new_row(requests);
        break;

    case MODE_SET_ACTION:
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;

            tinfo = netsnmp_extract_table_info(request);
            entry = (struct expExpression *)
                    netsnmp_tdata_extract_entry(request);
            if (!entry && tinfo && tinfo->indexes) {
                row = netsnmp_tdata_row_get_byidx(expr_table_data,
                                                  tinfo->indexes);
                entry = (struct expExpression *)netsnmp_tdata_row_entry(row);
            }
            if (!entry && (!tinfo ||
                           tinfo->colnum != COLUMN_EXPEXPRESSIONENTRYSTATUS ||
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
                                          COLUMN_EXPEXPRESSIONENTRYSTATUS, 0);
        break;

    case MODE_SET_UNDO:
        _expExpressionTable_cleanup_new_row(requests);
        break;

    case MODE_SET_COMMIT:
        /*
         * All these assignments are "unfailable", so it's
         *  (reasonably) safe to apply them in the Commit phase
         */
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;

            /*
             * expExpression_enable() runs expExpression_getData()
             * synchronously and internal queries may delete any row in
             * expr_table_data mid-PDU, so re-resolve by index instead of
             * dereferencing cached TABLE_TDATA_ROW pointers.
             */
            tinfo = netsnmp_extract_table_info(request);
            if (!tinfo || !tinfo->indexes)
                continue;
            row = netsnmp_tdata_row_get_byidx(expr_table_data,
                                              tinfo->indexes);
            entry = (struct expExpression *)netsnmp_tdata_row_entry(row);
            if (!entry)
                continue;

            if (tinfo->colnum != COLUMN_EXPEXPRESSIONENTRYSTATUS ||
                *request->requestvb->val.integer != RS_DESTROY) {
                netsnmp_session *prev_session = entry->session;
                long             prev_flags = entry->flags;
                int              same_caller =
                    (prev_session && reqinfo->asp && reqinfo->asp->pdu &&
                     netsnmp_iquery_pdu_matches_session(reqinfo->asp->pdu,
                                                        prev_session));

                netsnmp_iquery_update_pdu_session(request,
                                                  &entry->session,
                                                  reqinfo->asp ?
                                                  reqinfo->asp->pdu : NULL,
                                                  &entry->flags,
                                                  EXP_FLAG_OWN_SESSION,
                                                  EXP_FLAG_NO_OWNER);
                entry->flags &= ~EXP_FLAG_DEF_SESSION;
                if (((entry->flags ^ prev_flags) & EXP_FLAG_NO_OWNER) ||
                    (entry->session != prev_session && !same_caller)) {
                    expExpression_clearSamples(entry);
                    if (entry->flags & EXP_FLAG_NO_OWNER) {
                        expExpression_disable(entry);
                    } else if ((entry->flags & (EXP_FLAG_ACTIVE | EXP_FLAG_VALID)) ==
                               (EXP_FLAG_ACTIVE | EXP_FLAG_VALID) &&
                               entry->expDeltaInterval > 0 &&
                               !(tinfo->colnum == COLUMN_EXPEXPRESSIONDELTAINTERVAL &&
                                 *request->requestvb->val.integer == 0) &&
                               !(tinfo->colnum == COLUMN_EXPEXPRESSIONENTRYSTATUS &&
                                 *request->requestvb->val.integer == RS_NOTINSERVICE)) {
                        expExpression_enable_deferred(entry);
                    }
                }
            }

            switch (tinfo->colnum) {
            case COLUMN_EXPEXPRESSION:
                memset(entry->expExpression, 0, EXP_STR3_LEN+1);
                memcpy(entry->expExpression,
                       request->requestvb->val.string,
                       request->requestvb->val_len);
                entry->config_gen++;
                expExpression_resetTemporal(entry);
                expExpression_updatePrefix(entry->expOwner, entry->expName);
                if ((entry->flags & (EXP_FLAG_ACTIVE | EXP_FLAG_VALID)) ==
                    (EXP_FLAG_ACTIVE | EXP_FLAG_VALID) &&
                    !(entry->flags & EXP_FLAG_NO_OWNER) &&
                    entry->expDeltaInterval > 0)
                    expExpression_enable_deferred(entry);
                break;
            case COLUMN_EXPEXPRESSIONVALUETYPE:
                entry->expValueType = *request->requestvb->val.integer;
                entry->config_gen++;
                if ((entry->flags & (EXP_FLAG_ACTIVE | EXP_FLAG_VALID)) ==
                    (EXP_FLAG_ACTIVE | EXP_FLAG_VALID) &&
                    !(entry->flags & EXP_FLAG_NO_OWNER) &&
                    entry->expDeltaInterval > 0)
                    expExpression_enable_deferred(entry);
                break;
            case COLUMN_EXPEXPRESSIONCOMMENT:
                memset(entry->expComment, 0, EXP_STR2_LEN+1);
                memcpy(entry->expComment,
                       request->requestvb->val.string,
                       request->requestvb->val_len);
                break;
            case COLUMN_EXPEXPRESSIONDELTAINTERVAL:
                entry->expDeltaInterval = *request->requestvb->val.integer;
                if ((entry->flags & (EXP_FLAG_ACTIVE | EXP_FLAG_VALID)) ==
                    (EXP_FLAG_ACTIVE | EXP_FLAG_VALID)) {
                    if (entry->expDeltaInterval)
                        expExpression_enable(entry);
                    else {
                        expExpression_disable(entry);
                        expExpression_clearSamples(entry);
                    }
                }
                break;
            case COLUMN_EXPEXPRESSIONENTRYSTATUS:
                switch (*request->requestvb->val.integer) {
                case RS_ACTIVE:
                    entry->flags |= EXP_FLAG_ACTIVE;
                    expExpression_updatePrefix(entry->expOwner, entry->expName);
                    expExpression_enable( entry );
                    break;
                case RS_NOTINSERVICE:
                    entry->flags &= ~EXP_FLAG_ACTIVE;
                    expExpression_disable( entry );
                    expExpression_clearSamples( entry );
                    break;
                case RS_CREATEANDGO:
                    entry->flags |= EXP_FLAG_ACTIVE;
                    entry->flags |= EXP_FLAG_VALID;
                    expExpression_updatePrefix(entry->expOwner, entry->expName);
                    expExpression_enable( entry );
                    break;
                case RS_CREATEANDWAIT:
                    entry->flags |= EXP_FLAG_VALID;
                    expExpression_updatePrefix(entry->expOwner, entry->expName);
                    break;

                case RS_DESTROY:
                    {
                        netsnmp_tdata_row *orow;
                        char delOwner[EXP_STR1_LEN + 1];
                        char delName[EXP_STR1_LEN + 1];

                        strlcpy(delOwner, entry->expOwner, sizeof(delOwner));
                        strlcpy(delName, entry->expName, sizeof(delName));
                        netsnmp_remove_tdata_row(request, row);
                        expExpression_removeEntry(row);
                        entry = NULL;
                        while ((orow = expObject_getFirst(delOwner, delName)) !=
                               NULL)
                            expObject_removeEntry(orow);
                    }
                }
            }
        }
        snmp_store_needed(NULL);
        break;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
    }
    DEBUGMSGTL(("disman:expr:mib", "Expression Table handler - done \n"));
    return SNMP_ERR_NOERROR;
}
