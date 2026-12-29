/*
 * DisMan Event MIB:
 *     Implementation of the mteEventTable MIB interface
 * See 'mteEvent.c' for active behaviour of this table.
 *
 * (based on mib2c.table_data.conf output)
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include "utilities/iquery.h"
#include "disman/event/mteEvent.h"
#include "disman/event/mteEventTable.h"

netsnmp_feature_require(iquery);
netsnmp_feature_require(table_tdata);
netsnmp_feature_require(table_tdata_delete_table);
netsnmp_feature_require(mteevent_removeentry);
#ifndef NETSNMP_NO_WRITE_SUPPORT
netsnmp_feature_require(iquery_pdu_session);
netsnmp_feature_require(check_vb_type_and_max_size);
netsnmp_feature_require(check_vb_truthvalue);
netsnmp_feature_require(table_tdata_insert_row);
netsnmp_feature_require(table_tdata_remove_row);
#endif /* NETSNMP_NO_WRITE_SUPPORT */

static netsnmp_handler_registration *mteEvent_reg;

/* Initializes the mteEventTable module */
void
init_mteEventTable(void)
{
    static oid  mteEventTable_oid[]   = { 1, 3, 6, 1, 2, 1, 88, 1, 4, 2 };
    size_t      mteEventTable_oid_len = OID_LENGTH(mteEventTable_oid);
    netsnmp_handler_registration    *reg;
    netsnmp_table_registration_info *table_info;
    int         rc;

    if (mteEvent_reg)
        return;

    /*
     * Ensure the (combined) table container is available...
     */
    init_event_table_data();
    if (!event_table_data)
        return;

    /*
     * ... then set up the MIB interface to the mteEventTable slice
     */
#ifndef NETSNMP_NO_WRITE_SUPPORT
    reg = netsnmp_create_handler_registration("mteEventTable",
                                            mteEventTable_handler,
                                            mteEventTable_oid,
                                            mteEventTable_oid_len,
                                            HANDLER_CAN_RWRITE);
#else /* !NETSNMP_NO_WRITE_SUPPORT */
    reg = netsnmp_create_handler_registration("mteEventTable",
                                            mteEventTable_handler,
                                            mteEventTable_oid,
                                            mteEventTable_oid_len,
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
                                     ASN_OCTET_STR,   /* index: mteOwner */
                                                      /* index: mteEventName */
                                     ASN_PRIV_IMPLIED_OCTET_STR,
                                     0);

    table_info->min_column = COLUMN_MTEEVENTCOMMENT;
    table_info->max_column = COLUMN_MTEEVENTENTRYSTATUS;

    /* Register this using the (common) event_table_data container */
    rc = netsnmp_tdata_register(reg, event_table_data, table_info);
    if (rc != SNMPERR_SUCCESS) {
        snmp_log(LOG_ERR,
                 "init_mteEventTable: netsnmp_tdata_register() returned %d\n",
                 rc);
        netsnmp_table_registration_info_free(table_info);
        return;
    }
    netsnmp_handler_owns_table_info(reg->handler->next);
    mteEvent_reg = reg;
    mteEvent_register_table();
    DEBUGMSGTL(("disman:event:init", "Event Table container (%p)\n",
                                      event_table_data));
}

void
shutdown_mteEventTable(void)
{
    if (mteEvent_reg) {
        netsnmp_unregister_table(mteEvent_reg);
        mteEvent_reg = NULL;
        mteEvent_unregister_table();
    }
}

#ifndef NETSNMP_NO_WRITE_SUPPORT
static void
_mteEventTable_cleanup_new_row(netsnmp_request_info *requests)
{
    netsnmp_request_info       *request;
    netsnmp_table_request_info *tinfo;
    struct mteEvent            *entry;
    netsnmp_tdata_row          *row;

    for (request = requests; request; request = request->next) {
        tinfo = netsnmp_extract_table_info(request);
        if (!tinfo || !request->requestvb ||
            request->requestvb->type != ASN_INTEGER ||
            request->requestvb->val_len < sizeof(long) ||
            !request->requestvb->val.integer)
            continue;

        if (tinfo->colnum == COLUMN_MTEEVENTENTRYSTATUS) {
            switch (*request->requestvb->val.integer) {
            case RS_CREATEANDGO:
            case RS_CREATEANDWAIT:
                /*
                 * Tidy up after a failed row creation request
                 */
                entry = (struct mteEvent *)
                            netsnmp_tdata_extract_entry(request);
                if (entry && !(entry->flags & MTE_EVENT_FLAG_VALID)) {
                    row = (netsnmp_tdata_row *)
                            netsnmp_tdata_extract_row(request);
                    netsnmp_remove_tdata_row(request, row);
                    mteEvent_removeEntry(row);
                }
                break;
            }
        }
    }
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

/** handles requests for the mteEventTable table */
int
mteEventTable_handler(netsnmp_mib_handler *handler,
                      netsnmp_handler_registration *reginfo,
                      netsnmp_agent_request_info *reqinfo,
                      netsnmp_request_info *requests)
{

    netsnmp_request_info       *request;
    netsnmp_table_request_info *tinfo;
    struct mteEvent            *entry;
#ifndef NETSNMP_NO_WRITE_SUPPORT
    netsnmp_tdata_row          *row;
    char mteOwner[MTE_STR1_LEN+1];
    char mteEName[MTE_STR1_LEN+1];
#endif
    long ret;

    DEBUGMSGTL(("disman:event:mib", "Event Table handler (%d)\n",
                                     reqinfo->mode));

    switch (reqinfo->mode) {
        /*
         * Read-support (also covers GetNext requests)
         */
    case MODE_GET:
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;

            entry = (struct mteEvent *) netsnmp_tdata_extract_entry(request);
            tinfo = netsnmp_extract_table_info(request);
            if (!entry || !(entry->flags & MTE_EVENT_FLAG_VALID)) {
                netsnmp_set_request_error(reqinfo, request,
                                          SNMP_NOSUCHINSTANCE);
                continue;
            }

            switch (tinfo->colnum) {
            case COLUMN_MTEEVENTCOMMENT:
                snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                         entry->mteEventComment,
                                  strlen(entry->mteEventComment));
                break;
            case COLUMN_MTEEVENTACTIONS:
                snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                        &entry->mteEventActions, 1);
                break;
            case COLUMN_MTEEVENTENABLED:
                ret = (entry->flags & MTE_EVENT_FLAG_ENABLED ) ?
                           TV_TRUE : TV_FALSE;
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER, ret);
                break;
            case COLUMN_MTEEVENTENTRYSTATUS:
                ret = (entry->flags & MTE_EVENT_FLAG_ACTIVE ) ?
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

            entry = (struct mteEvent *) netsnmp_tdata_extract_entry(request);
            tinfo = netsnmp_extract_table_info(request);
            if (!tinfo) {
                netsnmp_set_request_error(reqinfo, request, SNMP_ERR_GENERR);
                return SNMP_ERR_NOERROR;
            }
            if (!entry && tinfo->indexes && event_table_data) {
                row = netsnmp_tdata_row_get_byidx(event_table_data,
                                                  tinfo->indexes);
                entry = (struct mteEvent *)netsnmp_tdata_row_entry(row);
            }
            if (entry && (entry->flags & MTE_EVENT_FLAG_FIXED)) {
                netsnmp_set_request_error(reqinfo, request,
                                          SNMP_ERR_NOTWRITABLE);
                return SNMP_ERR_NOERROR;
            }
            if (entry &&
                !netsnmp_iquery_caller_authorized(
                    reqinfo->asp ? reqinfo->asp->pdu : NULL,
                    entry->session, entry->flags,
                    MTE_EVENT_FLAG_DEF_SESSION,
                    MTE_EVENT_FLAG_NO_OWNER)) {
                netsnmp_set_request_error(reqinfo, request, SNMP_ERR_NOACCESS);
                return SNMP_ERR_NOERROR;
            }

            switch (tinfo->colnum) {
            case COLUMN_MTEEVENTCOMMENT:
                ret = netsnmp_check_vb_type_and_max_size(
                          request->requestvb, ASN_OCTET_STR, MTE_STR2_LEN);
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                /*
                 * Can't modify the comment of an active row
                 *   (No good reason for this, but that's what the MIB says!)
                 */
                if (entry &&
                    entry->flags & MTE_EVENT_FLAG_ACTIVE ) {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_ERR_INCONSISTENTVALUE);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_MTEEVENTACTIONS:
                ret = netsnmp_check_vb_type_and_size(
                          request->requestvb, ASN_OCTET_STR, 1);
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                /*
                 * Can't modify the event types of an active row
                 *   (A little more understandable perhaps,
                 *    but still an unnecessary restriction IMO)
                 */
                if (entry &&
                    entry->flags & MTE_EVENT_FLAG_ACTIVE ) {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_ERR_INCONSISTENTVALUE);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_MTEEVENTENABLED:
                ret = netsnmp_check_vb_truthvalue(request->requestvb);
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                /*
                 * The published version of the Event MIB forbids
                 *   enabling (or disabling) an active row, which
                 *   would make this object completely pointless!
                 * Fortunately this ludicrous decision has since been corrected.
                 */
                break;

            case COLUMN_MTEEVENTENTRYSTATUS:
                ret = netsnmp_check_vb_rowstatus(request->requestvb,
                          (entry ? RS_ACTIVE : RS_NONEXISTENT));
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                /* An active row can only be deleted */
                if (entry &&
                    entry->flags & MTE_EVENT_FLAG_ACTIVE &&
                    *request->requestvb->val.integer == RS_NOTINSERVICE ) {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_ERR_INCONSISTENTVALUE);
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
            case COLUMN_MTEEVENTENTRYSTATUS:
                switch (*request->requestvb->val.integer) {
                case RS_CREATEANDGO:
                case RS_CREATEANDWAIT:
                    if (netsnmp_tdata_extract_entry(request))
                        break;
                    if (!tinfo || !tinfo->indexes ||
                        !tinfo->indexes->next_variable ||
                        tinfo->indexes->val_len > MTE_STR1_LEN ||
                        tinfo->indexes->next_variable->val_len == 0 ||
                        tinfo->indexes->next_variable->val_len > MTE_STR1_LEN ||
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
                    memset(mteOwner, 0, sizeof(mteOwner));
                    if (tinfo->indexes->val_len > 0)
                        memcpy(mteOwner, tinfo->indexes->val.string,
                                         tinfo->indexes->val_len);
                    memset(mteEName, 0, sizeof(mteEName));
                    memcpy(mteEName,
                           tinfo->indexes->next_variable->val.string,
                           tinfo->indexes->next_variable->val_len);
                    if (strcmp(mteOwner, "snmpd.conf") == 0 ||
                        strcmp(mteOwner, "_snmpd") == 0) {
                        netsnmp_set_request_error(reqinfo, request,
                                                  SNMP_ERR_NOACCESS);
                        return SNMP_ERR_NOERROR;
                    }

                    row = mteEvent_createEntry(mteOwner, mteEName, 0);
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
        _mteEventTable_cleanup_new_row(requests);
        break;

    case MODE_SET_ACTION:
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;

            tinfo = netsnmp_extract_table_info(request);
            entry = (struct mteEvent *) netsnmp_tdata_extract_entry(request);
            if (!entry && tinfo && tinfo->indexes) {
                row = netsnmp_tdata_row_get_byidx(event_table_data,
                                                  tinfo->indexes);
                entry = (struct mteEvent *) netsnmp_tdata_row_entry(row);
            }
            if (!entry) {
                if (tinfo && tinfo->colnum == COLUMN_MTEEVENTENTRYSTATUS &&
                    *request->requestvb->val.integer == RS_DESTROY)
                    continue;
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
                                          COLUMN_MTEEVENTENTRYSTATUS, 1);
        break;

    case MODE_SET_UNDO:
        _mteEventTable_cleanup_new_row(requests);
        break;

    case MODE_SET_COMMIT:
        /*
         * All these assignments are "unfailable", so it's
         *  (reasonably) safe to apply them in the Commit phase
         */
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;

            tinfo = netsnmp_extract_table_info(request);
            if (!tinfo || !tinfo->indexes)
                continue;
            row = netsnmp_tdata_row_get_byidx(event_table_data,
                                              tinfo->indexes);
            entry = (struct mteEvent *)netsnmp_tdata_row_entry(row);
            if (!entry)
                continue;

            /* The owner of a row is the user who created it. */
            if (tinfo->colnum == COLUMN_MTEEVENTENTRYSTATUS &&
                (*request->requestvb->val.integer == RS_CREATEANDGO ||
                 *request->requestvb->val.integer == RS_CREATEANDWAIT)) {
                netsnmp_iquery_update_pdu_session(request,
                                                  &entry->session,
                                                  reqinfo->asp ? reqinfo->asp->pdu : NULL,
                                                  &entry->flags,
                                                  MTE_EVENT_FLAG_OWN_SESSION,
                                                  MTE_EVENT_FLAG_NO_OWNER);
            }

            switch (tinfo->colnum) {
            case COLUMN_MTEEVENTCOMMENT:
                memset(entry->mteEventComment, 0,
                       sizeof(entry->mteEventComment));
                memcpy(entry->mteEventComment,
                       request->requestvb->val.string,
                       request->requestvb->val_len);
                break;

            case COLUMN_MTEEVENTACTIONS:
                entry->mteEventActions = request->requestvb->val.string[0];
                break;

            case COLUMN_MTEEVENTENABLED:
                if (*request->requestvb->val.integer == TV_TRUE)
                    entry->flags |=  MTE_EVENT_FLAG_ENABLED;
                else
                    entry->flags &= ~MTE_EVENT_FLAG_ENABLED;
                break;

            case COLUMN_MTEEVENTENTRYSTATUS:
                switch (*request->requestvb->val.integer) {
                case RS_ACTIVE:
                    entry->flags |= MTE_EVENT_FLAG_ACTIVE;
                    break;
                case RS_NOTINSERVICE:
                    entry->flags &= ~MTE_EVENT_FLAG_ACTIVE;
                    break;
                case RS_CREATEANDGO:
                    entry->flags |= MTE_EVENT_FLAG_ACTIVE;
                    NETSNMP_FALLTHROUGH;
                case RS_CREATEANDWAIT:
                    entry->flags |= MTE_EVENT_FLAG_VALID;
                    break;

                case RS_DESTROY:
                    netsnmp_remove_tdata_row(request, row);
                    mteEvent_removeEntry(row);
                    entry = NULL;
                }
            }
        }
        snmp_store_needed(NULL);
        break;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

    }
    DEBUGMSGTL(("disman:event:mib", "Table handler, done\n"));
    return SNMP_ERR_NOERROR;
}
