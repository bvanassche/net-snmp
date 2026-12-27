/*
 * DisMan Schedule MIB:
 *     Core implementation of the schedTable MIB interface.
 * See 'schedCore.c' for active behaviour of this table.
 *
 * (based on mib2c.table_data.conf output)
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include "utilities/iquery.h"
#include "disman/schedule/schedCore.h"
#include "disman/schedule/schedTable.h"

netsnmp_feature_require(iquery);
netsnmp_feature_require(table_tdata);
netsnmp_feature_require(table_tdata_delete_table);
netsnmp_feature_require(date_n_time);
#ifndef NETSNMP_NO_WRITE_SUPPORT
netsnmp_feature_require(iquery_pdu_session);
netsnmp_feature_require(check_vb_uint);
netsnmp_feature_require(check_vb_type_and_max_size);
netsnmp_feature_require(check_vb_oid);
netsnmp_feature_require(check_vb_storagetype);
netsnmp_feature_require(check_vb_rowstatus_with_storagetype);
netsnmp_feature_require(check_vb_truthvalue);
netsnmp_feature_require(table_tdata_insert_row);
netsnmp_feature_require(table_tdata_remove_row);
#endif /* NETSNMP_NO_WRITE_SUPPORT */

static netsnmp_handler_registration    *sched_reg;
static netsnmp_table_registration_info *table_info;

/** Initializes the schedTable module */
void
init_schedTable(void)
{
    static oid      schedTable_oid[] = { 1, 3, 6, 1, 2, 1, 63, 1, 2 };
    size_t          schedTable_oid_len = OID_LENGTH(schedTable_oid);
    netsnmp_handler_registration    *reg;

    DEBUGMSGTL(("disman:schedule:init", "Initializing table\n"));
    if (sched_reg)
        return;

    /*
     * Ensure the schedule table container is available...
     */
    sched_acquire_container();
    if (!schedule_table || !schedule_table->container) {
        if (schedule_table)
            sched_release_container();
        return;
    }

    /*
     * ... then set up the MIB interface.
     */
    reg = netsnmp_create_handler_registration("schedTable",
                                            schedTable_handler,
                                            schedTable_oid,
                                            schedTable_oid_len,
#ifndef NETSNMP_NO_WRITE_SUPPORT
                                            HANDLER_CAN_RWRITE);
#else /* !NETSNMP_NO_WRITE_SUPPORT */
                                            HANDLER_CAN_RONLY);
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
    if (!reg) {
        sched_release_container();
        return;
    }

    table_info = SNMP_MALLOC_TYPEDEF(netsnmp_table_registration_info);
    if (!table_info) {
        netsnmp_handler_registration_free(reg);
        sched_release_container();
        return;
    }
    netsnmp_table_helper_add_indexes(table_info,
                                     ASN_OCTET_STR,  /* index: schedOwner */
                                     ASN_OCTET_STR,  /* index: schedName  */
                                     0);
    table_info->min_column = COLUMN_SCHEDDESCR;
    table_info->max_column = COLUMN_SCHEDTRIGGERS;

    if (netsnmp_tdata_register(reg, schedule_table, table_info) !=
        SNMPERR_SUCCESS) {
        netsnmp_table_registration_info_free(table_info);
        table_info = NULL;
        sched_release_container();
        return;
    }
    sched_reg = reg;
}

void
shutdown_schedTable(void)
{
    int had_reg = (sched_reg != NULL);

    if (sched_reg) {
        netsnmp_unregister_table(sched_reg);
        sched_reg = NULL;
    }
    if (table_info) {
        netsnmp_table_registration_info_free(table_info);
        table_info = NULL;
    }
    if (had_reg)
        sched_release_container();
}

#ifndef NETSNMP_NO_WRITE_SUPPORT
static int
_schedTable_session_updated_earlier(netsnmp_request_info *requests,
                                    netsnmp_request_info *current,
                                    const struct schedTable_entry *entry)
{
    netsnmp_request_info *req_prev;

    for (req_prev = requests; req_prev != current; req_prev = req_prev->next) {
        netsnmp_table_request_info *prev_tinfo;
        netsnmp_tdata_row *prev_row;

        if (req_prev->processed)
            continue;
        prev_tinfo = netsnmp_extract_table_info(req_prev);
        if (!prev_tinfo || !prev_tinfo->indexes)
            continue;
        prev_row = netsnmp_tdata_row_get_byidx(schedule_table,
                                               prev_tinfo->indexes);
        if (netsnmp_tdata_row_entry(prev_row) == entry &&
            (prev_tinfo->colnum != COLUMN_SCHEDROWSTATUS ||
             (req_prev->requestvb->type == ASN_INTEGER &&
              *req_prev->requestvb->val.integer != RS_DESTROY)))
            return 1;
    }
    return 0;
}

/** Cleans up unvalidated rows created during RESERVE2 on FREE or UNDO. */
static void
_schedTable_cleanup_new_row(netsnmp_request_info *requests)
{
    netsnmp_request_info       *request;
    netsnmp_table_request_info *tinfo;
    struct schedTable_entry    *entry;
    netsnmp_tdata_row          *row;

    for (request = requests; request; request = request->next) {
        tinfo = netsnmp_extract_table_info(request);
        if (!tinfo || !request->requestvb ||
            request->requestvb->type != ASN_INTEGER ||
            !request->requestvb->val.integer)
            continue;

        if (tinfo->colnum == COLUMN_SCHEDROWSTATUS) {
            switch (*request->requestvb->val.integer) {
            case RS_CREATEANDGO:
            case RS_CREATEANDWAIT:
                /*
                 * Tidy up after a failed row creation request
                 */
                entry = (struct schedTable_entry *)
                            netsnmp_tdata_extract_entry(request);
                if (entry && !(entry->flags & SCHEDULE_FLAG_VALID)) {
                    row = (netsnmp_tdata_row *)
                            netsnmp_tdata_extract_row(request);
                    netsnmp_remove_tdata_row(request, row);
                    schedTable_removeEntry(row);
                }
                break;
            }
        }
    }
}

static int
_sched_check_admin_str(const netsnmp_variable_list *vb, size_t max_len)
{
    int ret = netsnmp_check_vb_type_and_max_size(vb, ASN_OCTET_STR, max_len);

    if (ret == SNMP_ERR_NOERROR && vb->val_len > 0 &&
        (!vb->val.string || memchr(vb->val.string, '\0', vb->val_len) != NULL))
        ret = SNMP_ERR_WRONGVALUE;
    return ret;
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

/** handles requests for the schedTable table */
int
schedTable_handler(netsnmp_mib_handler *handler,
                   netsnmp_handler_registration *reginfo,
                   netsnmp_agent_request_info *reqinfo,
                   netsnmp_request_info *requests)
{

    netsnmp_request_info       *request;
    netsnmp_table_request_info *tinfo;
    struct schedTable_entry    *entry;
    size_t len;
    char  *cp;
    int    ret;
#ifndef NETSNMP_NO_WRITE_SUPPORT
    netsnmp_tdata_row          *row;
    char   owner[SCHED_STR1_LEN+1];
    char   name[ SCHED_STR1_LEN+1];
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

    DEBUGMSGTL(("disman:schedule:mib", "Schedule handler (%d)\n",
                                        reqinfo->mode));
    switch (reqinfo->mode) {
        /*
         * Read-support (also covers GetNext requests)
         */
    case MODE_GET:
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;

            entry = (struct schedTable_entry *)
                    netsnmp_tdata_extract_entry(request);
            if (!entry || !(entry->flags & SCHEDULE_FLAG_VALID)) {
                netsnmp_set_request_error(reqinfo, request,
                                          SNMP_NOSUCHINSTANCE);
                continue;
            }
            tinfo = netsnmp_extract_table_info( request);
            if (!tinfo) {
                netsnmp_set_request_error(reqinfo, request, SNMP_ERR_GENERR);
                continue;
            }

            switch (tinfo->colnum) {
            case COLUMN_SCHEDDESCR:
                snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                         entry->schedDescr,
                                  strlen(entry->schedDescr));
                break;
            case COLUMN_SCHEDINTERVAL:
                snmp_set_var_typed_integer(request->requestvb, ASN_UNSIGNED,
                                           entry->schedInterval);
                break;
            case COLUMN_SCHEDWEEKDAY:
                snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                        &entry->schedWeekDay,
                                  sizeof(entry->schedWeekDay));
                break;
            case COLUMN_SCHEDMONTH:
                snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                         entry->schedMonth,
                                  sizeof(entry->schedMonth));
                break;
            case COLUMN_SCHEDDAY:
                snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                         entry->schedDay,
                                  sizeof(entry->schedDay));
                break;
            case COLUMN_SCHEDHOUR:
                snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                         entry->schedHour,
                                  sizeof(entry->schedHour));
                break;
            case COLUMN_SCHEDMINUTE:
                snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                         entry->schedMinute,
                                  sizeof(entry->schedMinute));
                break;
            case COLUMN_SCHEDCONTEXTNAME:
                snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                         entry->schedContextName,
                                  strlen(entry->schedContextName));
                break;
            case COLUMN_SCHEDVARIABLE:
                snmp_set_var_typed_value(request->requestvb, ASN_OBJECT_ID,
                               (u_char *)entry->schedVariable,
                                         entry->schedVariable_len*sizeof(oid));
                break;
            case COLUMN_SCHEDVALUE:
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER,
                                           entry->schedValue);
                break;
            case COLUMN_SCHEDTYPE:
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER,
                                           entry->schedType);
                break;
            case COLUMN_SCHEDADMINSTATUS:
                ret = (entry->flags & SCHEDULE_FLAG_ENABLED ) ?
                           TV_TRUE : TV_FALSE;
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER, ret);
                break;
            case COLUMN_SCHEDOPERSTATUS:
                ret = ((entry->flags & SCHEDULE_FLAG_ENABLED) &&
                       (entry->flags & SCHEDULE_FLAG_ACTIVE) &&
                       !(entry->flags & SCHEDULE_FLAG_NO_OWNER) &&
                       (entry->schedStorageType == ST_READONLY ||
                        entry->session != NULL)) ?
                          1 /* enabled */ : 2 /* disabled */;
                /*
                 * Check for one-shot entries that have already fired
                 */
                if ((entry->schedType == SCHED_TYPE_ONESHOT) &&
                    (entry->flags & SCHEDULE_FLAG_DONE))
                    ret = 3;  /* finished(3) */
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER, ret);
                break;
            case COLUMN_SCHEDFAILURES:
                snmp_set_var_typed_integer(request->requestvb, ASN_COUNTER,
                                           entry->schedFailures);
                break;
            case COLUMN_SCHEDLASTFAILURE:
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER,
                                           entry->schedLastFailure);
                break;
            case COLUMN_SCHEDLASTFAILED:
                /*
                 * Convert 'schedLastFailed' timestamp
                 *   into DateAndTime string
                 */
                cp = (char *) date_n_time( &entry->schedLastFailed, &len );
                snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                         cp, len);
                break;
            case COLUMN_SCHEDSTORAGETYPE:
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER,
                                           entry->schedStorageType);
                break;
            case COLUMN_SCHEDROWSTATUS:
                ret = (entry->flags & SCHEDULE_FLAG_ACTIVE ) ?
                           RS_ACTIVE : RS_NOTINSERVICE;
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER, ret);
                break;
            case COLUMN_SCHEDTRIGGERS:
                snmp_set_var_typed_integer(request->requestvb, ASN_COUNTER,
                                           entry->schedTriggers);
                break;
            }
        }
        break;

        /*
         * Write-support
         */
#ifndef NETSNMP_NO_WRITE_SUPPORT
    case MODE_SET_RESERVE1:
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;

            entry = (struct schedTable_entry *)
                    netsnmp_tdata_extract_entry(request);
            tinfo = netsnmp_extract_table_info( request);
            if (!tinfo) {
                netsnmp_set_request_error(reqinfo, request, SNMP_ERR_GENERR);
                return SNMP_ERR_NOERROR;
            }

            if (entry && entry->schedStorageType == ST_READONLY) {
                netsnmp_set_request_error(reqinfo, request,
                                          SNMP_ERR_NOTWRITABLE);
                return SNMP_ERR_NOERROR;
            }

            switch (tinfo->colnum) {
            case COLUMN_SCHEDDESCR:
                ret = _sched_check_admin_str(request->requestvb,
                                             SCHED_STR2_LEN);
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDINTERVAL:
                ret = netsnmp_check_vb_uint( request->requestvb );
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDWEEKDAY:
                ret = netsnmp_check_vb_type_and_max_size(
                          request->requestvb, ASN_OCTET_STR, 1);
                if (ret == SNMP_ERR_NOERROR &&
                    request->requestvb->val_len == 1 &&
                    (!request->requestvb->val.string ||
                     (request->requestvb->val.string[0] & 0x01)))
                    ret = SNMP_ERR_WRONGVALUE;
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDMONTH:
                ret = netsnmp_check_vb_type_and_max_size(
                          request->requestvb, ASN_OCTET_STR, 2);
                if (ret == SNMP_ERR_NOERROR &&
                    request->requestvb->val_len == 2 &&
                    (!request->requestvb->val.string ||
                     (request->requestvb->val.string[1] & 0x0f)))
                    ret = SNMP_ERR_WRONGVALUE;
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDDAY:
                ret = netsnmp_check_vb_type_and_max_size(
                          request->requestvb, ASN_OCTET_STR, 4+4);
                if (ret == SNMP_ERR_NOERROR &&
                    request->requestvb->val_len == 8 &&
                    (!request->requestvb->val.string ||
                     (request->requestvb->val.string[7] & 0x03)))
                    ret = SNMP_ERR_WRONGVALUE;
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDHOUR:
                ret = netsnmp_check_vb_type_and_max_size(
                          request->requestvb, ASN_OCTET_STR, 3);
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDMINUTE:
                ret = netsnmp_check_vb_type_and_max_size(
                          request->requestvb, ASN_OCTET_STR, 8);
                if (ret == SNMP_ERR_NOERROR &&
                    request->requestvb->val_len == 8 &&
                    (!request->requestvb->val.string ||
                     (request->requestvb->val.string[7] & 0x0f)))
                    ret = SNMP_ERR_WRONGVALUE;
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDCONTEXTNAME:
                ret = _sched_check_admin_str(request->requestvb,
                                             SCHED_STR1_LEN);
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDVARIABLE:
                ret = netsnmp_check_vb_oid( request->requestvb );
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDVALUE:
                ret = netsnmp_check_vb_int( request->requestvb );
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDTYPE:
                ret = netsnmp_check_vb_int_range( request->requestvb,
                             SCHED_TYPE_PERIODIC, SCHED_TYPE_ONESHOT );
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDADMINSTATUS:
                ret = netsnmp_check_vb_truthvalue( request->requestvb );
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDSTORAGETYPE:
                ret = netsnmp_check_vb_int_range( request->requestvb,
                                                  ST_OTHER, ST_READONLY );
                if (ret == SNMP_ERR_NOERROR)
                    ret = netsnmp_check_vb_storagetype(
                              request->requestvb,
                              entry ? entry->schedStorageType : ST_NONE);
                if (ret != SNMP_ERR_NOERROR) {
                    netsnmp_set_request_error(reqinfo, request, ret);
                    return SNMP_ERR_NOERROR;
                }
                break;
            case COLUMN_SCHEDROWSTATUS:
                ret = netsnmp_check_vb_rowstatus_with_storagetype(
                          request->requestvb,
                          (entry ? ((entry->flags & SCHEDULE_FLAG_ACTIVE) ?
                                    RS_ACTIVE : RS_NOTINSERVICE)
                                 : RS_NONEXISTENT),
                          (entry ? entry->schedStorageType : ST_NONE));
                /* XXX - check consistency assignments */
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
            case COLUMN_SCHEDROWSTATUS:
                switch (*request->requestvb->val.integer) {
                case RS_CREATEANDGO:
                case RS_CREATEANDWAIT:
                    if (netsnmp_tdata_extract_entry(request))
                        break;
                    if (!tinfo || !tinfo->indexes ||
                        !tinfo->indexes->next_variable ||
                        tinfo->indexes->val_len > SCHED_STR1_LEN ||
                        tinfo->indexes->next_variable->val_len == 0 ||
                        tinfo->indexes->next_variable->val_len > SCHED_STR1_LEN ||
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
                    memset(owner, 0, SCHED_STR1_LEN+1);
                    memset(name,  0, SCHED_STR1_LEN+1);
                    if (tinfo->indexes->val_len > 0)
                        memcpy(owner, tinfo->indexes->val.string,
                                      tinfo->indexes->val_len);
                    memcpy(name,  tinfo->indexes->next_variable->val.string,
                                  tinfo->indexes->next_variable->val_len);
                    if (strcmp(owner, "snmpd.conf") == 0 ||
                        strcmp(owner, "_snmpd") == 0) {
                        netsnmp_set_request_error(reqinfo, request,
                                                  SNMP_ERR_NOACCESS);
                        return SNMP_ERR_NOERROR;
                    }
                    row = schedTable_createEntry(owner, name);
                    if (!row) {
                        netsnmp_set_request_error(reqinfo, request,
                                                  SNMP_ERR_RESOURCEUNAVAILABLE);
                        return SNMP_ERR_NOERROR;
                    }
                    netsnmp_insert_tdata_row(request, row);
                }
            }
        }
        break;

    case MODE_SET_FREE:
        _schedTable_cleanup_new_row(requests);
        break;

    case MODE_SET_ACTION:
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;
            tinfo = netsnmp_extract_table_info(request);
            entry = (struct schedTable_entry *)
                    netsnmp_tdata_extract_entry(request);
            if (!entry && tinfo && tinfo->indexes) {
                row = netsnmp_tdata_row_get_byidx(schedule_table,
                                                  tinfo->indexes);
                entry = (struct schedTable_entry *)netsnmp_tdata_row_entry(row);
            }
            if (!entry) {
                if (tinfo && tinfo->colnum == COLUMN_SCHEDROWSTATUS &&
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
                                          COLUMN_SCHEDROWSTATUS, 0);
        break;

    case MODE_SET_UNDO:
        _schedTable_cleanup_new_row(requests);
        break;

    case MODE_SET_COMMIT:
        /*
         * All these assignments are "unfailable", so it's
         *  (reasonably) safe to apply them in the Commit phase
         */
        for (request = requests; request; request = request->next) {
            int recalculate = 0;

            if (request->processed)
                continue;

            tinfo = netsnmp_extract_table_info(request);
            if (!tinfo || !tinfo->indexes)
                continue;
            row = netsnmp_tdata_row_get_byidx(schedule_table, tinfo->indexes);
            entry = (struct schedTable_entry *)netsnmp_tdata_row_entry(row);
            if (!entry)
                continue;

            if (entry->schedStorageType != ST_READONLY &&
                (tinfo->colnum != COLUMN_SCHEDROWSTATUS ||
                 *request->requestvb->val.integer != RS_DESTROY) &&
                !_schedTable_session_updated_earlier(requests, request,
                                                     entry)) {
                int was_no_owner = (entry->flags & SCHEDULE_FLAG_NO_OWNER) != 0;
                int had_session = (entry->session != NULL);

                netsnmp_iquery_update_pdu_session(request,
                                                  &entry->session,
                                                  reqinfo->asp ?
                                                  reqinfo->asp->pdu : NULL,
                                                  &entry->flags,
                                                  SCHEDULE_FLAG_OWN_SESSION,
                                                  SCHEDULE_FLAG_NO_OWNER);
                if (((entry->flags & SCHEDULE_FLAG_NO_OWNER) != 0) !=
                    was_no_owner ||
                    (entry->session != NULL) != had_session)
                    recalculate = 1;
            }

            switch (tinfo->colnum) {
            case COLUMN_SCHEDDESCR:
                memset(entry->schedDescr, 0, sizeof(entry->schedDescr));
                if (request->requestvb->val_len > 0 &&
                    request->requestvb->val.string)
                    memcpy(entry->schedDescr, request->requestvb->val.string,
                                              request->requestvb->val_len);
                break;
            case COLUMN_SCHEDINTERVAL:
                entry->schedInterval = *request->requestvb->val.integer;
                recalculate = 1;
                break;
            case COLUMN_SCHEDWEEKDAY:
                memset(entry->schedWeekDay, 0, sizeof(entry->schedWeekDay));
                if (request->requestvb->val_len > 0 &&
                    request->requestvb->val.string)
                    memcpy(entry->schedWeekDay, request->requestvb->val.string,
                           request->requestvb->val_len);
                recalculate = 1;
                break;
            case COLUMN_SCHEDMONTH:
                memset(entry->schedMonth, 0, sizeof(entry->schedMonth));
                if (request->requestvb->val_len > 0 &&
                    request->requestvb->val.string)
                    memcpy(entry->schedMonth, request->requestvb->val.string,
                           request->requestvb->val_len);
                recalculate = 1;
                break;
            case COLUMN_SCHEDDAY:
                memset(entry->schedDay, 0, sizeof(entry->schedDay));
                if (request->requestvb->val_len > 0 &&
                    request->requestvb->val.string)
                    memcpy(entry->schedDay, request->requestvb->val.string,
                                            request->requestvb->val_len);
                recalculate = 1;
                break;
            case COLUMN_SCHEDHOUR:
                memset(entry->schedHour, 0, sizeof(entry->schedHour));
                if (request->requestvb->val_len > 0 &&
                    request->requestvb->val.string)
                    memcpy(entry->schedHour, request->requestvb->val.string,
                           request->requestvb->val_len);
                recalculate = 1;
                break;
            case COLUMN_SCHEDMINUTE:
                memset(entry->schedMinute, 0, sizeof(entry->schedMinute));
                if (request->requestvb->val_len > 0 &&
                    request->requestvb->val.string)
                    memcpy(entry->schedMinute, request->requestvb->val.string,
                                               request->requestvb->val_len);
                recalculate = 1;
                break;
            case COLUMN_SCHEDCONTEXTNAME:
                memset(entry->schedContextName, 0, sizeof(entry->schedContextName));
                if (request->requestvb->val_len > 0 &&
                    request->requestvb->val.string)
                    memcpy(entry->schedContextName,
                                               request->requestvb->val.string,
                                               request->requestvb->val_len);
                break;
            case COLUMN_SCHEDVARIABLE:
                memset(entry->schedVariable, 0, sizeof(entry->schedVariable));
                if (request->requestvb->val_len > 0 &&
                    request->requestvb->val.string)
                    memcpy(entry->schedVariable,
                                               request->requestvb->val.string,
                                               request->requestvb->val_len);
                entry->schedVariable_len =
                                  request->requestvb->val_len/sizeof(oid);
                break;
            case COLUMN_SCHEDVALUE:
                entry->schedValue = *request->requestvb->val.integer;
                break;
            case COLUMN_SCHEDTYPE:
                if (entry->schedType != *request->requestvb->val.integer) {
                    entry->schedType = *request->requestvb->val.integer;
                    entry->flags &= ~SCHEDULE_FLAG_DONE;
                }
                recalculate = 1;
                break;
            case COLUMN_SCHEDADMINSTATUS:
                if (*request->requestvb->val.integer == TV_TRUE)
                    entry->flags |=  SCHEDULE_FLAG_ENABLED;
                else
                    entry->flags &= ~SCHEDULE_FLAG_ENABLED;
                recalculate = 1;
                break;
            case COLUMN_SCHEDSTORAGETYPE:
                entry->schedStorageType = *request->requestvb->val.integer;
                if (entry->schedStorageType == ST_NONVOLATILE)
                    entry->flags |= SCHEDULE_FLAG_WAS_NONVOLATILE;
                break;
            case COLUMN_SCHEDROWSTATUS:
                switch (*request->requestvb->val.integer) {
                case RS_ACTIVE:
                    entry->flags |= SCHEDULE_FLAG_ACTIVE;
                    recalculate = 1;
                    break;
                case RS_NOTINSERVICE:
                    entry->flags &= ~SCHEDULE_FLAG_ACTIVE;
                    recalculate = 1;
                    break;
                case RS_CREATEANDGO:
                    entry->flags |= SCHEDULE_FLAG_ACTIVE;
                    entry->flags |= SCHEDULE_FLAG_VALID;
                    schedTable_unmarkDestroyed(entry->schedOwner,
                                               entry->schedName);
                    recalculate = 1;
                    break;
                case RS_CREATEANDWAIT:
                    entry->flags |= SCHEDULE_FLAG_VALID;
                    schedTable_unmarkDestroyed(entry->schedOwner,
                                               entry->schedName);
                    recalculate = 1;
                    break;

                case RS_DESTROY:
                    if ((entry->schedStorageType == ST_NONVOLATILE ||
                         (entry->flags & SCHEDULE_FLAG_WAS_NONVOLATILE)) &&
                        !netsnmp_ds_get_boolean(
                            NETSNMP_DS_LIBRARY_ID,
                            NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD))
                        schedTable_markDestroyed(entry->schedOwner,
                                                 entry->schedName);
                    netsnmp_remove_tdata_row(request, row);
                    schedTable_removeEntry(row);
                    entry = NULL;
                    break;
                }
                break;
            }
            if (recalculate && entry) {
                sched_nextTime(entry);
            }
        }
        snmp_store_needed(NULL);
        break;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
    }
    return SNMP_ERR_NOERROR;
}
