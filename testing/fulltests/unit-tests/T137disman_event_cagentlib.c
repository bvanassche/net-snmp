/* HEADER Testing DisMan Event MIB module */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/agent_callbacks.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) || \
    !defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) || \
    !defined(USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE) || \
    !defined(USING_DISMAN_EVENT_MTEOBJECTS_MODULE) || \
    !defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) || \
    defined(NETSNMP_FEATURE_REMOVE_MTETRIGGER_REMOVEENTRY) || \
    defined(NETSNMP_FEATURE_REMOVE_MTEEVENT_REMOVEENTRY)
printf("1..0 # skip DisMan Event modules or callback transport disabled\n");
__did_plan = 1;
return 0;
#else

    int test_main(void);
    return test_main();
}

#include <net-snmp/library/snmpCallbackDomain.h>
#include "disman/event/mteObjects.h"
#ifdef USING_DISMAN_EVENT_MTEOBJECTSCONF_MODULE
#include "disman/event/mteObjectsConf.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEOBJECTSTABLE_MODULE
#include "disman/event/mteObjectsTable.h"
#endif
#include "disman/event/mteTrigger.h"
#include "disman/event/mteTriggerConf.h"
#ifdef USING_DISMAN_EVENT_MTETRIGGERTABLE_MODULE
#include "disman/event/mteTriggerTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERDELTATABLE_MODULE
#include "disman/event/mteTriggerDeltaTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGEREXISTENCETABLE_MODULE
#include "disman/event/mteTriggerExistenceTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE
#include "disman/event/mteTriggerBooleanTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERTHRESHOLDTABLE_MODULE
#include "disman/event/mteTriggerThresholdTable.h"
#endif
#include "disman/event/mteEvent.h"
#include "utilities/iquery.h"

#ifdef EIGHTBIT_SUBIDS
#define T137_ENT_SUBID 200
#else
#define T137_ENT_SUBID 8072
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTCONF_MODULE
#include "disman/event/mteEventConf.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTTABLE_MODULE
#include "disman/event/mteEventTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE
#include "disman/event/mteEventNotificationTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE
#include "disman/event/mteEventSetTable.h"
#endif
#ifdef USING_DISMAN_EVENT_MTESCALARS_MODULE
#include "disman/event/mteScalars.h"
#endif

static int _t137_phase = 0;
static int _t137_set_calls = 0;
static int _t137_link_admin_queries = 0;
static struct mteTrigger *_t137_self_dis_trig = NULL;
static struct mteTrigger *_t137_dis_only_trig = NULL;
static struct mteTrigger *_t137_lose_owner_trig = NULL;
static struct mteTrigger *_t137_set_lose_owner_trig = NULL;
static int _t137_sysut_queries = 0;
static struct mteEvent *_t137_reselect_ev = NULL;
static netsnmp_session *_t137_reselect_new_sess = NULL;

void mteTrigger_run(unsigned int reg, void *clientarg);
#ifndef NETSNMP_FEATURE_REMOVE_DISMAN_DEBUGGING
void _mteTrigger_dump(void);
void _mteEvent_dump(void);
#endif

static int
_t137_call_mode_get(Netsnmp_Node_Handler *handler_fn, netsnmp_tdata_row *row,
                    int colnum, u_char *vb_type_out)
{
    static oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 88, 1 };
    netsnmp_mib_handler *handler;
    netsnmp_handler_registration *reginfo;
    netsnmp_agent_request_info *reqinfo;
    netsnmp_request_info *req;
    netsnmp_table_request_info *tinfo;
    netsnmp_variable_list vb;
    int processed;

    handler = netsnmp_create_handler("t137_get", handler_fn);
    reginfo = netsnmp_handler_registration_create(
        "t137_get", handler, dummy_oid, OID_LENGTH(dummy_oid),
        HANDLER_CAN_RONLY);
    reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
    req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
    tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
    tinfo->colnum = colnum;
    netsnmp_request_add_list_data(
        req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
    if (row) {
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_INSERT_ROW
        netsnmp_insert_tdata_row(req, row);
#else
        netsnmp_request_add_list_data(
            req, netsnmp_create_data_list(TABLE_CONTAINER_ROW, row, NULL));
#endif
    }
    memset(&vb, 0, sizeof(vb));
    req->requestvb = &vb;
    req->agent_req_info = reqinfo;
    reqinfo->mode = MODE_GET;
    handler_fn(handler, reginfo, reqinfo, req);
    *vb_type_out = vb.type;
    processed = req->processed;
    snmp_reset_var_buffers(&vb);
    free(tinfo);
    netsnmp_free_request_data_sets(req);
    free(req);
    free(reqinfo);
    netsnmp_handler_registration_free(reginfo);
    return processed;
}

#ifndef NETSNMP_NO_WRITE_SUPPORT
static void
_t137_test_reserve2_undo(Netsnmp_Node_Handler *handler_fn,
                         netsnmp_tdata *table, int colnum,
                         netsnmp_variable_list *indexes, const char *label)
{
    static oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 88, 1 };
    netsnmp_mib_handler *handler;
    netsnmp_handler_registration *reginfo;
    netsnmp_agent_request_info *reqinfo;
    netsnmp_request_info *req;
    netsnmp_table_request_info *tinfo;
    netsnmp_variable_list vb;
    netsnmp_tdata_row *created;
    size_t before_cnt = CONTAINER_SIZE(table->container);
    long rs = RS_CREATEANDWAIT;

    handler = netsnmp_create_handler("t137_undo", handler_fn);
    reginfo = netsnmp_handler_registration_create(
        "t137_undo", handler, dummy_oid, OID_LENGTH(dummy_oid),
        HANDLER_CAN_RWRITE);
    reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
    req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
    tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
    tinfo->colnum = colnum;
    tinfo->indexes = indexes;
    netsnmp_request_add_list_data(
        req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
    memset(&vb, 0, sizeof(vb));
    snmp_set_var_typed_integer(&vb, ASN_INTEGER, rs);
    req->requestvb = &vb;
    req->agent_req_info = reqinfo;

    reqinfo->mode = MODE_SET_RESERVE2;
    handler_fn(handler, reginfo, reqinfo, req);
    created = netsnmp_tdata_extract_row(req);
    OK(created != NULL &&
       CONTAINER_SIZE(table->container) == before_cnt + 1,
       label);

    reqinfo->mode = MODE_SET_UNDO;
    handler_fn(handler, reginfo, reqinfo, req);
    OK(netsnmp_tdata_extract_row(req) == NULL &&
       CONTAINER_SIZE(table->container) == before_cnt,
       label);

    created = netsnmp_tdata_extract_row(req);
    if (created) {
        netsnmp_remove_tdata_row(req, created);
        netsnmp_tdata_remove_and_delete_row(table, created);
    }
    snmp_reset_var_buffers(&vb);
    snmp_free_varbind(tinfo->indexes);
    free(tinfo);
    netsnmp_free_request_data_sets(req);
    free(req);
    free(reqinfo);
    netsnmp_handler_registration_free(reginfo);
}

static void
_t137_test_reserve2_indexes(Netsnmp_Node_Handler *handler_fn,
                            netsnmp_tdata *table, int colnum,
                            int need_oindex, const char *name_pfx)
{
    static oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 88, 1 };
    static const char nul_name[5] = { 'b', 'a', 'd', '\0', 'x' };
    netsnmp_variable_list *idx;
    netsnmp_mib_handler *handler;
    netsnmp_handler_registration *reginfo;
    netsnmp_agent_request_info *reqinfo;
    netsnmp_request_info *req;
    netsnmp_table_request_info *tinfo;
    netsnmp_variable_list vb;
    long rs = RS_CREATEANDWAIT;
    u_long oidx = 1;
    char label[96];
    int case_id;

    for (case_id = 0; case_id < 4; case_id++) {
        size_t before_cnt = CONTAINER_SIZE(table->container);
        netsnmp_tdata_row *created;

        idx = NULL;
        if (case_id == 0) {
            snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, "o137", 4);
            if (need_oindex)
                snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR,
                                          "part", 4);
        } else if (case_id == 1) {
            snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, "o137", 4);
            snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, NULL, 0);
            if (need_oindex)
                snmp_varlist_add_variable(&idx, NULL, 0, ASN_UNSIGNED,
                                          &oidx, sizeof(oidx));
        } else if (case_id == 2) {
            snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, "o137", 4);
            snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR,
                                      nul_name, sizeof(nul_name));
            if (need_oindex)
                snmp_varlist_add_variable(&idx, NULL, 0, ASN_UNSIGNED,
                                          &oidx, sizeof(oidx));
        } else {
            snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, NULL, 0);
            idx->val.string = NULL;
            snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR,
                                      "empty_own", 9);
            if (need_oindex)
                snmp_varlist_add_variable(&idx, NULL, 0, ASN_UNSIGNED,
                                          &oidx, sizeof(oidx));
        }

        handler = netsnmp_create_handler("t137_idx", handler_fn);
        reginfo = netsnmp_handler_registration_create(
            "t137_idx", handler, dummy_oid, OID_LENGTH(dummy_oid),
            HANDLER_CAN_RWRITE);
        reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
        req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
        tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
        tinfo->colnum = colnum;
        tinfo->indexes = idx;
        netsnmp_request_add_list_data(
            req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
        memset(&vb, 0, sizeof(vb));
        snmp_set_var_typed_integer(&vb, ASN_INTEGER, rs);
        req->requestvb = &vb;
        req->agent_req_info = reqinfo;

        reqinfo->mode = MODE_SET_RESERVE2;
        handler_fn(handler, reginfo, reqinfo, req);
        created = netsnmp_tdata_extract_row(req);
        if (case_id < 3) {
            snprintf(label, sizeof(label),
                     "%s RESERVE2 rejects invalid index case %d",
                     name_pfx, case_id);
            OK(created == NULL && req->status == SNMP_ERR_NOCREATION &&
               CONTAINER_SIZE(table->container) == before_cnt, label);
        } else {
            snprintf(label, sizeof(label),
                     "%s RESERVE2 accepts empty owner safely", name_pfx);
            OK(created != NULL && req->status == SNMP_ERR_NOERROR &&
               CONTAINER_SIZE(table->container) == before_cnt + 1, label);
            reqinfo->mode = MODE_SET_UNDO;
            handler_fn(handler, reginfo, reqinfo, req);
        }

        created = netsnmp_tdata_extract_row(req);
        if (created) {
            netsnmp_remove_tdata_row(req, created);
            netsnmp_tdata_remove_and_delete_row(table, created);
        }
        snmp_reset_var_buffers(&vb);
        snmp_free_varbind(tinfo->indexes);
        free(tinfo);
        netsnmp_free_request_data_sets(req);
        free(req);
        free(reqinfo);
        netsnmp_handler_registration_free(reginfo);
    }
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

static int
_t137_cb_noop(int op, netsnmp_session *sess, int reqid, netsnmp_pdu *pdu,
              void *magic)
{
    static const oid base_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 10 };
    netsnmp_pdu *resp;
    long val = 10;

    (void)reqid;
    (void)magic;
    if (op != NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE || !pdu)
        return 1;

    resp = snmp_clone_pdu(pdu);
    if (!resp)
        return 1;
    snmp_free_varbind(resp->variables);
    resp->variables = NULL;
    resp->command = SNMP_MSG_RESPONSE;
    resp->errstat = SNMP_ERR_NOERROR;
    resp->errindex = 0;

    if (pdu->variables) {
        oid *req_oid = pdu->variables->name;
        size_t req_len = pdu->variables->name_length;

#ifndef NETSNMP_NO_WRITE_SUPPORT
        if (pdu->command == SNMP_MSG_SET) {
            _t137_set_calls++;
            if (_t137_self_dis_trig) {
                _t137_self_dis_trig->flags &= ~MTE_TRIGGER_FLAG_ENABLED;
                mteTrigger_disable(_t137_self_dis_trig);
                _t137_self_dis_trig = NULL;
            }
            if (_t137_dis_only_trig) {
                mteTrigger_disable(_t137_dis_only_trig);
                _t137_dis_only_trig = NULL;
            }
            if (_t137_set_lose_owner_trig) {
                _t137_set_lose_owner_trig->flags |= MTE_TRIGGER_FLAG_NO_OWNER;
                _t137_set_lose_owner_trig = NULL;
            }
            val = 1;
            snmp_pdu_add_variable(resp, req_oid, req_len, ASN_INTEGER,
                                  &val, sizeof(val));
        } else
#endif
        if (pdu->command == SNMP_MSG_GETNEXT) {
            if (req_len == OID_LENGTH(base_oid) &&
                snmp_oid_compare(req_oid, req_len, base_oid,
                                 OID_LENGTH(base_oid)) == 0) {
                if (_t137_phase == 0 || _t137_phase == 1 || _t137_phase == 3 ||
                    _t137_phase == 95 || _t137_phase == 96) {
                    oid next_oid[MAX_OID_LEN];

                    memcpy(next_oid, base_oid, sizeof(base_oid));
                    if (_t137_phase == 3 ||
                        _t137_phase == 95 || _t137_phase == 96) {
                        next_oid[OID_LENGTH(base_oid)] = 2;
                        val = 42;
                    } else {
                        next_oid[OID_LENGTH(base_oid)] = 1;
                        val = 10;
                    }
                    snmp_pdu_add_variable(resp, next_oid,
                                          OID_LENGTH(base_oid) + 1,
                                          ASN_INTEGER, &val, sizeof(val));
                } else {
                    snmp_pdu_add_variable(resp, req_oid, req_len,
                                          SNMP_ENDOFMIBVIEW, NULL, 0);
                }
            } else if (req_len == OID_LENGTH(base_oid) + 1 &&
                       snmp_oidtree_compare(base_oid, OID_LENGTH(base_oid),
                                            req_oid, req_len) == 0 &&
                       req_oid[OID_LENGTH(base_oid)] == 1) {
                if (_t137_phase == 0 || _t137_phase == 3) {
                    oid next_oid[MAX_OID_LEN];

                    memcpy(next_oid, base_oid, sizeof(base_oid));
                    next_oid[OID_LENGTH(base_oid)] = 2;
                    val = (_t137_phase == 3) ? 42 : 20;
                    snmp_pdu_add_variable(resp, next_oid,
                                          OID_LENGTH(base_oid) + 1,
                                          ASN_INTEGER, &val, sizeof(val));
                } else {
                    snmp_pdu_add_variable(resp, req_oid, req_len,
                                          SNMP_ENDOFMIBVIEW, NULL, 0);
                }
            } else {
                snmp_pdu_add_variable(resp, req_oid, req_len,
                                      SNMP_ENDOFMIBVIEW, NULL, 0);
            }
        } else {
            if (req_len == 10 && req_oid[8] == 20) {
                struct counter64 c64;

                if (_t137_phase == 10) {
                    c64.high = 0;
                    c64.low = 50;
                } else if (_t137_phase == 12) {
                    c64.high = 0x80000000UL;
                    c64.low = 5UL;
                } else if (_t137_phase == 13 || _t137_phase == 15) {
                    c64.high = 0xffffffffUL;
                    c64.low = 0xfffffffcUL;
                } else if (_t137_phase == 14 || _t137_phase == 16) {
                    c64.high = 0;
                    c64.low = 4UL;
                } else {
                    c64.high = 0;
                    c64.low = 120;
                }
                snmp_pdu_add_variable(resp, req_oid, req_len,
#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES
                                      (_t137_phase == 15 || _t137_phase == 16) ?
                                          ASN_OPAQUE_U64 : ASN_COUNTER64,
#else
                                      ASN_COUNTER64,
#endif
                                      &c64, sizeof(c64));
            } else if (req_len == 10 && req_oid[8] == 21) {
                u_long c32 = (_t137_phase == 20) ? 0xFFFFFFFCUL : 4UL;

                snmp_pdu_add_variable(resp, req_oid, req_len, ASN_COUNTER,
                                      &c32, sizeof(c32));
            } else if (req_len == 10 && req_oid[8] == 28) {
                u_long u32 = (_t137_phase == 20) ? 0xFFFFFFFCUL : 4UL;

                snmp_pdu_add_variable(resp, req_oid, req_len, ASN_TIMETICKS,
                                      &u32, sizeof(u32));
            } else if (req_len == 10 && req_oid[8] == 30) {
                u_long g32 = (_t137_phase == 20) ? 20UL : 10UL;

                snmp_pdu_add_variable(resp, req_oid, req_len, ASN_GAUGE,
                                      &g32, sizeof(g32));
            } else if (req_len == 10 && req_oid[8] == 22) {
                static const u_char dt_a[11] = {
                    0x07, 0xEA, 12, 26, 10, 0, 0, 0, '+', 0, 0
                };
                static const u_char dt_b[11] = {
                    0x07, 0xEA, 12, 26, 10, 0, 0, 0, '+', 1, 0
                };

                snmp_pdu_add_variable(resp, req_oid, req_len, ASN_OCTET_STR,
                                      _t137_phase == 31 ? dt_b : dt_a, 11);
            } else if (req_len == 10 && req_oid[8] == 23) {
                val = (_t137_phase == 30) ? 10 : 30;
                snmp_pdu_add_variable(resp, req_oid, req_len, ASN_INTEGER,
                                      &val, sizeof(val));
            } else if (req_len == 10 && req_oid[8] == 29) {
                val = (_t137_phase == 90) ? 100 : 90;
                snmp_pdu_add_variable(resp, req_oid, req_len, ASN_INTEGER,
                                      &val, sizeof(val));
            } else if (req_len == 10 && req_oid[8] == 27) {
                if (_t137_lose_owner_trig) {
                    if (_t137_lose_owner_trig->flags &
                        MTE_TRIGGER_FLAG_OWN_SESSION)
                        netsnmp_iquery_close_session(
                            &_t137_lose_owner_trig->session);
                    else
                        _t137_lose_owner_trig->session = NULL;
                    _t137_lose_owner_trig->flags &=
                        ~MTE_TRIGGER_FLAG_OWN_SESSION;
                    _t137_lose_owner_trig->flags |= MTE_TRIGGER_FLAG_NO_OWNER;
                    _t137_lose_owner_trig = NULL;
                }
                val = 10;
                snmp_pdu_add_variable(resp, req_oid, req_len, ASN_INTEGER,
                                      &val, sizeof(val));
            } else if (req_len == 9 && req_oid[7] == 3) {
                _t137_sysut_queries++;
                if (_t137_phase == 95) {
                    resp->errstat = SNMP_ERR_GENERR;
                } else if (_t137_phase == 97) {
                    snmp_pdu_add_variable(resp, req_oid, req_len, ASN_OCTET_STR,
                                          "bad_sysut", 9);
                } else {
                    val = 100;
                    snmp_pdu_add_variable(resp, req_oid, req_len,
                                          ASN_TIMETICKS, &val, sizeof(val));
                }
            } else if (req_len == 10 && req_oid[8] == 31) {
                struct counter64 c64;

                c64.high = 1;
                c64.low = (_t137_phase == 31) ? 20UL : 10UL;
                snmp_pdu_add_variable(resp, req_oid, req_len, ASN_COUNTER64,
                                      &c64, sizeof(c64));
            } else if (_t137_phase == 96 && req_len == 10 && req_oid[8] == 24) {
                resp->errstat = SNMP_ERR_GENERR;
            } else if (req_len == 10 && req_oid[8] == 25) {
                if (_t137_self_dis_trig) {
                    _t137_self_dis_trig->flags &= ~MTE_TRIGGER_FLAG_ENABLED;
                    mteTrigger_disable(_t137_self_dis_trig);
                    _t137_self_dis_trig = NULL;
                }
                val = 77;
                snmp_pdu_add_variable(resp, req_oid, req_len, ASN_INTEGER,
                                      &val, sizeof(val));
            } else if (req_len == 10 && req_oid[8] == 26) {
                if (_t137_reselect_ev) {
                    if (_t137_reselect_ev->flags & MTE_EVENT_FLAG_OWN_SESSION)
                        netsnmp_iquery_close_session(&_t137_reselect_ev->session);
                    else
                        _t137_reselect_ev->flags |= MTE_EVENT_FLAG_OWN_SESSION;
                    _t137_reselect_ev->session = _t137_reselect_new_sess;
                    _t137_reselect_new_sess = NULL;
                    _t137_reselect_ev = NULL;
                }
                val = 88;
                snmp_pdu_add_variable(resp, req_oid, req_len, ASN_INTEGER,
                                      &val, sizeof(val));
            } else if (req_len == 11 && req_oid[9] == 7) {
                _t137_link_admin_queries++;
                val = 1;
                snmp_pdu_add_variable(resp, req_oid, req_len, ASN_INTEGER,
                                      &val, sizeof(val));
            } else if (req_len == 10 && req_oid[8] == 10 && req_oid[9] == 2) {
                if (_t137_phase == 2) {
                    snmp_pdu_add_variable(resp, req_oid, req_len,
                                          SNMP_NOSUCHINSTANCE, NULL, 0);
                } else {
                    val = 42;
                    snmp_pdu_add_variable(resp, req_oid, req_len, ASN_INTEGER,
                                          &val, sizeof(val));
                }
            } else {
                val = 100;
                snmp_pdu_add_variable(resp, req_oid, req_len, ASN_TIMETICKS,
                                      &val, sizeof(val));
            }
        }
    }
    if (!snmp_send(sess, resp))
        snmp_free_pdu(resp);
    return 1;
}

int
test_main(void)
{
    netsnmp_session *srv, *cli;
    netsnmp_tdata_row *row;

    SOCK_STARTUP;
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("T137event");
    init_snmp("T137event");
    init_objects_table_data();
    init_trigger_table_data();
    init_event_table_data();

    srv = netsnmp_callback_open(0, _t137_cb_noop, NULL, NULL);
    cli = srv ? netsnmp_callback_open(srv->local_port, NULL, NULL, NULL) : NULL;
    if (cli) {
        cli->timeout = 50000;
        cli->retries = 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
        cli->version = SNMP_VERSION_2c;
        free(cli->community);
        cli->community = (u_char *)strdup("public");
        cli->community_len = 6;
#elif !defined(NETSNMP_DISABLE_SNMPV1)
        cli->version = SNMP_VERSION_1;
        free(cli->community);
        cli->community = (u_char *)strdup("public");
        cli->community_len = 6;
#else
        cli->version = SNMP_VERSION_3;
        cli->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
        cli->securityName = strdup("t137");
        cli->securityNameLen = cli->securityName ? strlen(cli->securityName) : 0;
#endif
    }
    OK(srv != NULL && cli != NULL, "created dummy default query session");
    netsnmp_query_set_default_session(cli);

    /*
     * 1. Destroying a monitor trigger before clear_mteTTable() or
     *    SNMP_CALLBACK_POST_READ_CONFIG must unregister its enable callback
     *    without use-after-free.
     */
    parse_mteMonitor("monitor", "\"t_uaf\" .1.3.6.1.2.1.1.3.0 != 0");
    row = netsnmp_tdata_row_first(trigger_table_data);
    OK(row != NULL && row->data != NULL,
       "parse_mteMonitor created trigger row");
    if (row)
        mteTrigger_removeEntry(row);

    clear_mteTTable(0, 0, NULL, NULL);
    snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                        SNMP_CALLBACK_POST_READ_CONFIG, NULL);
    OK(netsnmp_tdata_row_first(trigger_table_data) == NULL,
       "POST_READ_CONFIG after removing trigger and clearing table is safe");

    {
        char line[256];
        struct mteTrigger *entry;

        snprintf(line, sizeof(line),
                 "\"o137\" \"t_persist\" \"\" .1.3.6.1.2.1.1.3.0 \"\" \"\" 60 "
                 "\"\" \"\" %u 3 3 1 \"sec137\" \"e\"",
                 MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE);
        parse_mteTTable("_mteTTable", line);
        row = netsnmp_tdata_row_first(trigger_table_data);
        entry = row ? (struct mteTrigger *)row->data : NULL;
        OK(entry != NULL && entry->enable_cb != NULL,
           "parse_mteTTable records enable_cb on loaded active trigger");
        if (row)
            mteTrigger_removeEntry(row);

        snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                            SNMP_CALLBACK_POST_READ_CONFIG, NULL);
        OK(netsnmp_tdata_row_first(trigger_table_data) == NULL,
           "POST_READ_CONFIG after removing parse_mteTTable row without clear is safe");
    }

#ifndef NETSNMP_FEATURE_REMOVE_CALLBACK_COUNT
    {
        char comb_bool[] = "\"t_comb\" .1.3.6.1.2.1.1.3.0 != 0";
        char comb_ex[] = "\"t_comb\" .1.3.6.1.2.1.1.3.0";
        int cb_before =
            snmp_count_callbacks(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_POST_READ_CONFIG);

        parse_mteMonitor("monitor", comb_bool);
        parse_mteMonitor("monitor", comb_ex);
        OK(snmp_count_callbacks(SNMP_CALLBACK_LIBRARY,
                                SNMP_CALLBACK_POST_READ_CONFIG) ==
           cb_before + 1,
           "combined monitor directives register enable_cb only once");
        clear_mteTTable(0, 0, NULL, NULL);
    }
#endif /* !NETSNMP_FEATURE_REMOVE_CALLBACK_COUNT */
    {
        char line_ex_ns[] = "-S ex_nostart .1.3.6.1.2.1.1.3.0";
        struct mteTrigger *entry;

        parse_mteMonitor("monitor", line_ex_ns);
        row = netsnmp_tdata_row_first(trigger_table_data);
        entry = row ? (struct mteTrigger *)row->data : NULL;
        OK(entry != NULL && entry->mteTExStartup == 0,
           "parse_mteMonitor clears mteTExStartup for existence monitor with -S");
        clear_mteTTable(0, 0, NULL, NULL);
    }
    /*
     * 2. parse_mteMonitor malformed expressions, -d OID bounds, and error cleanup.
     */
    {
        char oob_thresh[] = "\"t_bad_thresh\" .1.3.6.1.2.1.1.3.0 10";
        char bad_oid[] = "-o .1.3.6.1.2.1.1.4.0 \"t_bad_oid\" not.an.oid != 0";
        char bad_dthresh[] = "\"t_bad_dth\" .1.3.6.1.2.1.1.3.0 1 2 3";
        char quoted_ev[] = "-e \"my ev\" \"t_ok\" .1.3.6.1.2.1.1.3.0 1 5";
        char long_doid[] =
            "-o .1.3.6.1.2.1.1.4.0 -d .1.3.6.1.2.1.1.1.1.1.1.1.1.1.1.1.1.1.1 \"t_d\" .1.3.6.1.2.1.1.3.0 != 0";
        char dup_bad[] = "-o .1.3.6.1.2.1.1.5.0 \"t_d\" .1.3.6.1.2.1.1.3.0 != 0";
        struct mteTrigger *de;

        parse_mteMonitor("monitor", oob_thresh);
        parse_mteMonitor("monitor", bad_oid);
        parse_mteMonitor("monitor", bad_dthresh);
        OK(netsnmp_tdata_row_first(trigger_table_data) == NULL &&
           netsnmp_tdata_row_first(objects_table_data) == NULL,
           "parse_mteMonitor rejects malformed triggers without leaving rows or objects");

        parse_mteMonitor("monitor", quoted_ev);
        row = netsnmp_tdata_row_first(trigger_table_data);
        de = (row && row->data) ? (struct mteTrigger *)row->data : NULL;
        OK(de != NULL && strcmp(de->mteTThRiseEvent, "my ev") == 0 &&
           (de->mteTriggerTest & MTE_TRIGGER_THRESHOLD),
           "parse_mteMonitor scans quoted -e option consistently across both passes");

        parse_mteMonitor("monitor", long_doid);
        for (row = netsnmp_tdata_row_first(trigger_table_data); row;
             row = netsnmp_tdata_row_next(trigger_table_data, row)) {
            de = (struct mteTrigger *)row->data;
            if (de && strcmp(de->mteTName, "t_d") == 0)
                break;
        }
        OK(row != NULL && de != NULL && de->mteDeltaDiscontID_len == 19,
           "parse_mteMonitor preserves full discontinuity OID > 31 chars");

        /* Duplicate boolean trigger must not remove objects of existing trigger */
        parse_mteMonitor("monitor", dup_bad);
        OK(netsnmp_tdata_row_first(objects_table_data) != NULL,
           "duplicate monitor preserves existing trigger objects");

        clear_mteTTable(0, 0, NULL, NULL);
        while ((row = netsnmp_tdata_row_first(objects_table_data)) != NULL)
            mteObjects_removeEntry(row);
    }

#ifdef USING_DISMAN_EVENT_MTEEVENTCONF_MODULE
    /*
     * 3. parse_notificationEvent cleans up objects on error and preserves
     *    existing event objects on duplicate definitions.
     */
    {
        char bad_notif[] = "evbad .1.3.6.1.2.1.1.3.0 -o .1.3.6.1.2.1.1.4.0 -z";
        char ok_notif[] = "evok .1.3.6.1.2.1.1.3.0 -o .1.3.6.1.2.1.1.4.0";
        char dup_notif[] = "evok .1.3.6.1.2.1.1.3.0 -o .1.3.6.1.2.1.1.5.0";

        parse_notificationEvent("notificationEvent", bad_notif);
        OK(netsnmp_tdata_row_first(objects_table_data) == NULL &&
           netsnmp_tdata_row_first(event_table_data) == NULL,
           "parse_notificationEvent removes partial mteObjects on option error");

        parse_notificationEvent("notificationEvent", ok_notif);
        parse_notificationEvent("notificationEvent", dup_notif);
        OK(netsnmp_tdata_row_first(objects_table_data) != NULL &&
           netsnmp_tdata_row_next(objects_table_data,
                                  netsnmp_tdata_row_first(objects_table_data)) == NULL,
           "duplicate notificationEvent preserves original objects cleanly");

        clear_mteETable(0, 0, NULL, NULL);
        while ((row = netsnmp_tdata_row_first(objects_table_data)) != NULL)
            mteObjects_removeEntry(row);

        {
            netsnmp_tdata_row *fx_er =
                mteEvent_createEntry("snmpd.conf", "fx_ev", 1);
            struct mteEvent *fx_e =
                fx_er ? (struct mteEvent *)fx_er->data : NULL;
            char enot_fx[] = "\"snmpd.conf\" \"fx_ev\" .1.3.6.1.2.1.1.3.0 \"o\" \"n\"";
            char eset_fx[] = "\"snmpd.conf\" \"fx_ev\" .1.3.6.1.2.1.1.4.0 99 \"t\" \"c\" 0";

            if (fx_e) {
                fx_e->mteSetValue = 7;
                fx_e->flags |= MTE_EVENT_FLAG_VALID;
                parse_mteENotTable("_mteENotTable", enot_fx);
                parse_mteESetTable("_mteESetTable", eset_fx);
                OK(fx_e->mteEventActions == 0 &&
                   fx_e->mteNotification_len == 2 &&
                   fx_e->mteSetOID_len == 2 && fx_e->mteSetValue == 7,
                   "parse_mteENotTable and parse_mteESetTable reject FIXED events");
            }
            clear_mteETable(0, 0, NULL, NULL);
        }
    }
#endif

#ifdef USING_DISMAN_EVENT_MTEOBJECTSCONF_MODULE
    /*
     * 4. clear_mteOTable frees "snmpd.conf" objects and preserves other owners.
     */
    {
        netsnmp_tdata_row *orow_cfg, *orow_keep;

        orow_cfg = mteObjects_createEntry("snmpd.conf", "cfg1", 1,
                                          MTE_OBJECT_FLAG_FIXED);
        orow_keep = mteObjects_createEntry("other_owner_len16", "dyn1", 1, 0);
        OK(orow_cfg != NULL && orow_keep != NULL,
           "created snmpd.conf and non-config mteObjects entries");
        {
            char relo_line[] = "\"o137_rel\" \"ro\" 1 .1.3.6.1.2.1.1.3.0 3";
            char relo_line2[] = "\"o137_rel\" \"ro\" 1 .1.3.6.1.2.1.1.5.0 2";
            netsnmp_tdata_row *r_rel = NULL, *cur;
            struct mteObject *o_rel = NULL;

            parse_mteOTable("_mteOTable", relo_line);
            parse_mteOTable("_mteOTable", relo_line2);
            for (cur = netsnmp_tdata_row_first(objects_table_data); cur;
                 cur = netsnmp_tdata_row_next(objects_table_data, cur)) {
                struct mteObject *o = (struct mteObject *)cur->data;

                if (o && strcmp(o->mteOwner, "o137_rel") == 0 &&
                    strcmp(o->mteOName, "ro") == 0) {
                    r_rel = cur;
                    o_rel = o;
                    break;
                }
            }
            OK(o_rel != NULL && !(o_rel->flags & MTE_OBJECT_FLAG_WILD) &&
               o_rel->mteObjectID_len == 9 && o_rel->mteObjectID[8] == 0,
               "parse_mteOTable reuses existing dynamic row cleanly on reload");
            if (r_rel)
                mteObjects_removeEntry(r_rel);
        }
        clear_mteOTable(0, 0, NULL, NULL);
        OK(netsnmp_tdata_row_first(objects_table_data) == orow_keep &&
           netsnmp_tdata_row_next(objects_table_data, orow_keep) == NULL,
           "clear_mteOTable frees snmpd.conf rows and preserves later owners");
        if (orow_keep)
            mteObjects_removeEntry(orow_keep);
    }
#endif

    /*
     * 5. createEntry functions return NULL on duplicates and clamp oversize names.
     */
    {
        char long_name[48];
        netsnmp_tdata_row *t1, *t2, *e1, *e2, *o1, *o2;

        memset(long_name, 'z', sizeof(long_name) - 1);
        long_name[sizeof(long_name) - 1] = '\0';

        t1 = mteTrigger_createEntry(long_name, long_name, 0);
        t2 = mteTrigger_createEntry(long_name, long_name, 0);
        OK(t1 != NULL && t1->data != NULL && t2 == NULL &&
           ((struct mteTrigger *)t1->data)->mteOwner[MTE_STR1_LEN] == '\0' &&
           ((struct mteTrigger *)t1->data)->mteTName[MTE_STR1_LEN] == '\0',
           "mteTrigger_createEntry rejects duplicates and NUL-terminates names");
        if (t1)
            mteTrigger_removeEntry(t1);

        e1 = mteEvent_createEntry(long_name, long_name, 0);
        e2 = mteEvent_createEntry(long_name, long_name, 0);
        OK(e1 != NULL && e1->data != NULL && e2 == NULL &&
           ((struct mteEvent *)e1->data)->mteOwner[MTE_STR1_LEN] == '\0' &&
           ((struct mteEvent *)e1->data)->mteEName[MTE_STR1_LEN] == '\0',
           "mteEvent_createEntry rejects duplicates and NUL-terminates names");
        if (e1)
            mteEvent_removeEntry(e1);

        o1 = mteObjects_createEntry(long_name, long_name, 1, 0);
        o2 = mteObjects_createEntry(long_name, long_name, 1, 0);
        OK(o1 != NULL && o1->data != NULL && o2 == NULL &&
           ((struct mteObject *)o1->data)->mteOwner[MTE_STR1_LEN] == '\0' &&
           ((struct mteObject *)o1->data)->mteOName[MTE_STR1_LEN] == '\0',
           "mteObjects_createEntry rejects duplicates and NUL-terminates names");
        if (o1)
            mteObjects_removeEntry(o1);
    }

    /*
     * 6. Empty wildcard walks, trailing disappeared instances, and ASN_NULL head.
     */
    {
        static const oid wild_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 10 };
        netsnmp_tdata_row *trow, *erow = NULL;
        struct mteTrigger *trig;

        trow = mteTrigger_createEntry("o137", "wild_tail", 1);
        OK(trow != NULL && trow->data != NULL,
           "created trigger row for empty-walk and disappeared-tail test");
#ifndef NETSNMP_NO_WRITE_SUPPORT
        erow = mteEvent_createEntry("o137", "absent_ev", 1);
        if (erow && erow->data) {
            struct mteEvent *ev = (struct mteEvent *)erow->data;
            static const oid set_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 99, 0 };

            ev->mteEventActions = MTE_EVENT_SET;
            ev->mteSetOID_len = OID_LENGTH(set_oid);
            memcpy(ev->mteSetOID, set_oid, sizeof(set_oid));
            ev->mteSetValue = 1;
            ev->flags |= MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                         MTE_EVENT_FLAG_VALID;
        }
#endif
        if (trow && trow->data) {
            trig = (struct mteTrigger *)trow->data;
            trig->mteTriggerTest = MTE_TRIGGER_EXISTENCE | MTE_TRIGGER_BOOLEAN;
            trig->mteTriggerValueID_len = OID_LENGTH(wild_oid);
            memcpy(trig->mteTriggerValueID, wild_oid, sizeof(wild_oid));
            trig->flags = MTE_TRIGGER_FLAG_VWILD | MTE_TRIGGER_FLAG_FIXED |
                          MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                          MTE_TRIGGER_FLAG_VALID;
            trig->mteTExTest = MTE_EXIST_ABSENT;
            trig->mteTExStartup = 0;
            trig->mteTBoolComparison = MTE_BOOL_EQUAL;
            trig->mteTBoolValue = 42;
            trig->mteTriggerFrequency = 1;
            if (erow) {
                strlcpy(trig->mteTExEvOwner, "o137",
                        sizeof(trig->mteTExEvOwner));
                strlcpy(trig->mteTExEvent, "absent_ev",
                        sizeof(trig->mteTExEvent));
                strlcpy(trig->mteTBoolEvOwner, "o137",
                        sizeof(trig->mteTBoolEvOwner));
                strlcpy(trig->mteTBoolEvent, "absent_ev",
                        sizeof(trig->mteTBoolEvent));
            }

            /* Phase 0: .1 and .2 exist */
            _t137_phase = 0;
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            OK(trig->count == 2 && _t137_set_calls == 0,
               "wildcard walk counts 2 existing instances");

            /* Phase 1: trailing .2 disappears -> must fire MTE_EXIST_ABSENT */
            _t137_phase = 1;
            mteTrigger_run(0, trig);
            OK(trig->count == 1 &&
#ifndef NETSNMP_NO_WRITE_SUPPORT
               _t137_set_calls == 1 &&
#endif
               trig->old_results != NULL &&
               trig->old_results->next_variable != NULL &&
               trig->old_results->next_variable->type == ASN_NULL,
               "trailing disappeared wildcard instance triggers absent event");

            /* Phase 3 (skip 2 so .1 disappears -> ASN_NULL head while .2==42) */
            _t137_phase = 3;
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            OK(trig->count == 1
#ifndef NETSNMP_NO_WRITE_SUPPORT
               && _t137_set_calls == 2 /* .1 absent + .2 boolean==42 */
#endif
               , "boolean trigger still evaluates .2 when head .1 became ASN_NULL");

            /* Phase 2: walk returns empty -> count==0 and remaining .2 fires absent */
            _t137_phase = 2;
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            OK(trig->count == 0
#ifndef NETSNMP_NO_WRITE_SUPPORT
               && _t137_set_calls == 1
#endif
               , "empty wildcard walk sets count=0 and triggers absent for trailing row");

            /* Phase 2 again: stale ASN_NULL entries drain to NULL */
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            OK(trig->count == 0 && trig->old_results == NULL &&
               _t137_set_calls == 0,
               "repeated empty wildcard walk drains stale ASN_NULL old_results");
            /*
             * Poll 1 empty wildcard walk marks SAMPLED so Poll 2 fires
             * non-startup Existence(PRESENT) & Boolean even with startup=0.
             */
            mteTrigger_disable(trig);
            trig->flags = MTE_TRIGGER_FLAG_VWILD | MTE_TRIGGER_FLAG_FIXED |
                          MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                          MTE_TRIGGER_FLAG_VALID;
            trig->mteTExTest = MTE_EXIST_PRESENT;
            trig->mteTExStartup = 0;
            trig->mteTBoolComparison = MTE_BOOL_EQUAL;
            trig->mteTBoolValue = 42;
            _t137_phase = 2; /* empty */
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            OK(trig->old_results == NULL &&
               (trig->flags & MTE_TRIGGER_FLAG_SAMPLED) &&
               _t137_set_calls == 0,
               "empty Poll 1 sets SAMPLED with old_results == NULL");
            _t137_phase = 3; /* .2 = 42 appears */
            mteTrigger_run(0, trig);
#ifndef NETSNMP_NO_WRITE_SUPPORT
            OK(_t137_set_calls == 2,
               "Poll 2 after empty Poll 1 treats appeared instance as non-startup");
#else
            OK(1, "non-startup Poll 2 check skipped under NO_WRITE_SUPPORT");
#endif
            mteTrigger_disable(trig);
            OK(!(trig->flags & MTE_TRIGGER_FLAG_SAMPLED),
               "mteTrigger_disable clears MTE_TRIGGER_FLAG_SAMPLED");
        }
        if (erow)
            mteEvent_removeEntry(erow);
        if (trow)
            mteTrigger_removeEntry(trow);
    }

    /*
     * 7. Counter64 triggers and Counter32 wrap-around delta triggers.
     */
    {
        static const oid c64_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 20, 0 };
        static const oid c32_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 21, 0 };
        static const oid i32_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 29, 0 };
        netsnmp_tdata_row *trow, *erow = NULL;
        struct mteTrigger *trig;

#ifndef NETSNMP_NO_WRITE_SUPPORT
        erow = mteEvent_createEntry("o137", "c_ev", 1);
        if (erow && erow->data) {
            struct mteEvent *ev = (struct mteEvent *)erow->data;
            static const oid set_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 99, 0 };

            ev->mteEventActions = MTE_EVENT_SET;
            ev->mteSetOID_len = OID_LENGTH(set_oid);
            memcpy(ev->mteSetOID, set_oid, sizeof(set_oid));
            ev->mteSetValue = 1;
            ev->flags |= MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                         MTE_EVENT_FLAG_VALID;
        }
#endif
        trow = mteTrigger_createEntry("o137", "c64", 1);
        if (trow && trow->data) {
            trig = (struct mteTrigger *)trow->data;
            trig->mteTriggerTest = MTE_TRIGGER_THRESHOLD;
            trig->mteTriggerValueID_len = OID_LENGTH(c64_oid);
            memcpy(trig->mteTriggerValueID, c64_oid, sizeof(c64_oid));
            trig->flags = MTE_TRIGGER_FLAG_FIXED | MTE_TRIGGER_FLAG_ENABLED |
                          MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID;
            trig->mteTThStartup = MTE_THRESH_START_RISE;
            trig->mteTThRiseValue = 100;
            trig->mteTThFallValue = 10;
            if (erow) {
                strlcpy(trig->mteTThRiseOwner, "o137",
                        sizeof(trig->mteTThRiseOwner));
                strlcpy(trig->mteTThRiseEvent, "c_ev",
                        sizeof(trig->mteTThRiseEvent));
            }
            _t137_phase = 10; /* c64 = 50 (< 100) */
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            OK(_t137_set_calls == 0,
               "Counter64 value below threshold does not fire");

            _t137_phase = 11; /* c64 = 120 (>= 100) */
            mteTrigger_run(0, trig);
#ifndef NETSNMP_NO_WRITE_SUPPORT
            OK(_t137_set_calls == 1,
               "Counter64 value crossing threshold fires trigger");
#else
            OK(1, "Counter64 write check skipped under NO_WRITE_SUPPORT");
#endif
            mteTrigger_removeEntry(trow);
        } else {
            OK(0, "setup Counter64 trigger");
        }

        trow = mteTrigger_createEntry("o137", "c32wrap", 1);
        if (trow && trow->data) {
            trig = (struct mteTrigger *)trow->data;
            trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
            trig->mteTriggerValueID_len = OID_LENGTH(c32_oid);
            memcpy(trig->mteTriggerValueID, c32_oid, sizeof(c32_oid));
            trig->flags = MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_SYSUPT |
                          MTE_TRIGGER_FLAG_FIXED | MTE_TRIGGER_FLAG_ENABLED |
                          MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID;
            trig->mteTBoolComparison = MTE_BOOL_EQUAL;
            trig->mteTBoolValue = 8;
            if (erow) {
                strlcpy(trig->mteTBoolEvOwner, "o137",
                        sizeof(trig->mteTBoolEvOwner));
                strlcpy(trig->mteTBoolEvent, "c_ev",
                        sizeof(trig->mteTBoolEvent));
            }
            _t137_phase = 20; /* 0xFFFFFFFC */
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            _t137_phase = 21; /* 4 -> wrapped delta == 8 */
            mteTrigger_run(0, trig);
#ifndef NETSNMP_NO_WRITE_SUPPORT
            OK(_t137_set_calls == 1,
               "Counter32 wrap-around computes modulo-2^32 delta (+8)");
#else
            OK(1, "Counter32 wrap check skipped under NO_WRITE_SUPPORT");
#endif
            mteTrigger_removeEntry(trow);
        } else {
            OK(0, "setup Counter32 wrap trigger");
        }

        {
            static const oid tt_oid[] = {
                1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 28, 0
            };
            static const oid ga_oid[] = {
                1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 30, 0
            };

            trow = mteTrigger_createEntry("o137", "tt32wrap", 1);
            if (trow && trow->data) {
                trig = (struct mteTrigger *)trow->data;
                trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
                trig->mteTriggerValueID_len = OID_LENGTH(tt_oid);
                memcpy(trig->mteTriggerValueID, tt_oid, sizeof(tt_oid));
                trig->flags = MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_SYSUPT |
                              MTE_TRIGGER_FLAG_FIXED |
                              MTE_TRIGGER_FLAG_ENABLED |
                              MTE_TRIGGER_FLAG_ACTIVE |
                              MTE_TRIGGER_FLAG_VALID;
                trig->mteTBoolComparison = MTE_BOOL_EQUAL;
                trig->mteTBoolValue = 8;
                if (erow) {
                    strlcpy(trig->mteTBoolEvOwner, "o137",
                            sizeof(trig->mteTBoolEvOwner));
                    strlcpy(trig->mteTBoolEvent, "c_ev",
                            sizeof(trig->mteTBoolEvent));
                }
                _t137_phase = 20;
                _t137_set_calls = 0;
                mteTrigger_run(0, trig);
                _t137_phase = 21;
                mteTrigger_run(0, trig);
#ifndef NETSNMP_NO_WRITE_SUPPORT
                OK(_t137_set_calls == 1,
                   "TimeTicks wrap-around computes modulo-2^32 delta (+8)");
#else
                OK(1, "TimeTicks wrap check skipped under NO_WRITE_SUPPORT");
#endif
                mteTrigger_removeEntry(trow);
            } else {
                OK(0, "setup TimeTicks wrap trigger");
            }

            trow = mteTrigger_createEntry("o137", "ga32wrap", 1);
            if (trow && trow->data) {
                trig = (struct mteTrigger *)trow->data;
                trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
                trig->mteTriggerValueID_len = OID_LENGTH(ga_oid);
                memcpy(trig->mteTriggerValueID, ga_oid, sizeof(ga_oid));
                trig->flags = MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_SYSUPT |
                              MTE_TRIGGER_FLAG_FIXED |
                              MTE_TRIGGER_FLAG_ENABLED |
                              MTE_TRIGGER_FLAG_ACTIVE |
                              MTE_TRIGGER_FLAG_VALID;
                trig->mteTBoolComparison = MTE_BOOL_GREATER;
                trig->mteTBoolValue = 0;
                if (erow) {
                    strlcpy(trig->mteTBoolEvOwner, "o137",
                            sizeof(trig->mteTBoolEvOwner));
                    strlcpy(trig->mteTBoolEvent, "c_ev",
                            sizeof(trig->mteTBoolEvent));
                }
                _t137_phase = 20; /* 20 */
                _t137_set_calls = 0;
                mteTrigger_run(0, trig);
                _t137_phase = 21; /* 10 -> unsigned (10 - 20) mod 2^32 > 0 */
                mteTrigger_run(0, trig);
#ifndef NETSNMP_NO_WRITE_SUPPORT
                OK(_t137_set_calls == 1,
                   "Gauge32 decreasing delta uses unsigned arithmetic (> 0)");
#else
                OK(1, "Gauge32 unsigned delta check skipped under NO_WRITE_SUPPORT");
#endif
                mteTrigger_removeEntry(trow);
            } else {
                OK(0, "setup Gauge32 unsigned delta trigger");
            }
        }

        trow = mteTrigger_createEntry("o137", "c64_gt_less", 1);
        if (trow && trow->data) {
            trig = (struct mteTrigger *)trow->data;
            trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
            trig->mteTriggerValueID_len = OID_LENGTH(c64_oid);
            memcpy(trig->mteTriggerValueID, c64_oid, sizeof(c64_oid));
            trig->flags = MTE_TRIGGER_FLAG_BSTART | MTE_TRIGGER_FLAG_FIXED |
                          MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                          MTE_TRIGGER_FLAG_VALID;
            trig->mteTBoolComparison = MTE_BOOL_LESS;
            trig->mteTBoolValue = 100;
            if (erow) {
                strlcpy(trig->mteTBoolEvOwner, "o137",
                        sizeof(trig->mteTBoolEvOwner));
                strlcpy(trig->mteTBoolEvent, "c_ev",
                        sizeof(trig->mteTBoolEvent));
            }
            _t137_phase = 12; /* > INT64_MAX */
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            OK(_t137_set_calls == 0,
               "Counter64 > INT64_MAX does not match LESS comparison");
            mteTrigger_removeEntry(trow);
        } else {
            OK(0, "setup Counter64 > INT64_MAX LESS trigger");
        }

        trow = mteTrigger_createEntry("o137", "c64_gt_gtr", 1);
        if (trow && trow->data) {
            trig = (struct mteTrigger *)trow->data;
            trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
            trig->mteTriggerValueID_len = OID_LENGTH(c64_oid);
            memcpy(trig->mteTriggerValueID, c64_oid, sizeof(c64_oid));
            trig->flags = MTE_TRIGGER_FLAG_BSTART | MTE_TRIGGER_FLAG_FIXED |
                          MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                          MTE_TRIGGER_FLAG_VALID;
            trig->mteTBoolComparison = MTE_BOOL_GREATER;
            trig->mteTBoolValue = 100;
            if (erow) {
                strlcpy(trig->mteTBoolEvOwner, "o137",
                        sizeof(trig->mteTBoolEvOwner));
                strlcpy(trig->mteTBoolEvent, "c_ev",
                        sizeof(trig->mteTBoolEvent));
            }
            _t137_phase = 12; /* > INT64_MAX */
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
#ifndef NETSNMP_NO_WRITE_SUPPORT
            OK(_t137_set_calls == 1,
               "Counter64 > INT64_MAX matches GREATER comparison");
#else
            OK(1, "Counter64 > INT64_MAX check skipped under NO_WRITE_SUPPORT");
#endif
            mteTrigger_removeEntry(trow);
        } else {
            OK(0, "setup Counter64 > INT64_MAX GREATER trigger");
        }

        trow = mteTrigger_createEntry("o137", "c64wrap", 1);
        if (trow && trow->data) {
            trig = (struct mteTrigger *)trow->data;
            trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
            trig->mteTriggerValueID_len = OID_LENGTH(c64_oid);
            memcpy(trig->mteTriggerValueID, c64_oid, sizeof(c64_oid));
            trig->flags = MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_SYSUPT |
                          MTE_TRIGGER_FLAG_FIXED | MTE_TRIGGER_FLAG_ENABLED |
                          MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID;
            trig->mteTBoolComparison = MTE_BOOL_EQUAL;
            trig->mteTBoolValue = 8;
            if (erow) {
                strlcpy(trig->mteTBoolEvOwner, "o137",
                        sizeof(trig->mteTBoolEvOwner));
                strlcpy(trig->mteTBoolEvent, "c_ev",
                        sizeof(trig->mteTBoolEvent));
            }
            _t137_phase = 13; /* 0xfffffffffffffffc */
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            _t137_phase = 14; /* 4 -> wrapped delta == 8 */
            mteTrigger_run(0, trig);
#ifndef NETSNMP_NO_WRITE_SUPPORT
            OK(_t137_set_calls == 1,
               "Counter64 wrap-around computes modulo-2^64 delta (+8)");
#else
            OK(1, "Counter64 wrap check skipped under NO_WRITE_SUPPORT");
#endif
            mteTrigger_removeEntry(trow);
        } else {
            OK(0, "setup Counter64 wrap trigger");
        }

#ifdef NETSNMP_WITH_OPAQUE_SPECIAL_TYPES
        trow = mteTrigger_createEntry("o137", "ou64wrap", 1);
        if (trow && trow->data) {
            trig = (struct mteTrigger *)trow->data;
            trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
            trig->mteTriggerValueID_len = OID_LENGTH(c64_oid);
            memcpy(trig->mteTriggerValueID, c64_oid, sizeof(c64_oid));
            trig->flags = MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_SYSUPT |
                          MTE_TRIGGER_FLAG_FIXED | MTE_TRIGGER_FLAG_ENABLED |
                          MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID;
            trig->mteTBoolComparison = MTE_BOOL_EQUAL;
            trig->mteTBoolValue = 8;
            if (erow) {
                strlcpy(trig->mteTBoolEvOwner, "o137",
                        sizeof(trig->mteTBoolEvOwner));
                strlcpy(trig->mteTBoolEvent, "c_ev",
                        sizeof(trig->mteTBoolEvent));
            }
            _t137_phase = 15;
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            _t137_phase = 16;
            mteTrigger_run(0, trig);
#ifndef NETSNMP_NO_WRITE_SUPPORT
            OK(_t137_set_calls == 1,
               "ASN_OPAQUE_U64 wrap-around computes modulo-2^64 delta (+8)");
#else
            OK(1, "ASN_OPAQUE_U64 wrap check skipped under NO_WRITE_SUPPORT");
#endif
            mteTrigger_removeEntry(trow);
        }
#endif

        trow = mteTrigger_createEntry("o137", "i32_neg_delta", 1);
        if (trow && trow->data) {
            trig = (struct mteTrigger *)trow->data;
            trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
            trig->mteTriggerValueID_len = OID_LENGTH(i32_oid);
            memcpy(trig->mteTriggerValueID, i32_oid, sizeof(i32_oid));
            trig->flags = MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_SYSUPT |
                          MTE_TRIGGER_FLAG_FIXED | MTE_TRIGGER_FLAG_ENABLED |
                          MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID;
            trig->mteTBoolComparison = MTE_BOOL_EQUAL;
            trig->mteTBoolValue = -10;
            if (erow) {
                strlcpy(trig->mteTBoolEvOwner, "o137",
                        sizeof(trig->mteTBoolEvOwner));
                strlcpy(trig->mteTBoolEvent, "c_ev",
                        sizeof(trig->mteTBoolEvent));
            }
            _t137_phase = 90; /* 100 */
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            _t137_phase = 91; /* 90 -> delta == -10 */
            mteTrigger_run(0, trig);
#ifndef NETSNMP_NO_WRITE_SUPPORT
            OK(_t137_set_calls == 1,
               "Signed integer negative delta computes -10 difference");
#else
            OK(1, "Signed negative delta check skipped under NO_WRITE_SUPPORT");
#endif
            mteTrigger_removeEntry(trow);
        } else {
            OK(0, "setup signed negative delta trigger");
        }

        /*
         * 8. Delta-threshold falling test checks updated cmp armed flags.
         */
        trow = mteTrigger_createEntry("o137", "dthresh_cmp", 1);
        if (trow && trow->data) {
            trig = (struct mteTrigger *)trow->data;
            trig->mteTriggerTest = MTE_TRIGGER_THRESHOLD;
            trig->mteTriggerValueID_len = OID_LENGTH(c32_oid);
            memcpy(trig->mteTriggerValueID, c32_oid, sizeof(c32_oid));
            trig->flags = MTE_TRIGGER_FLAG_FIXED | MTE_TRIGGER_FLAG_ENABLED |
                          MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID;
            trig->mteTThStartup = 0;
            trig->mteTThRiseValue = 1000;
            trig->mteTThFallValue = -1000;
            trig->mteTThDRiseValue = 8;
            trig->mteTThDFallValue = 8;
            if (erow) {
                strlcpy(trig->mteTThDRiseOwner, "o137",
                        sizeof(trig->mteTThDRiseOwner));
                strlcpy(trig->mteTThDRiseEvent, "c_ev",
                        sizeof(trig->mteTThDRiseEvent));
                strlcpy(trig->mteTThDFallOwner, "o137",
                        sizeof(trig->mteTThDFallOwner));
                strlcpy(trig->mteTThDFallEvent, "c_ev",
                        sizeof(trig->mteTThDFallEvent));
            }
            /* Run 1 initializes sample */
            _t137_phase = 20;
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            /* Run 2 delta==0 <= DFall(8) -> DFall fires (calls=1), only DRISE armed */
            mteTrigger_run(0, trig);
            /* Run 3 delta==+8 -> DRISE fires (calls=2), sets DFALL in cmp, DFALL fires (calls=3) */
            _t137_phase = 21;
            mteTrigger_run(0, trig);
#ifndef NETSNMP_NO_WRITE_SUPPORT
            OK(_t137_set_calls == 3,
               "delta threshold falling test honors updated cmp armed flags");
#else
            OK(1, "delta threshold check skipped under NO_WRITE_SUPPORT");
#endif
            mteTrigger_removeEntry(trow);
        } else {
            OK(0, "setup delta-threshold trigger");
        }
        if (erow)
            mteEvent_removeEntry(erow);
    }

    /*
     * 9. DateAndTime discontinuity markers compare full 11 bytes cleanly.
     */
    {
        static const oid val_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 23, 0 };
        static const oid dt_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 22, 0 };
        netsnmp_tdata_row *trow, *erow = NULL;
        struct mteTrigger *trig;

#ifndef NETSNMP_NO_WRITE_SUPPORT
        erow = mteEvent_createEntry("o137", "dt_ev", 1);
        if (erow && erow->data) {
            struct mteEvent *ev = (struct mteEvent *)erow->data;
            static const oid set_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 99, 0 };

            ev->mteEventActions = MTE_EVENT_SET;
            ev->mteSetOID_len = OID_LENGTH(set_oid);
            memcpy(ev->mteSetOID, set_oid, sizeof(set_oid));
            ev->mteSetValue = 1;
            ev->flags |= MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                         MTE_EVENT_FLAG_VALID;
        }
#endif
        trow = mteTrigger_createEntry("o137", "dt_disc", 1);
        if (trow && trow->data) {
            trig = (struct mteTrigger *)trow->data;
            trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
            trig->mteTriggerValueID_len = OID_LENGTH(val_oid);
            memcpy(trig->mteTriggerValueID, val_oid, sizeof(val_oid));
            trig->mteDeltaDiscontID_len = OID_LENGTH(dt_oid);
            memcpy(trig->mteDeltaDiscontID, dt_oid, sizeof(dt_oid));
            trig->mteDeltaDiscontIDType = MTE_DELTAD_DATETIME;
            trig->flags = MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_FIXED |
                          MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                          MTE_TRIGGER_FLAG_VALID;
            trig->mteTBoolComparison = MTE_BOOL_EQUAL;
            trig->mteTBoolValue = 20;
            if (erow) {
                strlcpy(trig->mteTBoolEvOwner, "o137",
                        sizeof(trig->mteTBoolEvOwner));
                strlcpy(trig->mteTBoolEvent, "dt_ev",
                        sizeof(trig->mteTBoolEvent));
            }
            /* Phase 30: dt_a, val=10 */
            _t137_phase = 30;
            _t137_set_calls = 0;
            mteTrigger_run(0, trig);
            /* Phase 31: dt_b (differs at byte 9 only), val=30 -> delta 20 suppressed */
            _t137_phase = 31;
            mteTrigger_run(0, trig);
            OK(_t137_set_calls == 0,
               "MTE_DELTAD_DATETIME change at trailing byte suppresses delta sample");

            /* Phase 30 -> 32 with unchanged dt_b -> delta fires */
            _t137_phase = 31; /* val stays 30 -> let's test delta=0 match on phase 31 */
            trig->mteTBoolValue = 0;
            mteTrigger_run(0, trig);
#ifndef NETSNMP_NO_WRITE_SUPPORT
            OK(_t137_set_calls == 1,
               "unchanged MTE_DELTAD_DATETIME allows delta evaluation");
#else
            OK(1, "DateAndTime check skipped under NO_WRITE_SUPPORT");
#endif
            mteTrigger_removeEntry(trow);
        } else {
            OK(0, "setup DateAndTime discontinuity trigger");
        }
        {
            static const oid c64d_oid[] = {
                1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 31, 0
            };

            trow = mteTrigger_createEntry("o137", "c64_disc", 1);
            if (trow && trow->data) {
                trig = (struct mteTrigger *)trow->data;
                trig->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
                trig->mteTriggerValueID_len = OID_LENGTH(val_oid);
                memcpy(trig->mteTriggerValueID, val_oid, sizeof(val_oid));
                trig->mteDeltaDiscontID_len = OID_LENGTH(c64d_oid);
                memcpy(trig->mteDeltaDiscontID, c64d_oid, sizeof(c64d_oid));
                trig->mteDeltaDiscontIDType = MTE_DELTAD_TSTAMP;
                trig->flags = MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_FIXED |
                              MTE_TRIGGER_FLAG_ENABLED |
                              MTE_TRIGGER_FLAG_ACTIVE |
                              MTE_TRIGGER_FLAG_VALID;
                trig->mteTBoolComparison = MTE_BOOL_EQUAL;
                trig->mteTBoolValue = 20;
                if (erow) {
                    strlcpy(trig->mteTBoolEvOwner, "o137",
                            sizeof(trig->mteTBoolEvOwner));
                    strlcpy(trig->mteTBoolEvent, "dt_ev",
                            sizeof(trig->mteTBoolEvent));
                }
                _t137_phase = 30; /* c64 = {1, 10}, val = 10 */
                _t137_set_calls = 0;
                mteTrigger_run(0, trig);
                _t137_phase = 31; /* c64 = {1, 20} (low differs), val = 30 */
                mteTrigger_run(0, trig);
                OK(_t137_set_calls == 0,
                   "ASN_COUNTER64 discontinuity change in low word suppresses delta");

                _t137_phase = 97; /* wrong sysUpTime.0 ASN type preserves old_results */
                mteTrigger_run(0, trig);
                OK(_t137_set_calls == 0 && trig->old_results != NULL,
                   "non-TimeTicks sysUpTime.0 response aborts delta trigger cleanly");
                mteTrigger_removeEntry(trow);
            } else {
                OK(0, "setup Counter64 discontinuity trigger");
            }
        }
        if (erow)
            mteEvent_removeEntry(erow);
    }

    /*
     * 10. mteEvent_fire rejects disabled/inactive events and skips query_get
     *     when notification has no payload objects.
     */
    {
        netsnmp_tdata_row *erow;
        struct mteEvent *ev;

        erow = mteEvent_createEntry("o137", "disabled_ev", 1);
        if (erow && erow->data) {
            static const oid trap_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 1 };

            ev = (struct mteEvent *)erow->data;
            ev->mteEventActions = MTE_EVENT_NOTIFICATION;
            ev->mteNotification_len = OID_LENGTH(trap_oid);
            memcpy(ev->mteNotification, trap_oid, sizeof(trap_oid));
#ifndef NETSNMP_NO_WRITE_SUPPORT
            {
                static const oid set_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 99, 0 };

                ev->mteEventActions |= MTE_EVENT_SET;
                ev->mteSetOID_len = OID_LENGTH(set_oid);
                memcpy(ev->mteSetOID, set_oid, sizeof(set_oid));
                ev->mteSetValue = 1;
            }
#endif
            ev->flags |= MTE_EVENT_FLAG_VALID; /* missing ENABLED/ACTIVE */
            _t137_set_calls = 0;
            OK(mteEvent_fire("o137", "disabled_ev", NULL, NULL, 0) == -1 &&
               _t137_set_calls == 0,
               "mteEvent_fire refuses disabled/inactive events");

            ev->flags |= MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE;
            ev->mteEventActions = MTE_EVENT_NOTIFICATION;
            _t137_set_calls = 0;
            OK(mteEvent_fire("o137", "disabled_ev", NULL, NULL, 0) == 1 &&
               _t137_set_calls == 0,
               "mteEvent_fire fires empty-payload notification without query_get");
            mteEvent_removeEntry(erow);
        } else {
            OK(0, "setup mteEvent_fire disabled/empty test");
        }
    }

#ifdef USING_DISMAN_EVENT_MTEEVENTCONF_MODULE
    /*
     * 10b. Rows saved by Net-SNMP versions that did not save the session use
     *      the default session. Rows with an invalid session are not used.
     */
#ifdef USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE
    {
        char t_old[] = "\"o137\" \"old\" \"\" .1.3.6.1.2.1.1.3.0 \"\" \"\" 60 \"\" \"\" 768";
        char b_old[] = "\"o137\" \"old\" 1 0 \"\" \"\" \"o137\" \"old\"";
        char e_old[] = "\"o137\" \"old\" \"\" 3";
        char t_inv[] = "\"o137\" \"inv\" \"\" .1.3.6.1.2.1.1.3.0 \"\" \"\" 60 \"\" \"\" 768 -1";
        char e_inv[] = "\"o137\" \"inv\" \"\" 3 -1";
        netsnmp_tdata_row *r, *next;
        struct mteTrigger *told = NULL, *tinv = NULL;
        struct mteEvent *eold = NULL, *einv = NULL;

        parse_mteTTable("_mteTTable", t_old);
        parse_mteTBlTable("_mteTBlTable", b_old);
        parse_mteETable("_mteETable", e_old);
        parse_mteTTable("_mteTTable", t_inv);
        parse_mteETable("_mteETable", e_inv);
        for (r = netsnmp_tdata_row_first(trigger_table_data); r;
             r = netsnmp_tdata_row_next(trigger_table_data, r)) {
            struct mteTrigger *t = (struct mteTrigger *)r->data;

            if (strcmp(t->mteTName, "old") == 0)
                told = t;
            else if (strcmp(t->mteTName, "inv") == 0)
                tinv = t;
        }
        for (r = netsnmp_tdata_row_first(event_table_data); r;
             r = netsnmp_tdata_row_next(event_table_data, r)) {
            struct mteEvent *e = (struct mteEvent *)r->data;

            if (strcmp(e->mteEName, "old") == 0)
                eold = e;
            else if (strcmp(e->mteEName, "inv") == 0)
                einv = e;
        }
        OK(told && (told->flags & MTE_TRIGGER_FLAG_DEF_SESSION) &&
           !(told->flags & MTE_TRIGGER_FLAG_NO_OWNER) && !told->enable_cb,
           "trigger without session uses the default session and is not started");
        OK(eold && (eold->flags & MTE_EVENT_FLAG_DEF_SESSION) &&
           !(eold->flags & MTE_EVENT_FLAG_NO_OWNER),
           "event without session uses the default session");
        OK(tinv && (tinv->flags & MTE_TRIGGER_FLAG_NO_OWNER) &&
           !(tinv->flags & MTE_TRIGGER_FLAG_DEF_SESSION) && !tinv->enable_cb,
           "trigger with an invalid session is not evaluated");
        OK(einv && (einv->flags & MTE_EVENT_FLAG_NO_OWNER) &&
           !(einv->flags & MTE_EVENT_FLAG_DEF_SESSION),
           "event with an invalid session is not fired");
        if (told && tinv) {
            mteTrigger_enable(told);
            mteTrigger_enable(tinv);
            OK(told->alarm && !tinv->alarm,
               "only the trigger without session can be enabled");
        }
        for (r = netsnmp_tdata_row_first(trigger_table_data); r; r = next) {
            next = netsnmp_tdata_row_next(trigger_table_data, r);
            if (r->data == told || r->data == tinv)
                mteTrigger_removeEntry(r);
        }
        for (r = netsnmp_tdata_row_first(event_table_data); r; r = next) {
            next = netsnmp_tdata_row_next(event_table_data, r);
            if (r->data == eold || r->data == einv)
                mteEvent_removeEntry(r);
        }
    }
#endif

    /*
     * 11. Persistent _mteENotTable/_mteESetTable restore flags & NO_OWNER fallback.
     */
    {
        char enot_line[] = "\"o137\" \"ev_no_owner\" .1.3.6.1.2.1.1.3.0 \"\" \"\"";
        char eset_line[256];
        netsnmp_tdata_row *erow;
        struct mteEvent *ev;

        parse_mteENotTable("_mteENotTable", enot_line);
        erow = netsnmp_tdata_row_first(event_table_data);
        ev = (erow && erow->data) ? (struct mteEvent *)erow->data : NULL;
        OK(ev != NULL && (ev->flags & MTE_EVENT_FLAG_NO_OWNER),
           "parse_mteENotTable sets NO_OWNER when session is missing");
        if (erow)
            mteEvent_removeEntry(erow);

        snprintf(eset_line, sizeof(eset_line),
                 "\"o137\" \"ev_set_wild\" .1.3.6.1.2.1.1.4.0 7 \"\" \"\" %u",
                 (unsigned)(MTE_SET_FLAG_OBJWILD | MTE_SET_FLAG_CTXWILD));
        parse_mteESetTable("_mteESetTable", eset_line);
        erow = netsnmp_tdata_row_first(event_table_data);
        ev = (erow && erow->data) ? (struct mteEvent *)erow->data : NULL;
        OK(ev != NULL &&
           (ev->flags & MTE_SET_FLAG_OBJWILD) &&
           (ev->flags & MTE_SET_FLAG_CTXWILD) &&
           (ev->flags & MTE_EVENT_FLAG_NO_OWNER),
           "parse_mteESetTable restores wildcard flags and NO_OWNER fallback");
        if (erow)
            mteEvent_removeEntry(erow);

        {
            char et_relo[] = "\"o137\" \"ev_set_relo\" \"\" 0";
            char es_zero[] = "\"o137\" \"ev_set_relo\" .1.3.6.1.2.1.1.4.0 7 \"\" \"\" 0";

            snprintf(eset_line, sizeof(eset_line),
                     "\"o137\" \"ev_set_wild\" .1.3.6.1.2.1.1.4.0 7 \"\" \"\" %u",
                     (unsigned)(MTE_SET_FLAG_OBJWILD | MTE_SET_FLAG_CTXWILD));
            parse_mteESetTable("_mteESetTable", eset_line);
            erow = netsnmp_tdata_row_first(event_table_data);
            ev = (erow && erow->data) ? (struct mteEvent *)erow->data : NULL;
            snprintf(eset_line, sizeof(eset_line),
                     "\"o137\" \"ev_set_wild\" .1.3.6.1.2.1.1.4.0 7 \"\" \"\" 0");
            parse_mteESetTable("_mteESetTable", eset_line);
            OK(ev != NULL &&
               !(ev->flags & (MTE_SET_FLAG_OBJWILD | MTE_SET_FLAG_CTXWILD)),
               "parse_mteESetTable clears stale wildcard flags on reload");
            if (erow)
                mteEvent_removeEntry(erow);

            parse_mteESetTable("_mteESetTable", es_zero);
            erow = netsnmp_tdata_row_first(event_table_data);
            ev = (erow && erow->data) ? (struct mteEvent *)erow->data : NULL;
            if (ev)
                ev->flags |= (MTE_SET_FLAG_OBJWILD | MTE_SET_FLAG_CTXWILD);
            parse_mteETable("_mteETable", et_relo);
            OK(ev != NULL &&
               !(ev->flags & (MTE_SET_FLAG_OBJWILD | MTE_SET_FLAG_CTXWILD)),
               "parse_mteETable clears stale MTE_SET_FLAG_* bits on reload");
            if (erow)
                mteEvent_removeEntry(erow);
        }
    }
#endif

    /*
     * 12. mteObjects_internal_vblist guards NULL mteTriggerFired and short OIDs.
     */
    {
        static const oid short_oid[] = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
        netsnmp_variable_list head, fired;
        struct mteTrigger trig;
        char obj_tf[] = "_triggerFire";
        char obj_lu[] = "_linkUpDown";

        memset(&head, 0, sizeof(head));
        memset(&fired, 0, sizeof(fired));
        memset(&trig, 0, sizeof(trig));
        OK(mteObjects_internal_vblist(&head, obj_tf, &trig, NULL) == 1,
           "mteObjects_internal_vblist(_triggerFire) rejects NULL mteTriggerFired");

        snmp_set_var_objid(&fired, short_oid, OID_LENGTH(short_oid));
        trig.mteTriggerFired = &fired;
        OK(mteObjects_internal_vblist(&head, obj_lu, &trig, NULL) == 1,
           "mteObjects_internal_vblist(_linkUpDown) rejects name_length <= 10");
        {
            static const oid oper_oid[] = { 1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 3 };
            netsnmp_variable_list *vp;
            int rc;

            /* No session and hence no ifAdminStatus value */
            snmp_set_var_objid(&fired, oper_oid, OID_LENGTH(oper_oid));
            snmp_set_var_typed_integer(&fired, ASN_INTEGER, 2);
            rc = mteObjects_internal_vblist(&head, obj_lu, &trig, NULL);
            vp = head.next_variable;
            OK(rc == 0 && vp && *vp->val.integer == 3 &&
               vp->next_variable && vp->next_variable->type == ASN_NULL &&
               vp->next_variable->next_variable &&
               *vp->next_variable->next_variable->val.integer == 2,
               "_linkUpDown does not report ifOperStatus as ifAdminStatus");
            snmp_free_varbind(head.next_variable);
            head.next_variable = NULL;
        }
        snmp_reset_var_buffers(&fired);
    }

    /*
     * 13. mteObjects_createEntry stores unsigned mteOIndex (ASN_UNSIGNED).
     */
    {
        netsnmp_tdata_row *orow;
        struct mteObject *ob;

        orow = mteObjects_createEntry("o137", "u32_idx", 0x80000001UL, 0);
        ob = (orow && orow->data) ? (struct mteObject *)orow->data : NULL;
        OK(ob != NULL && ob->mteOIndex == 0x80000001UL &&
           orow->indexes && orow->indexes->next_variable &&
           orow->indexes->next_variable->next_variable &&
           orow->indexes->next_variable->next_variable->type == ASN_UNSIGNED,
           "mteObjects_createEntry uses ASN_UNSIGNED for mteOIndex > INT_MAX");
        if (orow)
            mteObjects_removeEntry(orow);

        orow = mteObjects_createEntry("o137", "u32_max", 0xffffffffUL, 0);
        OK(orow != NULL &&
           mteObjects_createEntry("o137", "u32_max", 0, 0) == NULL &&
           mteObjects_createEntry("o137", "u32_max", 0xffffffffUL,
                                  MTE_OBJECT_FLAG_NEXT) == NULL,
           "mteObjects_createEntry prevents index 0 and 0xffffffffUL wrap");
        if (orow)
            mteObjects_removeEntry(orow);
    }

    /*
     * 14. Persistent parsers preserve full 32-byte names and 255-byte strings.
     */
    {
        char str32[MTE_STR1_LEN + 1];
        char str255[MTE_STR2_LEN + 1];
        char linebuf[1024];

        memset(str32, 'a', MTE_STR1_LEN);
        str32[MTE_STR1_LEN] = '\0';
        memset(str255, 'b', MTE_STR2_LEN);
        str255[MTE_STR2_LEN] = '\0';

#ifdef USING_DISMAN_EVENT_MTEOBJECTSCONF_MODULE
        snprintf(linebuf, sizeof(linebuf), "\"%s\" \"%s\" 1 .1.3.6.1 1",
                 str32, str32);
        parse_mteOTable("_mteOTable", linebuf);
        row = netsnmp_tdata_row_first(objects_table_data);
        OK(row != NULL && row->data != NULL &&
           strlen(((struct mteObject *)row->data)->mteOwner) == MTE_STR1_LEN &&
           strlen(((struct mteObject *)row->data)->mteOName) == MTE_STR1_LEN,
           "parse_mteOTable preserves full 32-byte owner and name");
        if (row)
            mteObjects_removeEntry(row);
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTCONF_MODULE
        snprintf(linebuf, sizeof(linebuf), "\"%s\" \"%s\" \"%s\" 3",
                 str32, str32, str255);
        parse_mteETable("_mteETable", linebuf);
        row = netsnmp_tdata_row_first(event_table_data);
        OK(row != NULL && row->data != NULL &&
           strlen(((struct mteEvent *)row->data)->mteOwner) == MTE_STR1_LEN &&
           strlen(((struct mteEvent *)row->data)->mteEName) == MTE_STR1_LEN &&
           strlen(((struct mteEvent *)row->data)->mteEventComment) ==
           MTE_STR2_LEN,
           "parse_mteETable preserves 32-byte owner/name and 255-byte comment");
        if (row)
            mteEvent_removeEntry(row);
#endif
        snprintf(linebuf, sizeof(linebuf),
                 "\"%s\" \"%s\" \"%s\" .1.3.6.1 \"\" \"\" 600 \"\" \"\" 0",
                 str32, str32, str255);
        parse_mteTTable("_mteTTable", linebuf);
        row = netsnmp_tdata_row_first(trigger_table_data);
        OK(row != NULL && row->data != NULL &&
           strlen(((struct mteTrigger *)row->data)->mteOwner) == MTE_STR1_LEN &&
           strlen(((struct mteTrigger *)row->data)->mteTName) == MTE_STR1_LEN &&
           strlen(((struct mteTrigger *)row->data)->mteTriggerComment) ==
           MTE_STR2_LEN,
           "parse_mteTTable preserves 32-byte owner/name and 255-byte comment");
        if (row)
            mteTrigger_removeEntry(row);

        /*
         * 15. _mteTDTable clears SYSUPT for custom discont OID and
         *     _mteTBlTable clears BSTART when startup is false.
         */
        {
            char td_line[] = "\"o137\" \"fclear\" .1.3.6.1.2.1.2.2.1.19.1 0 2";
            char tbl_line[] = "\"o137\" \"fclear\" 2 0 \"\" \"\" \"\" \"\"";
            struct mteTrigger *trig;

            parse_mteTDTable("_mteTDTable", td_line);
            parse_mteTBlTable("_mteTBlTable", tbl_line);
            row = netsnmp_tdata_row_first(trigger_table_data);
            trig = (row && row->data) ? (struct mteTrigger *)row->data : NULL;
            OK(trig != NULL &&
               !(trig->flags & MTE_TRIGGER_FLAG_SYSUPT) &&
               !(trig->flags & MTE_TRIGGER_FLAG_BSTART),
               "persistent _mteTDTable/_mteTBlTable clear default SYSUPT and BSTART flags");
            if (row)
                mteTrigger_removeEntry(row);

            {
                char td_wild[128];
                char td_nowild[] = "\"o137\" \"dwclear\" .1.3.6.1.2.1.1.3.0 0 1";
                char t_relo[] = "\"o137\" \"dwclear\" \"\" .1.3.6.1 \"\" \"\" 60 \"\" \"\" 0";

                snprintf(td_wild, sizeof(td_wild),
                         "\"o137\" \"dwclear\" .1.3.6.1.2.1.1.3.0 %u 1",
                         (unsigned)MTE_TRIGGER_FLAG_DWILD);
                parse_mteTDTable("_mteTDTable", td_wild);
                row = netsnmp_tdata_row_first(trigger_table_data);
                trig = (row && row->data) ?
                    (struct mteTrigger *)row->data : NULL;
                parse_mteTDTable("_mteTDTable", td_nowild);
                OK(trig != NULL && !(trig->flags & MTE_TRIGGER_FLAG_DWILD),
                   "_mteTDTable clears stale MTE_TRIGGER_FLAG_DWILD on reload");
                if (trig)
                    trig->flags |= MTE_TRIGGER_FLAG_DWILD;
                parse_mteTTable("_mteTTable", t_relo);
                OK(trig != NULL && !(trig->flags & MTE_TRIGGER_FLAG_DWILD),
                   "parse_mteTTable clears stale MTE_TRIGGER_FLAG_DWILD on reload");
                if (row)
                    mteTrigger_removeEntry(row);
            }
        }
    }

    /*
     * 16. MODE_GET returns SNMP_NOSUCHINSTANCE on unvalidated rows and
     *     mismatched event actions across event/trigger/object tables.
     */
    {
        netsnmp_tdata_row *trow = mteTrigger_createEntry("o137", "inval_t", 0);
        netsnmp_tdata_row *erow = mteEvent_createEntry("o137", "inval_e", 0);
        netsnmp_tdata_row *orow = mteObjects_createEntry("o137", "inval_o", 1, 0);
        u_char vb_type = 0;

        if (trow && trow->data) {
            struct mteTrigger *trig = (struct mteTrigger *)trow->data;

            trig->mteTriggerTest = MTE_TRIGGER_EXISTENCE |
                                   MTE_TRIGGER_BOOLEAN |
                                   MTE_TRIGGER_THRESHOLD;
            trig->flags = MTE_TRIGGER_FLAG_DELTA; /* intentionally not VALID */
#ifdef USING_DISMAN_EVENT_MTETRIGGERTABLE_MODULE
            OK(_t137_call_mode_get(mteTriggerTable_handler, trow,
                                   COLUMN_MTETRIGGERCOMMENT, &vb_type) &&
               vb_type == SNMP_NOSUCHINSTANCE,
               "mteTriggerTable MODE_GET returns NOSUCHINSTANCE on invalid row");
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERDELTATABLE_MODULE
            OK(_t137_call_mode_get(mteTriggerDeltaTable_handler, trow,
                                   COLUMN_MTETRIGGERDELTADISCONTINUITYID,
                                   &vb_type) &&
               vb_type == SNMP_NOSUCHINSTANCE,
               "mteTriggerDeltaTable MODE_GET returns NOSUCHINSTANCE on invalid row");
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGEREXISTENCETABLE_MODULE
            OK(_t137_call_mode_get(mteTriggerExistenceTable_handler, trow,
                                   COLUMN_MTETRIGGEREXISTENCETEST, &vb_type) &&
               vb_type == SNMP_NOSUCHINSTANCE,
               "mteTriggerExistenceTable MODE_GET returns NOSUCHINSTANCE on invalid row");
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE
            OK(_t137_call_mode_get(mteTriggerBooleanTable_handler, trow,
                                   COLUMN_MTETRIGGERBOOLEANCOMPARISON,
                                   &vb_type) &&
               vb_type == SNMP_NOSUCHINSTANCE,
               "mteTriggerBooleanTable MODE_GET returns NOSUCHINSTANCE on invalid row");
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERTHRESHOLDTABLE_MODULE
            OK(_t137_call_mode_get(mteTriggerThresholdTable_handler, trow,
                                   COLUMN_MTETRIGGERTHRESHOLDSTARTUP,
                                   &vb_type) &&
               vb_type == SNMP_NOSUCHINSTANCE,
               "mteTriggerThresholdTable MODE_GET returns NOSUCHINSTANCE on invalid row");
#endif
            mteTrigger_removeEntry(trow);
        } else {
            OK(0, "setup invalid trigger row for MODE_GET test");
        }

        if (erow && erow->data) {
            struct mteEvent *ev = (struct mteEvent *)erow->data;

            ev->mteEventActions = MTE_EVENT_NOTIFICATION | MTE_EVENT_SET;
            ev->flags &= ~MTE_EVENT_FLAG_VALID;
#ifdef USING_DISMAN_EVENT_MTEEVENTTABLE_MODULE
            OK(_t137_call_mode_get(mteEventTable_handler, erow,
                                   COLUMN_MTEEVENTCOMMENT, &vb_type) &&
               vb_type == SNMP_NOSUCHINSTANCE,
               "mteEventTable MODE_GET returns NOSUCHINSTANCE on invalid row");
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE
            OK(_t137_call_mode_get(mteEventNotificationTable_handler, erow,
                                   COLUMN_MTEEVENTNOTIFICATION, &vb_type) &&
               vb_type == SNMP_NOSUCHINSTANCE,
               "mteEventNotificationTable MODE_GET returns NOSUCHINSTANCE on invalid row");
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE
            OK(_t137_call_mode_get(mteEventSetTable_handler, erow,
                                   COLUMN_MTEEVENTSETOBJECT, &vb_type) &&
               vb_type == SNMP_NOSUCHINSTANCE,
               "mteEventSetTable MODE_GET returns NOSUCHINSTANCE on invalid row");
#endif
            /* Valid mixed-event action checks */
            ev->flags |= MTE_EVENT_FLAG_VALID;
            ev->mteEventActions = MTE_EVENT_SET;
#ifdef USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE
            OK(_t137_call_mode_get(mteEventNotificationTable_handler, erow,
                                   COLUMN_MTEEVENTNOTIFICATION, &vb_type) &&
               vb_type == SNMP_NOSUCHINSTANCE,
               "mteEventNotificationTable returns NOSUCHINSTANCE for SET-only event");
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE
            OK(!_t137_call_mode_get(mteEventSetTable_handler, erow,
                                    COLUMN_MTEEVENTSETOBJECT, &vb_type) &&
               vb_type == ASN_OBJECT_ID,
               "mteEventSetTable returns data for valid SET-only event");
#endif
            ev->mteEventActions = MTE_EVENT_NOTIFICATION;
#ifdef USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE
            OK(_t137_call_mode_get(mteEventSetTable_handler, erow,
                                   COLUMN_MTEEVENTSETOBJECT, &vb_type) &&
               vb_type == SNMP_NOSUCHINSTANCE,
               "mteEventSetTable returns NOSUCHINSTANCE for notification-only event");
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE
            OK(!_t137_call_mode_get(mteEventNotificationTable_handler, erow,
                                    COLUMN_MTEEVENTNOTIFICATION, &vb_type) &&
               vb_type == ASN_OBJECT_ID,
               "mteEventNotificationTable returns data for valid notification-only event");
#endif
            mteEvent_removeEntry(erow);
        } else {
            OK(0, "setup event row for MODE_GET test");
        }

        if (orow && orow->data) {
            struct mteObject *ob = (struct mteObject *)orow->data;

            ob->flags &= ~MTE_OBJECT_FLAG_VALID;
#ifdef USING_DISMAN_EVENT_MTEOBJECTSTABLE_MODULE
            OK(_t137_call_mode_get(mteObjectsTable_handler, orow,
                                   COLUMN_MTEOBJECTSID, &vb_type) &&
               vb_type == SNMP_NOSUCHINSTANCE,
               "mteObjectsTable MODE_GET returns NOSUCHINSTANCE on invalid row");
#endif
            mteObjects_removeEntry(orow);
        } else {
            OK(0, "setup object row for MODE_GET test");
        }
    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
    /*
     * 16b. MODE_SET_UNDO cleans up unvalidated newly created rows.
     */
    {
        netsnmp_variable_list *idx;
        u_long oidx = 1;

#ifdef USING_DISMAN_EVENT_MTETRIGGERTABLE_MODULE
        idx = NULL;
        snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, "o137", 4);
        snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, "undo_t", 6);
        _t137_test_reserve2_undo(mteTriggerTable_handler, trigger_table_data,
                                 COLUMN_MTETRIGGERENTRYSTATUS, idx,
                                 "mteTriggerTable MODE_SET_UNDO removes new row");
        _t137_test_reserve2_indexes(mteTriggerTable_handler, trigger_table_data,
                                    COLUMN_MTETRIGGERENTRYSTATUS, 0,
                                    "mteTriggerTable");
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTTABLE_MODULE
        idx = NULL;
        snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, "o137", 4);
        snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, "undo_e", 6);
        _t137_test_reserve2_undo(mteEventTable_handler, event_table_data,
                                 COLUMN_MTEEVENTENTRYSTATUS, idx,
                                 "mteEventTable MODE_SET_UNDO removes new row");
        _t137_test_reserve2_indexes(mteEventTable_handler, event_table_data,
                                    COLUMN_MTEEVENTENTRYSTATUS, 0,
                                    "mteEventTable");
#endif
#ifdef USING_DISMAN_EVENT_MTEOBJECTSTABLE_MODULE
        idx = NULL;
        snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, "o137", 4);
        snmp_varlist_add_variable(&idx, NULL, 0, ASN_OCTET_STR, "undo_o", 6);
        snmp_varlist_add_variable(&idx, NULL, 0, ASN_UNSIGNED,
                                  &oidx, sizeof(oidx));
        _t137_test_reserve2_undo(mteObjectsTable_handler, objects_table_data,
                                 COLUMN_MTEOBJECTSENTRYSTATUS, idx,
                                 "mteObjectsTable MODE_SET_UNDO removes new row");
        _t137_test_reserve2_indexes(mteObjectsTable_handler, objects_table_data,
                                    COLUMN_MTEOBJECTSENTRYSTATUS, 1,
                                    "mteObjectsTable");
#endif
        (void)oidx;
    }

    /*
     * 16c. Null tinfo guards in RESERVE1/RESERVE2 and mteEventTable RS_NOTINSERVICE.
     */
    {
        struct {
            Netsnmp_Node_Handler *fn;
            const char *name;
            int has_reserve2;
        } handlers[] = {
#ifdef USING_DISMAN_EVENT_MTETRIGGERTABLE_MODULE
            { mteTriggerTable_handler, "mteTriggerTable", 1 },
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTTABLE_MODULE
            { mteEventTable_handler, "mteEventTable", 1 },
#endif
#ifdef USING_DISMAN_EVENT_MTEOBJECTSTABLE_MODULE
            { mteObjectsTable_handler, "mteObjectsTable", 1 },
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE
            { mteEventNotificationTable_handler, "mteEventNotificationTable", 0 },
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE
            { mteEventSetTable_handler, "mteEventSetTable", 0 },
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE
            { mteTriggerBooleanTable_handler, "mteTriggerBooleanTable", 0 },
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERDELTATABLE_MODULE
            { mteTriggerDeltaTable_handler, "mteTriggerDeltaTable", 0 },
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGEREXISTENCETABLE_MODULE
            { mteTriggerExistenceTable_handler, "mteTriggerExistenceTable", 0 },
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERTHRESHOLDTABLE_MODULE
            { mteTriggerThresholdTable_handler, "mteTriggerThresholdTable", 0 },
#endif
            { NULL, NULL, 0 }
        };
        int i;

        for (i = 0; handlers[i].fn; i++) {
            int pass;

            for (pass = 0; pass <= handlers[i].has_reserve2; pass++) {
                static oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 88, 1 };
                netsnmp_mib_handler *handler;
                netsnmp_handler_registration *reginfo;
                netsnmp_agent_request_info *reqinfo;
                netsnmp_request_info *req;
                netsnmp_variable_list vb;
                long val = RS_CREATEANDWAIT;
                char msg[96];

                handler = netsnmp_create_handler("t137_notinfo", handlers[i].fn);
                reginfo = netsnmp_handler_registration_create(
                    "t137_notinfo", handler, dummy_oid, OID_LENGTH(dummy_oid),
                    HANDLER_CAN_RWRITE);
                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_typed_integer(&vb, ASN_INTEGER, val);
                req->requestvb = &vb;
                req->agent_req_info = reqinfo;
                reqinfo->mode = (pass == 0) ? MODE_SET_RESERVE1 :
                                              MODE_SET_RESERVE2;
                handlers[i].fn(handler, reginfo, reqinfo, req);
                snprintf(msg, sizeof(msg),
                         "%s %s handles missing tinfo cleanly",
                         handlers[i].name, pass == 0 ? "RESERVE1" : "RESERVE2");
                OK(req->status == SNMP_ERR_GENERR, msg);
                snmp_reset_var_buffers(&vb);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
                netsnmp_handler_registration_free(reginfo);
            }
        }

#ifdef USING_DISMAN_EVENT_MTEEVENTTABLE_MODULE
        {
            static oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 88, 1, 4, 2 };
            netsnmp_tdata_row *erow = mteEvent_createEntry("o137", "ev_nis", 0);
            netsnmp_mib_handler *handler;
            netsnmp_handler_registration *reginfo;
            netsnmp_agent_request_info *reqinfo;
            netsnmp_request_info *req;
            netsnmp_table_request_info *tinfo;
            netsnmp_variable_list vb;
            long val = RS_NOTINSERVICE;
            struct mteEvent *eentry = erow ? (struct mteEvent *)erow->data : NULL;

            OK(eentry != NULL && eentry->mteSetOID_len == 2 &&
               eentry->mteSetOID[0] == 0 && eentry->mteSetOID[1] == 0,
               "mteEvent_createEntry initializes mteSetOID_len to 2 (zeroDotZero)");
            if (eentry) {
                eentry->flags |= MTE_EVENT_FLAG_VALID | MTE_EVENT_FLAG_ACTIVE;

                handler = netsnmp_create_handler("t137_ev", mteEventTable_handler);
                reginfo = netsnmp_handler_registration_create(
                    "t137_ev", handler, dummy_oid, OID_LENGTH(dummy_oid),
                    HANDLER_CAN_RWRITE);
                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                tinfo->colnum = COLUMN_MTEEVENTENTRYSTATUS;
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o137", 4);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_PRIV_IMPLIED_OCTET_STR,
                                          "ev_nis", 6);
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
                netsnmp_insert_tdata_row(req, erow);
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_typed_integer(&vb, ASN_INTEGER, val);
                req->requestvb = &vb;
                req->agent_req_info = reqinfo;

                reqinfo->mode = MODE_SET_RESERVE1;
                mteEventTable_handler(handler, reginfo, reqinfo, req);
                OK(req->status == SNMP_ERR_INCONSISTENTVALUE,
                   "mteEventTable RESERVE1 rejects active -> notInService");

                req->processed = 0;
                req->status = SNMP_ERR_NOERROR;
                reqinfo->mode = MODE_SET_COMMIT;
                mteEventTable_handler(handler, reginfo, reqinfo, req);
                OK(!(eentry->flags & MTE_EVENT_FLAG_ACTIVE),
                   "mteEventTable COMMIT RS_NOTINSERVICE clears MTE_EVENT_FLAG_ACTIVE");

                /* 255-byte mteEventComment accepted, 256-byte rejected with wrongLength */
                {
                    char cmt[MTE_STR2_LEN + 1];

                    memset(cmt, 'c', sizeof(cmt));
                    tinfo->colnum = COLUMN_MTEEVENTCOMMENT;
                    req->processed = 0;
                    req->status = SNMP_ERR_NOERROR;
                    snmp_set_var_typed_value(&vb, ASN_OCTET_STR, cmt,
                                             MTE_STR2_LEN);
                    reqinfo->mode = MODE_SET_RESERVE1;
                    mteEventTable_handler(handler, reginfo, reqinfo, req);
                    OK(req->status == SNMP_ERR_NOERROR,
                       "mteEventTable RESERVE1 accepts 255-byte mteEventComment");

                    req->processed = 0;
                    req->status = SNMP_ERR_NOERROR;
                    snmp_set_var_typed_value(&vb, ASN_OCTET_STR, cmt,
                                             MTE_STR2_LEN + 1);
                    mteEventTable_handler(handler, reginfo, reqinfo, req);
                    OK(req->status == SNMP_ERR_WRONGLENGTH,
                       "mteEventTable RESERVE1 rejects 256-byte mteEventComment");
                }

                snmp_reset_var_buffers(&vb);
                snmp_free_varbind(tinfo->indexes);
                free(tinfo);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
                netsnmp_handler_registration_free(reginfo);
                mteEvent_removeEntry(erow);
            }
        }
#endif
#if defined(USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE) && defined(USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE) && defined(USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE)
        /*
         * Subtable RESERVE1 rejects ACTIVE rows even via index fallback when
         * TABLE_CONTAINER_ROW was not pre-attached to the request.
         */
        {
            netsnmp_tdata_row *er = mteEvent_createEntry("o137", "fb_ev", 0);
            netsnmp_tdata_row *tr = mteTrigger_createEntry("o137", "fb_tr", 0);
            struct {
                const char *name;
                Netsnmp_Node_Handler *fn;
                int colnum;
                u_char type;
                long ival;
                const char *sval;
                size_t slen;
                const char *idxname;
            } cases[] = {
                { "mteEventNotificationTable",
                  mteEventNotificationTable_handler,
                  COLUMN_MTEEVENTNOTIFICATIONOBJECTS, ASN_OCTET_STR, 0, "ob", 2,
                  "fb_ev" },
                { "mteEventSetTable", mteEventSetTable_handler,
                  COLUMN_MTEEVENTSETVALUE, ASN_INTEGER, 5, NULL, 0, "fb_ev" },
                { "mteTriggerBooleanTable", mteTriggerBooleanTable_handler,
                  COLUMN_MTETRIGGERBOOLEANVALUE, ASN_INTEGER, 5, NULL, 0,
                  "fb_tr" }
            };
            size_t ci;

            if (er && er->data)
                ((struct mteEvent *)er->data)->flags |=
                    MTE_EVENT_FLAG_VALID | MTE_EVENT_FLAG_ACTIVE;
            if (tr && tr->data)
                ((struct mteTrigger *)tr->data)->flags |=
                    MTE_TRIGGER_FLAG_VALID | MTE_TRIGGER_FLAG_ACTIVE;

            for (ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
                static oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 88, 1 };
                netsnmp_mib_handler *handler;
                netsnmp_handler_registration *reginfo;
                netsnmp_agent_request_info *reqinfo;
                netsnmp_request_info *req;
                netsnmp_table_request_info *tinfo;
                netsnmp_variable_list vb;
                char msg[96];

                handler = netsnmp_create_handler("t137_fb", cases[ci].fn);
                reginfo = netsnmp_handler_registration_create(
                    "t137_fb", handler, dummy_oid, OID_LENGTH(dummy_oid),
                    HANDLER_CAN_RWRITE);
                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                tinfo->colnum = cases[ci].colnum;
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o137", 4);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_PRIV_IMPLIED_OCTET_STR,
                                          cases[ci].idxname,
                                          strlen(cases[ci].idxname));
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
                memset(&vb, 0, sizeof(vb));
                if (cases[ci].sval)
                    snmp_set_var_typed_value(&vb, cases[ci].type,
                                             cases[ci].sval, cases[ci].slen);
                else
                    snmp_set_var_typed_integer(&vb, cases[ci].type,
                                               cases[ci].ival);
                req->requestvb = &vb;
                req->agent_req_info = reqinfo;
                reqinfo->mode = MODE_SET_RESERVE1;
                cases[ci].fn(handler, reginfo, reqinfo, req);
                snprintf(msg, sizeof(msg),
                         "%s RESERVE1 index fallback rejects ACTIVE row",
                         cases[ci].name);
                OK(req->status == SNMP_ERR_INCONSISTENTVALUE, msg);
                snmp_reset_var_buffers(&vb);
                snmp_free_varbind(tinfo->indexes);
                free(tinfo);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
                netsnmp_handler_registration_free(reginfo);
            }
            if (er)
                mteEvent_removeEntry(er);
            if (tr)
                mteTrigger_removeEntry(tr);
        }
#endif
    }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

    /*
     * 17. mteObjects_vblist filters invalid/inactive/empty-OID objects,
     *     parse_* rejects empty names/index=0/invalid bool op, setEvent parses
     *     -I carefully, and trigger enable/disable + failed delta queries work.
     */
    {
        netsnmp_tdata_row *r1 = mteObjects_createEntry("o137", "objf", 1, 0);
        netsnmp_tdata_row *r2 = mteObjects_createEntry("o137", "objf", 2, 0);
        netsnmp_tdata_row *r3 = mteObjects_createEntry("o137", "objf", 3, 0);
        netsnmp_tdata_row *r4 = mteObjects_createEntry("o137", "objf", 4, 0);
        static const oid sysut[] = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
        netsnmp_variable_list head;

        if (r1 && r2 && r3 && r4) {
            struct mteObject *o1 = (struct mteObject *)r1->data;
            struct mteObject *o2 = (struct mteObject *)r2->data;
            struct mteObject *o3 = (struct mteObject *)r3->data;
            struct mteObject *o4 = (struct mteObject *)r4->data;

            memcpy(o1->mteObjectID, sysut, sizeof(sysut));
            o1->mteObjectID_len = OID_LENGTH(sysut);
            o1->flags = MTE_OBJECT_FLAG_ACTIVE;

            memcpy(o2->mteObjectID, sysut, sizeof(sysut));
            o2->mteObjectID_len = OID_LENGTH(sysut);
            o2->flags = MTE_OBJECT_FLAG_VALID;

            o3->mteObjectID_len = 0;
            o3->flags = MTE_OBJECT_FLAG_VALID | MTE_OBJECT_FLAG_ACTIVE;

            memcpy(o4->mteObjectID, sysut, sizeof(sysut));
            o4->mteObjectID_len = OID_LENGTH(sysut);
            o4->flags = MTE_OBJECT_FLAG_VALID | MTE_OBJECT_FLAG_ACTIVE;

            memset(&head, 0, sizeof(head));
            mteObjects_vblist(&head, "o137", "objf", NULL, 0);
            OK(head.next_variable != NULL &&
               head.next_variable->next_variable == NULL &&
               snmp_oid_compare(head.next_variable->name,
                                head.next_variable->name_length,
                                sysut, OID_LENGTH(sysut)) == 0,
               "mteObjects_vblist filters invalid, inactive, and zero-length OID rows");
            snmp_free_varbind(head.next_variable);
        } else {
            OK(0, "setup mteObjects_vblist filter rows");
        }
        if (r1) mteObjects_removeEntry(r1);
        if (r2) mteObjects_removeEntry(r2);
        if (r3) mteObjects_removeEntry(r3);
        if (r4) mteObjects_removeEntry(r4);
    }

#ifdef USING_DISMAN_EVENT_MTEEVENTCONF_MODULE
    {
        char line_trail[] = "ev_trail -I";
        char line_badflag[] = "ev_badf -Ifoo";
        char line_inst[] = "ev_inst -I 1.3.6.1.2.1.1.3.0 = 42";
        char line_empty_ev[] = "0x6f313337 \"\"";
        netsnmp_variable_list idx_ev;
        netsnmp_variable_list idx_nm;
        netsnmp_tdata_row *erow;

        parse_setEvent("setEvent", line_trail);
        parse_setEvent("setEvent", line_badflag);
        parse_setEvent("setEvent", line_inst);
        {
            char bad_val[] = "ev_badv 1.3.6.1.2.1.1.3.0 = 42abc";
            char ovf_val[] = "ev_ovf 1.3.6.1.2.1.1.3.0 = 99999999999999999999";
            char quoted[]  = "ev_quot 1.3.6.1.2.1.1.3.0 = \"-5\"";
            size_t cnt = CONTAINER_SIZE(event_table_data->container);
            struct mteEvent *qe;

            parse_setEvent("setEvent", bad_val);
            parse_setEvent("setEvent", ovf_val);
            OK(CONTAINER_SIZE(event_table_data->container) == cnt,
               "parse_setEvent rejects invalid integer set values");
            parse_setEvent("setEvent", quoted);
            for (erow = netsnmp_tdata_row_first(event_table_data); erow;
                 erow = netsnmp_tdata_row_next(event_table_data, erow)) {
                qe = (struct mteEvent *)erow->data;
                if (qe && strcmp(qe->mteEName, "ev_quot") == 0)
                    break;
            }
            OK(erow && ((struct mteEvent *)erow->data)->mteSetValue == -5,
               "parse_setEvent accepts a quoted set value");
            if (erow)
                mteEvent_removeEntry(erow);
        }
        parse_mteETable("mteEventTable", line_empty_ev);
        {
            char buf[9], *p;
            char s_ok[] = "\"12345678\" next", s_long[] = "\"123456789\" next";
            char s_nul[] = "0x610062 next", s_empty[] = "\"\" next";

            p = s_ok;
            OK(mteObjects_read_str(&p, buf, sizeof(buf)) == 1 &&
               strcmp(buf, "12345678") == 0 && p && strcmp(p, "next") == 0,
               "mteObjects_read_str accepts a string that fits");
            p = s_empty;
            OK(mteObjects_read_str(&p, buf, sizeof(buf)) == 1 && !buf[0],
               "mteObjects_read_str accepts an empty string");
            p = s_long;
            OK(mteObjects_read_str(&p, buf, sizeof(buf)) == -1,
               "mteObjects_read_str rejects a string that is too long");
            p = s_nul;
            OK(mteObjects_read_str(&p, buf, sizeof(buf)) == -1,
               "mteObjects_read_str rejects an embedded NUL byte");
        }

        memset(&idx_ev, 0, sizeof(idx_ev));
        memset(&idx_nm, 0, sizeof(idx_nm));
        snmp_set_var_typed_value(&idx_ev, ASN_OCTET_STR, "snmpd.conf", 10);
        idx_ev.next_variable = &idx_nm;

        snmp_set_var_typed_value(&idx_nm, ASN_PRIV_IMPLIED_OCTET_STR,
                                 "ev_trail", 8);
        OK(netsnmp_tdata_row_get_byidx(event_table_data, &idx_ev) == NULL,
           "parse_setEvent rejects trailing -I without OID");

        snmp_set_var_typed_value(&idx_nm, ASN_PRIV_IMPLIED_OCTET_STR,
                                 "ev_badf", 7);
        OK(netsnmp_tdata_row_get_byidx(event_table_data, &idx_ev) == NULL,
           "parse_setEvent does not misparse -Ifoo as -I");

        snmp_set_var_typed_value(&idx_nm, ASN_PRIV_IMPLIED_OCTET_STR,
                                 "ev_inst", 7);
        erow = netsnmp_tdata_row_get_byidx(event_table_data, &idx_ev);
        OK(erow != NULL && erow->data != NULL &&
           !(((struct mteEvent *)erow->data)->flags & MTE_SET_FLAG_OBJWILD),
           "parse_setEvent handles exact -I option without wildcard");
        if (erow) mteEvent_removeEntry(erow);

        snmp_set_var_typed_value(&idx_ev, ASN_OCTET_STR, "o137", 4);
        snmp_set_var_typed_value(&idx_nm, ASN_PRIV_IMPLIED_OCTET_STR, "", 0);
        OK(netsnmp_tdata_row_get_byidx(event_table_data, &idx_ev) == NULL,
           "parse_mteETable rejects empty event name");

        snmp_reset_var_buffers(&idx_ev);
        snmp_reset_var_buffers(&idx_nm);
    }
#endif

#ifdef USING_DISMAN_EVENT_MTEOBJECTSCONF_MODULE
    {
        char line_obj_empty[] = "\"o137\" \"\" 1";
        char line_obj_zero[] = "\"o137\" \"objz\" 0";
        char line_obj_idx[] = "\"o137\" \"objidx\" 1";
        size_t before_cnt = CONTAINER_SIZE(objects_table_data->container);

        parse_mteOTable("mteObjectsTable", line_obj_empty);
        parse_mteOTable("mteObjectsTable", line_obj_zero);
        parse_mteOTable("_mteOTable", line_obj_idx);
        OK(CONTAINER_SIZE(objects_table_data->container) == before_cnt,
           "parse_mteOTable rejects empty name, index 0, and index-only lines");
    }
#endif

    {
        char line_t_empty[] = "\"o137\" \"\"";
        char line_t_good[] = "\"o137\" \"tblop\" \"\" 0 0 .1.3.6.1.2.1.1.3.0 0 \"\" \"\" 0 60 \"\" \"\" 2 2 1 \"\"";
        char line_tbl_bad[] = "\"o137\" \"tblop\" 7 5 \"\" \"\" \"\" \"\"";
        size_t before_cnt = CONTAINER_SIZE(trigger_table_data->container);
        netsnmp_variable_list idx_o, idx_n;
        netsnmp_tdata_row *trow;
        struct mteTrigger *te;

        parse_mteTTable("mteTriggerTable", line_t_empty);
        {
            char line_t_trunc[] = "\"o137\" \"trunc_t\"";
            char line_td_trunc[] = "\"o137\" \"trunc_td\"";
            char line_tex_trunc[] = "\"o137\" \"trunc_tex\"";
            char line_tbl_trunc[] = "\"o137\" \"trunc_tbl\"";
            char line_tth_trunc[] = "\"o137\" \"trunc_tth\"";
            char line_leg_trunc[] = "\"o137\" \"trunc_leg\"";

            parse_mteTTable("_mteTTable", line_t_trunc);
            parse_mteTDTable("_mteTDTable", line_td_trunc);
            parse_mteTExTable("_mteTExTable", line_tex_trunc);
            parse_mteTBlTable("_mteTBlTable", line_tbl_trunc);
            parse_mteTThTable("_mteTThTable", line_tth_trunc);
            parse_mteTriggerTable("mteTriggerTable", line_leg_trunc);
            OK(CONTAINER_SIZE(trigger_table_data->container) == before_cnt,
               "parse_mteT* parsers reject empty name and index-only lines");
        }

        parse_mteTTable("mteTriggerTable", line_t_good);
        parse_mteTBlTable("mteTriggerBooleanTable", line_tbl_bad);
        memset(&idx_o, 0, sizeof(idx_o));
        memset(&idx_n, 0, sizeof(idx_n));
        snmp_set_var_typed_value(&idx_o, ASN_OCTET_STR, "o137", 4);
        snmp_set_var_typed_value(&idx_n, ASN_PRIV_IMPLIED_OCTET_STR, "tblop", 5);
        idx_o.next_variable = &idx_n;
        trow = netsnmp_tdata_row_get_byidx(trigger_table_data, &idx_o);
        te = trow ? (struct mteTrigger *)trow->data : NULL;
        OK(te != NULL &&
           te->mteTBoolComparison >= MTE_BOOL_UNEQUAL &&
           te->mteTBoolComparison <= MTE_BOOL_GREATEREQUAL,
           "parse_mteTBlTable clamps out-of-range mteTriggerBooleanComparison");
        snmp_reset_var_buffers(&idx_o);
        snmp_reset_var_buffers(&idx_n);
        if (trow) mteTrigger_removeEntry(trow);
    }
    {
        netsnmp_tdata_row *fx_tr =
            mteTrigger_createEntry("snmpd.conf", "fx_tr", 1);
        struct mteTrigger *fx_t =
            fx_tr ? (struct mteTrigger *)fx_tr->data : NULL;
        char td_fx[] = "\"snmpd.conf\" \"fx_tr\" .1.3.6.1.2.1.1.3.0 0 1";
        char tex_fx[] = "\"snmpd.conf\" \"fx_tr\" 256 \"\" \"\" \"\" \"\"";
        char tbl_fx[] = "\"snmpd.conf\" \"fx_tr\" 1 11 \"\" \"\" \"\" \"\"";
        char tth_fx[] = "\"snmpd.conf\" \"fx_tr\" 1 22 33 44 55 \"\" \"\" \"\" \"\" \"\" \"\" \"\" \"\" \"\" \"\"";
        char leg_fx[] = "\"snmpd.conf\" \"fx_tr\" \"c\" 1 .1.3.6.1.2.1.1.3.0 2 \"\" \"\" 60 \"\" \"\" 1 1";

        if (fx_t) {
            fx_t->mteTBoolValue = 3;
            fx_t->mteTThRiseValue = 9;
            fx_t->flags |= MTE_TRIGGER_FLAG_VALID;
            parse_mteTDTable("_mteTDTable", td_fx);
            parse_mteTExTable("_mteTExTable", tex_fx);
            parse_mteTBlTable("_mteTBlTable", tbl_fx);
            parse_mteTThTable("_mteTThTable", tth_fx);
            parse_mteTriggerTable("mteTriggerTable", leg_fx);
            OK(!(fx_t->flags & MTE_TRIGGER_FLAG_DELTA) &&
               fx_t->mteTriggerTest == 0 && fx_t->mteTBoolValue == 3 &&
               fx_t->mteTThRiseValue == 9,
               "parse_mteT* subtable parsers reject FIXED trigger entries");
        }
        if (fx_tr)
            mteTrigger_removeEntry(fx_tr);
    }
    {
        char leg_bits[] =
            "\"o137\" \"leg_bits\" \"c\" 0x80 1 .1.3.6.1.2.1.1.3.0 2 "
            "\"\" \"\" 2 60 \"\" \"\" 1 2 "
            ".0.0 2 1 "
            "0x40 0x20 \"\" \"\" \"\" \"\" "
            "1 0 2 \"\" \"\" \"\" \"\" "
            "3 0 0 0 0 \"\" \"\" \"\" \"\" \"\" \"\" \"\" \"\" \"\" \"\"";
        netsnmp_variable_list idx_o, idx_n;
        netsnmp_tdata_row *trow;
        struct mteTrigger *te;

        parse_mteTriggerTable("mteTriggerTable", leg_bits);
        memset(&idx_o, 0, sizeof(idx_o));
        memset(&idx_n, 0, sizeof(idx_n));
        snmp_set_var_typed_value(&idx_o, ASN_OCTET_STR, "o137", 4);
        snmp_set_var_typed_value(&idx_n, ASN_PRIV_IMPLIED_OCTET_STR,
                                 "leg_bits", 8);
        idx_o.next_variable = &idx_n;
        trow = netsnmp_tdata_row_get_byidx(trigger_table_data, &idx_o);
        te = trow ? (struct mteTrigger *)trow->data : NULL;
        OK(te != NULL &&
           (u_char)te->mteTriggerTest == 0x80 &&
           (u_char)te->mteTExTest == 0x40 &&
           (u_char)te->mteTExStartup == 0x20,
           "parse_mteTriggerTable reads 1-byte hex bitmasks");
        snmp_reset_var_buffers(&idx_o);
        snmp_reset_var_buffers(&idx_n);
        if (trow)
            mteTrigger_removeEntry(trow);
    }
    {
        char t_reload[] =
            "\"o137\" \"rel_t\" \"\" .1.3.6.1.2.1.1.3.0 \"\" \"\" 60 \"\" \"\" 0";
        netsnmp_variable_list idx_o, idx_n;
        netsnmp_tdata_row *trow;
        struct mteTrigger *te;
#ifdef USING_DISMAN_EVENT_MTEEVENTCONF_MODULE
        char e_reload[] = "\"o137\" \"rel_e\" \"\" 0";
        char enot_reload[] = "\"o137\" \"rel_e\" .1.3.6.1.2.1.1.3.0 \"\" \"\"";
        netsnmp_tdata_row *erow;
        struct mteEvent *ev;
#endif

        trow = mteTrigger_createEntry("o137", "rel_t", 0);
        te = trow ? (struct mteTrigger *)trow->data : NULL;
        if (te) {
            strlcpy(te->mteTriggerComment, "stale",
                    sizeof(te->mteTriggerComment));
            strlcpy(te->mteTriggerTarget, "stale_t",
                    sizeof(te->mteTriggerTarget));
            te->flags |= MTE_TRIGGER_FLAG_BSTART | MTE_TRIGGER_FLAG_VALID;
            parse_mteTTable("_mteTTable", t_reload);
            memset(&idx_o, 0, sizeof(idx_o));
            memset(&idx_n, 0, sizeof(idx_n));
            snmp_set_var_typed_value(&idx_o, ASN_OCTET_STR, "o137", 4);
            snmp_set_var_typed_value(&idx_n, ASN_PRIV_IMPLIED_OCTET_STR,
                                     "rel_t", 5);
            idx_o.next_variable = &idx_n;
            trow = netsnmp_tdata_row_get_byidx(trigger_table_data, &idx_o);
            te = trow ? (struct mteTrigger *)trow->data : NULL;
            OK(te != NULL &&
               te->mteTriggerComment[0] == '\0' &&
               te->mteTriggerTarget[0] == '\0' &&
               !(te->flags & MTE_TRIGGER_FLAG_BSTART),
               "reload parser clears stale trigger string buffers and BSTART flag");
            snmp_reset_var_buffers(&idx_o);
            snmp_reset_var_buffers(&idx_n);
        }
        if (trow)
            mteTrigger_removeEntry(trow);
#ifdef USING_DISMAN_EVENT_MTEEVENTCONF_MODULE
        erow = mteEvent_createEntry("o137", "rel_e", 0);
        ev = erow ? (struct mteEvent *)erow->data : NULL;
        if (ev) {
            strlcpy(ev->mteNotifyObjects, "stale_obj",
                    sizeof(ev->mteNotifyObjects));
            ev->flags |= MTE_EVENT_FLAG_VALID;
            parse_mteETable("_mteETable", e_reload);
            parse_mteENotTable("_mteENotTable", enot_reload);
            memset(&idx_o, 0, sizeof(idx_o));
            memset(&idx_n, 0, sizeof(idx_n));
            snmp_set_var_typed_value(&idx_o, ASN_OCTET_STR, "o137", 4);
            snmp_set_var_typed_value(&idx_n, ASN_PRIV_IMPLIED_OCTET_STR,
                                     "rel_e", 5);
            idx_o.next_variable = &idx_n;
            erow = netsnmp_tdata_row_get_byidx(event_table_data, &idx_o);
            ev = erow ? (struct mteEvent *)erow->data : NULL;
            OK(ev != NULL && ev->mteNotifyObjects[0] == '\0',
               "reload parsers clear stale event string buffers");
            snmp_reset_var_buffers(&idx_o);
            snmp_reset_var_buffers(&idx_n);
        }
        if (erow)
            mteEvent_removeEntry(erow);
#endif
    }
    {
        size_t before = CONTAINER_SIZE(trigger_table_data->container);
        size_t obj_before = CONTAINER_SIZE(objects_table_data->container);
        netsnmp_tdata_row *row;
        struct mteTrigger *te = NULL;

        parse_mteMonitor("monitor",
                         "-r -1 -o .1.3.6.1.2.1.1.3.0 rneg .1.3.6.1.2.1.1.3.0 == 0");
        parse_mteMonitor("monitor",
                         "-r abc -o .1.3.6.1.2.1.1.3.0 rabc .1.3.6.1.2.1.1.3.0 == 0");
        parse_mteMonitor("monitor",
                         "-r 99999999999999999999 -o .1.3.6.1.2.1.1.3.0 rbig .1.3.6.1.2.1.1.3.0 == 0");
        OK(CONTAINER_SIZE(trigger_table_data->container) == before &&
           CONTAINER_SIZE(objects_table_data->container) == obj_before,
           "parse_mteMonitor rejects negative, non-numeric, and overflow -r");

        {
            static const struct {
                const char *arg;
                u_long      secs;       /* 0: must be rejected */
            } freq[] = {
                { "90", 90 }, { "30s", 30 }, { "5m", 300 }, { "2H", 7200 },
                { "1d", 86400 }, { "2w", 1209600 }, { "0x10", 16 },
                { "5x", 0 }, { "5mm", 0 }, { "0x10m", 0 }, { "m", 0 },
                { "4294967295m", 0 },
            };
            char   line[80];
            size_t i;

            for (i = 0; i < sizeof(freq) / sizeof(freq[0]); i++) {
                snprintf(line, sizeof(line),
                         "-r %s rfreq .1.3.6.1.2.1.1.3.0 == 0", freq[i].arg);
                parse_mteMonitor("monitor", line);
                for (row = netsnmp_tdata_row_first(trigger_table_data); row;
                     row = netsnmp_tdata_row_next(trigger_table_data, row)) {
                    te = (struct mteTrigger *)row->data;
                    if (te && strcmp(te->mteTName, "rfreq") == 0)
                        break;
                }
                OKF(freq[i].secs ?
                    row && te->mteTriggerFrequency == freq[i].secs : !row,
                    ("parse_mteMonitor -r %s", freq[i].arg));
                if (row)
                    mteTrigger_removeEntry(row);
            }
        }

        parse_mteMonitor("monitor", "bop1 .1.3.6.1.2.1.1.3.0 <> 5");
        parse_mteMonitor("monitor", "bop2 .1.3.6.1.2.1.1.3.0 => 5");
        parse_mteMonitor("monitor", "bval1 .1.3.6.1.2.1.1.3.0 > abc");
        parse_mteMonitor("monitor", "bval2 .1.3.6.1.2.1.1.3.0 > 10x");
        parse_mteMonitor("monitor",
                         "bval3 .1.3.6.1.2.1.1.3.0 > 99999999999999999999");
        OK(CONTAINER_SIZE(trigger_table_data->container) == before,
           "parse_mteMonitor rejects invalid boolean operators and values");

        parse_mteMonitor("monitor", "-D dcomb .1.3.6.1.2.1.1.3.0 > 5");
        parse_mteMonitor("monitor", "dcomb .1.3.6.1.2.1.1.3.0 10 20 1 2");
        for (row = netsnmp_tdata_row_first(trigger_table_data); row;
             row = netsnmp_tdata_row_next(trigger_table_data, row)) {
            te = (struct mteTrigger *)row->data;
            if (te && strcmp(te->mteTName, "dcomb") == 0)
                break;
        }
        OK(row && te->mteTriggerTest == MTE_TRIGGER_BOOLEAN,
           "parse_mteMonitor rejects delta thresholds for a delta trigger");
        if (row)
            mteTrigger_removeEntry(row);

        parse_mteMonitor("monitor", "th1 .1.3.6.1.2.1.1.3.0 10x 20");
        parse_mteMonitor("monitor", "th2 .1.3.6.1.2.1.1.3.0 10 abc");
        parse_mteMonitor("monitor", "th3 .1.3.6.1.2.1.1.3.0 10 20 x 40");
        parse_mteMonitor("monitor", "th4 .1.3.6.1.2.1.1.3.0 10 20 30 40abc");
        parse_mteMonitor("monitor",
                         "th5 .1.3.6.1.2.1.1.3.0 10 99999999999999999999");
        OK(CONTAINER_SIZE(trigger_table_data->container) == before,
           "parse_mteMonitor rejects invalid threshold values");
        parse_mteMonitor("monitor",
                         "th_ok .1.3.6.1.2.1.1.3.0 -5 \"10\" 1 5");
        for (row = netsnmp_tdata_row_first(trigger_table_data); row;
             row = netsnmp_tdata_row_next(trigger_table_data, row)) {
            te = (struct mteTrigger *)row->data;
            if (te && strcmp(te->mteTName, "th_ok") == 0)
                break;
        }
        OK(row && te->mteTThFallValue == -5 && te->mteTThRiseValue == 10 &&
           te->mteTThDFallValue == 1 && te->mteTThDRiseValue == 5,
           "parse_mteMonitor accepts valid threshold values");
        if (row)
            mteTrigger_removeEntry(row);
    }

    if (cli) {
        static const oid base_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 10 };
        static const oid dis_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 24, 0 };
        netsnmp_tdata_row *trow = mteTrigger_createEntry("o137", "en_dis", 0);
        struct mteTrigger *te = trow ? (struct mteTrigger *)trow->data : NULL;

        if (te) {
            u_long fails_before;
            oid first_oid[MAX_OID_LEN];
            size_t first_len;

            te->session = cli;
            te->mteTriggerFrequency = 10;
            te->flags = MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID;
            mteTrigger_enable(te);
            OK(te->alarm == 0 && te->oneshot_reg == 0,
               "mteTrigger_enable does not arm trigger when ENABLED is false");

            te->flags |= MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_VWILD |
                         MTE_TRIGGER_FLAG_DELTA;
            te->flags &= ~MTE_TRIGGER_FLAG_SYSUPT;
            memcpy(te->mteTriggerValueID, base_oid, sizeof(base_oid));
            te->mteTriggerValueID_len = OID_LENGTH(base_oid);
            memcpy(te->mteDeltaDiscontID, dis_oid, sizeof(dis_oid));
            te->mteDeltaDiscontID_len = OID_LENGTH(dis_oid);
            te->mteTriggerTest = MTE_TRIGGER_BOOLEAN | MTE_TRIGGER_EXISTENCE;
            te->mteTBoolComparison = 99;
            te->mteTBoolValue = 1;
            strlcpy(te->mteTBoolEvent, "missing", sizeof(te->mteTBoolEvent));

            _t137_phase = 1;
            mteTrigger_run(0, te);
            OK(te->old_results != NULL && te->old_results->next_variable == NULL,
               "delta boolean/existence Run 1 populates old_results");
            first_len = te->old_results ? te->old_results->name_length : 0;
            if (first_len > 0 && first_len <= MAX_OID_LEN)
                memcpy(first_oid, te->old_results->name, first_len * sizeof(oid));

            fails_before = mteTriggerFailures;
            _t137_phase = 95;
            mteTrigger_run(0, te);
            OK(mteTriggerFailures == fails_before + 1 &&
               te->old_results != NULL &&
               te->old_results->next_variable == NULL &&
               te->old_results->name_length == first_len &&
               snmp_oid_compare(te->old_results->name,
                                te->old_results->name_length,
                                first_oid, first_len) == 0,
               "sysUpTime failure preserves existing old_results without mutation");

            fails_before = mteTriggerFailures;
            _t137_phase = 96;
            mteTrigger_run(0, te);
            OK(mteTriggerFailures == fails_before + 1 &&
               te->old_results != NULL &&
               te->old_results->next_variable == NULL &&
               te->old_results->name_length == first_len &&
               snmp_oid_compare(te->old_results->name,
                                te->old_results->name_length,
                                first_oid, first_len) == 0,
               "delta discont query failure preserves existing old_results without mutation");

            _t137_phase = 0;
            te->flags &= ~MTE_TRIGGER_FLAG_DELTA;
            mteTrigger_run(0, te);
            OK(1, "mteTrigger_run bounds-checks invalid mteTBoolComparison on _ops");

            mteTrigger_disable(te);
            OK(te->old_results == NULL && te->old_deltaDs == NULL &&
               te->sysUpTime == 0 && te->alarm == 0 && te->oneshot_reg == 0,
               "mteTrigger_disable clears old_results, old_deltaDs, and sysUpTime");

            mteTrigger_removeEntry(trow);
        } else {
            OK(0, "setup mteTrigger enable/disable test row");
        }

#ifndef NETSNMP_NO_WRITE_SUPPORT
        /* Self-disabling event fired mid-wildcard loop aborts without UAF */
        {
            netsnmp_tdata_row *tr_sd = mteTrigger_createEntry("o137", "sd_w", 0);
            netsnmp_tdata_row *er_sd = mteEvent_createEntry("o137", "sd_ev", 0);

            if (tr_sd && tr_sd->data && er_sd && er_sd->data) {
                struct mteTrigger *ts = (struct mteTrigger *)tr_sd->data;
                struct mteEvent *es = (struct mteEvent *)er_sd->data;

                ts->session = cli;
                ts->flags = MTE_TRIGGER_FLAG_VWILD | MTE_TRIGGER_FLAG_ENABLED |
                            MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID |
                            MTE_TRIGGER_FLAG_BSTART;
                memcpy(ts->mteTriggerValueID, base_oid, sizeof(base_oid));
                ts->mteTriggerValueID_len = OID_LENGTH(base_oid);
                ts->mteTriggerTest = MTE_TRIGGER_BOOLEAN;
                ts->mteTBoolComparison = MTE_BOOL_GREATER;
                ts->mteTBoolValue = 100;
                strlcpy(ts->mteTBoolEvOwner, "o137",
                        sizeof(ts->mteTBoolEvOwner));
                strlcpy(ts->mteTBoolEvent, "sd_ev",
                        sizeof(ts->mteTBoolEvent));

                es->session = cli;
                es->mteEventActions = MTE_EVENT_SET;
                memcpy(es->mteSetOID, base_oid, sizeof(base_oid));
                es->mteSetOID_len = OID_LENGTH(base_oid);
                es->mteSetValue = 2;
                es->flags = MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                            MTE_EVENT_FLAG_VALID;

                _t137_phase = 0; /* .1=10, .2=20 */
                _t137_set_calls = 0;
                mteTrigger_run(0, ts);
                OK(ts->old_results != NULL && _t137_set_calls == 0,
                   "wildcard self-disable baseline poll populates old_results");

                ts->mteTBoolValue = 5;
                _t137_set_calls = 0;
                _t137_self_dis_trig = ts;
                mteTrigger_run(0, ts);
                _t137_self_dis_trig = NULL;
                OK(_t137_set_calls == 1 && ts->old_results == NULL &&
                   !(ts->flags & MTE_TRIGGER_FLAG_ENABLED),
                   "wildcard trigger stops cleanly if event disables entry mid-loop");
            }
            if (er_sd)
                mteEvent_removeEntry(er_sd);
            if (tr_sd)
                mteTrigger_removeEntry(tr_sd);
        }
#endif
        {
            static const oid abs_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 10, 2 };
            static const oid obj_oid[] = { 1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 25, 0 };
            static const oid trap_oid[] = { 1, 3, 6, 1, 2, 1, 88, 2, 0, 1 };
            netsnmp_tdata_row *tr_ab = mteTrigger_createEntry("o137", "abs_dis", 0);
            netsnmp_tdata_row *ev_ab = mteEvent_createEntry("_snmpd", "ev_abs_dis", 0);
            netsnmp_tdata_row *ob_ab = mteObjects_createEntry("o137", "sd_obj", 1, 0);
            struct mteTrigger *ta = tr_ab ? (struct mteTrigger *)tr_ab->data : NULL;
            struct mteEvent *ea = ev_ab ? (struct mteEvent *)ev_ab->data : NULL;
            struct mteObject *oa = ob_ab ? (struct mteObject *)ob_ab->data : NULL;

            if (ta && ea && oa) {
                ta->session = cli;
                memcpy(ta->mteTriggerValueID, abs_oid, sizeof(abs_oid));
                ta->mteTriggerValueID_len = OID_LENGTH(abs_oid);
                ta->mteTriggerTest = MTE_TRIGGER_EXISTENCE;
                ta->mteTExTest = MTE_EXIST_ABSENT;
                strlcpy(ta->mteTriggerOOwner, "o137",
                        sizeof(ta->mteTriggerOOwner));
                strlcpy(ta->mteTriggerObjects, "sd_obj",
                        sizeof(ta->mteTriggerObjects));
                strlcpy(ta->mteTExEvOwner, "_snmpd",
                        sizeof(ta->mteTExEvOwner));
                strlcpy(ta->mteTExEvent, "ev_abs_dis",
                        sizeof(ta->mteTExEvent));
                ta->flags = MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                            MTE_TRIGGER_FLAG_VALID;

                memcpy(oa->mteObjectID, obj_oid, sizeof(obj_oid));
                oa->mteObjectID_len = OID_LENGTH(obj_oid);
                oa->flags = MTE_OBJECT_FLAG_ACTIVE | MTE_OBJECT_FLAG_VALID;

                ea->session = cli;
                ea->mteEventActions = MTE_EVENT_NOTIFICATION;
                memcpy(ea->mteNotification, trap_oid, sizeof(trap_oid));
                ea->mteNotification_len = OID_LENGTH(trap_oid);
                strlcpy(ea->mteNotifyOwner, "_snmpd",
                        sizeof(ea->mteNotifyOwner));
                strlcpy(ea->mteNotifyObjects, "_triggerFire",
                        sizeof(ea->mteNotifyObjects));
#ifndef NETSNMP_NO_WRITE_SUPPORT
                ea->mteEventActions |= MTE_EVENT_SET;
                memcpy(ea->mteSetOID, obj_oid, sizeof(obj_oid));
                ea->mteSetOID_len = OID_LENGTH(obj_oid);
                ea->mteSetValue = 2;
                _t137_set_calls = 0;
#endif
                ea->flags = MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                            MTE_EVENT_FLAG_VALID;

                _t137_phase = 0;
                mteTrigger_run(0, ta);
                OK(ta->old_results != NULL && ta->mteTriggerFired == NULL,
                   "absent self-disable baseline poll clears mteTriggerFired");

                _t137_phase = 2;
                _t137_self_dis_trig = ta;
                mteTrigger_run(0, ta);
                OK(_t137_self_dis_trig == NULL &&
                   ta->mteTriggerFired == NULL && ta->old_results == NULL &&
#ifndef NETSNMP_NO_WRITE_SUPPORT
                   _t137_set_calls == 0 &&
#endif
                   !(ta->flags & MTE_TRIGGER_FLAG_ENABLED),
                   "absent trigger disabling in notify query clears mteTriggerFired and aborts set");
                _t137_self_dis_trig = NULL;
            }
            if (ob_ab)
                mteObjects_removeEntry(ob_ab);
            if (ev_ab)
                mteEvent_removeEntry(ev_ab);
            if (tr_ab)
                mteTrigger_removeEntry(tr_ab);
        }

        /*
         * Re-entrant notify query replacing mteEvent->session must re-select
         * the live session before mteObjects_internal_vblist(_linkUpDown).
         */
        {
            static const oid if_oper_oid[] = {
                1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 1
            };
            static const oid re_obj_oid[] = {
                1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 26, 0
            };
            static const oid trap_oid[] = {
                1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 2
            };
            netsnmp_tdata_row *tr_re = NULL, *ev_re = NULL, *ob_re = NULL;
            netsnmp_session *s_orig, *s_repl, *s_bad;
            netsnmp_variable_list fired_vb;
            long oper_down = 2;

            init_mteObjects();
            tr_re = mteTrigger_createEntry("o137", "re_trig", 0);
            ev_re = mteEvent_createEntry("o137", "re_ev", 0);
            ob_re = mteObjects_createEntry("o137", "re_obj", 1, 0);
            s_orig = netsnmp_callback_open(srv->local_port, NULL, NULL, NULL);
            s_repl = netsnmp_callback_open(srv->local_port, NULL, NULL, NULL);
            s_bad = netsnmp_callback_open(srv->local_port, NULL, NULL, NULL);
            if (tr_re && tr_re->data && ev_re && ev_re->data &&
                ob_re && ob_re->data && s_orig && s_repl && s_bad) {
                struct mteTrigger *tr = (struct mteTrigger *)tr_re->data;
                struct mteEvent *ev = (struct mteEvent *)ev_re->data;
                struct mteObject *ob = (struct mteObject *)ob_re->data;

                s_orig->timeout = 50000;
                s_orig->retries = 0;
                s_repl->timeout = 50000;
                s_repl->retries = 0;
                s_bad->timeout = 50000;
                s_bad->retries = 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
                s_orig->version = SNMP_VERSION_2c;
                free(s_orig->community);
                s_orig->community = (u_char *)strdup("public");
                s_orig->community_len = 6;
                s_repl->version = SNMP_VERSION_2c;
                free(s_repl->community);
                s_repl->community = (u_char *)strdup("public");
                s_repl->community_len = 6;
                s_bad->version = SNMP_VERSION_2c;
                free(s_bad->community);
                s_bad->community = (u_char *)strdup("other");
                s_bad->community_len = 5;
#else
                s_orig->version = SNMP_VERSION_3;
                s_orig->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                s_orig->securityName = strdup("t137");
                s_orig->securityNameLen = 4;
                s_repl->version = SNMP_VERSION_3;
                s_repl->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                s_repl->securityName = strdup("t137");
                s_repl->securityNameLen = 4;
                s_bad->version = SNMP_VERSION_3;
                s_bad->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                s_bad->securityName = strdup("other");
                s_bad->securityNameLen = 5;
#endif
                memcpy(ob->mteObjectID, re_obj_oid, sizeof(re_obj_oid));
                ob->mteObjectID_len = OID_LENGTH(re_obj_oid);
                ob->flags = MTE_OBJECT_FLAG_ACTIVE | MTE_OBJECT_FLAG_VALID;

                memset(&fired_vb, 0, sizeof(fired_vb));
                snmp_set_var_objid(&fired_vb, if_oper_oid,
                                   OID_LENGTH(if_oper_oid));
                snmp_set_var_typed_integer(&fired_vb, ASN_INTEGER, oper_down);

                tr->session = cli;
                tr->mteTriggerFired = &fired_vb;
                strlcpy(tr->mteTriggerOOwner, "o137",
                        sizeof(tr->mteTriggerOOwner));
                strlcpy(tr->mteTriggerObjects, "re_obj",
                        sizeof(tr->mteTriggerObjects));
                tr->flags = MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                            MTE_TRIGGER_FLAG_VALID;

                ev->session = s_orig;
                s_orig = NULL;
                ev->mteEventActions = MTE_EVENT_NOTIFICATION;
                memcpy(ev->mteNotification, trap_oid, sizeof(trap_oid));
                ev->mteNotification_len = OID_LENGTH(trap_oid);
                strlcpy(ev->mteNotifyOwner, "_snmpd",
                        sizeof(ev->mteNotifyOwner));
                strlcpy(ev->mteNotifyObjects, "_linkUpDown",
                        sizeof(ev->mteNotifyObjects));
                ev->flags = MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                            MTE_EVENT_FLAG_VALID | MTE_EVENT_FLAG_OWN_SESSION;

                _t137_link_admin_queries = 0;
                _t137_reselect_ev = ev;
                _t137_reselect_new_sess = s_repl;
                s_repl = NULL;
                OK(mteEvent_fire("o137", "re_ev", tr, NULL, 0) == 1 &&
                   _t137_link_admin_queries == 1 &&
                   _t137_reselect_ev == NULL &&
                   ev->session != NULL,
                   "re-entrant notify session replacement re-selects live session");

                _t137_link_admin_queries = 0;
                _t137_reselect_ev = ev;
                _t137_reselect_new_sess = s_bad;
                s_bad = NULL;
                OK(mteEvent_fire("o137", "re_ev", tr, NULL, 0) == 0 &&
                   _t137_link_admin_queries == 0 &&
                   _t137_reselect_ev == NULL,
                   "re-entrant notify caller mismatch aborts internal objects query");
                tr->mteTriggerFired = NULL;
                snmp_reset_var_buffers(&fired_vb);
            }
            _t137_reselect_ev = NULL;
            if (_t137_reselect_new_sess) {
                snmp_close(_t137_reselect_new_sess);
                _t137_reselect_new_sess = NULL;
            }
            if (s_orig)
                snmp_close(s_orig);
            if (s_repl)
                snmp_close(s_repl);
            if (s_bad)
                snmp_close(s_bad);
            if (ob_re)
                mteObjects_removeEntry(ob_re);
            if (ev_re)
                mteEvent_removeEntry(ev_re);
            if (tr_re)
                mteTrigger_removeEntry(tr_re);
        }

        /*
         * Re-entrant query stripping trigger owner or disabling trigger must
         * abort before sysUpTime / discont queries or sampling updates.
         */
        {
            static const oid lose_oid[] = {
                1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 27, 0
            };
            netsnmp_tdata_row *tr_lo;
            netsnmp_session *s_lo;

            tr_lo = mteTrigger_createEntry("o137", "lo_trig", 0);
            s_lo = netsnmp_callback_open(srv->local_port, NULL, NULL, NULL);
            if (tr_lo && tr_lo->data && s_lo) {
                struct mteTrigger *tl = (struct mteTrigger *)tr_lo->data;

                s_lo->timeout = 50000;
                s_lo->retries = 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
                s_lo->version = SNMP_VERSION_2c;
                free(s_lo->community);
                s_lo->community = (u_char *)strdup("public");
                s_lo->community_len = 6;
#else
                s_lo->version = SNMP_VERSION_3;
                s_lo->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                s_lo->securityName = strdup("t137");
                s_lo->securityNameLen = 4;
#endif
                tl->session = s_lo;
                s_lo = NULL;
                tl->mteTriggerTest = MTE_TRIGGER_EXISTENCE;
                tl->mteTExTest = MTE_EXIST_PRESENT;
                tl->mteTExStartup = MTE_EXIST_PRESENT;
                memcpy(tl->mteTriggerValueID, lose_oid, sizeof(lose_oid));
                tl->mteTriggerValueID_len = OID_LENGTH(lose_oid);
                tl->flags = MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_ENABLED |
                            MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID |
                            MTE_TRIGGER_FLAG_OWN_SESSION;

                _t137_sysut_queries = 0;
                _t137_lose_owner_trig = tl;
                mteTrigger_run(0, tl);
                OK(_t137_lose_owner_trig == NULL && _t137_sysut_queries == 0 &&
                   tl->old_results == NULL &&
                   !(tl->flags & MTE_TRIGGER_FLAG_SAMPLED),
                   "re-entrant owner loss in trigger query aborts before sysUpTime");

                /* Re-entrant disable during value query aborts before sysUpTime/SAMPLED */
                tl->flags = MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_ENABLED |
                            MTE_TRIGGER_FLAG_ACTIVE | MTE_TRIGGER_FLAG_VALID |
                            MTE_TRIGGER_FLAG_FIXED;
                tl->session = cli;
                _t137_sysut_queries = 0;
                _t137_self_dis_trig = tl;
                {
                    static const oid sd25_oid[] = {
                        1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 25, 0
                    };
                    memcpy(tl->mteTriggerValueID, sd25_oid, sizeof(sd25_oid));
                    tl->mteTriggerValueID_len = OID_LENGTH(sd25_oid);
                }
                mteTrigger_run(0, tl);
                OK(_t137_self_dis_trig == NULL && _t137_sysut_queries == 0 &&
                   tl->old_results == NULL &&
                   !(tl->flags & MTE_TRIGGER_FLAG_SAMPLED) &&
                   !(tl->flags & MTE_TRIGGER_FLAG_ENABLED),
                   "re-entrant disable in value query aborts before sysUpTime/SAMPLED");
                _t137_self_dis_trig = NULL;

#ifndef NETSNMP_NO_WRITE_SUPPORT
                /*
                 * Re-entrant mteTrigger_disable() or NO_OWNER during startup
                 * mteEvent_fire() must abort subsequent trigger evaluations and
                 * leave old_results / SAMPLED untouched.
                 */
                {
                    static const oid set_oid[] = {
                        1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 99, 0
                    };
                    static const oid val29_oid[] = {
                        1, 3, 6, 1, 4, 1, T137_ENT_SUBID, 99, 29, 0
                    };
                    netsnmp_tdata_row *ev_ab;

                    ev_ab = mteEvent_createEntry("o137", "ab_ev", 0);
                    if (ev_ab && ev_ab->data) {
                        struct mteEvent *eab = (struct mteEvent *)ev_ab->data;

                        eab->mteEventActions = MTE_EVENT_SET;
                        memcpy(eab->mteSetOID, set_oid, sizeof(set_oid));
                        eab->mteSetOID_len = OID_LENGTH(set_oid);
                        eab->mteSetValue = 1;
                        eab->session = cli;
                        eab->flags |= MTE_EVENT_FLAG_ENABLED |
                                      MTE_EVENT_FLAG_ACTIVE |
                                      MTE_EVENT_FLAG_VALID |
                                      MTE_EVENT_FLAG_FIXED;

                        mteTrigger_disable(tl);
                        memcpy(tl->mteTriggerValueID, val29_oid,
                               sizeof(val29_oid));
                        tl->mteTriggerValueID_len = OID_LENGTH(val29_oid);
                        tl->mteTriggerTest = MTE_TRIGGER_EXISTENCE |
                                             MTE_TRIGGER_BOOLEAN;
                        tl->mteTExTest = MTE_EXIST_PRESENT;
                        tl->mteTExStartup = MTE_EXIST_PRESENT;
                        strlcpy(tl->mteTExEvOwner, "o137",
                                sizeof(tl->mteTExEvOwner));
                        strlcpy(tl->mteTExEvent, "ab_ev",
                                sizeof(tl->mteTExEvent));
                        tl->mteTBoolComparison = MTE_BOOL_EQUAL;
                        tl->mteTBoolValue = 90;
                        tl->flags = MTE_TRIGGER_FLAG_ENABLED |
                                    MTE_TRIGGER_FLAG_ACTIVE |
                                    MTE_TRIGGER_FLAG_VALID |
                                    MTE_TRIGGER_FLAG_FIXED |
                                    MTE_TRIGGER_FLAG_BSTART;
                        strlcpy(tl->mteTBoolEvOwner, "o137",
                                sizeof(tl->mteTBoolEvOwner));
                        strlcpy(tl->mteTBoolEvent, "ab_ev",
                                sizeof(tl->mteTBoolEvent));

                        _t137_phase = 0;
                        _t137_set_calls = 0;
                        _t137_dis_only_trig = tl;
                        mteTrigger_run(0, tl);
                        OK(_t137_dis_only_trig == NULL &&
                           _t137_set_calls == 1 && tl->old_results == NULL &&
                           !(tl->flags & MTE_TRIGGER_FLAG_SAMPLED),
                           "startup mteTrigger_disable() during mteEvent_fire aborts cleanly");
                        _t137_dis_only_trig = NULL;

                        mteTrigger_disable(tl);
                        _t137_set_calls = 0;
                        _t137_set_lose_owner_trig = tl;
                        mteTrigger_run(0, tl);
                        OK(_t137_set_lose_owner_trig == NULL &&
                           _t137_set_calls == 1 && tl->old_results == NULL &&
                           !(tl->flags & MTE_TRIGGER_FLAG_SAMPLED),
                           "startup NO_OWNER during mteEvent_fire aborts cleanly");
                        _t137_set_lose_owner_trig = NULL;

                        mteEvent_removeEntry(ev_ab);
                    }
                }
#endif
            }
            _t137_lose_owner_trig = NULL;
            if (s_lo)
                snmp_close(s_lo);
            if (tr_lo)
                mteTrigger_removeEntry(tr_lo);
        }
    }

#ifdef USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE
    {
        static const oid tbool_oid[] = { 1, 3, 6, 1, 2, 1, 88, 1, 2, 5 };
        netsnmp_subtree *st;

        init_mteTriggerBooleanTable();
        st = netsnmp_subtree_find(tbool_oid, OID_LENGTH(tbool_oid),
                                  NULL, "");
        OK(trigger_table_data != NULL && st != NULL &&
           st->reginfo != NULL &&
           snmp_oid_compare(st->name_a, st->namelen, tbool_oid,
                            OID_LENGTH(tbool_oid)) == 0 &&
           st->reginfo->modes ==
#ifdef NETSNMP_NO_WRITE_SUPPORT
           HANDLER_CAN_RONLY
#else
           HANDLER_CAN_RWRITE
#endif
           ,
           "mteTriggerBooleanTable registers expected read/write capability flags");
        shutdown_mteTriggerBooleanTable();
        OK(trigger_table_data == NULL,
           "standalone mteTriggerBooleanTable shutdown frees shared trigger container");
    }
#endif /* USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE */
    /*
     * 14b. store_mteOTable and store_mteTTable handle NULL containers safely.
     */
    {
        netsnmp_tdata *saved_trig = trigger_table_data;
#ifdef USING_DISMAN_EVENT_MTEOBJECTSCONF_MODULE
        netsnmp_tdata *saved_obj = objects_table_data;

        objects_table_data = NULL;
        OK(store_mteOTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS,
           "store_mteOTable returns SNMPERR_SUCCESS when objects_table_data is NULL");
        objects_table_data = saved_obj;
#endif
        trigger_table_data = NULL;
        OK(store_mteTTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS,
           "store_mteTTable returns SNMPERR_SUCCESS when trigger_table_data is NULL");
        trigger_table_data = saved_trig;
    }

    netsnmp_query_set_default_session(NULL);
    if (cli)
        snmp_close(cli);
    if (srv)
        snmp_close(srv);

    if (trigger_table_data) {
        while ((row = netsnmp_tdata_row_first(trigger_table_data)) != NULL)
            mteTrigger_removeEntry(row);
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
        netsnmp_tdata_delete_table(trigger_table_data);
        trigger_table_data = NULL;
#endif
    }
    if (event_table_data) {
        while ((row = netsnmp_tdata_row_first(event_table_data)) != NULL)
            mteEvent_removeEntry(row);
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
        netsnmp_tdata_delete_table(event_table_data);
        event_table_data = NULL;
#endif
    }
    if (objects_table_data) {
        while ((row = netsnmp_tdata_row_first(objects_table_data)) != NULL)
            mteObjects_removeEntry(row);
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
        netsnmp_tdata_delete_table(objects_table_data);
        objects_table_data = NULL;
#endif
    }

    {
#ifndef NETSNMP_FEATURE_REMOVE_DISMAN_DEBUGGING
        _mteTrigger_dump();
        _mteEvent_dump();
        OK(1, "_mteTrigger_dump and _mteEvent_dump handle NULL tables safely");
#else
        OK(1, "dump helpers disabled");
#endif
        {
            netsnmp_variable_list head;

            memset(&head, 0, sizeof(head));
            OK(mteTrigger_getNumEntries(0) == 0,
               "mteTrigger_getNumEntries returns 0 when trigger_table_data is NULL");
            OK(mteEvent_fire("o137", "ev", NULL, NULL, 0) == -1,
               "mteEvent_fire handles NULL event_table_data safely");
            OK(mteObjects_vblist(&head, "o137", "obj", NULL, 0) == 1,
               "mteObjects_vblist handles NULL objects_table_data safely");
        }
#ifdef USING_DISMAN_EVENT_MTESCALARS_MODULE
        {
            static oid res_inst_oid[] = {
                1, 3, 6, 1, 2, 1, 88, 1, 1, MTE_RESOURCE_SAMPLE_INSTANCES, 0
            };
            netsnmp_mib_handler *handler;
            netsnmp_handler_registration *reginfo;
            netsnmp_agent_request_info *reqinfo;
            netsnmp_request_info *req;
            netsnmp_variable_list vb;
            int rc;

            handler = netsnmp_create_handler("mteResource",
                                             handle_mteResourceGroup);
            reginfo = netsnmp_handler_registration_create(
                "mteResource", handler, res_inst_oid,
                OID_LENGTH(res_inst_oid) - 2, HANDLER_CAN_RONLY);
            reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
            req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            memset(&vb, 0, sizeof(vb));
            snmp_set_var_objid(&vb, res_inst_oid, OID_LENGTH(res_inst_oid));
            req->requestvb = &vb;
            reqinfo->mode = MODE_GET;
            rc = handle_mteResourceGroup(handler, reginfo, reqinfo, req);
            OK(rc == SNMP_ERR_NOERROR && vb.type == ASN_GAUGE &&
               *vb.val.integer == 0,
               "mteScalars MODE_GET after shutdown reports 0 without crash");
            snmp_reset_var_buffers(&vb);
            free(req);
            free(reqinfo);
            netsnmp_handler_registration_free(reginfo);

            init_mteScalars();
            {
                static const oid tf_oid[] = {
                    1, 3, 6, 1, 2, 1, 88, 1, 2, 1
                };
                netsnmp_subtree *sf;

                sf = netsnmp_subtree_find(tf_oid, OID_LENGTH(tf_oid), NULL, "");
                OK(sf != NULL &&
                   snmp_oid_compare(sf->name_a, sf->namelen, tf_oid,
                                    OID_LENGTH(tf_oid)) == 0,
                   "init_mteScalars registers scalar handlers");
                shutdown_mteScalars();
                sf = netsnmp_subtree_find(tf_oid, OID_LENGTH(tf_oid), NULL, "");
                OK(sf == NULL ||
                   snmp_oid_compare(sf->name_a, sf->namelen, tf_oid,
                                    OID_LENGTH(tf_oid)) != 0,
                   "shutdown_mteScalars unregisters scalar handlers");
            }
        }
#endif
    }
#if defined(USING_DISMAN_EVENT_MTETRIGGERTABLE_MODULE) && \
    defined(USING_DISMAN_EVENT_MTEEVENTTABLE_MODULE) && \
    defined(USING_DISMAN_EVENT_MTEOBJECTSTABLE_MODULE)
    {
        init_mteEvent();
        init_mteTriggerTable();
        init_mteTriggerTable();
#ifdef USING_DISMAN_EVENT_MTETRIGGERDELTATABLE_MODULE
        init_mteTriggerDeltaTable();
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGEREXISTENCETABLE_MODULE
        init_mteTriggerExistenceTable();
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE
        init_mteTriggerBooleanTable();
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERTHRESHOLDTABLE_MODULE
        init_mteTriggerThresholdTable();
#endif
        init_mteEventTable();
#ifdef USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE
        init_mteEventNotificationTable();
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE
        init_mteEventSetTable();
#endif
        init_mteObjectsTable();

        row = mteTrigger_createEntry("o137_sd", "t1", 0);
        mteObjects_createEntry("o137_sd", "obj1", 1, 0);
        OK(row != NULL && event_table_data != NULL &&
           netsnmp_tdata_row_first(event_table_data) != NULL &&
           objects_table_data != NULL &&
           netsnmp_tdata_row_first(objects_table_data) != NULL,
           "DisMan Event tables and built-in events initialize cleanly");

        shutdown_mteTriggerTable();
        shutdown_mteTriggerTable();
#ifdef USING_DISMAN_EVENT_MTETRIGGERDELTATABLE_MODULE
        shutdown_mteTriggerDeltaTable();
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGEREXISTENCETABLE_MODULE
        shutdown_mteTriggerExistenceTable();
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERBOOLEANTABLE_MODULE
        shutdown_mteTriggerBooleanTable();
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERTHRESHOLDTABLE_MODULE
        OK(trigger_table_data != NULL &&
           netsnmp_tdata_row_first(trigger_table_data) != NULL,
           "shared trigger container stays alive until last sharer shuts down");
        shutdown_mteTriggerThresholdTable();
#endif
        shutdown_mteEventTable();
#ifdef USING_DISMAN_EVENT_MTEEVENTNOTIFICATIONTABLE_MODULE
        shutdown_mteEventNotificationTable();
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTSETTABLE_MODULE
        shutdown_mteEventSetTable();
#endif
        shutdown_mteObjectsTable();
        OK(trigger_table_data == NULL && event_table_data == NULL &&
           objects_table_data == NULL,
           "shutdown frees shared trigger/event and object containers");

        init_mteEvent();
        init_mteTriggerTable();
        init_mteEventTable();
        init_mteObjects();
        snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                            SNMP_CALLBACK_POST_READ_CONFIG, NULL);
        init_mteObjectsTable();
        OK(trigger_table_data != NULL && event_table_data != NULL &&
           netsnmp_tdata_row_first(event_table_data) != NULL &&
           objects_table_data != NULL &&
           netsnmp_tdata_row_first(objects_table_data) != NULL,
           "DisMan Event tables and built-in events/objects re-initialize after shutdown");
        shutdown_mteTriggerTable();
        shutdown_mteEventTable();
        shutdown_mteObjectsTable();

#ifdef USING_DISMAN_EVENT_MTETRIGGERDELTATABLE_MODULE
        init_mteTriggerDeltaTable();
        OK(trigger_table_data != NULL,
           "standalone mteTriggerDeltaTable initializes shared trigger container");
        shutdown_mteTriggerDeltaTable();
        OK(trigger_table_data == NULL,
           "standalone mteTriggerDeltaTable shutdown frees shared trigger container");
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGEREXISTENCETABLE_MODULE
        init_mteTriggerExistenceTable();
        OK(trigger_table_data != NULL,
           "standalone mteTriggerExistenceTable initializes shared trigger container");
        shutdown_mteTriggerExistenceTable();
        OK(trigger_table_data == NULL,
           "standalone mteTriggerExistenceTable shutdown frees shared trigger container");
#endif
    }
#endif
    {
        init_mteTrigger();
        init_mteEvent();
        init_mteObjects();
#ifdef USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE
        init_mteTriggerConf();
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTCONF_MODULE
        init_mteEventConf();
#endif
#ifdef USING_DISMAN_EVENT_MTEOBJECTSCONF_MODULE
        init_mteObjectsConf();
#endif
        OK(trigger_table_data != NULL && event_table_data != NULL &&
           objects_table_data != NULL,
           "Event core and conf init create containers without tables");
#ifdef USING_DISMAN_EVENT_MTEOBJECTSTABLE_MODULE
        shutdown_mteObjectsTable();
        shutdown_mteObjectsTable();
        OK(objects_table_data != NULL,
           "unregistered shutdown_mteObjectsTable keeps conf object container intact");
#endif
#ifdef USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE
        shutdown_mteTriggerConf();
#endif
#ifdef USING_DISMAN_EVENT_MTEEVENTCONF_MODULE
        shutdown_mteEventConf();
#endif
#ifdef USING_DISMAN_EVENT_MTEOBJECTSCONF_MODULE
        shutdown_mteObjectsConf();
#endif
        shutdown_mteTrigger();
        shutdown_mteEvent();
        shutdown_mteObjects();
        OK(trigger_table_data == NULL && event_table_data == NULL &&
           objects_table_data == NULL,
           "Event core and conf shutdown free unused containers cleanly");
    }
#if defined(USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE) && defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE)
    /*
     * Combining monitor directives preserves discontinuity flags and rejects
     * delta sampling combined with delta thresholds in either order.
     */
    {
        netsnmp_tdata_row *mrow;
        struct mteTrigger *mt;
        netsnmp_session *saved_def = netsnmp_query_get_default_session_unchecked();
        netsnmp_session *fake_def = netsnmp_iquery_user_session("t137_def");

        if (fake_def) {
            netsnmp_query_set_default_session(fake_def);
            init_mteTriggerConf();
            parse_mteMonitor("monitor",
                "-d .1.3.6.1.2.1.2.2.1.19 comb_d .1.3.6.1.2.1.2.2.1.10 > 5");
            parse_mteMonitor("monitor",
                "-di .1.3.6.1.2.1.1.3.0 comb_d != .1.3.6.1.2.1.2.2.1.10");
            mrow = netsnmp_tdata_row_first(trigger_table_data);
            mt = mrow ? (struct mteTrigger *)mrow->data : NULL;
            OK(mt != NULL &&
               (mt->flags & MTE_TRIGGER_FLAG_SYSUPT) != 0 &&
               (mt->flags & MTE_TRIGGER_FLAG_DWILD) == 0,
               "monitor -di overrides earlier -d SYSUPT and DWILD flags");
            parse_mteMonitor("monitor",
                "-t comb_dt .1.3.6.1.2.1.2.2.1.10 1 2 3 4");
            parse_mteMonitor("monitor",
                "-D comb_dt .1.3.6.1.2.1.2.2.1.10 != 0");
            {
                netsnmp_variable_list ovar, nvar;

                memset(&ovar, 0, sizeof(ovar));
                memset(&nvar, 0, sizeof(nvar));
                snmp_set_var_typed_value(&ovar, ASN_OCTET_STR, "snmpd.conf", 10);
                snmp_set_var_typed_value(&nvar, ASN_PRIV_IMPLIED_OCTET_STR,
                                         "comb_dt", 7);
                ovar.next_variable = &nvar;
                mrow = netsnmp_tdata_row_get_byidx(trigger_table_data, &ovar);
                mt = mrow ? (struct mteTrigger *)mrow->data : NULL;
                OK(mt != NULL && !(mt->flags & MTE_TRIGGER_FLAG_DELTA),
                   "monitor -D rejected on trigger with existing delta thresholds");
            }
            shutdown_mteTriggerConf();
            shutdown_mteTrigger();
            netsnmp_query_set_default_session(saved_def);
            snmp_close(fake_def);
        }
    }
#endif
    snmp_shutdown("T137event");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
