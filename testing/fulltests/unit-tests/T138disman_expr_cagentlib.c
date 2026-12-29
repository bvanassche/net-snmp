/* HEADER Testing DisMan Expression MIB module */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) || \
    !defined(USING_DISMAN_EXPR_EXPEXPRESSION_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPEXPRESSIONTABLE_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPERRORTABLE_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPOBJECTTABLE_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPVALUE_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPVALUETABLE_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPSCALARS_MODULE)
printf("1..0 # skip DisMan Expression modules or callback transport disabled\n");
__did_plan = 1;
return 0;
#else

    int test_main(void);
    return test_main();
}

#include <net-snmp/library/snmpCallbackDomain.h>
#include "utilities/iquery.h"
#include "disman/expr/expExpression.h"
#include "disman/expr/expExpressionTable.h"
#include "disman/expr/expExpressionConf.h"
#include "disman/expr/expErrorTable.h"
#include "disman/expr/expObject.h"
#include "disman/expr/expObjectTable.h"
#include "disman/expr/expObjectConf.h"
#include "disman/expr/expScalars.h"
#include "disman/expr/expValue.h"
#include "disman/expr/expValueTable.h"

static long _t138_inst1 = 10;

static void
_t138_insert_tdata_row(netsnmp_request_info *req, netsnmp_tdata_row *row)
{
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_INSERT_ROW
    netsnmp_insert_tdata_row(req, row);
#else
    netsnmp_request_add_list_data(
        req, netsnmp_create_data_list(TABLE_CONTAINER_ROW, row, NULL));
#endif
}
static long _t138_inst2 = 20;
static int _t138_sysut_enabled = 0;
static u_long _t138_sysut = 1000;
static int _t138_fail_discont = 0;
static int _t138_cwild_val = 1;
static int _t138_v1_eom = 0;

static int _t138_walk_calls = 0;

static int
_t138_srv_cb(int op, netsnmp_session *sess, int reqid, netsnmp_pdu *pdu,
             void *magic)
{
    netsnmp_pdu *resp;
    netsnmp_variable_list *vp;
    static const oid pfx_oid[] = { 1, 3, 6, 1, 99, 138, 1 };
    static const oid inst1_oid[] = { 1, 3, 6, 1, 99, 138, 1, 1 };
    static const oid inst2_oid[] = { 1, 3, 6, 1, 99, 138, 1, 2 };
    static const oid sysut_oid[] = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
    static const oid dis_oid[] = { 1, 3, 6, 1, 99, 138, 3, 0 };
    static const oid cw_pfx[] = { 1, 3, 6, 1, 99, 138, 4 };
    static const oid cw_inst[] = { 1, 3, 6, 1, 99, 138, 4, 1 };
    static const oid wrec_pfx[]  = { 1, 3, 6, 1, 2, 1, 90, 1, 3, 1, 1, 5,
                                     8, 'z', '1', '3', '8', '_', 'r', 'e', 'c',
                                     4, 'w', 'r', 'e', 'c', 0 };
    static const oid recu_oid[] = { 1, 3, 6, 1, 2, 1, 90, 1, 3, 1, 1, 2,
                                    4, 'o', '1', '3', '8',
                                    4, 'r', 'e', 'c', 'u', 0, 0 };

    (void)reqid;
    (void)magic;
    if (op != NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE || !pdu)
        return 1;

    resp = snmp_clone_pdu(pdu);
    if (!resp)
        return 1;
    resp->command = SNMP_MSG_RESPONSE;
    resp->errstat = SNMP_ERR_NOERROR;
    resp->errindex = 0;

    if (pdu->command == SNMP_MSG_GETNEXT) {
        _t138_walk_calls++;
        for (vp = resp->variables; vp; vp = vp->next_variable) {
            if (vp->name_length >= OID_LENGTH(pfx_oid) &&
                snmp_oid_compare(vp->name, vp->name_length,
                                 pfx_oid, OID_LENGTH(pfx_oid)) >= 0 &&
                snmp_oid_compare(vp->name, vp->name_length,
                                 inst1_oid, OID_LENGTH(inst1_oid)) < 0 &&
                _t138_inst1 >= 0) {
                snmp_set_var_objid(vp, inst1_oid, OID_LENGTH(inst1_oid));
                snmp_set_var_typed_integer(vp, ASN_INTEGER, _t138_inst1);
            } else if (vp->name_length >= OID_LENGTH(pfx_oid) &&
                       snmp_oid_compare(vp->name, vp->name_length,
                                        pfx_oid,
                                        OID_LENGTH(pfx_oid)) >= 0 &&
                       snmp_oid_compare(vp->name, vp->name_length,
                                        inst2_oid,
                                        OID_LENGTH(inst2_oid)) < 0) {
                if (_t138_v1_eom) {
                    resp->errstat = SNMP_ERR_NOSUCHNAME;
                    resp->errindex = 1;
                    break;
                }
                snmp_set_var_objid(vp, inst2_oid, OID_LENGTH(inst2_oid));
                snmp_set_var_typed_integer(vp, ASN_INTEGER, _t138_inst2);
            } else if (vp->name_length >= OID_LENGTH(wrec_pfx) &&
                       snmp_oidtree_compare(wrec_pfx, OID_LENGTH(wrec_pfx),
                                            vp->name, vp->name_length) == 0) {
                netsnmp_variable_list idx_own, idx_name, idx_inst;
                netsnmp_variable_list *wres;

                memset(&idx_own, 0, sizeof(idx_own));
                memset(&idx_name, 0, sizeof(idx_name));
                memset(&idx_inst, 0, sizeof(idx_inst));
                snmp_set_var_typed_value(&idx_own, ASN_OCTET_STR,
                                         "z138_rec", 8);
                snmp_set_var_typed_value(&idx_name, ASN_OCTET_STR, "wrec", 4);
                snmp_set_var_typed_value(&idx_inst,
                                         ASN_PRIV_IMPLIED_OBJECT_ID, NULL, 0);
                idx_own.next_variable = &idx_name;
                idx_name.next_variable = &idx_inst;
                wres = expValueTable_getEntry(&idx_own, MODE_GETNEXT,
                                              COLUMN_EXPVALUEINTEGER32VAL);
                snmp_free_varbind(wres);
                snmp_reset_var_buffers(&idx_own);
                snmp_set_var_typed_value(vp, SNMP_ENDOFMIBVIEW, NULL, 0);
            } else if (snmp_oid_compare(vp->name, vp->name_length,
                                        cw_pfx, OID_LENGTH(cw_pfx)) >= 0 &&
                       snmp_oid_compare(vp->name, vp->name_length,
                                        cw_inst, OID_LENGTH(cw_inst)) < 0) {
                if (_t138_cwild_val < 0) {
                    resp->errstat = SNMP_ERR_NOSUCHNAME;
                    resp->errindex = 1;
                    break;
                }
                snmp_set_var_objid(vp, cw_inst, OID_LENGTH(cw_inst));
                snmp_set_var_typed_integer(vp, ASN_INTEGER, _t138_cwild_val);
            } else {
                snmp_set_var_typed_value(vp, SNMP_ENDOFMIBVIEW, NULL, 0);
            }
        }
    } else if (pdu->command == SNMP_MSG_GET) {
        for (vp = resp->variables; vp; vp = vp->next_variable) {
            if (snmp_oid_compare(vp->name, vp->name_length,
                                 inst1_oid, OID_LENGTH(inst1_oid)) == 0) {
                if (_t138_inst1 < 0) {
                    resp->errstat = SNMP_ERR_NOSUCHNAME;
                    resp->errindex = 1;
                    break;
                }
                snmp_set_var_typed_integer(vp, ASN_INTEGER, _t138_inst1);
            } else if (snmp_oid_compare(vp->name, vp->name_length,
                                      inst2_oid, OID_LENGTH(inst2_oid)) == 0)
                snmp_set_var_typed_integer(vp, ASN_INTEGER, _t138_inst2);
            else if (snmp_oid_compare(vp->name, vp->name_length,
                                      cw_inst, OID_LENGTH(cw_inst)) == 0) {
                if (_t138_cwild_val < 0)
                    snmp_set_var_typed_value(vp, SNMP_NOSUCHINSTANCE, NULL, 0);
                else
                    snmp_set_var_typed_integer(vp, ASN_INTEGER, _t138_cwild_val);
            } else if (_t138_sysut_enabled &&
                     snmp_oid_compare(vp->name, vp->name_length,
                                      sysut_oid, OID_LENGTH(sysut_oid)) == 0)
                snmp_set_var_typed_integer(vp, ASN_TIMETICKS, _t138_sysut);
            else if (snmp_oid_compare(vp->name, vp->name_length,
                                      dis_oid, OID_LENGTH(dis_oid)) == 0) {
                if (_t138_fail_discont) {
                    resp->errstat = (_t138_fail_discont == 2) ?
                        SNMP_ERR_NOSUCHNAME : SNMP_ERR_GENERR;
                    resp->errindex = 1;
                    break;
                }
                snmp_set_var_typed_integer(vp, ASN_TIMETICKS, 50);
            } else if (snmp_oid_compare(vp->name, vp->name_length,
                                        recu_oid, OID_LENGTH(recu_oid)) == 0) {
                struct expExpression *rexp =
                    expExpression_getEntry("o138", "recu");
                netsnmp_variable_list *rval =
                    rexp ? expValue_evaluateExpression(rexp, NULL, 0) : NULL;

                if (rval && rval->val.integer)
                    snmp_set_var_typed_integer(vp, ASN_COUNTER,
                                               (u_long)*rval->val.integer);
                else
                    snmp_set_var_typed_value(vp, SNMP_NOSUCHINSTANCE, NULL, 0);
                snmp_free_varbind(rval);
            } else
                snmp_set_var_typed_value(vp, SNMP_NOSUCHINSTANCE, NULL, 0);
        }
    }
    if (!snmp_send(sess, resp))
        snmp_free_pdu(resp);
    return 1;
}

static struct expExpression *_t138_edit_exp;
static int _t138_edit_mode;
static int _t138_edit_calls;

static int _t138_poll_get;
static int _t138_poll_next;

/*
 * Reads the value of an expression the way this happens if another process
 * sends a GET or GETNEXT request while the expression is being sampled.
 */
static void
_t138_poll(struct expExpression *exp)
{
    static const oid inst[] = { 0, 1 };
    netsnmp_variable_list io, in, ii, *res;
    u_int saved_epoch;
    int next;

    saved_epoch = expExpression_enterEpoch();
    for (next = 0; next < 2; next++) {
        memset(&io, 0, sizeof(io));
        memset(&in, 0, sizeof(in));
        memset(&ii, 0, sizeof(ii));
        snmp_set_var_typed_value(&io, ASN_OCTET_STR, exp->expOwner,
                                 strlen(exp->expOwner));
        snmp_set_var_typed_value(&in, ASN_OCTET_STR, exp->expName,
                                 strlen(exp->expName));
        snmp_set_var_typed_value(&ii, ASN_PRIV_IMPLIED_OBJECT_ID, inst,
                                 next ? sizeof(oid) : sizeof(inst));
        io.next_variable = &in;
        in.next_variable = &ii;
        res = expValueTable_getEntry(&io, next ? MODE_GETNEXT : MODE_GET,
                                     COLUMN_EXPVALUEINTEGER32VAL);
        if (res && res->val.integer) {
            if (next) {
                /* Ignore the values of other expressions */
                if (in.val_len == strlen(exp->expName) &&
                    memcmp(in.val.string, exp->expName, in.val_len) == 0)
                    _t138_poll_next = *res->val.integer;
            } else
                _t138_poll_get = *res->val.integer;
        }
        snmp_free_varbind(res);
        snmp_reset_var_buffers(&io);
    }
    expExpression_leaveEpoch(saved_epoch);
}

/* Modifies an expression while one of its queries is in progress */
static int
_t138_edit_srv_cb(int op, netsnmp_session *sess, int reqid, netsnmp_pdu *pdu,
                  void *magic)
{
    if (op == NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE && pdu) {
        _t138_edit_calls++;
        if (_t138_edit_exp && _t138_edit_mode == 1)
            _t138_edit_exp->config_gen++;
        else if (_t138_edit_exp && _t138_edit_mode == 2)
            _t138_edit_exp->session = NULL;
        else if (_t138_edit_exp && _t138_edit_mode == 3)
            _t138_poll(_t138_edit_exp);
    }
    return _t138_srv_cb(op, sess, reqid, pdu, magic);
}

static void
_t138_open_callback_pair(netsnmp_session **srv_out,
                         netsnmp_session **cli_out)
{
    netsnmp_session *srv, *cli;

    srv = netsnmp_callback_open(0, _t138_srv_cb, NULL, NULL);
    cli = srv ? netsnmp_callback_open(srv->local_port, NULL, NULL, NULL) :
                NULL;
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
        cli->securityName = strdup("t138");
        cli->securityNameLen = cli->securityName ? strlen(cli->securityName) : 0;
#endif
    }
    *srv_out = srv;
    *cli_out = cli;
}

int
test_main(void)
{
    netsnmp_tdata_row *erow, *orow;

    SOCK_STARTUP;
    init_agent("T138expr");
    init_snmp("T138expr");

    init_expValue();
    init_expExpressionTable();
    init_expExpressionTable();
    init_expErrorTable();
    init_expObjectTable();
    init_expValueTable();
    init_expExpressionConf();
    init_expObjectConf();
    init_expScalars();
    init_expScalars();

    erow = expExpression_createRow("o138", "e1", 0);
    orow = expObject_createRow("o138", "e1", 1, 0);
    OK(erow != NULL && orow != NULL &&
       expr_table_data != NULL && expObject_table_data != NULL,
       "DisMan Expression tables initialize cleanly");
    {
        const char *long_str =
            "012345678901234567890123456789012345678901234567890123456789";

        OK(expExpression_getEntry(long_str, long_str) == NULL &&
           expExpression_getNextEntry(long_str, long_str) == NULL &&
           expObject_getFirst(long_str, long_str) == NULL,
           "oversized lookup keys free temporary varbind buffers cleanly");
    }

    shutdown_expExpressionTable();
    shutdown_expExpressionTable();
    OK(expr_table_data != NULL && netsnmp_tdata_row_first(expr_table_data) != NULL,
       "shared expr_table_data survives until expErrorTable shuts down");

    shutdown_expErrorTable();
    shutdown_expObjectTable();
    shutdown_expValueTable();
    shutdown_expValueTable();
    shutdown_expExpressionConf();
    shutdown_expObjectConf();
    shutdown_expScalars();
    shutdown_expScalars();
    OK(expr_table_data == NULL && expObject_table_data == NULL,
       "shutdown frees DisMan Expression containers and unregister state");

    init_expExpressionTable();
    init_expErrorTable();
    init_expObjectTable();
    init_expValueTable();
    init_expScalars();
    erow = expExpression_createRow("o138", "e2", 0);
    OK(erow != NULL && expr_table_data != NULL && expObject_table_data != NULL,
       "DisMan Expression tables re-initialize after shutdown");

    {
        char line_e[2048];
        char owner32[EXP_STR1_LEN + 1];
        char name32[EXP_STR1_LEN + 1];
        char comment255[EXP_STR2_LEN + 1];
        char expr1024[EXP_STR3_LEN + 1];
        char line_o[512];
        struct expExpression *exp;
        struct expObject *obj;

        memset(owner32, 'a', EXP_STR1_LEN);
        owner32[EXP_STR1_LEN] = '\0';
        memset(name32, 'b', EXP_STR1_LEN);
        name32[EXP_STR1_LEN] = '\0';
        memset(comment255, 'c', EXP_STR2_LEN);
        comment255[EXP_STR2_LEN] = '\0';
        memset(expr1024, '1', EXP_STR3_LEN);
        expr1024[EXP_STR3_LEN] = '\0';

        snprintf(line_e, sizeof(line_e),
                 "\"%s\" \"%s\" \"%s\" 1 \"%s\" 0 .0.0 0",
                 owner32, name32, expr1024, comment255);
        parse_expETable("_expETable", line_e);
        exp = expExpression_getEntry(owner32, name32);
        OK(exp != NULL &&
           strlen(exp->expExpression) == EXP_STR3_LEN &&
           strlen(exp->expComment) == EXP_STR2_LEN,
           "parse_expETable preserves max-length owner, name, expr, and comment");

        snprintf(line_o, sizeof(line_o),
                 "\"%s\" \"%s\" 1 .1.3.6.1.2.1.1.3.0 1 .0.0 1 .0.0 0",
                 owner32, name32);
        parse_expOTable("_expOTable", line_o);
        orow = expObject_getFirst(owner32, name32);
        obj = orow ? (struct expObject *)orow->data : NULL;
        OK(obj != NULL && obj->expObjectIndex == 1 &&
           strcmp(obj->expOwner, owner32) == 0 &&
           strcmp(obj->expName, name32) == 0,
           "parse_expOTable preserves max-length owner and name");

        OK(expObject_createEntry("o138", "u32", 0, 0) == NULL,
           "expObject_createEntry rejects zero expObjectIndex");
        obj = expObject_createEntry("o138", "u32", 0x80000001UL, 0);
        orow = expObject_getFirst("o138", "u32");
        OK(obj != NULL && orow != NULL &&
           orow->indexes->next_variable->next_variable->type == ASN_UNSIGNED &&
           obj->expObjectIndex == 0x80000001UL,
           "expObject_createEntry stores high Unsigned32 expObjectIndex as ASN_UNSIGNED");

        strlcpy(line_o, "\"o138\" \"u32z\" 0 .1.3.6.1.2.1.1.3.0 1 .0.0 1 .0.0 0",
                sizeof(line_o));
        parse_expOTable("_expOTable", line_o);
        OK(expObject_getFirst("o138", "u32z") == NULL,
           "parse_expOTable rejects zero expObjectIndex");

        strlcpy(line_o, "\"o138\" \"dd\" 1 .1.3.6.1.2.1.1.3.0 2 "
                ".1.3.6.1.99.1 1 .0.0 0", sizeof(line_o));
        parse_expOTable("_expOTable", line_o);
        orow = expObject_getFirst("o138", "dd");
        obj = orow ? (struct expObject *)orow->data : NULL;
        OK(obj != NULL && (obj->flags & EXP_OBJ_FLAG_DDISC),
           "parse_expOTable derives EXP_OBJ_FLAG_DDISC from the OID");
        if (orow)
            expObject_removeEntry(orow);

#ifndef NETSNMP_DISABLE_MIB_LOADING
        strlcpy(line_e, "-ts fn_str stringContains(iso.3.6.1.2.1.1.1.0,\"eth\")",
                sizeof(line_e));
        parse_expression("expression", line_e);
        exp = expExpression_getEntry("snmpd.conf", "fn_str");
        obj = exp ? (struct expObject *)netsnmp_tdata_row_entry(
                        expObject_getFirst("snmpd.conf", "fn_str")) : NULL;
        OK(exp != NULL && strcmp(exp->expExpression, "stringContains($1,\"eth\")") == 0 &&
           exp->expValueType == EXPVALTYPE_STRING &&
           exp->expPrefix_len == 0 &&
           obj != NULL && !(obj->flags & EXP_OBJ_FLAG_OWILD) &&
           !(exp->flags & EXP_FLAG_OWN_SESSION),
           "parse_expression preserves function names and treats .0 scalar non-wildcard");
        if (exp)
            expExpression_disable(exp);

        strlcpy(line_e, "fn_sum sum(iso.3.6.1.2.1.1.3.0)-iso.3.6.1.2.1.1.3.0",
                sizeof(line_e));
        parse_expression("expression", line_e);
        exp = expExpression_getEntry("snmpd.conf", "fn_sum");
        OK(exp != NULL && strcmp(exp->expExpression, "sum($1)-$2") == 0,
           "parse_expression tokenizes MIB OIDs delimited by ) and -");
        if (exp)
            expExpression_disable(exp);
#else
        strlcpy(line_e, "-ts fn_str stringContains(1.3.6.1.2.1.1.1.0,\"eth\\\\\")",
                sizeof(line_e));
        parse_expression("expression", line_e);
        exp = expExpression_getEntry("snmpd.conf", "fn_str");
        obj = exp ? (struct expObject *)netsnmp_tdata_row_entry(
                        expObject_getFirst("snmpd.conf", "fn_str")) : NULL;
        OK(exp != NULL &&
           strcmp(exp->expExpression, "stringContains($1,\"eth\\\\\")") == 0 &&
           exp->expPrefix_len == 0 &&
           obj != NULL && !(obj->flags & EXP_OBJ_FLAG_OWILD),
           "parse_expression preserves numeric .0 scalar and escaped backslash");
        if (exp)
            expExpression_disable(exp);
#endif
        strlcpy(line_e, "-ti fn_num 1.3.6.1.2.1.1.3.0+1", sizeof(line_e));
        parse_expression("expression", line_e);
        exp = expExpression_getEntry("snmpd.conf", "fn_num");
        OK(exp != NULL && exp->expPrefix_len == 0,
           "parse_expression treats numeric .0 OID as non-wildcard scalar");
        if (exp)
            expExpression_disable(exp);
    }

    {
        static const oid empty_oid[] = { 1, 3, 6, 1, 99, 138, 2 };
        static const oid pfx_oid[] = { 1, 3, 6, 1, 99, 138, 1 };
        netsnmp_session *srv, *cli;
        struct expExpression *exp_empty, *exp_inact, *exp_wc;
        struct expObject *obj;
        netsnmp_variable_list *res;

        _t138_open_callback_pair(&srv, &cli);

        exp_empty = expExpression_createEntry("o138", "empty_walk", 0);
        if (exp_empty && cli) {
            strlcpy(exp_empty->expExpression, "$1",
                    sizeof(exp_empty->expExpression));
            memcpy(exp_empty->expPrefix, empty_oid, sizeof(empty_oid));
            exp_empty->expPrefix_len = OID_LENGTH(empty_oid);
            exp_empty->session = cli;
            exp_empty->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
            expExpression_getData(0, exp_empty);
            OK(exp_empty->pvars == NULL,
               "expExpression_getData clears pvars on empty wildcard walk");
        } else {
            OK(0, "setup empty wildcard walk test");
        }

        exp_inact = expExpression_createEntry("o138", "inactive_obj", 0);
        obj = expObject_createEntry("o138", "inactive_obj", 1, 0);
        if (exp_inact && obj && cli) {
            oid inst1[] = { 1, 3, 6, 1, 99, 138, 1, 1 };

            strlcpy(exp_inact->expExpression, "$1",
                    sizeof(exp_inact->expExpression));
            exp_inact->session = cli;
            exp_inact->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;

            memcpy(obj->expObjectID, inst1, sizeof(inst1));
            obj->expObjectID_len = OID_LENGTH(inst1);
            obj->flags |= EXP_OBJ_FLAG_VALID; /* Not ACTIVE */

            expExpression_getData(0, exp_inact);
            res = expValue_evaluateExpression(exp_inact, NULL, 0);
            OK(obj->vars == NULL && res == NULL &&
               exp_inact->expErrorCode == EXPERRCODE_INDEX,
               "inactive expObject row is skipped and rejected on evaluation");
            if (res)
                snmp_free_varbind(res);
        } else {
            OK(0, "setup inactive expObject test");
        }

        exp_wc = expExpression_createEntry("o138", "wcount", 0);
        obj = expObject_createEntry("o138", "wcount", 1, 0);
        if (exp_wc && obj && cli) {
            strlcpy(exp_wc->expExpression, "$1",
                    sizeof(exp_wc->expExpression));
            memcpy(exp_wc->expPrefix, pfx_oid, sizeof(pfx_oid));
            exp_wc->expPrefix_len = OID_LENGTH(pfx_oid);
            exp_wc->session = cli;
            exp_wc->expDeltaInterval = 60;
            exp_wc->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;

            memcpy(obj->expObjectID, pfx_oid, sizeof(pfx_oid));
            obj->expObjectID_len = OID_LENGTH(pfx_oid);
            obj->expObjectSampleType = EXPSAMPLETYPE_DELTA;
            obj->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                          EXP_OBJ_FLAG_OWILD;

            expExpression_enable(exp_wc);
            OK(exp_wc->alarm != 0 && exp_wc->count == 2 &&
               expExpression_getNumEntries(0) == 2 &&
               expExpression_getNumEntries(1) == 2,
               "expExpression updates active wildcard instance count");
            expExpression_disable(exp_wc);
            OK(exp_wc->alarm == 0 && exp_wc->count == 0 &&
               expExpression_getNumEntries(0) == 0 &&
               expExpression_getNumEntries(1) == 2,
               "expExpression_disable clears current count while keeping high-water mark");
        } else {
            OK(0, "setup wildcard instance count test");
        }

        {
            struct expExpression *exp_dp;
            struct expObject *obj_dp;
            static const oid cond_oid[] = { 1, 3, 6, 1, 99, 138, 10 };
            static const oid dd_oid[] = { 1, 3, 6, 1, 99, 138, 11 };
            static const oid val1_oid[] = { 1, 3, 6, 1, 99, 138, 1, 1 };
            static const oid short_oid[] = { 1, 3, 6 };
            oid sfx1 = 1, sfx2 = 2;
            u_long c32_val = 5;
            u_long ticks_old = 100, ticks_new = 200, ticks_reset = 50;
            long cond_one = 1, cond_zero = 0, cond_two = 2;
            u_char dt1[8] = { 7, 234, 1, 1, 0, 0, 0, 0 };
            u_char dt2[8] = { 7, 234, 1, 2, 0, 0, 0, 0 };

            exp_dp = expExpression_createEntry("o138", "suffix_dp", 0);
            obj_dp = expObject_createEntry("o138", "suffix_dp", 1, 0);
            if (exp_dp && obj_dp) {
                strlcpy(exp_dp->expExpression, "$1",
                        sizeof(exp_dp->expExpression));
                exp_dp->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                exp_dp->expValueType = EXPVALTYPE_UNSIGNED;

                memcpy(obj_dp->expObjectID, pfx_oid, sizeof(pfx_oid));
                obj_dp->expObjectID_len = OID_LENGTH(pfx_oid);
                memcpy(obj_dp->expObjDeltaD, dd_oid, sizeof(dd_oid));
                obj_dp->expObjDeltaD_len = OID_LENGTH(dd_oid);
                obj_dp->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;
                obj_dp->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                                 EXP_OBJ_FLAG_OWILD | EXP_OBJ_FLAG_DWILD;

                snmp_varlist_add_variable(&obj_dp->vars, short_oid,
                                          OID_LENGTH(short_oid), ASN_COUNTER,
                                          &c32_val, sizeof(c32_val));
                snmp_varlist_add_variable(&obj_dp->vars, val1_oid,
                                          OID_LENGTH(val1_oid), ASN_COUNTER,
                                          &c32_val, sizeof(c32_val));
                snmp_varlist_add_variable(&obj_dp->dvars, val1_oid,
                                          OID_LENGTH(val1_oid), ASN_TIMETICKS,
                                          &ticks_new, sizeof(ticks_new));

                res = expValue_evaluateExpression(exp_dp, &sfx1, 1);
                OK(res != NULL && res->val.integer && *res->val.integer == 5,
                   "_expValue_evalParam matches suffix safely across short OIDs and DWILD");
                snmp_free_varbind(res);

                res = expValue_evaluateExpression(exp_dp, &sfx2, 1);
                OK(res == NULL && exp_dp->expErrorCode == EXPERRCODE_INDEX,
                   "_expValue_evalParam rejects missing wildcard suffix cleanly");

                /* Conditional checks before ABS evaluation */
                memcpy(obj_dp->expObjCond, cond_oid, sizeof(cond_oid));
                obj_dp->expObjCond_len = OID_LENGTH(cond_oid);
                snmp_varlist_add_variable(&obj_dp->cvars, cond_oid,
                                          OID_LENGTH(cond_oid),
                                          SNMP_NOSUCHINSTANCE, NULL, 0);
                res = expValue_evaluateExpression(exp_dp, &sfx1, 1);
                OK(res == NULL && exp_dp->expErrorCode == EXPERRCODE_INDEX,
                   "_expValue_evalParam rejects SNMP_NOSUCHINSTANCE conditional safely");

                snmp_set_var_typed_integer(obj_dp->cvars, ASN_INTEGER,
                                           cond_zero);
                res = expValue_evaluateExpression(exp_dp, &sfx1, 1);
                OK(res == NULL && exp_dp->expErrorCode == EXPERRCODE_INDEX,
                   "_expValue_evalParam rejects zero integer conditional");

                {
                    struct counter64 c64_zero = { 0, 0 };
                    struct counter64 c64_nz = { 1, 0 };
                    u_long u32_zero = 0, u32_nz = 42;

                    snmp_set_var_typed_value(obj_dp->cvars, ASN_UNSIGNED,
                                             &u32_zero, sizeof(u32_zero));
                    res = expValue_evaluateExpression(exp_dp, &sfx1, 1);
                    OK(res == NULL && exp_dp->expErrorCode == EXPERRCODE_INDEX,
                       "_expValue_evalParam rejects zero Unsigned32 conditional");

                    snmp_set_var_typed_value(obj_dp->cvars, ASN_UNSIGNED,
                                             &u32_nz, sizeof(u32_nz));
                    res = expValue_evaluateExpression(exp_dp, &sfx1, 1);
                    OK(res != NULL && res->val.integer &&
                       *res->val.integer == 5,
                       "_expValue_evalParam accepts non-zero Unsigned32 conditional");
                    snmp_free_varbind(res);

                    snmp_set_var_typed_value(obj_dp->cvars, ASN_COUNTER64,
                                             &c64_zero, sizeof(c64_zero));
                    res = expValue_evaluateExpression(exp_dp, &sfx1, 1);
                    OK(res == NULL && exp_dp->expErrorCode == EXPERRCODE_INDEX,
                       "_expValue_evalParam rejects zero Counter64 conditional");

                    snmp_set_var_typed_value(obj_dp->cvars, ASN_COUNTER64,
                                             &c64_nz, sizeof(c64_nz));
                    res = expValue_evaluateExpression(exp_dp, &sfx1, 1);
                    OK(res != NULL && res->val.integer &&
                       *res->val.integer == 5,
                       "_expValue_evalParam accepts non-zero Counter64 conditional");
                    snmp_free_varbind(res);
                }

                snmp_set_var_typed_integer(obj_dp->cvars, ASN_INTEGER,
                                           cond_two);
                res = expValue_evaluateExpression(exp_dp, &sfx1, 1);
                OK(res != NULL && res->val.integer && *res->val.integer == 5,
                   "_expValue_evalParam accepts non-zero integer conditional (2)");
                snmp_free_varbind(res);

                snmp_set_var_typed_integer(obj_dp->cvars, ASN_INTEGER,
                                           cond_one);
                /* TimeTicks and DateAndTime discontinuity checks on DELTA (matched values 5 -> 10) */
                {
                    u_long cur_v = 10, old_v = 5;
                    obj_dp->expObjectSampleType = EXPSAMPLETYPE_DELTA;
                    obj_dp->expObjDiscontinuityType = EXPDISCID_TIMETICKS;
                    obj_dp->flags |= EXP_OBJ_FLAG_DDISC;
                    snmp_free_varbind(obj_dp->vars);
                    obj_dp->vars = NULL;
                    snmp_varlist_add_variable(&obj_dp->vars, val1_oid,
                                              OID_LENGTH(val1_oid), ASN_INTEGER,
                                              &cur_v, sizeof(cur_v));
                    snmp_varlist_add_variable(&obj_dp->old_vars, val1_oid,
                                              OID_LENGTH(val1_oid), ASN_INTEGER,
                                              &old_v, sizeof(old_v));
                    memcpy(obj_dp->expObjDeltaD, pfx_oid, sizeof(pfx_oid));
                    obj_dp->expObjDeltaD_len = OID_LENGTH(pfx_oid);
                    snmp_varlist_add_variable(&obj_dp->old_dvars, val1_oid,
                                              OID_LENGTH(val1_oid), ASN_TIMETICKS,
                                              &ticks_old, sizeof(ticks_old));
                    res = expValue_evaluateExpression(exp_dp, &sfx1, 1);
                    OK(res != NULL && res->val.integer && *res->val.integer == 5,
                       "_expValue_evalParam allows increasing EXPDISCID_TIMETICKS");
                    snmp_free_varbind(res);

                    *obj_dp->dvars->val.integer = ticks_reset;
                    res = expValue_evaluateExpression(exp_dp, &sfx1, 1);
                    OK(res == NULL && exp_dp->expErrorCode == EXPERRCODE_DELTA,
                       "_expValue_evalParam detects decreasing EXPDISCID_TIMETICKS discontinuity");

                    obj_dp->expObjDiscontinuityType = EXPDISCID_DATETIME;
                    snmp_free_varbind(obj_dp->dvars);
                    snmp_free_varbind(obj_dp->old_dvars);
                    obj_dp->dvars = NULL;
                    obj_dp->old_dvars = NULL;
                    snmp_varlist_add_variable(&obj_dp->dvars, val1_oid,
                                              OID_LENGTH(val1_oid), ASN_OCTET_STR,
                                              dt1, sizeof(dt1));
                    snmp_varlist_add_variable(&obj_dp->old_dvars, val1_oid,
                                              OID_LENGTH(val1_oid), ASN_OCTET_STR,
                                              dt1, sizeof(dt1));
                    res = expValue_evaluateExpression(exp_dp, &sfx1, 1);
                    OK(res != NULL && res->val.integer && *res->val.integer == 5,
                       "_expValue_evalParam allows unchanged DateAndTime discontinuity");
                    snmp_free_varbind(res);

                    memcpy(obj_dp->dvars->val.string, dt2, sizeof(dt2));
                    res = expValue_evaluateExpression(exp_dp, &sfx1, 1);
                    OK(res == NULL && exp_dp->expErrorCode == EXPERRCODE_DELTA,
                       "_expValue_evalParam detects changed DateAndTime discontinuity");
                }
            } else {
                OK(0, "setup _expValue_evalParam suffix/discont tests");
            }
        }

        {
            struct expExpression *exp_dc;
            struct expObject *obj_dc;
            static const oid val1_oid[] = { 1, 3, 6, 1, 99, 138, 1, 1 };
            oid sfx1 = 1;
            struct counter64 c64_old = { 0, 0xfffffffeUL };
            struct counter64 c64_new = { 1, 3 };
            u_long c32_old = 0xfffffffeUL, c32_new = 3;

            exp_dc = expExpression_createEntry("o138", "delta_calc", 0);
            obj_dc = expObject_createEntry("o138", "delta_calc", 1, 0);
            if (exp_dc && obj_dc) {
                strlcpy(exp_dc->expExpression, "$1",
                        sizeof(exp_dc->expExpression));
                exp_dc->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                exp_dc->expValueType = EXPVALTYPE_COUNTER;
                memcpy(obj_dc->expObjectID, pfx_oid, sizeof(pfx_oid));
                obj_dc->expObjectID_len = OID_LENGTH(pfx_oid);
                obj_dc->expObjectSampleType = EXPSAMPLETYPE_DELTA;
                obj_dc->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                                 EXP_OBJ_FLAG_OWILD;

                snmp_varlist_add_variable(&obj_dc->vars, val1_oid,
                                          OID_LENGTH(val1_oid), ASN_COUNTER,
                                          &c32_new, sizeof(c32_new));
                snmp_varlist_add_variable(&obj_dc->old_vars, val1_oid,
                                          OID_LENGTH(val1_oid), ASN_COUNTER,
                                          &c32_old, sizeof(c32_old));
                res = expValue_evaluateExpression(exp_dc, &sfx1, 1);
                OK(res != NULL && res->val.integer && *res->val.integer == 5,
                   "_expValue_evalParam computes modulo-2^32 Counter32 delta");
                snmp_free_varbind(res);

                snmp_free_varbind(obj_dc->vars);
                snmp_free_varbind(obj_dc->old_vars);
                obj_dc->vars = NULL;
                obj_dc->old_vars = NULL;
                exp_dc->expValueType = EXPVALTYPE_COUNTER64;
                snmp_varlist_add_variable(&obj_dc->vars, val1_oid,
                                          OID_LENGTH(val1_oid), ASN_COUNTER64,
                                          &c64_new, sizeof(c64_new));
                snmp_varlist_add_variable(&obj_dc->old_vars, val1_oid,
                                          OID_LENGTH(val1_oid), ASN_COUNTER64,
                                          &c64_old, sizeof(c64_old));
                res = expValue_evaluateExpression(exp_dc, &sfx1, 1);
                OK(res != NULL && res->type == ASN_COUNTER64 &&
                   res->val.counter64 && res->val.counter64->high == 0 &&
                   res->val.counter64->low == 5,
                   "_expValue_evalParam computes 64-bit Counter64 delta across wrap");
                snmp_free_varbind(res);

                exp_dc->expValueType = EXPVALTYPE_INTEGER;
                snmp_set_var_typed_integer(obj_dc->vars, ASN_UNSIGNED, 100);
                snmp_set_var_typed_integer(obj_dc->old_vars, ASN_UNSIGNED, 150);
                res = expValue_evaluateExpression(exp_dc, &sfx1, 1);
                OK(res != NULL && res->type == ASN_INTEGER &&
                   res->val.integer && *res->val.integer == -50,
                   "_expValue_evalParam computes signed negative delta for Gauge32");
                snmp_free_varbind(res);

                snmp_set_var_typed_integer(obj_dc->vars, ASN_INTEGER,
                                           -2000000000L);
                snmp_set_var_typed_integer(obj_dc->old_vars, ASN_INTEGER,
                                           2000000000L);
                res = expValue_evaluateExpression(exp_dc, &sfx1, 1);
                OK(res != NULL && res->type == ASN_INTEGER &&
                   res->val.integer && *res->val.integer == 294967296L,
                   "_expValue_evalParam narrows Integer32 delta to 32-bit range on LP64");
                snmp_free_varbind(res);

                snmp_set_var_typed_integer(obj_dc->vars, ASN_TIMETICKS, 0UL);
                snmp_set_var_typed_integer(obj_dc->old_vars, ASN_TIMETICKS,
                                           2147483648UL);
                res = expValue_evaluateExpression(exp_dc, &sfx1, 1);
                OK(res != NULL && res->type == ASN_INTEGER &&
                   res->val.integer && *res->val.integer == INT32_MIN,
                   "_expValue_evalParam handles INT32_MIN TimeTicks negative delta");
                snmp_free_varbind(res);

                snmp_set_var_typed_integer(obj_dc->vars, ASN_UNSIGNED, 0UL);
                snmp_set_var_typed_integer(obj_dc->old_vars, ASN_UNSIGNED,
                                           3000000000UL);
                res = expValue_evaluateExpression(exp_dc, &sfx1, 1);
                OK(res == NULL && exp_dc->expErrorCode == EXPERRCODE_TYPE,
                   "_expValue_evalParam rejects Unsigned32 negative delta below INT32_MIN");

                snmp_set_var_typed_value(obj_dc->vars, ASN_OCTET_STR, "abc", 3);
                snmp_set_var_typed_value(obj_dc->old_vars, ASN_OCTET_STR, "def", 3);
                res = expValue_evaluateExpression(exp_dc, &sfx1, 1);
                OK(res == NULL && exp_dc->expErrorCode == EXPERRCODE_TYPE,
                   "_expValue_evalParam rejects non-numeric EXPSAMPLETYPE_DELTA");

                obj_dc->expObjectSampleType = EXPSAMPLETYPE_CHANGED;
                exp_dc->expValueType = EXPVALTYPE_UNSIGNED;
                snmp_set_var_typed_value(obj_dc->vars, ASN_OCTET_STR, "", 0);
                snmp_set_var_typed_value(obj_dc->old_vars, ASN_OCTET_STR, "", 0);
                res = expValue_evaluateExpression(exp_dc, &sfx1, 1);
                OK(res != NULL && res->type == ASN_UNSIGNED &&
                   res->val.integer && *res->val.integer == 0,
                   "_expValue_evalParam handles empty EXPSAMPLETYPE_CHANGED strings");
                snmp_free_varbind(res);

                {
                    int v_int = 42;
                    long v_long = 42;
                    long v_long2 = 43;

                    snmp_set_var_typed_value(obj_dc->vars, ASN_INTEGER,
                                             &v_int, sizeof(v_int));
                    snmp_set_var_typed_value(obj_dc->old_vars, ASN_INTEGER,
                                             &v_long, sizeof(v_long));
                    res = expValue_evaluateExpression(exp_dc, &sfx1, 1);
                    OK(res != NULL && res->type == ASN_UNSIGNED &&
                       res->val.integer && *res->val.integer == 0,
                       "EXPSAMPLETYPE_CHANGED treats equal 4-byte and long ints as unchanged");
                    snmp_free_varbind(res);

                    snmp_set_var_typed_value(obj_dc->vars, ASN_INTEGER,
                                             &v_long2, sizeof(v_long2));
                    res = expValue_evaluateExpression(exp_dc, &sfx1, 1);
                    OK(res != NULL && res->type == ASN_UNSIGNED &&
                       res->val.integer && *res->val.integer == 1,
                       "EXPSAMPLETYPE_CHANGED detects numeric difference across int widths");
                    snmp_free_varbind(res);
                }
            } else {
                OK(0, "setup _expValue_evalParam delta tests");
            }
        }

        {
            struct expExpression *exp_err, *exp_rec;
            struct expObject *obj_rec;
            static const oid o_self[] = { 1, 3, 6, 1, 2, 1, 90, 1, 3, 1, 1, 2,
                                          4, 'o', '1', '3', '8',
                                          4, 'r', 'e', 'c', 'u',
                                          0, 0 };

            exp_err = expExpression_createEntry("o138", "err_meta", 0);
            if (exp_err) {
                exp_err->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                exp_err->expValueType = EXPVALTYPE_STRING;
                strlcpy(exp_err->expExpression, "1",
                        sizeof(exp_err->expExpression));
                res = expValue_evaluateExpression(exp_err, NULL, 0);
                OK(res == NULL && exp_err->expErrorCode == EXPERRCODE_TYPE &&
                   exp_err->expErrorIndex == 0,
                   "expValue rejects integer result for EXPVALTYPE_STRING");

                exp_err->expValueType = EXPVALTYPE_INTEGER;
                strlcpy(exp_err->expExpression, "1/0",
                        sizeof(exp_err->expExpression));
                res = expValue_evaluateExpression(exp_err, NULL, 0);
                OK(res == NULL && exp_err->expErrorCode == EXPERRCODE_DIVZERO &&
                   exp_err->expErrorIndex == 2,
                   "expValue records 1-based expErrorIndex on division by zero");

                strlcpy(exp_err->expExpression, "1 2",
                        sizeof(exp_err->expExpression));
                res = expValue_evaluateExpression(exp_err, NULL, 0);
                OK(res == NULL && exp_err->expErrorCode == EXPERRCODE_SYNTAX &&
                   exp_err->expErrorIndex == 3,
                   "expValue records 1-based expErrorIndex on adjacent operands");

                strlcpy(exp_err->expExpression, ".1.2 .3.4",
                        sizeof(exp_err->expExpression));
                res = expValue_evaluateExpression(exp_err, NULL, 0);
                OK(res == NULL && exp_err->expErrorCode == EXPERRCODE_SYNTAX &&
                   exp_err->expErrorIndex == 6,
                   "expValue records 1-based expErrorIndex on adjacent OIDs");
            } else {
                OK(0, "setup error meta test");
            }

            exp_rec = expExpression_createEntry("o138", "recu", 0);
            obj_rec = expObject_createEntry("o138", "recu", 1, 0);
            if (exp_rec && obj_rec && cli) {
                exp_rec->session = cli;
                exp_rec->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                strlcpy(exp_rec->expExpression, "$1",
                        sizeof(exp_rec->expExpression));
                memcpy(obj_rec->expObjectID, o_self, sizeof(o_self));
                obj_rec->expObjectID_len = OID_LENGTH(o_self);
                obj_rec->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;

                res = expValue_evaluateExpression(exp_rec, NULL, 0);
                OK(res == NULL &&
                   exp_rec->expErrorCode == EXPERRCODE_RECURSION &&
                   exp_rec->expErrorCount == 1,
                   "expValue detects self-recursive expression once in error count");

                exp_rec->expDeltaInterval = 10;
                exp_rec->alarm = 1;
                expExpression_getData(exp_rec->alarm, exp_rec);
                OK(exp_rec->expErrorCode == EXPERRCODE_RECURSION &&
                   exp_rec->expErrorCount == 2 &&
                   !(exp_rec->flags & (EXP_FLAG_EVALUATING | EXP_FLAG_REC_HIT)),
                   "expExpression_getData guards periodic expressions against self-recursion");
                exp_rec->alarm = 0;
                exp_rec->expDeltaInterval = 0;
                exp_rec->session = NULL;
            } else {
                OK(0, "setup self-recursion guard test");
            }
        }

        {
        struct expExpression *exp_prec;

        exp_prec = expExpression_createEntry("o138", "prec_ops", 0);
        if (exp_prec) {
            exp_prec->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
            exp_prec->expValueType = EXPVALTYPE_INTEGER;

            strlcpy(exp_prec->expExpression, "10-3-2",
                    sizeof(exp_prec->expExpression));
            res = expValue_evaluateExpression(exp_prec, NULL, 0);
            OK(res != NULL && res->val.integer && *res->val.integer == 5,
               "expValue evaluates subtraction left-associatively");
            snmp_free_varbind(res);

            strlcpy(exp_prec->expExpression, "12/3*2+1==9",
                    sizeof(exp_prec->expExpression));
            res = expValue_evaluateExpression(exp_prec, NULL, 0);
            OK(res != NULL && res->val.integer && *res->val.integer == 1,
               "expValue honors ANSI C operator precedence and associativity");
            snmp_free_varbind(res);

            strlcpy(exp_prec->expExpression, "1||0&&0",
                    sizeof(exp_prec->expExpression));
            res = expValue_evaluateExpression(exp_prec, NULL, 0);
            OK(res != NULL && res->val.integer && *res->val.integer == 1,
               "expValue binds && tighter than ||");
            snmp_free_varbind(res);

            strlcpy(exp_prec->expExpression, "!(0)",
                    sizeof(exp_prec->expExpression));
            res = expValue_evaluateExpression(exp_prec, NULL, 0);
            OK(res != NULL && res->type == ASN_UNSIGNED && res->val.integer &&
               *res->val.integer == 1,
               "expValue unary ! returns Unsigned32 per RFC 2982");
            snmp_free_varbind(res);

            strlcpy(exp_prec->expExpression, "(~0) + -(3+2)",
                    sizeof(exp_prec->expExpression));
            res = expValue_evaluateExpression(exp_prec, NULL, 0);
            OK(res != NULL && res->type == ASN_INTEGER && res->val.integer &&
               *res->val.integer == -6,
               "expValue evaluates unary ~ and -(expr)");
            snmp_free_varbind(res);

            strlcpy(exp_prec->expExpression, "-(-2147483647-1)",
                    sizeof(exp_prec->expExpression));
            res = expValue_evaluateExpression(exp_prec, NULL, 0);
            OK(res != NULL && res->type == ASN_INTEGER && res->val.integer &&
               *res->val.integer == (-2147483647L - 1),
               "expValue unary - narrows negated INT32_MIN on LP64");
            snmp_free_varbind(res);

            strlcpy(exp_prec->expExpression, "!",
                    sizeof(exp_prec->expExpression));
            res = expValue_evaluateExpression(exp_prec, NULL, 0);
            OK(res == NULL && exp_prec->expErrorCode == EXPERRCODE_SYNTAX &&
               exp_prec->expErrorIndex == 1,
               "expValue records 1-based expErrorIndex at character 1");

            strlcpy(exp_prec->expExpression, "-0xffffffff",
                    sizeof(exp_prec->expExpression));
            res = expValue_evaluateExpression(exp_prec, NULL, 0);
            OK(res != NULL && res->type == ASN_INTEGER &&
               res->val.integer && *res->val.integer == 1L,
               "-0xffffffff matches unary -(0xffffffff) cleanly");
            snmp_free_varbind(res);

            exp_prec->expValueType = EXPVALTYPE_INTEGER;
            strlcpy(exp_prec->expExpression, "-0x100000000",
                    sizeof(exp_prec->expExpression));
            res = expValue_evaluateExpression(exp_prec, NULL, 0);
            OK(res != NULL && res->type == ASN_INTEGER &&
               res->val.integer && *res->val.integer == 0L,
               "-0x100000000 narrows unary negation of Counter64 to Integer32");
            snmp_free_varbind(res);

            strlcpy(exp_prec->expExpression, "-counter64(5)",
                    sizeof(exp_prec->expExpression));
            res = expValue_evaluateExpression(exp_prec, NULL, 0);
            OK(res != NULL && res->type == ASN_INTEGER &&
               res->val.integer && *res->val.integer == -5L,
               "-counter64(5) evaluates to Integer32 -5 per RFC 2982");
            snmp_free_varbind(res);
        } else {
            OK(0, "setup precedence and unary op tests");
        }
        }

        {
            struct expExpression *exp_ty;
            struct expObject *obj_s, *obj_ip;
            static const oid o_str[] = { 1, 3, 6, 1, 99, 138, 12, 1 };
            static const oid o_ip[]  = { 1, 3, 6, 1, 99, 138, 13, 1 };
            u_char ip_bytes[4] = { 10, 1, 2, 3 };

            exp_ty = expExpression_createEntry("o138", "types", 0);
            obj_s = expObject_createEntry("o138", "types", 1, 0);
            obj_ip = expObject_createEntry("o138", "types", 2, 0);
            if (exp_ty && obj_s && obj_ip) {
                exp_ty->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                obj_s->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;
                memcpy(obj_s->expObjectID, o_str, sizeof(o_str));
                obj_s->expObjectID_len = OID_LENGTH(o_str);
                snmp_varlist_add_variable(&obj_s->vars, o_str, OID_LENGTH(o_str),
                                          ASN_OCTET_STR, "foo", 3);

                obj_ip->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;
                memcpy(obj_ip->expObjectID, o_ip, sizeof(o_ip));
                obj_ip->expObjectID_len = OID_LENGTH(o_ip);
                snmp_varlist_add_variable(&obj_ip->vars, o_ip, OID_LENGTH(o_ip),
                                          ASN_IPADDRESS, ip_bytes, 4);

                exp_ty->expValueType = EXPVALTYPE_STRING;
                strlcpy(exp_ty->expExpression, "$1 + \"bar\"",
                        sizeof(exp_ty->expExpression));
                res = expValue_evaluateExpression(exp_ty, NULL, 0);
                OK(res != NULL && res->type == ASN_OCTET_STR &&
                   res->val_len == 6 && res->val.string &&
                   memcmp(res->val.string, "foobar", 6) == 0,
                   "expValue concatenates OCTET STRING operands with +");
                snmp_free_varbind(res);

                strlcpy(exp_ty->expExpression, "\"ab\" & \"bc\"",
                        sizeof(exp_ty->expExpression));
                res = expValue_evaluateExpression(exp_ty, NULL, 0);
                OK(res != NULL && res->type == ASN_OCTET_STR &&
                   res->val_len == 2 && res->val.string &&
                   res->val.string[0] == ('a' & 'b') &&
                   res->val.string[1] == ('b' & 'c'),
                   "expValue computes bitwise & on equal-length OCTET STRING");
                snmp_free_varbind(res);

                strlcpy(exp_ty->expExpression, "\"foobar\" == \"foobar\"",
                        sizeof(exp_ty->expExpression));
                exp_ty->expValueType = EXPVALTYPE_UNSIGNED;
                res = expValue_evaluateExpression(exp_ty, NULL, 0);
                OK(res != NULL && res->val.integer && *res->val.integer == 1,
                   "expValue compares OCTET STRING equality");
                snmp_free_varbind(res);

                strlcpy(exp_ty->expExpression, "$1 + 1",
                        sizeof(exp_ty->expExpression));
                exp_ty->expErrorCode = 0;
                res = expValue_evaluateExpression(exp_ty, NULL, 0);
                OK(res == NULL && exp_ty->expErrorCode == EXPERRCODE_TYPE,
                   "expValue rejects incompatible OCTET STRING + integer operands");

                strlcpy(exp_ty->expExpression, "1.3.6 + 1.2",
                        sizeof(exp_ty->expExpression));
                exp_ty->expValueType = EXPVALTYPE_OID;
                res = expValue_evaluateExpression(exp_ty, NULL, 0);
                OK(res != NULL && res->type == ASN_OBJECT_ID &&
                   res->val_len == 5 * sizeof(oid) && res->val.objid &&
                   res->val.objid[4] == 2,
                   "expValue concatenates OBJECT IDENTIFIER operands with +");
                snmp_free_varbind(res);

                exp_ty->expValueType = EXPVALTYPE_IPADDRESS;
                strlcpy(exp_ty->expExpression, "$2 & 16711680",
                        sizeof(exp_ty->expExpression));
                res = expValue_evaluateExpression(exp_ty, NULL, 0);
                OK(res != NULL && res->type == ASN_IPADDRESS &&
                   res->val_len == 4 && res->val.string &&
                   res->val.string[0] == 0 && res->val.string[1] == 1 &&
                   res->val.string[2] == 0 && res->val.string[3] == 0,
                   "expValue promotes IpAddress & integer mask in 4-byte network order");
                snmp_free_varbind(res);

                /* LP64 narrowing, shift left-type, Unsigned32 relations, unary - on u32 */
                exp_ty->expValueType = EXPVALTYPE_INTEGER;
                strlcpy(exp_ty->expExpression, "2147483647 + 1",
                        sizeof(exp_ty->expExpression));
                res = expValue_evaluateExpression(exp_ty, NULL, 0);
                OK(res != NULL && res->type == ASN_INTEGER &&
                   res->val.integer &&
                   *res->val.integer == (-2147483647L - 1),
                   "expValue wraps signed Integer32 addition to 32-bit range on LP64");
                snmp_free_varbind(res);

                strlcpy(exp_ty->expExpression, "(-2147483647 - 1) / -1",
                        sizeof(exp_ty->expExpression));
                res = expValue_evaluateExpression(exp_ty, NULL, 0);
                OK(res != NULL && res->type == ASN_INTEGER &&
                   res->val.integer &&
                   *res->val.integer == (-2147483647L - 1),
                   "expValue wraps INT32_MIN / -1 cleanly on LP64");
                snmp_free_varbind(res);

                exp_ty->expValueType = EXPVALTYPE_UNSIGNED;
                strlcpy(exp_ty->expExpression, "(1 == 1) - 2",
                        sizeof(exp_ty->expExpression));
                res = expValue_evaluateExpression(exp_ty, NULL, 0);
                OK(res != NULL && res->type == ASN_UNSIGNED &&
                   res->val.integer &&
                   (uint32_t)*res->val.integer == 0xffffffffU,
                   "expValue relational op returns Unsigned32 per RFC 2982");
                snmp_free_varbind(res);

                snmp_set_var_typed_integer(obj_s->vars, ASN_UNSIGNED, 2);
                strlcpy(exp_ty->expExpression, "1 << $1",
                        sizeof(exp_ty->expExpression));
                exp_ty->expValueType = EXPVALTYPE_INTEGER;
                res = expValue_evaluateExpression(exp_ty, NULL, 0);
                OK(res != NULL && res->type == ASN_INTEGER &&
                   res->val.integer && *res->val.integer == 4,
                   "expValue shift << preserves left Integer32 operand type");
                snmp_free_varbind(res);

                snmp_set_var_typed_integer(obj_s->vars, ASN_UNSIGNED, 8);
                strlcpy(exp_ty->expExpression, "$1 >> 1",
                        sizeof(exp_ty->expExpression));
                exp_ty->expValueType = EXPVALTYPE_UNSIGNED;
                res = expValue_evaluateExpression(exp_ty, NULL, 0);
                OK(res != NULL && res->type == ASN_UNSIGNED &&
                   res->val.integer && *res->val.integer == 4,
                   "expValue shift >> preserves left Unsigned32 operand type");
                snmp_free_varbind(res);

                snmp_set_var_typed_integer(obj_s->vars, ASN_UNSIGNED,
                                           0xffffffffUL);
                strlcpy(exp_ty->expExpression, "-$1",
                        sizeof(exp_ty->expExpression));
                exp_ty->expValueType = EXPVALTYPE_INTEGER;
                res = expValue_evaluateExpression(exp_ty, NULL, 0);
                OK(res != NULL && res->type == ASN_INTEGER &&
                   res->val.integer && *res->val.integer == 1,
                   "expValue unary - wraps Unsigned32 to 32-bit Integer32 on LP64");
                snmp_free_varbind(res);
            } else {
                OK(0, "setup operator types tests");
            }
        }

        {
            struct expExpression *exp_fn;
            struct expObject *obj_fn, *obj_miss;
            static const oid missing_oid[] = { 1, 3, 6, 1, 99, 138, 9, 0 };

            exp_fn = expExpression_createEntry("o138", "eval_funcs", 0);
            obj_fn = expObject_createEntry("o138", "eval_funcs", 1, 0);
            obj_miss = expObject_createEntry("o138", "eval_funcs", 2, 0);
            if (exp_fn && obj_fn && obj_miss && cli) {
                oid sfx = 1;

                exp_fn->session = cli;
                exp_fn->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                memcpy(exp_fn->expPrefix, pfx_oid, sizeof(pfx_oid));
                exp_fn->expPrefix_len = OID_LENGTH(pfx_oid);
                memcpy(obj_fn->expObjectID, pfx_oid, sizeof(pfx_oid));
                obj_fn->expObjectID_len = OID_LENGTH(pfx_oid);
                obj_fn->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                                 EXP_OBJ_FLAG_OWILD | EXP_OBJ_FLAG_PREFIX;
                memcpy(obj_miss->expObjectID, missing_oid, sizeof(missing_oid));
                obj_miss->expObjectID_len = OID_LENGTH(missing_oid);
                obj_miss->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;

                strlcpy(exp_fn->expExpression,
                        "sum($1)+average($1)+minimum($1)+maximum($1)",
                        sizeof(exp_fn->expExpression));
                _t138_inst1 = 10;
                _t138_inst2 = 20;
                res = expValue_evaluateExpression(exp_fn, &sfx, 1);
                OK(res != NULL && res->val.integer && *res->val.integer == 60,
                   "expValue computes sum and initial temporal avg/min/max sample");
                snmp_free_varbind(res);

                _t138_inst1 = 20;
                res = expValue_evaluateExpression(exp_fn, &sfx, 1);
                OK(res != NULL && res->val.integer && *res->val.integer == 85,
                   "expValue computes spatial sum and temporal average/minimum/maximum across polls");
                snmp_free_varbind(res);

                _t138_inst1 = -1;
                res = expValue_evaluateExpression(exp_fn, &sfx, 1);
                OK(res == NULL,
                   "temporal average/minimum/maximum ceases when object disappears");
                snmp_free_varbind(res);

                _t138_inst1 = 100;
                res = expValue_evaluateExpression(exp_fn, &sfx, 1);
                OK(res != NULL && res->val.integer && *res->val.integer == 420,
                   "temporal average/minimum/maximum restarts calculation after object reappears");
                snmp_free_varbind(res);
                _t138_inst1 = 10;
                expExpression_resetTemporal(exp_fn);

                strlcpy(exp_fn->expExpression, "sum(5)",
                        sizeof(exp_fn->expExpression));
                exp_fn->expErrorCode = 0;
                res = expValue_evaluateExpression(exp_fn, NULL, 0);
                OK(res == NULL && exp_fn->expErrorCode == EXPERRCODE_FUNCTION,
                   "expValue rejects non-parameter literal argument to sum()");
                snmp_free_varbind(res);

                strlcpy(exp_fn->expExpression,
                        "stringContains(arraySection(\"ab_eth_cd\",4,0),\"eth\")+"
                        "stringBegins(\"foobar\",\"foo\")+"
                        "stringEnds(\"foobar\",\"bar\")",
                        sizeof(exp_fn->expExpression));
                res = expValue_evaluateExpression(exp_fn, NULL, 0);
                OK(res != NULL && res->val.integer && *res->val.integer == 6,
                   "expValue evaluates arraySection and stringBegins/Ends/Contains");
                snmp_free_varbind(res);

                strlcpy(exp_fn->expExpression,
                        "oidBegins(arraySection(1.3.6.1,1,3),1.3)+"
                        "oidEnds(1.3.6.1,6.1)+"
                        "oidContains(1.3.6.1,3.6)",
                        sizeof(exp_fn->expExpression));
                res = expValue_evaluateExpression(exp_fn, NULL, 0);
                OK(res != NULL && res->val.integer && *res->val.integer == 6,
                   "expValue evaluates oidBegins/Ends/Contains and OID arraySection");
                snmp_free_varbind(res);

                strlcpy(exp_fn->expExpression, "exists($1)+exists($2)*10",
                        sizeof(exp_fn->expExpression));
                res = expValue_evaluateExpression(exp_fn, &sfx, 1);
                OK(res != NULL && res->val.integer && *res->val.integer == 1,
                   "expValue exists($n) returns 1 for present and 0 for NoSuchInstance");
                snmp_free_varbind(res);

                exp_fn->expValueType = EXPVALTYPE_COUNTER64;
                strlcpy(exp_fn->expExpression, "counter64(123456)",
                        sizeof(exp_fn->expExpression));
                res = expValue_evaluateExpression(exp_fn, NULL, 0);
                OK(res != NULL && res->type == ASN_COUNTER64 &&
                   res->val.counter64 && res->val.counter64->low == 123456 &&
                   res->val.counter64->high == 0,
                   "expValue counter64() produces ASN_COUNTER64");
                snmp_free_varbind(res);

                strlcpy(exp_fn->expExpression,
                        "counter64(2147483647) * 2 + 6",
                        sizeof(exp_fn->expExpression));
                res = expValue_evaluateExpression(exp_fn, NULL, 0);
                OK(res != NULL && res->type == ASN_COUNTER64 &&
                   res->val.counter64 && res->val.counter64->high == 1 &&
                   res->val.counter64->low == 4,
                   "expValue promotes 64-bit + 32-bit arithmetic across 2^32");
                snmp_free_varbind(res);

                exp_fn->expValueType = EXPVALTYPE_UNSIGNED;
                strlcpy(exp_fn->expExpression,
                        "!(counter64(0)) + (~counter64(0) == ~counter64(0))",
                        sizeof(exp_fn->expExpression));
                res = expValue_evaluateExpression(exp_fn, NULL, 0);
                OK(res != NULL && res->val.integer && *res->val.integer == 2,
                   "expValue handles unary ! and ~ on Counter64");
                snmp_free_varbind(res);

                exp_fn->expValueType = EXPVALTYPE_COUNTER;
                strlcpy(exp_fn->expExpression, "counter64(1)",
                        sizeof(exp_fn->expExpression));
                res = expValue_evaluateExpression(exp_fn, NULL, 0);
                OK(res == NULL && exp_fn->expErrorCode == EXPERRCODE_TYPE &&
                   exp_fn->expErrorIndex == 0,
                   "expValue rejects Counter64 result for EXPVALTYPE_COUNTER");

                /*
                 * Aggregate functions must apply sampling/conditional/narrowing
                 * rules, and exists() must distinguish 0 values from missing
                 * instances or EXPERRCODE_INDEX exclusions.
                 */
                {
                    struct expExpression *exp_ag;
                    struct expObject *obj_ag, *obj_miss2;
                    static const oid cond_oid[] = { 1, 3, 6, 1, 99, 138, 19 };
                    static const oid c1_oid[] = { 1, 3, 6, 1, 99, 138, 19, 1 };
                    static const oid c2_oid[] = { 1, 3, 6, 1, 99, 138, 19, 2 };
                    static const oid ag1_oid[] = { 1, 3, 6, 1, 99, 138, 1, 1 };
                    static const oid ag2_oid[] = { 1, 3, 6, 1, 99, 138, 1, 2 };
                    long cv_on = 1, cv_off = 0;
                    long v1_new = 2000000010L, v1_old = 10L;
                    long v2_new = 2000000020L, v2_old = 20L;
                    oid ag_sfx1 = 1, ag_sfx2 = 2;

                    exp_ag = expExpression_createEntry("o138", "agg_rules", 0);
                    obj_ag = expObject_createEntry("o138", "agg_rules", 1, 0);
                    obj_miss2 = expObject_createEntry("o138", "agg_rules", 2, 0);
                    if (exp_ag && obj_ag && obj_miss2) {
                        exp_ag->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                        exp_ag->expValueType = EXPVALTYPE_UNSIGNED;

                        strlcpy(exp_ag->expExpression,
                                "exists(1 == 2) + exists(0)",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res != NULL && res->val.integer &&
                           *res->val.integer == 2,
                           "exists() returns 1 for computed and literal 0");
                        snmp_free_varbind(res);

                        memcpy(obj_miss2->expObjectID, missing_oid,
                               sizeof(missing_oid));
                        obj_miss2->expObjectID_len = OID_LENGTH(missing_oid);
                        obj_miss2->flags |= EXP_OBJ_FLAG_ACTIVE |
                                            EXP_OBJ_FLAG_VALID;
                        strlcpy(exp_ag->expExpression, "exists($2 + 1)",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res != NULL && res->val.integer &&
                           *res->val.integer == 0,
                           "exists($n + 1) returns 0 when object is missing");
                        snmp_free_varbind(res);

                        strlcpy(exp_ag->expExpression, "exists(($2))",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res != NULL && res->val.integer &&
                           *res->val.integer == 0,
                           "exists(($n)) returns 0 when object is missing");
                        snmp_free_varbind(res);

                        strlcpy(exp_ag->expExpression, "exists(')' + $2)",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res != NULL && res->val.integer &&
                           *res->val.integer == 0,
                           "exists(')' + $n) ignores ')' inside char literal");
                        snmp_free_varbind(res);

                        strlcpy(exp_ag->expExpression, "exists('\"' + $2)",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res != NULL && res->val.integer &&
                           *res->val.integer == 0,
                           "exists('\"' + $n) ignores '\"' inside char literal");
                        snmp_free_varbind(res);

                        strlcpy(exp_ag->expExpression, "exists(($99))",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res == NULL &&
                           exp_ag->expErrorCode == EXPERRCODE_INDEX,
                           "exists(($99)) reports EXPERRCODE_INDEX for undefined object");

                        strlcpy(exp_ag->expExpression, "exists($99 + 0)",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res == NULL &&
                           exp_ag->expErrorCode == EXPERRCODE_INDEX,
                           "exists($99 + 0) reports EXPERRCODE_INDEX for undefined object");

                        strlcpy(exp_ag->expExpression, "exists($2 + @)",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res == NULL &&
                           exp_ag->expErrorCode == EXPERRCODE_OPERATOR,
                           "exists($2 + @) reports EXPERRCODE_OPERATOR when $2 is missing");

                        strlcpy(exp_ag->expExpression, "exists($2 + $99)",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res == NULL &&
                           exp_ag->expErrorCode == EXPERRCODE_INDEX,
                           "exists($2 + $99) reports EXPERRCODE_INDEX when $2 is missing");

                        strlcpy(exp_ag->expExpression, "exists($2, 1)",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res == NULL &&
                           exp_ag->expErrorCode == EXPERRCODE_FUNCTION,
                           "exists($2, 1) rejects extra argument when $2 is missing");

                        strlcpy(exp_ag->expExpression,
                                "exists(1.2.3.4.5.6.7.8.9.10.1.2.3.4.5.6.7.8.9.10."
                                "1.2.3.4.5.6.7.8.9.10.1.2.3.4.5.6.7.8.9.10."
                                "1.2.3.4.5.6.7.8.9.10.1.2.3.4.5.6.7.8.9.10."
                                "1.2.3.4.5.6.7.8.9.10 + "
                                "1.2.3.4.5.6.7.8.9.10.1.2.3.4.5.6.7.8.9.10."
                                "1.2.3.4.5.6.7.8.9.10.1.2.3.4.5.6.7.8.9.10."
                                "1.2.3.4.5.6.7.8.9.10.1.2.3.4.5.6.7.8.9.10."
                                "1.2.3.4.5.6.7.8.9.10)",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res == NULL &&
                           exp_ag->expErrorCode == EXPERRCODE_RESOURCE,
                           "exists(oid + oid) propagates MAX_OID_LEN EXPERRCODE_RESOURCE");

                        /* Filter wildcard instances by expObjCond & compute DELTA */
                        memcpy(obj_ag->expObjectID, pfx_oid, sizeof(pfx_oid));
                        obj_ag->expObjectID_len = OID_LENGTH(pfx_oid);
                        memcpy(obj_ag->expObjCond, cond_oid, sizeof(cond_oid));
                        obj_ag->expObjCond_len = OID_LENGTH(cond_oid);
                        obj_ag->expObjectSampleType = EXPSAMPLETYPE_DELTA;
                        obj_ag->flags |= EXP_OBJ_FLAG_ACTIVE |
                                         EXP_OBJ_FLAG_VALID |
                                         EXP_OBJ_FLAG_OWILD |
                                         EXP_OBJ_FLAG_CWILD;
                        snmp_varlist_add_variable(&obj_ag->vars, ag1_oid,
                                                  OID_LENGTH(ag1_oid),
                                                  ASN_INTEGER,
                                                  &v1_new, sizeof(v1_new));
                        snmp_varlist_add_variable(&obj_ag->old_vars, ag1_oid,
                                                  OID_LENGTH(ag1_oid),
                                                  ASN_INTEGER,
                                                  &v1_old, sizeof(v1_old));
                        snmp_varlist_add_variable(&obj_ag->vars, ag2_oid,
                                                  OID_LENGTH(ag2_oid),
                                                  ASN_INTEGER,
                                                  &v2_new, sizeof(v2_new));
                        snmp_varlist_add_variable(&obj_ag->old_vars, ag2_oid,
                                                  OID_LENGTH(ag2_oid),
                                                  ASN_INTEGER,
                                                  &v2_old, sizeof(v2_old));
                        snmp_varlist_add_variable(&obj_ag->cvars, c1_oid,
                                                  OID_LENGTH(c1_oid),
                                                  ASN_INTEGER,
                                                  &cv_on, sizeof(cv_on));
                        snmp_varlist_add_variable(&obj_ag->cvars, c2_oid,
                                                  OID_LENGTH(c2_oid),
                                                  ASN_INTEGER,
                                                  &cv_off, sizeof(cv_off));

                        exp_ag->expValueType = EXPVALTYPE_INTEGER;
                        strlcpy(exp_ag->expExpression, "sum($1)",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res != NULL && res->type == ASN_INTEGER &&
                           res->val.integer && *res->val.integer == 2000000000L,
                           "_expValue_evalAggregate honors DELTA and expObjCond filter");
                        snmp_free_varbind(res);

                        /* Enabling .2 sums 2e9 + 2e9 -> narrows LP64 sum, exact avg */
                        snmp_set_var_typed_integer(obj_ag->cvars->next_variable,
                                                   ASN_INTEGER, cv_on);
                        res = expValue_evaluateExpression(exp_ag, NULL, 0);
                        OK(res != NULL && res->type == ASN_INTEGER &&
                           res->val.integer &&
                           *res->val.integer == -294967296L,
                           "_expValue_evalAggregate narrows overflowing sum($1) on LP64");
                        snmp_free_varbind(res);

                        obj_ag->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;
                        snmp_set_var_typed_integer(obj_ag->vars, ASN_INTEGER,
                                                   1000000000L);
                        strlcpy(exp_ag->expExpression, "average($1)",
                                sizeof(exp_ag->expExpression));
                        res = expValue_evaluateExpression(exp_ag,
                                                          &ag_sfx1, 1);
                        OK(res != NULL && res->type == ASN_INTEGER &&
                           res->val.integer &&
                           *res->val.integer == 1000000000L,
                           "_expValue_evalTemporal records first 64-bit accumulator sample");
                        snmp_free_varbind(res);

                        snmp_set_var_typed_integer(obj_ag->vars, ASN_INTEGER,
                                                   2100000000L);
                        res = expValue_evaluateExpression(exp_ag,
                                                          &ag_sfx1, 1);
                        OK(res != NULL && res->type == ASN_INTEGER &&
                           res->val.integer &&
                           *res->val.integer == 1550000000L,
                           "_expValue_evalTemporal averages 64-bit accumulator without 32-bit overflow");
                        snmp_free_varbind(res);
                        expExpression_resetTemporal(exp_ag);
                        snmp_set_var_typed_integer(obj_ag->vars, ASN_INTEGER,
                                                   v1_new);
                        obj_ag->expObjectSampleType = EXPSAMPLETYPE_DELTA;

                        strlcpy(exp_ag->expExpression, "exists($1)",
                                sizeof(exp_ag->expExpression));
                        exp_ag->expValueType = EXPVALTYPE_UNSIGNED;
                        res = expValue_evaluateExpression(exp_ag,
                                                          &ag_sfx2, 1);
                        OK(res != NULL && res->val.integer &&
                           *res->val.integer == 1,
                           "exists($1) returns 1 when conditional is non-zero");
                        snmp_free_varbind(res);

                        snmp_set_var_typed_integer(obj_ag->cvars->next_variable,
                                                   ASN_INTEGER, cv_off);
                        res = expValue_evaluateExpression(exp_ag,
                                                          &ag_sfx2, 1);
                        OK(res != NULL && res->val.integer &&
                           *res->val.integer == 0,
                           "exists($1) returns 0 when conditional filters instance out");
                        snmp_free_varbind(res);

                        {
                            struct counter64 c10 = { 0, 10 };
                            long neg100 = -100;

                            obj_ag->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;
                            snmp_set_var_typed_integer(
                                obj_ag->cvars->next_variable,
                                ASN_INTEGER, cv_on);
                            snmp_set_var_typed_value(obj_ag->vars,
                                                     ASN_COUNTER64,
                                                     &c10, sizeof(c10));
                            snmp_set_var_typed_value(obj_ag->vars->next_variable,
                                                     ASN_INTEGER,
                                                     &neg100, sizeof(neg100));
                            exp_ag->expValueType = EXPVALTYPE_INTEGER;
                            strlcpy(exp_ag->expExpression, "average($1)",
                                    sizeof(exp_ag->expExpression));
                            res = expValue_evaluateExpression(exp_ag,
                                                              &ag_sfx1, 1);
                            snmp_set_var_typed_value(obj_ag->vars,
                                                     ASN_INTEGER,
                                                     &neg100, sizeof(neg100));
                            snmp_free_varbind(res);
                            res = expValue_evaluateExpression(exp_ag,
                                                              &ag_sfx1, 1);
                            OK(res != NULL && res->type == ASN_INTEGER &&
                               res->val.integer && *res->val.integer == -45,
                               "_expValue_evalTemporal handles C64 + neg Int32 average");
                            snmp_free_varbind(res);
                            expExpression_resetTemporal(exp_ag);

                            snmp_set_var_typed_value(obj_ag->vars,
                                                     ASN_INTEGER,
                                                     &neg100, sizeof(neg100));
                            snmp_set_var_typed_value(obj_ag->vars->next_variable,
                                                     ASN_COUNTER64,
                                                     &c10, sizeof(c10));
                            strlcpy(exp_ag->expExpression, "sum($1)",
                                    sizeof(exp_ag->expExpression));
                            res = expValue_evaluateExpression(exp_ag, NULL, 0);
                            OK(res != NULL && res->type == ASN_INTEGER &&
                               res->val.integer && *res->val.integer == -90,
                               "_expValue_evalAggregate handles neg Int32 + C64 sum");
                            snmp_free_varbind(res);
                        }
                    } else {
                        OK(0, "setup aggregate and exists tests");
                    }
                }

                exp_fn->session = NULL;
            } else {
                OK(0, "setup expression function tests");
            }
        }

            {
                struct expExpression *exp_s1, *exp_s2, *exp_w;
                struct expObject *obj_w;
                netsnmp_variable_list idx_own, idx_name, idx_inst;
                netsnmp_variable_list *vres;

                exp_s1 = expExpression_createEntry("o138_vt", "a_scalar", 0);
                exp_s2 = expExpression_createEntry("o138_vt", "b_scalar", 0);
                exp_w = expExpression_createEntry("o138_vt", "c_wild_x", 0);
                obj_w = expObject_createEntry("o138_vt", "c_wild_x", 1, 0);
                if (exp_s1 && exp_s2 && exp_w && obj_w && cli) {
                    exp_s1->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                    exp_s1->expValueType = EXPVALTYPE_INTEGER;
                    strlcpy(exp_s1->expExpression, "11",
                            sizeof(exp_s1->expExpression));

                    exp_s2->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                    exp_s2->expValueType = EXPVALTYPE_INTEGER;
                    strlcpy(exp_s2->expExpression, "22",
                            sizeof(exp_s2->expExpression));

                    exp_w->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                    exp_w->expValueType = EXPVALTYPE_INTEGER;
                    exp_w->session = cli;
                    strlcpy(exp_w->expExpression, "$1",
                            sizeof(exp_w->expExpression));
                    memcpy(exp_w->expPrefix, pfx_oid, sizeof(pfx_oid));
                    exp_w->expPrefix_len = OID_LENGTH(pfx_oid);

                    obj_w->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                                    EXP_OBJ_FLAG_OWILD | EXP_OBJ_FLAG_PREFIX;
                    memcpy(obj_w->expObjectID, pfx_oid, sizeof(pfx_oid));
                    obj_w->expObjectID_len = OID_LENGTH(pfx_oid);

                    memset(&idx_own, 0, sizeof(idx_own));
                    memset(&idx_name, 0, sizeof(idx_name));
                    memset(&idx_inst, 0, sizeof(idx_inst));
                    snmp_set_var_typed_value(&idx_own, ASN_OCTET_STR, "o138_vt",
                                             7);
                    snmp_set_var_typed_value(&idx_name, ASN_OCTET_STR, "", 0);
                    snmp_set_var_typed_value(&idx_inst,
                                             ASN_PRIV_IMPLIED_OBJECT_ID,
                                             NULL, 0);
                    idx_own.next_variable = &idx_name;
                    idx_name.next_variable = &idx_inst;

                    vres = expValueTable_getEntry(&idx_own, MODE_GETNEXT,
                                                  COLUMN_EXPVALUEINTEGER32VAL);
                    OK(vres != NULL && vres->val.integer &&
                       *vres->val.integer == 11 &&
                       idx_inst.val_len == 3 * sizeof(oid),
                       "expValueTable_getEntry GETNEXT seeks partial owner index to first scalar");
                    snmp_free_varbind(vres);

                    vres = expValueTable_getEntry(&idx_own, MODE_GETNEXT,
                                                  COLUMN_EXPVALUEINTEGER32VAL);
                    OK(vres != NULL && vres->val.integer &&
                       *vres->val.integer == 22 &&
                       idx_name.val_len == 8 &&
                       memcmp(idx_name.val.string, "b_scalar", 8) == 0,
                       "expValueTable_getEntry GETNEXT advances past scalar .0.0.0 to next expression");
                    snmp_free_varbind(vres);

                    vres = expValueTable_getEntry(&idx_own, MODE_GETNEXT,
                                                  COLUMN_EXPVALUEINTEGER32VAL);
                    OK(vres != NULL && vres->val.integer &&
                       *vres->val.integer == _t138_inst1 &&
                       idx_inst.val_len == 2 * sizeof(oid) &&
                       idx_inst.val.objid[0] == 0 &&
                       idx_inst.val.objid[1] == 1,
                       "expValueTable_getEntry GETNEXT populates wildcard .0.1 instance");
                    snmp_free_varbind(vres);

                    vres = expValueTable_getEntry(&idx_own, MODE_GETNEXT,
                                                  COLUMN_EXPVALUEINTEGER32VAL);
                    OK(vres != NULL && vres->val.integer &&
                       *vres->val.integer == _t138_inst2 &&
                       idx_inst.val_len == 2 * sizeof(oid) &&
                       idx_inst.val.objid[0] == 0 &&
                       idx_inst.val.objid[1] == 2,
                       "expValueTable_getEntry GETNEXT advances wildcard from .0.1 to .0.2");
                    snmp_free_varbind(vres);

                    vres = expValueTable_getEntry(&idx_own, MODE_GET,
                                                  COLUMN_EXPVALUEINTEGER32VAL);
                    OK(vres != NULL && vres->val.integer &&
                       *vres->val.integer == _t138_inst2,
                       "expValueTable_getEntry MODE_GET matches GETNEXT .0.2 index");
                    snmp_free_varbind(vres);

                    vres = expValueTable_getEntry(&idx_own, MODE_GETNEXT,
                                                  COLUMN_EXPVALUEINTEGER32VAL);
                    OK(vres == NULL,
                       "expValueTable_getEntry GETNEXT ends cleanly after last wildcard instance");

                    snmp_reset_var_buffers(&idx_own);
                    exp_w->session = NULL;
                } else {
                    OK(0, "setup expValueTable_getEntry tests");
                }

                /* Wildcard self-recursive GETNEXT + Integer32 LP64 narrowing */
                {
                    static const oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 90, 1, 3, 1 };
                    static const oid wrec_pfx[] = { 1, 3, 6, 1, 2, 1, 90, 1, 3,
                                                    1, 1, 5,
                                                    8, 'z', '1', '3', '8', '_',
                                                    'r', 'e', 'c',
                                                    4, 'w', 'r', 'e', 'c', 0 };
                    static const oid zero_inst[] = { 0, 0, 0 };
                    struct expExpression *exp_wrec, *exp_i32n;
                    struct expObject *obj_wrec;
                    netsnmp_agent_request_info *reqinfo;
                    netsnmp_request_info *req;
                    netsnmp_table_request_info *tinfo;
                    netsnmp_variable_list vb;

                    exp_wrec = expExpression_createEntry("z138_rec", "wrec", 0);
                    obj_wrec = expObject_createEntry("z138_rec", "wrec", 1, 0);
                    if (exp_wrec && obj_wrec && cli) {
                        exp_wrec->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                        exp_wrec->expValueType = EXPVALTYPE_INTEGER;
                        exp_wrec->session = cli;
                        strlcpy(exp_wrec->expExpression, "$1",
                                sizeof(exp_wrec->expExpression));
                        memcpy(exp_wrec->expPrefix, wrec_pfx, sizeof(wrec_pfx));
                        exp_wrec->expPrefix_len = OID_LENGTH(wrec_pfx);
                        obj_wrec->flags |= EXP_OBJ_FLAG_ACTIVE |
                                           EXP_OBJ_FLAG_VALID |
                                           EXP_OBJ_FLAG_OWILD |
                                           EXP_OBJ_FLAG_PREFIX;
                        memcpy(obj_wrec->expObjectID, wrec_pfx,
                               sizeof(wrec_pfx));
                        obj_wrec->expObjectID_len = OID_LENGTH(wrec_pfx);

                        memset(&idx_own, 0, sizeof(idx_own));
                        memset(&idx_name, 0, sizeof(idx_name));
                        memset(&idx_inst, 0, sizeof(idx_inst));
                        snmp_set_var_typed_value(&idx_own, ASN_OCTET_STR,
                                                 "z138_rec", 8);
                        snmp_set_var_typed_value(&idx_name, ASN_OCTET_STR,
                                                 "wrec", 4);
                        snmp_set_var_typed_value(&idx_inst,
                                                 ASN_PRIV_IMPLIED_OBJECT_ID,
                                                 NULL, 0);
                        idx_own.next_variable = &idx_name;
                        idx_name.next_variable = &idx_inst;
                        vres = expValueTable_getEntry(
                            &idx_own, MODE_GETNEXT,
                            COLUMN_EXPVALUEINTEGER32VAL);
                        OK(vres == NULL &&
                           exp_wrec->expErrorCode == EXPERRCODE_RECURSION &&
                           exp_wrec->expErrorCount == 1 &&
                           !(exp_wrec->flags & EXP_FLAG_EVALUATING),
                           "expValueTable_getEntry GETNEXT breaks wildcard self-recursion safely");
                        snmp_free_varbind(vres);
                        snmp_reset_var_buffers(&idx_own);
                        exp_wrec->session = NULL;
                    } else {
                        OK(0, "setup wildcard GETNEXT recursion test");
                    }

                    exp_i32n = expExpression_createEntry("o138", "u2i_n", 0);
                    if (exp_i32n) {
                        netsnmp_subtree *sub;
                        netsnmp_mib_handler *vt_h = NULL;

                        exp_i32n->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                        exp_i32n->expValueType = EXPVALTYPE_INTEGER;
                        strlcpy(exp_i32n->expExpression, "(1 == 1) - 2",
                                sizeof(exp_i32n->expExpression));

                        sub = netsnmp_subtree_find(dummy_oid,
                                                   OID_LENGTH(dummy_oid),
                                                   NULL, "");
                        if (sub && sub->reginfo)
                            vt_h = netsnmp_find_handler_by_name(sub->reginfo,
                                                               "expValueTable");
                        reqinfo = SNMP_MALLOC_TYPEDEF(
                            netsnmp_agent_request_info);
                        req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                        tinfo = SNMP_MALLOC_TYPEDEF(
                            netsnmp_table_request_info);
                        tinfo->colnum = COLUMN_EXPVALUEINTEGER32VAL;
                        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                  ASN_OCTET_STR, "o138", 4);
                        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                  ASN_OCTET_STR, "u2i_n", 5);
                        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                  ASN_PRIV_IMPLIED_OBJECT_ID,
                                                  zero_inst, sizeof(zero_inst));
                        netsnmp_request_add_list_data(
                            req, netsnmp_create_data_list(TABLE_HANDLER_NAME,
                                                          tinfo, NULL));
                        memset(&vb, 0, sizeof(vb));
                        req->requestvb = &vb;
                        req->agent_req_info = reqinfo;
                        reqinfo->mode = MODE_GET;
                        if (vt_h)
                            netsnmp_call_handler(vt_h, sub->reginfo,
                                                 reqinfo, req);
                        OK(vt_h != NULL && vb.type == ASN_INTEGER &&
                           vb.val.integer && *vb.val.integer == -1L,
                           "expValueTable_handler Integer32 narrows unsigned expression on LP64");
                        snmp_reset_var_buffers(&vb);
                        snmp_free_varbind(tinfo->indexes);
                        free(tinfo);
                        netsnmp_free_request_data_sets(req);
                        free(req);
                        free(reqinfo);
                    } else {
                        OK(0, "setup expValueTable Integer32 narrowing test");
                    }

                    {
                        struct expExpression *exp_badip =
                            expExpression_createEntry("o138", "badip", 0);
                        struct expObject *obj_badip =
                            expObject_createEntry("o138", "badip", 1, 0);
                        static const oid dummy_obj_oid[] = { 1, 3, 6, 1, 99, 138, 1, 1 };

                        if (exp_badip && obj_badip) {
                            netsnmp_subtree *sub;
                            netsnmp_mib_handler *vt_h = NULL;

                            exp_badip->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                            exp_badip->expValueType = EXPVALTYPE_IPADDRESS;
                            strlcpy(exp_badip->expExpression, "$1",
                                    sizeof(exp_badip->expExpression));
                            obj_badip->flags |= EXP_OBJ_FLAG_ACTIVE |
                                                EXP_OBJ_FLAG_VALID;
                            obj_badip->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;
                            snmp_varlist_add_variable(&obj_badip->vars,
                                                      dummy_obj_oid,
                                                      OID_LENGTH(dummy_obj_oid),
                                                      ASN_IPADDRESS, "", 0);

                            sub = netsnmp_subtree_find(dummy_oid,
                                                       OID_LENGTH(dummy_oid),
                                                       NULL, "");
                            if (sub && sub->reginfo)
                                vt_h = netsnmp_find_handler_by_name(
                                    sub->reginfo, "expValueTable");
                            reqinfo = SNMP_MALLOC_TYPEDEF(
                                netsnmp_agent_request_info);
                            req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                            tinfo = SNMP_MALLOC_TYPEDEF(
                                netsnmp_table_request_info);
                            tinfo->colnum = COLUMN_EXPVALUEIPADDRESSVAL;
                            snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                      ASN_OCTET_STR, "o138", 4);
                            snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                      ASN_OCTET_STR, "badip", 5);
                            snmp_varlist_add_variable(
                                &tinfo->indexes, NULL, 0,
                                ASN_PRIV_IMPLIED_OBJECT_ID,
                                zero_inst, sizeof(zero_inst));
                            netsnmp_request_add_list_data(
                                req, netsnmp_create_data_list(
                                    TABLE_HANDLER_NAME, tinfo, NULL));
                            memset(&vb, 0, sizeof(vb));
                            req->requestvb = &vb;
                            req->agent_req_info = reqinfo;
                            reqinfo->mode = MODE_GET;
                            if (vt_h)
                                netsnmp_call_handler(vt_h, sub->reginfo,
                                                     reqinfo, req);
                            OK(vt_h != NULL && req->status == SNMP_ERR_GENERR,
                               "expValueTable_handler rejects 0-byte ASN_IPADDRESS with GENERR");
                            snmp_reset_var_buffers(&vb);
                            snmp_free_varbind(tinfo->indexes);
                            free(tinfo);
                            netsnmp_free_request_data_sets(req);
                            free(req);
                            free(reqinfo);
                        } else {
                            OK(0, "setup malformed ASN_IPADDRESS handler test");
                        }
                    }
                }
            }

        if (exp_empty)
            exp_empty->session = NULL;
        if (exp_inact)
            exp_inact->session = NULL;
        if (exp_wc)
            exp_wc->session = NULL;
        if (cli)
            snmp_close(cli);
        if (srv)
            snmp_close(srv);
    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
    /*
     * expObjectTable MODE_SET_COMMIT must recompute expExpressionPrefix for all
     * modified expressions in a single multi-varbind SET PDU (and even when an
     * earlier or later varbind in the same PDU uses RS_DESTROY).
     */
    {
        static const oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 90, 1, 3, 1 };
        static const oid pfx1[] = { 1, 3, 6, 1, 2, 1, 2, 2, 1, 1 };
        static const oid pfx2[] = { 1, 3, 6, 1, 2, 1, 2, 2, 1, 2 };
        netsnmp_tdata_row *er1, *er2, *or1, *or2;
        struct expExpression *e1, *e2;
        struct expObject *o1, *o2;
        netsnmp_mib_handler *handler;
        netsnmp_handler_registration *reginfo;
        netsnmp_agent_request_info *reqinfo;
        netsnmp_agent_session *asp;
        netsnmp_request_info *req1, *req2;
        netsnmp_table_request_info *ti1, *ti2;
        netsnmp_variable_list vb1, vb2;
        u_long oidx = 1;
        long tv_true = TV_TRUE;

        er1 = expExpression_createRow("o138", "m_p1", 0);
        er2 = expExpression_createRow("o138", "m_p2", 0);
        or1 = expObject_createRow("o138", "m_p1", 1, 0);
        or2 = expObject_createRow("o138", "m_p2", 1, 0);
        e1 = (er1 && er1->data) ? (struct expExpression *)er1->data : NULL;
        e2 = (er2 && er2->data) ? (struct expExpression *)er2->data : NULL;
        o1 = (or1 && or1->data) ? (struct expObject *)or1->data : NULL;
        o2 = (or2 && or2->data) ? (struct expObject *)or2->data : NULL;

        if (e1 && e2 && o1 && o2) {
            e1->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID | EXP_FLAG_NO_OWNER;
            e2->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID | EXP_FLAG_NO_OWNER;
            memcpy(o1->expObjectID, pfx1, sizeof(pfx1));
            o1->expObjectID_len = OID_LENGTH(pfx1);
            o1->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;
            memcpy(o2->expObjectID, pfx2, sizeof(pfx2));
            o2->expObjectID_len = OID_LENGTH(pfx2);
            o2->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;

            handler = netsnmp_create_handler("expObjectTable",
                                             expObjectTable_handler);
            reginfo = netsnmp_handler_registration_create(
                "expObjectTable", handler, dummy_oid, OID_LENGTH(dummy_oid),
                HANDLER_CAN_RWRITE);
            asp = SNMP_MALLOC_TYPEDEF(netsnmp_agent_session);
            reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
            reqinfo->asp = asp;
            reqinfo->mode = MODE_SET_COMMIT;

            req1 = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            ti1 = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
            ti1->colnum = COLUMN_EXPOBJECTIDWILDCARD;
            snmp_varlist_add_variable(&ti1->indexes, NULL, 0, ASN_OCTET_STR,
                                      "o138", 4);
            snmp_varlist_add_variable(&ti1->indexes, NULL, 0, ASN_OCTET_STR,
                                      "m_p1", 4);
            snmp_varlist_add_variable(&ti1->indexes, NULL, 0, ASN_UNSIGNED,
                                      &oidx, sizeof(oidx));
            netsnmp_request_add_list_data(
                req1, netsnmp_create_data_list(TABLE_HANDLER_NAME, ti1, NULL));
            memset(&vb1, 0, sizeof(vb1));
            snmp_set_var_typed_integer(&vb1, ASN_INTEGER, tv_true);
            req1->requestvb = &vb1;
            req1->agent_req_info = reqinfo;

            req2 = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            ti2 = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
            ti2->colnum = COLUMN_EXPOBJECTIDWILDCARD;
            snmp_varlist_add_variable(&ti2->indexes, NULL, 0, ASN_OCTET_STR,
                                      "o138", 4);
            snmp_varlist_add_variable(&ti2->indexes, NULL, 0, ASN_OCTET_STR,
                                      "m_p2", 4);
            snmp_varlist_add_variable(&ti2->indexes, NULL, 0, ASN_UNSIGNED,
                                      &oidx, sizeof(oidx));
            netsnmp_request_add_list_data(
                req2, netsnmp_create_data_list(TABLE_HANDLER_NAME, ti2, NULL));
            memset(&vb2, 0, sizeof(vb2));
            snmp_set_var_typed_integer(&vb2, ASN_INTEGER, tv_true);
            req2->requestvb = &vb2;
            req2->agent_req_info = reqinfo;

            req1->next = req2;
            expObjectTable_handler(handler, reginfo, reqinfo, req1);
            OK(e1->expPrefix_len == OID_LENGTH(pfx1) &&
               e2->expPrefix_len == OID_LENGTH(pfx2),
               "expObjectTable MODE_SET_COMMIT updates prefix for all modified expressions");

            snmp_reset_var_buffers(&vb1);
            snmp_reset_var_buffers(&vb2);
            snmp_free_varbind(ti1->indexes);
            snmp_free_varbind(ti2->indexes);
            free(ti1);
            free(ti2);
            netsnmp_free_request_data_sets(req1);
            netsnmp_free_request_data_sets(req2);
            free(req1);
            free(req2);
            free(asp);
            free(reqinfo);
            netsnmp_handler_registration_free(reginfo);
        } else {
            OK(0, "setup multi-expression prefix COMMIT test");
        }
        if (or1)
            expObject_removeEntry(or1);
        if (or2)
            expObject_removeEntry(or2);
        if (er1)
            expExpression_removeEntry(er1);
        if (er2)
            expExpression_removeEntry(er2);
    }

    /*
     * expExpressionTable and expObjectTable MODE_SET_RESERVE2 must reject
     * missing, empty, or NUL-containing names and handle empty owners safely.
     */
    {
        static const oid exp_oid[] = { 1, 3, 6, 1, 2, 1, 90, 1, 2, 1 };
        static const oid obj_oid[] = { 1, 3, 6, 1, 2, 1, 90, 1, 3, 1 };
        static const char nul_name[5] = { 'b', 'a', 'd', '\0', 'x' };
        netsnmp_subtree *exp_sub;
        netsnmp_mib_handler *exp_h = NULL, *obj_h;
        netsnmp_handler_registration *obj_reg;
        long rs = RS_CREATEANDWAIT;
        u_long oidx = 1;
        int tbl;

        exp_sub = netsnmp_subtree_find(exp_oid, OID_LENGTH(exp_oid), NULL, "");
        if (exp_sub && exp_sub->reginfo)
            exp_h = netsnmp_find_handler_by_name(exp_sub->reginfo,
                                                 "expExpressionTable");
        obj_h = netsnmp_create_handler("expObjectTable",
                                       expObjectTable_handler);
        obj_reg = netsnmp_handler_registration_create(
            "expObjectTable", obj_h, obj_oid, OID_LENGTH(obj_oid),
            HANDLER_CAN_RWRITE);
        OK(exp_h != NULL,
           "found registered expExpressionTable handler");

        for (tbl = 0; tbl < 2; tbl++) {
            netsnmp_handler_registration *reg = tbl ? obj_reg
                                                    : (exp_sub ? exp_sub->reginfo
                                                               : NULL);
            netsnmp_mib_handler *h = tbl ? obj_h : exp_h;
            netsnmp_tdata *td = tbl ? expObject_table_data : expr_table_data;
            int col = tbl ? COLUMN_EXPOBJECTENTRYSTATUS
                          : COLUMN_EXPEXPRESSIONENTRYSTATUS;
            const char *tname = tbl ? "expObjectTable" : "expExpressionTable";
            int case_id;

            for (case_id = 0; case_id < 4; case_id++) {
                netsnmp_agent_request_info *reqinfo;
                netsnmp_request_info *req;
                netsnmp_table_request_info *tinfo;
                netsnmp_variable_list vb;
                netsnmp_tdata_row *created;
                size_t before_cnt = CONTAINER_SIZE(td->container);
                char label[96];

                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                tinfo->colnum = col;
                if (case_id == 0) {
                    snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                              ASN_OCTET_STR, "o138", 4);
                    if (tbl)
                        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                  ASN_OCTET_STR, "part", 4);
                } else if (case_id == 1) {
                    snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                              ASN_OCTET_STR, "o138", 4);
                    snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                              ASN_OCTET_STR, NULL, 0);
                    if (tbl)
                        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                  ASN_UNSIGNED, &oidx,
                                                  sizeof(oidx));
                } else if (case_id == 2) {
                    snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                              ASN_OCTET_STR, "o138", 4);
                    snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                              ASN_OCTET_STR, nul_name,
                                              sizeof(nul_name));
                    if (tbl)
                        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                  ASN_UNSIGNED, &oidx,
                                                  sizeof(oidx));
                } else {
                    snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                              ASN_OCTET_STR, NULL, 0);
                    tinfo->indexes->val.string = NULL;
                    snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                              ASN_OCTET_STR, "empty_own", 9);
                    if (tbl)
                        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                  ASN_UNSIGNED, &oidx,
                                                  sizeof(oidx));
                }
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME,
                                                  tinfo, NULL));
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_typed_integer(&vb, ASN_INTEGER, rs);
                req->requestvb = &vb;
                req->agent_req_info = reqinfo;
                reqinfo->mode = MODE_SET_RESERVE2;
                if (h && reg)
                    netsnmp_call_handler(h, reg, reqinfo, req);
                created = netsnmp_tdata_extract_row(req);
                if (case_id < 3) {
                    snprintf(label, sizeof(label),
                             "%s RESERVE2 rejects invalid index case %d",
                             tname, case_id);
                    OK(created == NULL && req->status == SNMP_ERR_NOCREATION &&
                       CONTAINER_SIZE(td->container) == before_cnt, label);
                } else {
                    snprintf(label, sizeof(label),
                             "%s RESERVE2 accepts empty owner safely", tname);
                    OK(created != NULL && req->status == SNMP_ERR_NOERROR &&
                       CONTAINER_SIZE(td->container) == before_cnt + 1, label);
                    reqinfo->mode = MODE_SET_FREE;
                    if (h && reg)
                        netsnmp_call_handler(h, reg, reqinfo, req);
                }
                snmp_reset_var_buffers(&vb);
                snmp_free_varbind(tinfo->indexes);
                free(tinfo);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
            }
        }
        netsnmp_handler_registration_free(obj_reg);
    }

    /*
     * Regression tests: MODE_SET_UNDO cleanup, missing tinfo guards in FREE/
     * RESERVE2, RS_DESTROY child expObjectTable cleanup, zeroDotZero discont,
     * absoluteValue NOSUCHINSTANCE, and store_exp* unvalidated row skip.
     */
    {
        static const oid exp_oid[] = { 1, 3, 6, 1, 2, 1, 90, 1, 2, 1 };
        static const oid obj_oid[] = { 1, 3, 6, 1, 2, 1, 90, 1, 3, 1 };
        netsnmp_subtree *exp_sub;
        netsnmp_mib_handler *exp_h = NULL, *obj_h;
        netsnmp_handler_registration *obj_reg;
        int tbl;

        exp_sub = netsnmp_subtree_find(exp_oid, OID_LENGTH(exp_oid), NULL, "");
        if (exp_sub && exp_sub->reginfo)
            exp_h = netsnmp_find_handler_by_name(exp_sub->reginfo,
                                                 "expExpressionTable");
        obj_h = netsnmp_create_handler("expObjectTable",
                                       expObjectTable_handler);
        obj_reg = netsnmp_handler_registration_create(
            "expObjectTable", obj_h, obj_oid, OID_LENGTH(obj_oid),
            HANDLER_CAN_RWRITE);

        for (tbl = 0; tbl < 2; tbl++) {
            netsnmp_handler_registration *reg = tbl ? obj_reg
                                                    : (exp_sub ? exp_sub->reginfo
                                                               : NULL);
            netsnmp_mib_handler *h = tbl ? obj_h : exp_h;
            netsnmp_tdata *td = tbl ? expObject_table_data : expr_table_data;
            int col = tbl ? COLUMN_EXPOBJECTENTRYSTATUS
                          : COLUMN_EXPEXPRESSIONENTRYSTATUS;
            const char *tname = tbl ? "expObjectTable" : "expExpressionTable";
            netsnmp_agent_request_info *reqinfo;
            netsnmp_request_info *req;
            netsnmp_table_request_info *tinfo;
            netsnmp_variable_list vb;
            size_t before_cnt = CONTAINER_SIZE(td->container);
            long rs = RS_CREATEANDWAIT;
            u_long oidx = 1;
            char msg[96];

            reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
            req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
            tinfo->colnum = col;
            snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                      ASN_OCTET_STR, "o138", 4);
            snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                      ASN_OCTET_STR, "undo_r", 6);
            if (tbl)
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_UNSIGNED, &oidx, sizeof(oidx));
            netsnmp_request_add_list_data(
                req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
            memset(&vb, 0, sizeof(vb));
            snmp_set_var_typed_integer(&vb, ASN_INTEGER, rs);
            req->requestvb = &vb;
            req->agent_req_info = reqinfo;
            reqinfo->mode = MODE_SET_RESERVE2;
            if (h && reg)
                netsnmp_call_handler(h, reg, reqinfo, req);
            req->processed = 0;
            reqinfo->mode = MODE_SET_UNDO;
            if (h && reg)
                netsnmp_call_handler(h, reg, reqinfo, req);
            snprintf(msg, sizeof(msg),
                     "%s MODE_SET_UNDO cleans up unvalidated new row", tname);
            OK(CONTAINER_SIZE(td->container) == before_cnt, msg);

            snmp_reset_var_buffers(&vb);
            snmp_free_varbind(tinfo->indexes);
            free(tinfo);
            netsnmp_free_request_data_sets(req);
            free(req);

            /* Missing tinfo in RESERVE2/FREE does not crash */
            req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            memset(&vb, 0, sizeof(vb));
            snmp_set_var_typed_integer(&vb, ASN_INTEGER, rs);
            req->requestvb = &vb;
            req->agent_req_info = reqinfo;
            reqinfo->mode = MODE_SET_RESERVE2;
            if (h && reg)
                netsnmp_call_handler(h, reg, reqinfo, req);
            req->processed = 0;
            reqinfo->mode = MODE_SET_FREE;
            if (h && reg)
                netsnmp_call_handler(h, reg, reqinfo, req);
            snprintf(msg, sizeof(msg),
                     "%s RESERVE2/FREE handles missing tinfo cleanly", tname);
            OK(req->status == SNMP_ERR_GENERR, msg);
            snmp_reset_var_buffers(&vb);
            netsnmp_free_request_data_sets(req);
            free(req);
            free(reqinfo);
        }

        /* RS_DESTROY on expExpression removes child expObjectTable rows */
        {
            netsnmp_tdata_row *er_c = expExpression_createRow("o138", "cdel", 0);
            netsnmp_tdata_row *or_c1 = expObject_createRow("o138", "cdel", 1, 0);
            netsnmp_tdata_row *or_c2 = expObject_createRow("o138", "cdel", 2, 0);
            netsnmp_agent_request_info *reqinfo;
            netsnmp_request_info *req;
            netsnmp_table_request_info *tinfo;
            netsnmp_variable_list vb;
            long rs_del = RS_DESTROY;

            if (er_c && or_c1 && or_c2 && exp_h && exp_sub && exp_sub->reginfo) {
                ((struct expExpression *)er_c->data)->flags |=
                    EXP_FLAG_VALID | EXP_FLAG_ACTIVE;
                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                tinfo->colnum = COLUMN_EXPEXPRESSIONENTRYSTATUS;
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o138", 4);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "cdel", 4);
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME,
                                                  tinfo, NULL));
                _t138_insert_tdata_row(req, er_c);
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_typed_integer(&vb, ASN_INTEGER, rs_del);
                req->requestvb = &vb;
                req->agent_req_info = reqinfo;
                reqinfo->mode = MODE_SET_COMMIT;
                netsnmp_call_handler(exp_h, exp_sub->reginfo, reqinfo, req);
                OK(expExpression_getEntry("o138", "cdel") == NULL &&
                   expObject_getFirst("o138", "cdel") == NULL,
                   "expExpressionTable RS_DESTROY deletes child expObjectTable rows");
                snmp_reset_var_buffers(&vb);
                snmp_free_varbind(tinfo->indexes);
                free(tinfo);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
            } else {
                OK(0, "setup expExpressionTable RS_DESTROY child cleanup test");
            }
        }

        /* expObjectTable MODE_GET on absoluteValue discontinuity -> NOSUCHINSTANCE;
         * zeroDotZero clears EXP_OBJ_FLAG_DDISC */
        {
            netsnmp_tdata_row *or_abs = expObject_createRow("o138", "abscol", 1, 0);
            struct expObject *oa = or_abs ? (struct expObject *)or_abs->data : NULL;
            netsnmp_agent_request_info *reqinfo;
            netsnmp_request_info *req;
            netsnmp_table_request_info *tinfo;
            netsnmp_variable_list vb;
            static const oid zero_oid[] = { 0, 0 };

            if (oa) {
                oa->flags |= EXP_OBJ_FLAG_VALID | EXP_OBJ_FLAG_DDISC;
                oa->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;

                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                tinfo->colnum = COLUMN_EXPOBJECTDELTADISCONTINUITYID;
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME,
                                                  tinfo, NULL));
                _t138_insert_tdata_row(req, or_abs);
                memset(&vb, 0, sizeof(vb));
                req->requestvb = &vb;
                req->agent_req_info = reqinfo;
                reqinfo->mode = MODE_GET;
                netsnmp_call_handler(obj_h, obj_reg, reqinfo, req);
                OK(vb.type == SNMP_NOSUCHINSTANCE && req->processed,
                   "expObjectTable MODE_GET returns NOSUCHINSTANCE for absoluteValue discont");

                req->processed = 0;
                req->status = 0;
                snmp_reset_var_buffers(&vb);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o138", 4);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "abscol", 6);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_UNSIGNED, &oa->expObjectIndex,
                                          sizeof(oa->expObjectIndex));
                snmp_set_var_typed_value(&vb, ASN_OBJECT_ID,
                                         zero_oid, sizeof(zero_oid));
                snmp_varlist_add_variable(&oa->vars, zero_oid, 2,
                                          ASN_INTEGER, NULL, 0);
                snmp_varlist_add_variable(&oa->old_vars, zero_oid, 2,
                                          ASN_INTEGER, NULL, 0);
                snmp_varlist_add_variable(&oa->dvars, zero_oid, 2,
                                          ASN_TIMETICKS, NULL, 0);
                snmp_varlist_add_variable(&oa->old_dvars, zero_oid, 2,
                                          ASN_TIMETICKS, NULL, 0);
                snmp_varlist_add_variable(&oa->cvars, zero_oid, 2,
                                          ASN_INTEGER, NULL, 0);
                reqinfo->mode = MODE_SET_COMMIT;
                netsnmp_call_handler(obj_h, obj_reg, reqinfo, req);
                OK(!(oa->flags & EXP_OBJ_FLAG_DDISC) &&
                   oa->vars == NULL && oa->old_vars == NULL &&
                   oa->dvars == NULL && oa->old_dvars == NULL &&
                   oa->cvars != NULL,
                   "expObjectTable COMMIT zeroDotZero clears EXP_OBJ_FLAG_DDISC and delta samples");

                req->processed = 0;
                req->status = 0;
                tinfo->colnum = COLUMN_EXPOBJECTCONDITIONAL;
                reqinfo->mode = MODE_SET_COMMIT;
                netsnmp_call_handler(obj_h, obj_reg, reqinfo, req);
                OK(oa->cvars == NULL && oa->old_cvars == NULL,
                   "expObjectTable COMMIT conditional update clears stale cvars");

                snmp_varlist_add_variable(&oa->vars, zero_oid, 2,
                                          ASN_INTEGER, NULL, 0);
                snmp_varlist_add_variable(&oa->old_vars, zero_oid, 2,
                                          ASN_INTEGER, NULL, 0);
                req->processed = 0;
                req->status = 0;
                tinfo->colnum = COLUMN_EXPOBJECTID;
                reqinfo->mode = MODE_SET_COMMIT;
                netsnmp_call_handler(obj_h, obj_reg, reqinfo, req);
                OK(oa->vars == NULL && oa->old_vars == NULL,
                   "expObjectTable COMMIT expObjectID update clears stale sample varbinds");

                {
                    long nis = RS_NOTINSERVICE;

                    snmp_varlist_add_variable(&oa->vars, zero_oid, 2,
                                              ASN_INTEGER, NULL, 0);
                    snmp_varlist_add_variable(&oa->old_vars, zero_oid, 2,
                                              ASN_INTEGER, NULL, 0);
                    snmp_set_var_typed_value(&vb, ASN_INTEGER, &nis,
                                             sizeof(nis));
                    req->processed = 0;
                    req->status = 0;
                    tinfo->colnum = COLUMN_EXPOBJECTENTRYSTATUS;
                    netsnmp_call_handler(obj_h, obj_reg, reqinfo, req);
                    OK(oa->vars == NULL && oa->old_vars == NULL,
                       "expObjectTable COMMIT notInService clears samples");
                }

                snmp_reset_var_buffers(&vb);
                snmp_free_varbind(tinfo->indexes);
                free(tinfo);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
                expObject_removeEntry(or_abs);
            }
        }

        netsnmp_handler_registration_free(obj_reg);
    }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

    /*
     * Regression tests: double getData avoidance on wildcard delta GETNEXT,
     * atomic expObject_getData on dvars error, global sysUpTime discontinuity,
     * CWILD GETNEXT, high-water count, parser/eval edge cases.
     */
    {
        static const oid pfx_oid[] = { 1, 3, 6, 1, 99, 138, 1 };
        static const oid dis_oid[] = { 1, 3, 6, 1, 99, 138, 3, 0 };
        static const oid cw_pfx[]  = { 1, 3, 6, 1, 99, 138, 4 };
        netsnmp_session *srv, *cli;
        netsnmp_variable_list *res;

        _t138_open_callback_pair(&srv, &cli);

        /* 1. Wildcard DELTA + expDeltaInterval == 0 GETNEXT + recursion error count */
        {
            struct expExpression *ew = expExpression_createEntry("zzzzzzzz_138", "wd_nxt", 0);
            struct expObject *ow = expObject_createEntry("zzzzzzzz_138", "wd_nxt", 1, 0);
            netsnmp_variable_list idx_o, idx_n, idx_i, *vr;
            u_long errs_before;

            if (ew && ow && cli) {
                ew->session = cli;
                ew->expValueType = EXPVALTYPE_INTEGER;
                ew->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                strlcpy(ew->expExpression, "$1", sizeof(ew->expExpression));
                memcpy(ew->expPrefix, pfx_oid, sizeof(pfx_oid));
                ew->expPrefix_len = OID_LENGTH(pfx_oid);

                ow->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                             EXP_OBJ_FLAG_OWILD | EXP_OBJ_FLAG_PREFIX;
                ow->expObjectSampleType = EXPSAMPLETYPE_DELTA;
                memcpy(ow->expObjectID, pfx_oid, sizeof(pfx_oid));
                ow->expObjectID_len = OID_LENGTH(pfx_oid);

                _t138_inst1 = 10;
                _t138_inst2 = 20;
                _t138_sysut_enabled = 1;
                _t138_sysut = 1000;

                memset(&idx_o, 0, sizeof(idx_o));
                memset(&idx_n, 0, sizeof(idx_n));
                memset(&idx_i, 0, sizeof(idx_i));
                snmp_set_var_typed_value(&idx_o, ASN_OCTET_STR,
                                         "zzzzzzzz_138", 12);
                snmp_set_var_typed_value(&idx_n, ASN_OCTET_STR, "wd_nxt", 6);
                snmp_set_var_typed_value(&idx_i, ASN_PRIV_IMPLIED_OBJECT_ID,
                                         NULL, 0);
                idx_o.next_variable = &idx_n;
                idx_n.next_variable = &idx_i;

                vr = expValueTable_getEntry(&idx_o, MODE_GETNEXT,
                                            COLUMN_EXPVALUEINTEGER32VAL);
                OK(vr == NULL && ow->old_vars == NULL && ow->vars != NULL,
                   "wildcard delta GETNEXT Pass 1 samples once without rotating old_vars");
                snmp_free_varbind(vr);

                _t138_inst1 = 15;
                _t138_inst2 = 30;
                _t138_sysut = 1100;
                snmp_set_var_typed_value(&idx_o, ASN_OCTET_STR,
                                         "zzzzzzzz_138", 12);
                snmp_set_var_typed_value(&idx_n, ASN_OCTET_STR, "wd_nxt", 6);
                snmp_set_var_typed_value(&idx_i, ASN_PRIV_IMPLIED_OBJECT_ID,
                                         NULL, 0);
                vr = expValueTable_getEntry(&idx_o, MODE_GETNEXT,
                                            COLUMN_EXPVALUEINTEGER32VAL);
                OK(vr != NULL && vr->val.integer && *vr->val.integer == 5,
                   "wildcard delta GETNEXT Pass 2 computes delta 5 without double getData");
                snmp_free_varbind(vr);

                OK(expExpression_getNumEntries(1) >= 2,
                   "expExpression_getNumEntries updates high-water during getData");

                /* Global sysUpTime discontinuity reboot check */
                _t138_inst1 = 25;
                _t138_sysut = 50;
                expExpression_getData(0, ew);
                OK((ew->flags & EXP_FLAG_SYSUT) != 0,
                   "expExpression_getData detects global sysUpTime discontinuity");
                res = expValue_evaluateExpressionCached(ew,
                          ow->vars ? ow->vars->name + ew->expPrefix_len : NULL,
                          ow->vars ? ow->vars->name_length - ew->expPrefix_len : 0);
                OK(res == NULL && ew->expErrorCode == EXPERRCODE_DELTA,
                   "global sysUpTime discontinuity causes EXPERRCODE_DELTA");
                snmp_free_varbind(res);

                /* Recursion during GETNEXT increments expErrorCount */
                errs_before = ew->expErrorCount;
                ew->flags |= EXP_FLAG_EVALUATING;
                snmp_set_var_typed_value(&idx_o, ASN_OCTET_STR,
                                         "zzzzzzzz_138", 12);
                snmp_set_var_typed_value(&idx_n, ASN_OCTET_STR, "wd_nxt", 6);
                snmp_set_var_typed_value(&idx_i, ASN_PRIV_IMPLIED_OBJECT_ID,
                                         NULL, 0);
                vr = expValueTable_getEntry(&idx_o, MODE_GETNEXT,
                                            COLUMN_EXPVALUEINTEGER32VAL);
                ew->flags &= ~EXP_FLAG_EVALUATING;
                OK(vr == NULL && ew->expErrorCode == EXPERRCODE_RECURSION &&
                   ew->expErrorCount == errs_before + 1,
                   "wildcard GETNEXT recursion updates expErrorCount and expErrorCode");
                snmp_reset_var_buffers(&idx_o);
                _t138_sysut_enabled = 0;
                expExpression_disable(ew);
                OK(expExpression_getNumEntries(1) >= 2,
                   "expExpression_getNumEntries retains high-water mark after disable");
                ew->session = NULL;
            }
        }

        /* 2. Atomic expObject_getData on partial dvars failure + CWILD scalar */
        {
            struct expExpression *ea = expExpression_createEntry("o138", "atom", 0);
            struct expObject *oa = expObject_createEntry("o138", "atom", 1, 0);
            static const oid inst1_oid[] = { 1, 3, 6, 1, 99, 138, 1, 1 };

            if (ea && oa && cli) {
                ea->session = cli;
                ea->expValueType = EXPVALTYPE_INTEGER;
                ea->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                strlcpy(ea->expExpression, "$1", sizeof(ea->expExpression));

                oa->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                             EXP_OBJ_FLAG_DDISC | EXP_OBJ_FLAG_CWILD;
                oa->expObjectSampleType = EXPSAMPLETYPE_DELTA;
                memcpy(oa->expObjectID, inst1_oid, sizeof(inst1_oid));
                oa->expObjectID_len = OID_LENGTH(inst1_oid);
                memcpy(oa->expObjDeltaD, dis_oid, sizeof(dis_oid));
                oa->expObjDeltaD_len = OID_LENGTH(dis_oid);
                memcpy(oa->expObjCond, cw_pfx, sizeof(cw_pfx));
                oa->expObjCond_len = OID_LENGTH(cw_pfx);

                _t138_fail_discont = 0;
                _t138_cwild_val = 1;
                _t138_inst1 = 40;
                expObject_getData(ea, oa);
                OK(oa->vars != NULL && oa->dvars != NULL && oa->cvars != NULL &&
                   oa->cvars->val.integer && *oa->cvars->val.integer == 1,
                   "expObject_getData succeeds atomically and fetches CWILD scalar via GETNEXT");

                _t138_fail_discont = 1;
                _t138_inst1 = 99;
                expObject_getData(ea, oa);
                _t138_fail_discont = 0;
                OK(oa->vars == NULL && oa->old_vars == NULL &&
                   oa->dvars == NULL && oa->old_dvars == NULL &&
                   oa->cvars == NULL,
                   "expObject_getData drops all values if the dvars query fails");

                _t138_fail_discont = 2;
                _t138_cwild_val = -1;
                _t138_inst1 = 77;
                expObject_getData(ea, oa);
                _t138_fail_discont = 0;
                _t138_cwild_val = 1;
                OK(oa->vars != NULL && oa->old_vars == NULL &&
                   oa->vars->val.integer && *oa->vars->val.integer == 77 &&
                   oa->dvars == NULL && oa->cvars == NULL,
                   "expObject_getData ignores SNMP_ERR_NOSUCHNAME on dvars and cvars");

                _t138_inst1 = -1;
                expObject_getData(ea, oa);
                _t138_inst1 = 10;
                OK(oa->vars == NULL && oa->old_vars != NULL &&
                   oa->old_vars->val.integer &&
                   *oa->old_vars->val.integer == 77,
                   "expObject_getData clears vars on SNMP_ERR_NOSUCHNAME");

                {
                    struct expExpression *ew1 =
                        expExpression_createEntry("o138", "v1eom", 0);
                    static const oid pfx_oid[] = { 1, 3, 6, 1, 99, 138, 1 };

                    if (ew1) {
                        strlcpy(ew1->expExpression, "$1",
                                sizeof(ew1->expExpression));
                        memcpy(ew1->expPrefix, pfx_oid, sizeof(pfx_oid));
                        ew1->expPrefix_len = OID_LENGTH(pfx_oid);
                        ew1->session = cli;
                        ew1->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                        _t138_v1_eom = 1;
                        _t138_inst1 = 42;
                        expExpression_getData(0, ew1);
                        _t138_v1_eom = 0;
                        _t138_inst1 = 10;
                        OK(ew1->pvars != NULL && ew1->pvars->val.integer &&
                           *ew1->pvars->val.integer == 42,
                           "expExpression_getData keeps pvars when GETNEXT ends with NOSUCHNAME");
                        ew1->session = NULL;
                    } else {
                        OK(0, "create v1eom expression");
                    }
                }
                ea->session = NULL;
            }
        }

        /* 2b. Deferred oneshot_reg triggers immediate gather on GET/GETNEXT */
        {
            netsnmp_tdata_row *er_ds = expExpression_createRow("o138", "def_sc", 0);
            netsnmp_tdata_row *or_ds = expObject_createRow("o138", "def_sc", 1, 0);
            netsnmp_tdata_row *er_dw = expExpression_createRow("o138", "def_wd", 0);
            netsnmp_tdata_row *or_dw = expObject_createRow("o138", "def_wd", 1, 0);
            struct expExpression *ed_s = er_ds ? (struct expExpression *)er_ds->data : NULL;
            struct expObject *od_s = or_ds ? (struct expObject *)or_ds->data : NULL;
            struct expExpression *ed_w = er_dw ? (struct expExpression *)er_dw->data : NULL;
            struct expObject *od_w = or_dw ? (struct expObject *)or_dw->data : NULL;
            static const oid inst1_oid[] = { 1, 3, 6, 1, 99, 138, 1, 1 };

            if (ed_s && od_s && ed_w && od_w && cli) {
                netsnmp_variable_list idx_o, idx_n, idx_i, *vr;

                ed_s->session = cli;
                ed_s->expValueType = EXPVALTYPE_INTEGER;
                ed_s->expDeltaInterval = 10;
                ed_s->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                strlcpy(ed_s->expExpression, "$1",
                        sizeof(ed_s->expExpression));
                od_s->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;
                od_s->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;
                memcpy(od_s->expObjectID, inst1_oid, sizeof(inst1_oid));
                od_s->expObjectID_len = OID_LENGTH(inst1_oid);

                expExpression_enable_deferred(ed_s);
                _t138_inst1 = 41;
                res = expValue_evaluateExpression(ed_s, NULL, 0);
                OK(res != NULL && res->val.integer && *res->val.integer == 41 &&
                   ed_s->oneshot_reg == 0,
                   "scalar GET before deferred oneshot fires populates samples");
                snmp_free_varbind(res);

                _t138_inst1 = 88;
                res = expValue_evaluateExpression(ed_s, NULL, 0);
                OK(res != NULL && res->val.integer && *res->val.integer == 41,
                   "subsequent scalar GET uses cached sample while alarm is active");
                snmp_free_varbind(res);
                expExpression_disable(ed_s);

                ed_w->session = cli;
                ed_w->expValueType = EXPVALTYPE_INTEGER;
                ed_w->expDeltaInterval = 10;
                ed_w->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                strlcpy(ed_w->expExpression, "$1",
                        sizeof(ed_w->expExpression));
                memcpy(ed_w->expPrefix, pfx_oid, sizeof(pfx_oid));
                ed_w->expPrefix_len = OID_LENGTH(pfx_oid);
                od_w->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                               EXP_OBJ_FLAG_OWILD | EXP_OBJ_FLAG_PREFIX;
                od_w->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;
                memcpy(od_w->expObjectID, pfx_oid, sizeof(pfx_oid));
                od_w->expObjectID_len = OID_LENGTH(pfx_oid);

                expExpression_enable_deferred(ed_w);
                _t138_inst1 = 42;
                memset(&idx_o, 0, sizeof(idx_o));
                memset(&idx_n, 0, sizeof(idx_n));
                memset(&idx_i, 0, sizeof(idx_i));
                snmp_set_var_typed_value(&idx_o, ASN_OCTET_STR, "o138", 4);
                snmp_set_var_typed_value(&idx_n, ASN_OCTET_STR, "def_wd", 6);
                snmp_set_var_typed_value(&idx_i, ASN_PRIV_IMPLIED_OBJECT_ID,
                                         NULL, 0);
                idx_o.next_variable = &idx_n;
                idx_n.next_variable = &idx_i;
                vr = expValueTable_getEntry(&idx_o, MODE_GETNEXT,
                                            COLUMN_EXPVALUEINTEGER32VAL);
                OK(vr != NULL && vr->val.integer && *vr->val.integer == 42 &&
                   ed_w->oneshot_reg == 0,
                   "wildcard GETNEXT before deferred oneshot fires populates samples");
                snmp_free_varbind(vr);
                snmp_reset_var_buffers(&idx_o);
                expExpression_disable(ed_w);
            }
            if (or_ds) expObject_removeEntry(or_ds);
            if (er_ds) expExpression_removeEntry(er_ds);
            if (or_dw) expObject_removeEntry(or_dw);
            if (er_dw) expExpression_removeEntry(er_dw);
        }

        /* 3. Parser, constants, aggregates, counter32, arraySection, string shift */
        {
            struct expExpression *ep = expExpression_createEntry("o138", "edge", 0);
            struct expObject *om = expObject_createEntry("o138", "edge", 1, 0);

            if (ep && om) {
                ep->expValueType = EXPVALTYPE_INTEGER;
                ep->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;

                strlcpy(ep->expExpression, "0. == .0", sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res != NULL && res->val.integer && *res->val.integer == 1,
                   "expValue parses RFC 2982 OID 0. as equal to .0");
                snmp_free_varbind(res);

                ep->expValueType = EXPVALTYPE_OID;
                strlcpy(ep->expExpression, "0.", sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res != NULL && res->type == ASN_OBJECT_ID &&
                   res->val_len == sizeof(oid) && res->val.objid[0] == 0,
                   "expValue parses 0. as 1-subidentifier OID {0}");
                snmp_free_varbind(res);

#ifdef EIGHTBIT_SUBIDS
                strlcpy(ep->expExpression, "1.300", sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res == NULL && ep->expErrorCode == EXPERRCODE_SYNTAX,
                   "expValue rejects > MAX_SUBID OID subidentifiers");
                strlcpy(ep->expExpression, ".1.300", sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res == NULL && ep->expErrorCode == EXPERRCODE_SYNTAX,
                   "expValue rejects > MAX_SUBID leading-dot OID subidentifiers");
                strlcpy(ep->expExpression, "300.1", sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res == NULL && ep->expErrorCode == EXPERRCODE_SYNTAX,
                   "expValue rejects > MAX_SUBID initial OID subidentifier");
#else
                strlcpy(ep->expExpression, "1.4294967295", sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res != NULL && res->type == ASN_OBJECT_ID &&
                   res->val_len == 2 * sizeof(oid) &&
                   res->val.objid[1] == 4294967295U,
                   "expValue parses 32-bit unsigned OID subidentifiers");
                snmp_free_varbind(res);
#endif

                ep->expValueType = EXPVALTYPE_INTEGER;
                {
                    const char *bad_oids[] = { ".", "..2", "1..2", "1.2.", "$", NULL };
                    int bi, all_bad = 1;

                    for (bi = 0; bad_oids[bi]; bi++) {
                        strlcpy(ep->expExpression, bad_oids[bi],
                                sizeof(ep->expExpression));
                        res = expValue_evaluateExpression(ep, NULL, 0);
                        if (res != NULL || ep->expErrorCode != EXPERRCODE_SYNTAX)
                            all_bad = 0;
                        snmp_free_varbind(res);
                    }
                    OK(all_bad, "expValue rejects malformed OIDs and bare $ as EXPERRCODE_SYNTAX");
                }

                strlcpy(ep->expExpression,
                        "stringBegins(\"abc\\\\\",\"abc\") && "
                        "(\"abc\\\\\" == \"abc\\\\\") && "
                        "(0xff == 255) && ('a' == 97) && ('\\n' == 10)",
                        sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res != NULL && res->val.integer && *res->val.integer == 1,
                   "expValue supports backslash escapes, hex 0xff, and char constants");
                snmp_free_varbind(res);

                strlcpy(ep->expExpression, "-2147483648 < -2147483647",
                        sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res != NULL && res->val.integer && *res->val.integer == 1,
                   "expValue parses INT32_MIN -2147483648 accurately");
                snmp_free_varbind(res);

                strlcpy(ep->expExpression,
                        "(4294967295 == 0xffffffff) && "
                        "(3000000000 > 2147483647) && "
                        "(5000000000 == 0x12a05f200) && "
                        "(18446744073709551615 == 0xffffffffffffffff) && "
                        "(- 2147483648 == -2147483648)",
                        sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res != NULL && res->val.integer && *res->val.integer == 1,
                   "expValue supports decimal constants above INT32_MAX");
                snmp_free_varbind(res);

                strlcpy(ep->expExpression, "1 + 18446744073709551616",
                        sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res == NULL && ep->expErrorCode == EXPERRCODE_SYNTAX,
                   "expValue rejects constants that do not fit in 64 bits");
                snmp_free_varbind(res);

                strlcpy(ep->expExpression, "1 + -", sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res == NULL && ep->expErrorCode == EXPERRCODE_SYNTAX &&
                   ep->expErrorIndex == 5,
                   "expValue final stack drain reports trailing unary - at index 5");
                snmp_free_varbind(res);

                /* Mixed Integer32 + Counter64 in aggregates */
                {
                    static const oid v1[] = { 1, 3, 6, 1, 99, 138, 5, 1 };
                    static const oid v2[] = { 1, 3, 6, 1, 99, 138, 5, 2 };
                    struct counter64 c64 = { 0, 100 };
                    long v10 = 10;

                    om->flags |= EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                                 EXP_OBJ_FLAG_OWILD;
                    om->expObjectID_len = 7;
                    memcpy(om->expObjectID, v1, 7 * sizeof(oid));
                    snmp_varlist_add_variable(&om->vars, v1, OID_LENGTH(v1),
                                              ASN_INTEGER,
                                              (const u_char *)&v10,
                                              sizeof(v10));
                    snmp_varlist_add_variable(&om->vars, v2, OID_LENGTH(v2),
                                              ASN_COUNTER64, &c64, sizeof(c64));
                    ep->expValueType = EXPVALTYPE_COUNTER64;
                    strlcpy(ep->expExpression, "sum($1)",
                            sizeof(ep->expExpression));
                    res = expValue_evaluateExpression(ep, NULL, 0);
                    OK(res != NULL && res->type == ASN_COUNTER64 &&
                       res->val.counter64 && res->val.counter64->high == 0 &&
                       res->val.counter64->low == 110,
                       "_expValue_evalAggregate promotes mixed 32-bit + Counter64 sum");
                    snmp_free_varbind(res);

                    {
                        static const oid ts_pfx[] = { 1, 3, 6, 1, 99, 138, 6 };
                        static const oid ts_v1[]  = { 1, 3, 6, 1, 99, 138, 6, 1 };
                        netsnmp_tdata_row *er_t =
                            expExpression_createRow("o138", "t_c64", 0);
                        netsnmp_tdata_row *or_t =
                            expObject_createRow("o138", "t_c64", 1, 0);
                        struct expExpression *et =
                            er_t ? (struct expExpression *)er_t->data : NULL;
                        struct expObject *ot =
                            or_t ? (struct expObject *)or_t->data : NULL;

                        if (et && ot) {
                            oid ts_sfx = 1;

                            et->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                            et->expValueType = EXPVALTYPE_COUNTER64;
                            strlcpy(et->expExpression,
                                    "average($1)+minimum($1)+maximum($1)",
                                    sizeof(et->expExpression));
                            ot->flags = EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                                        EXP_OBJ_FLAG_OWILD;
                            ot->expObjectID_len = OID_LENGTH(ts_pfx);
                            memcpy(ot->expObjectID, ts_pfx, sizeof(ts_pfx));
                            snmp_varlist_add_variable(&ot->vars, ts_v1,
                                                      OID_LENGTH(ts_v1),
                                                      ASN_INTEGER,
                                                      (const u_char *)&v10,
                                                      sizeof(v10));
                            res = expValue_evaluateExpression(et, &ts_sfx, 1);
                            snmp_free_varbind(res);
                            snmp_set_var_typed_value(ot->vars, ASN_COUNTER64,
                                                     &c64, sizeof(c64));
                            res = expValue_evaluateExpression(et, &ts_sfx, 1);
                            OK(res != NULL && res->type == ASN_COUNTER64 &&
                               res->val.counter64 &&
                               res->val.counter64->high == 0 &&
                               res->val.counter64->low == 165,
                               "_expValue_evalTemporal promotes mixed 32-bit + Counter64 samples");
                            snmp_free_varbind(res);
                        } else {
                            OK(0, "setup temporal mixed C64 test");
                        }
                        if (or_t) expObject_removeEntry(or_t);
                        if (er_t) expExpression_removeEntry(er_t);
                    }
                }

                ep->expValueType = EXPVALTYPE_COUNTER;
                strlcpy(ep->expExpression, "counter32(-1)",
                        sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res != NULL && res->type == ASN_COUNTER &&
                   res->val.integer && (uint32_t)*res->val.integer == 0xffffffffU,
                   "expValue counter32(-1) masks to 32-bit Unsigned cleanly");
                snmp_free_varbind(res);

                ep->expValueType = EXPVALTYPE_STRING;
                strlcpy(ep->expExpression, "arraySection(\"abcd\",2,2)",
                        sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res != NULL && res->type == ASN_OCTET_STR &&
                   res->val_len == 0,
                   "arraySection with start == end returns empty string per RFC 2982");
                snmp_free_varbind(res);

                strlcpy(ep->expExpression, "arraySection(\"abcd\",4,5)",
                        sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res != NULL && res->type == ASN_OCTET_STR &&
                   res->val_len == 1 && res->val.string[0] == 'd',
                   "arraySection(\"abcd\",4,5) returns final element 'd'");
                snmp_free_varbind(res);

                strlcpy(ep->expExpression, "arraySection(\"a\",0,2)",
                        sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res != NULL && res->type == ASN_OCTET_STR &&
                   res->val_len == 1 && res->val.string[0] == 'a',
                   "arraySection(\"a\",0,2) returns 'a' without premature empty clamp");
                snmp_free_varbind(res);

                strlcpy(ep->expExpression, "arraySection(\"abcd\",-1,2)",
                        sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res == NULL && ep->expErrorCode == EXPERRCODE_TYPE,
                   "arraySection rejects negative start index with EXPERRCODE_TYPE");
                snmp_free_varbind(res);

                strlcpy(ep->expExpression, "\"ab\" << 0xffffffff",
                        sizeof(ep->expExpression));
                res = expValue_evaluateExpression(ep, NULL, 0);
                OK(res != NULL && res->type == ASN_OCTET_STR &&
                   res->val_len == 2 && res->val.string[0] == 0 &&
                   res->val.string[1] == 0,
                   "OCTET STRING << large uint32 zeroes cleanly instead of ILP32 wrap");
                snmp_free_varbind(res);
            }
        }

        if (cli)
            snmp_close(cli);
        if (srv)
            snmp_close(srv);
    }

    /* store_expETable / store_expOTable skip unvalidated rows */
    {
        netsnmp_tdata_row *unval_e = expExpression_createRow("o138", "inv_st", 0);
        netsnmp_tdata_row *unval_o = expObject_createRow("o138", "inv_st", 1, 0);

        OK(store_expETable(0, 0, NULL, NULL) == SNMPERR_SUCCESS &&
           store_expOTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS,
           "store_expETable/store_expOTable skip unvalidated rows without error");
        if (unval_o)
            expObject_removeEntry(unval_o);
        if (unval_e)
            expExpression_removeEntry(unval_e);
    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
    {
        netsnmp_tdata_row *er_di = expExpression_createRow("o138", "di_set", 0);
        struct expExpression *e_di = er_di ? (struct expExpression *)er_di->data : NULL;

        if (e_di) {
            static const oid exp_tbl_oid[] = { 1, 3, 6, 1, 2, 1, 90, 1, 2, 1 };
            netsnmp_subtree *exp_sub =
                netsnmp_subtree_find(exp_tbl_oid, OID_LENGTH(exp_tbl_oid),
                                     NULL, "");
            netsnmp_mib_handler *h =
                (exp_sub && exp_sub->reginfo) ?
                netsnmp_find_handler_by_name(exp_sub->reginfo,
                                             "expExpressionTable") : NULL;
            netsnmp_agent_request_info *reqinfo =
                SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
            netsnmp_request_info *req =
                SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            netsnmp_table_request_info *tinfo =
                SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
            netsnmp_agent_session asp;
            netsnmp_pdu *spdu;
            netsnmp_variable_list vb;
            long val = 60;

            if (h && exp_sub->reginfo) {
                memset(&asp, 0, sizeof(asp));
                spdu = snmp_pdu_create(SNMP_MSG_SET);
                if (spdu) {
#if !defined(NETSNMP_DISABLE_SNMPV2C)
                    spdu->version = SNMP_VERSION_2c;
                    spdu->community = (u_char *)strdup("public");
                    spdu->community_len = 6;
#elif !defined(NETSNMP_DISABLE_SNMPV1)
                    spdu->version = SNMP_VERSION_1;
                    spdu->community = (u_char *)strdup("public");
                    spdu->community_len = 6;
#elif !defined(NETSNMP_DISABLE_SNMPV3)
                    spdu->version = SNMP_VERSION_3;
                    spdu->securityModel = SNMP_SEC_MODEL_USM;
                    spdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    spdu->securityName = strdup("u138");
                    spdu->securityNameLen = 4;
#endif
                    asp.pdu = spdu;
                    reqinfo->asp = &asp;
                }
                e_di->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                tinfo->colnum = COLUMN_EXPEXPRESSIONDELTAINTERVAL;
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o138", 4);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "di_set", 6);
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
                _t138_insert_tdata_row(req, er_di);
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_typed_integer(&vb, ASN_INTEGER, val);
                req->requestvb = &vb;
                req->agent_req_info = reqinfo;

                reqinfo->mode = MODE_SET_COMMIT;
                h->access_method(h, exp_sub->reginfo, reqinfo, req);
                OK(e_di->expDeltaInterval == 60 && e_di->alarm != 0,
                   "expExpressionDeltaInterval SET 0->60 starts sampling alarm");

                val = 0;
                *vb.val.integer = val;
                req->processed = 0;
                req->status = SNMP_ERR_NOERROR;
                h->access_method(h, exp_sub->reginfo, reqinfo, req);
                OK(e_di->expDeltaInterval == 0 && e_di->alarm == 0 &&
                   e_di->oneshot_reg == 0,
                   "expExpressionDeltaInterval SET 60->0 stops sampling alarm");

                reqinfo->asp = NULL;
                if (spdu)
                    snmp_free_pdu(spdu);
                snmp_reset_var_buffers(&vb);
            } else {
                OK(0, "found expExpressionTable handler for deltaInterval test");
            }
            snmp_free_varbind(tinfo->indexes);
            free(tinfo);
            netsnmp_free_request_data_sets(req);
            free(req);
            free(reqinfo);
            expExpression_removeEntry(er_di);
        }
    }
#endif

#ifndef NETSNMP_DISABLE_SNMPV3
    /* parse_expression "-u ..." tracks EXP_FLAG_OWN_SESSION cleanly */
    {
        netsnmp_session *borrowed =
            netsnmp_iquery_session("bor_u", SNMP_VERSION_3,
                                   SNMP_SEC_MODEL_USM, SNMP_SEC_LEVEL_NOAUTH,
                                   NULL, 0);
        char e_u_line[] = "-u own_u exp_u_sess 1 + 2";
        struct expExpression *eu;
        netsnmp_tdata_row *ru, *rbor;

        parse_expression("expression", e_u_line);
        eu = expExpression_getEntry("snmpd.conf", "exp_u_sess");
        OK(eu != NULL && (eu->flags & EXP_FLAG_OWN_SESSION) &&
           eu->session != NULL,
           "parse_expression -u records EXP_FLAG_OWN_SESSION");
        for (ru = netsnmp_tdata_row_first(expr_table_data); ru;
             ru = netsnmp_tdata_row_next(expr_table_data, ru)) {
            if (ru->data == eu)
                break;
        }
        if (ru)
            expExpression_removeEntry(ru);

        rbor = expExpression_createRow("o138", "bor_row", 0);
        if (rbor && rbor->data && borrowed) {
            struct expExpression *eb = (struct expExpression *)rbor->data;
            eb->session = borrowed;
            eb->flags &= ~EXP_FLAG_OWN_SESSION;
            expExpression_removeEntry(rbor);
            OK(borrowed->version == SNMP_VERSION_3,
               "expExpression_removeEntry preserves borrowed !EXP_FLAG_OWN_SESSION");
        } else if (rbor) {
            expExpression_removeEntry(rbor);
        }
        if (borrowed)
            snmp_close(borrowed);
    }
#endif

    /* parse_expression handles 0x hex constants and '\'' char literals including '"' */
    {
        char e_lit[] = "exp_lit 0x1f + '\"' + 'a'";
        struct expExpression *el;
        netsnmp_tdata_row *rl;

        parse_expression("expression", e_lit);
        el = expExpression_getEntry("snmpd.conf", "exp_lit");
        OK(el != NULL &&
           strcmp(el->expExpression, "0x1f + '\"' + 'a'") == 0,
           "parse_expression preserves 0x hex and char constants cleanly");
        if (el) {
            netsnmp_variable_list *res;

            strlcpy(el->expExpression, "   ", sizeof(el->expExpression));
            res = expValue_evaluateExpression(el, NULL, 0);
            OK(res == NULL && el->expErrorCode == EXPERRCODE_SYNTAX,
               "expValue reports EXPERRCODE_SYNTAX for whitespace-only expression");
            snmp_free_varbind(res);
        }
        for (rl = netsnmp_tdata_row_first(expr_table_data); rl;
             rl = netsnmp_tdata_row_next(expr_table_data, rl)) {
            if (rl->data == el) {
                expExpression_removeEntry(rl);
                break;
            }
        }
    }

    {
        char e_nobody[] = "exp_nobody   ";

        parse_expression("expression", e_nobody);
        OK(expExpression_getEntry("snmpd.conf", "exp_nobody") == NULL,
           "parse_expression rejects expression without body");
    }

#ifndef NETSNMP_DISABLE_MIB_LOADING
    {
        oid probe_oid[MAX_OID_LEN];
        size_t probe_len = MAX_OID_LEN;

        if (snmp_parse_oid("SNMPv2-MIB::sysUpTime.0", probe_oid, &probe_len)) {
            char e_submod[] = "exp_submod sysUpTime.0-SNMPv2-MIB::sysUpTime.0";
            struct expExpression *es;
            netsnmp_tdata_row *rs;

            parse_expression("expression", e_submod);
            es = expExpression_getEntry("snmpd.conf", "exp_submod");
            OK(es != NULL && strcmp(es->expExpression, "$1-$2") == 0,
               "parse_expression splits oid.0-MODULE::oid cleanly");
            for (rs = netsnmp_tdata_row_first(expr_table_data); rs;
                 rs = netsnmp_tdata_row_next(expr_table_data, rs)) {
                if (rs->data == es) {
                    expExpression_removeEntry(rs);
                    break;
                }
            }
        }
    }
#endif

#ifndef NETSNMP_NO_WRITE_SUPPORT
    /* Out-of-order expObject before expExpression SET syncs expPrefix */
    {
        static const oid w_oid[] = { 1, 3, 6, 1, 2, 1, 2, 2, 1, 10 };
        netsnmp_tdata_row *or_oo = expObject_createRow("o138", "ooo", 1, 0);
        netsnmp_tdata_row *er_oo = expExpression_createRow("o138", "ooo", 0);

        if (or_oo && or_oo->data && er_oo && er_oo->data) {
            static const oid exp_tbl_oid[] = { 1, 3, 6, 1, 2, 1, 90, 1, 2, 1 };
            netsnmp_subtree *exp_sub =
                netsnmp_subtree_find(exp_tbl_oid, OID_LENGTH(exp_tbl_oid),
                                     NULL, "");
            netsnmp_mib_handler *h =
                (exp_sub && exp_sub->reginfo) ?
                netsnmp_find_handler_by_name(exp_sub->reginfo,
                                             "expExpressionTable") : NULL;
            struct expObject *oo = (struct expObject *)or_oo->data;
            struct expExpression *ee = (struct expExpression *)er_oo->data;
            netsnmp_agent_request_info *reqinfo =
                SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
            netsnmp_request_info *req =
                SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            netsnmp_table_request_info *tinfo =
                SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
            netsnmp_variable_list vb;
            long val = RS_CREATEANDGO;

            if (h && exp_sub->reginfo) {
                memcpy(oo->expObjectID, w_oid, sizeof(w_oid));
                oo->expObjectID_len = OID_LENGTH(w_oid);
                oo->flags = EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                            EXP_OBJ_FLAG_OWILD;
                tinfo->colnum = COLUMN_EXPEXPRESSIONENTRYSTATUS;
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o138", 4);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "ooo", 3);
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
                _t138_insert_tdata_row(req, er_oo);
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_typed_integer(&vb, ASN_INTEGER, val);
                req->requestvb = &vb;
                req->agent_req_info = reqinfo;
                reqinfo->mode = MODE_SET_COMMIT;
                h->access_method(h, exp_sub->reginfo, reqinfo, req);

                OK((oo->flags & EXP_OBJ_FLAG_PREFIX) &&
                   ee->expPrefix_len == OID_LENGTH(w_oid),
                   "creating/activating expExpression after expObject syncs expPrefix");

                snmp_reset_var_buffers(&vb);
            } else {
                OK(0, "found expExpressionTable handler for prefix sync test");
            }
            snmp_free_varbind(tinfo->indexes);
            free(tinfo);
            netsnmp_free_request_data_sets(req);
            free(req);
            free(reqinfo);
        }
        if (or_oo)
            expObject_removeEntry(or_oo);
        if (er_oo)
            expExpression_removeEntry(er_oo);
    }
#endif

    /* Bitwise XOR '^' must not collide with ops['|'-10] (||) after init_expValue */
    {
        netsnmp_tdata_row *er_x = expExpression_createRow("o138", "xor_t", 0);
        struct expExpression *ex = er_x ? (struct expExpression *)er_x->data : NULL;

        if (ex) {
            netsnmp_variable_list *rx;

            init_expValue();
            ex->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
            ex->expValueType = EXPVALTYPE_INTEGER;

            strlcpy(ex->expExpression, "5 ^ 3", sizeof(ex->expExpression));
            rx = expValue_evaluateExpression(ex, NULL, 0);
            OK(rx != NULL && rx->type == ASN_INTEGER && rx->val.integer &&
               *rx->val.integer == 6,
               "expValue evaluates 5 ^ 3 == 6 after init_expValue");
            snmp_free_varbind(rx);

            strlcpy(ex->expExpression, "1 ^ 2 | 3", sizeof(ex->expExpression));
            rx = expValue_evaluateExpression(ex, NULL, 0);
            OK(rx != NULL && rx->type == ASN_INTEGER && rx->val.integer &&
               *rx->val.integer == 3,
               "expValue evaluates 1 ^ 2 | 3 == 3");
            snmp_free_varbind(rx);

            ex->expValueType = EXPVALTYPE_STRING;
            strlcpy(ex->expExpression, "\"ab\" ^ \"bc\"", sizeof(ex->expExpression));
            rx = expValue_evaluateExpression(ex, NULL, 0);
            OK(rx != NULL && rx->type == ASN_OCTET_STR && rx->val_len == 2 &&
               rx->val.string[0] == ('a' ^ 'b') &&
               rx->val.string[1] == ('b' ^ 'c'),
               "expValue evaluates OCTET STRING bitwise XOR");
            snmp_free_varbind(rx);

            expExpression_removeEntry(er_x);
        }
    }

#ifndef EIGHTBIT_SUBIDS
    /* MODE_GETNEXT with unparseable owner (> 255) must not seek backwards */
    {
        static const oid col_oid_before[] = {
            1, 3, 6, 1, 2, 1, 90, 1, 3, 1, 1, 5, 1, 300
        };
        static const oid col_oid_after[] = {
            1, 3, 6, 1, 2, 1, 90, 1, 3, 1, 1, 5, 33, 300
        };
        netsnmp_tdata_row *er_gn = expExpression_createRow("o138", "gn_oob", 0);

        if (er_gn && er_gn->data) {
            struct expExpression *eg = (struct expExpression *)er_gn->data;
            netsnmp_subtree *vt_sub;
            netsnmp_agent_request_info reqinfo;
            netsnmp_request_info req;
            netsnmp_table_request_info *ti = NULL;
            netsnmp_variable_list vb;
            oid dummy_base[] = { 1, 3, 6, 1, 2, 1, 90, 1, 3, 1 };
            int fwd_ok = 0, end_ok = 0;

            strlcpy(eg->expExpression, "7", sizeof(eg->expExpression));
            eg->expValueType = EXPVALTYPE_INTEGER;
            eg->flags |= EXP_FLAG_ACTIVE | EXP_FLAG_VALID;

            vt_sub = netsnmp_subtree_find(dummy_base, OID_LENGTH(dummy_base),
                                          NULL, "");
            OK(vt_sub != NULL && vt_sub->reginfo != NULL &&
               vt_sub->reginfo->handler != NULL,
               "found registered expValueTable handler");
            if (vt_sub && vt_sub->reginfo && vt_sub->reginfo->handler) {
                memset(&reqinfo, 0, sizeof(reqinfo));
                memset(&req, 0, sizeof(req));
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_objid(&vb, col_oid_before,
                                   OID_LENGTH(col_oid_before));
                vb.type = ASN_NULL;
                req.requestvb = &vb;
                req.agent_req_info = &reqinfo;
                reqinfo.mode = MODE_GETNEXT;
                netsnmp_call_handler(vt_sub->reginfo->handler, vt_sub->reginfo,
                                     &reqinfo, &req);
                ti = netsnmp_extract_table_info(&req);
                if (ti != NULL && vb.type == ASN_INTEGER)
                    fwd_ok = 1;
                snmp_reset_var_buffers(&vb);
                netsnmp_free_request_data_sets(&req);
                netsnmp_free_agent_data_sets(&reqinfo);

                memset(&reqinfo, 0, sizeof(reqinfo));
                memset(&req, 0, sizeof(req));
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_objid(&vb, col_oid_after,
                                   OID_LENGTH(col_oid_after));
                vb.type = ASN_NULL;
                req.requestvb = &vb;
                req.agent_req_info = &reqinfo;
                reqinfo.mode = MODE_GETNEXT;
                netsnmp_call_handler(vt_sub->reginfo->handler, vt_sub->reginfo,
                                     &reqinfo, &req);

                ti = netsnmp_extract_table_info(&req);
                if (ti != NULL && ti->colnum == 6 && vb.type == ASN_PRIV_RETRY)
                    end_ok = 1;
                OK(fwd_ok && end_ok,
                   "expValueTable MODE_GETNEXT with >255 index returns ENDOFMIBVIEW without backward seek");

                snmp_reset_var_buffers(&vb);
                netsnmp_free_request_data_sets(&req);
                netsnmp_free_agent_data_sets(&reqinfo);
            }
            expExpression_removeEntry(er_gn);
        }
    }
#endif /* !EIGHTBIT_SUBIDS */

    shutdown_expExpression();
    shutdown_expObject();
    OK(expr_table_data != NULL && expObject_table_data != NULL,
       "core shutdown preserves expression and object containers while tables hold refs");

    {
        netsnmp_tdata_row *er_err = expExpression_createRow("o138", "er_tinfo", 0);
        struct expExpression *ee = er_err ? (struct expExpression *)er_err->data : NULL;

        if (ee) {
            static const oid err_tbl_oid[] = { 1, 3, 6, 1, 2, 1, 90, 1, 2, 2 };
            netsnmp_subtree *err_sub =
                netsnmp_subtree_find(err_tbl_oid, OID_LENGTH(err_tbl_oid),
                                     NULL, "");
            netsnmp_mib_handler *h =
                (err_sub && err_sub->reginfo) ?
                netsnmp_find_handler_by_name(err_sub->reginfo,
                                             "expErrorTable") : NULL;
            netsnmp_agent_request_info *reqinfo =
                SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
            netsnmp_request_info *req =
                SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            netsnmp_variable_list vb;

            ee->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
            ee->expErrorCount = 1;
            memset(&vb, 0, sizeof(vb));
            req->requestvb = &vb;
            req->agent_req_info = reqinfo;
            reqinfo->mode = MODE_GET;
            netsnmp_request_add_list_data(
                req, netsnmp_create_data_list(TABLE_CONTAINER_ROW,
                                              er_err, NULL));
            if (h && err_sub->reginfo)
                h->access_method(h, err_sub->reginfo, reqinfo, req);
            OK(h != NULL && req->status == SNMP_ERR_GENERR && req->processed,
               "expErrorTable_handler guards NULL table info cleanly");
            snmp_reset_var_buffers(&vb);
            netsnmp_free_request_data_sets(req);
            free(req);
            free(reqinfo);
            expExpression_removeEntry(er_err);
        }
    }

    {
        netsnmp_tdata_row *er_rp = expExpression_createRow("o138", "er_rp", 0);
        struct expExpression *ep =
            er_rp ? (struct expExpression *)er_rp->data : NULL;

        if (ep) {
            netsnmp_variable_list *res;

            strlcpy(ep->expExpression, "1+2)", sizeof(ep->expExpression));
            ep->expValueType = EXPVALTYPE_COUNTER;
            ep->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
            res = expValue_evaluateExpression(ep, NULL, 0);
            OK(res == NULL && ep->expErrorCode == EXPERRCODE_PARENTHESIS &&
               ep->expErrorIndex == 4,
               "expValue reports EXPERRCODE_PARENTHESIS for unmatched closing paren");
            snmp_free_varbind(res);
            expExpression_removeEntry(er_rp);
        }
    }

    {
        netsnmp_tdata_row *or_cd = expObject_createRow("o138", "or_cd", 1, 0);
        struct expObject *oc = or_cd ? (struct expObject *)or_cd->data : NULL;

        OK(oc != NULL && oc->expObjCond_len == 2 &&
           oc->expObjCond[0] == 0 && oc->expObjCond[1] == 0,
           "expObject_createRow initializes expObjConditional to zeroDotZero");
        expObject_removeEntry(or_cd);
    }

    /* Samples must be discarded if the expression changes during a query */
    {
        static const oid val_oid[] = { 1, 3, 6, 1, 99, 138, 1, 1 };
        netsnmp_session *srv = NULL, *cli = NULL, *srv2;
        netsnmp_tdata_row *er = expExpression_createRow("o138", "edit", 0);
        netsnmp_tdata_row *or = expObject_createRow("o138", "edit", 1, 0);
        struct expExpression *ee = er ? (struct expExpression *)er->data : NULL;
        struct expObject *oe = or ? (struct expObject *)or->data : NULL;

        _t138_open_callback_pair(&srv2, &cli);
        if (cli)
            snmp_close(cli);
        cli = NULL;
        if (srv2) {
            srv = srv2;
            srv->callback = _t138_edit_srv_cb;
            cli = netsnmp_callback_open(srv->local_port, NULL, NULL, NULL);
        }
        if (ee && oe && cli) {
            cli->timeout = 50000;
            cli->retries = 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
            cli->version = SNMP_VERSION_2c;
            free(cli->community);
            cli->community = (u_char *)strdup("public");
            cli->community_len = 6;
#endif
            strlcpy(ee->expExpression, "$1", sizeof(ee->expExpression));
            ee->session = cli;
            ee->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
            memcpy(oe->expObjectID, val_oid, sizeof(val_oid));
            oe->expObjectID_len = OID_LENGTH(val_oid);
            memcpy(oe->expObjCond, val_oid, sizeof(val_oid));
            oe->expObjCond_len = OID_LENGTH(val_oid);
            oe->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;
            oe->flags = EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;

            _t138_edit_exp = ee;
            _t138_edit_mode = 1;
            _t138_edit_calls = 0;
            expObject_getData(ee, oe);
            OK(_t138_edit_calls == 1 && oe->vars == NULL,
               "expObject_getData discards samples of a modified expression");

            _t138_edit_mode = 2;
            _t138_edit_calls = 0;
            netsnmp_query_set_default_session(cli);
            expObject_getData(ee, oe);
            netsnmp_query_set_default_session(NULL);
            OK(_t138_edit_calls == 1 && oe->vars == NULL,
               "expObject_getData stops if the owner session disappears");

            ee->session = cli;
            _t138_edit_mode = 0;
            expObject_getData(ee, oe);
            OK(oe->vars != NULL, "expObject_getData stores unmodified samples");

            /* A request received during a sample is not a recursion */
            memcpy(ee->expPrefix, val_oid, sizeof(val_oid) - sizeof(oid));
            ee->expPrefix_len = OID_LENGTH(val_oid) - 1;
            ee->expValueType = EXPVALTYPE_INTEGER;
            memcpy(oe->expObjectID, ee->expPrefix, sizeof(val_oid));
            oe->expObjectID_len = ee->expPrefix_len;
            oe->expObjCond_len = 0;
            oe->flags |= EXP_OBJ_FLAG_OWILD;
            ee->alarm = 0x7fffffff;
            _t138_inst1 = 21;
            expExpression_getData(ee->alarm, ee);
            _t138_inst1 = 22;
            _t138_edit_mode = 3;
            _t138_edit_calls = 0;
            _t138_poll_get = _t138_poll_next = -1;
            expExpression_getData(ee->alarm, ee);
            _t138_edit_mode = 0;
            OK(_t138_edit_calls >= 2 && ee->expErrorCount == 0 &&
               oe->vars && oe->vars->val.integer &&
               *oe->vars->val.integer == 22,
               "a request received during a sample does not discard the sample");
            OK((_t138_poll_get == 21 || _t138_poll_get == 22) &&
               _t138_poll_next == _t138_poll_get,
               "a request received during a sample reports a sampled value");
            OKF(!(ee->flags & (EXP_FLAG_EVALUATING | EXP_FLAG_REC_HIT)),
                ("flags %#lx, get %d, next %d", ee->flags, _t138_poll_get,
                 _t138_poll_next));

            /* The first delta after reactivation needs two new samples. */
            oe->expObjectSampleType = EXPSAMPLETYPE_DELTA;
            expExpression_getData(ee->alarm, ee);
            expExpression_getData(ee->alarm, ee);
            OK(oe->vars && oe->old_vars, "collected two samples");
            expExpression_clearSamples(ee);
            OK(!oe->vars && !oe->old_vars,
               "expExpression_clearSamples removes all samples");
            expExpression_getData(ee->alarm, ee);
            OK(oe->vars && !oe->old_vars,
               "the first sample after reactivation has no predecessor");
            oe->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;

            /* Requests for unknown instances must not consume memory. */
            {
                oid bad[] = { 77 }, good[] = { 1 };
                netsnmp_variable_list *v;

                strlcpy(ee->expExpression, "average(1)+$1",
                        sizeof(ee->expExpression));
                expExpression_resetTemporal(ee);
                v = expValue_evaluateExpressionCached(ee, bad, 1);
                OK(!v && !ee->temp_samples,
                   "no temporal sample is stored for an unknown instance");
                snmp_free_varbind(v);
                v = expValue_evaluateExpressionCached(ee, good, 1);
                OK(v && ee->temp_samples && !ee->temp_samples->next,
                   "a temporal sample is stored for an existing instance");
                snmp_free_varbind(v);
                expExpression_resetTemporal(ee);
                strlcpy(ee->expExpression, "$1", sizeof(ee->expExpression));
            }

            /* Without previous sample there is nothing to report */
            ee->alarm = 0;
            _t138_edit_mode = 3;
            _t138_poll_get = _t138_poll_next = -1;
            expExpression_getData(0, ee);
            _t138_edit_mode = 0;
            OK(_t138_poll_get == -1 && _t138_poll_next == -1 &&
               ee->expErrorCount == 0 && oe->vars != NULL,
               "a request does not affect a concurrent on-demand evaluation");
            _t138_inst1 = 10;
            ee->session = NULL;
        } else {
            OK(0, "setup expression modification test");
        }
        _t138_edit_exp = NULL;
        if (or)
            expObject_removeEntry(or);
        if (er)
            expExpression_removeEntry(er);
        if (cli)
            snmp_close(cli);
        if (srv)
            snmp_close(srv);
    }

    /* An active row without expression must be skipped without error */
    {
        netsnmp_tdata_row *er = expExpression_createRow("o138", "noexpr", 0);
        struct expExpression *ee = er ? (struct expExpression *)er->data : NULL;
        static const oid zero_inst[] = { 0, 0, 0 };
        netsnmp_variable_list io, in, ii, *res;

        if (ee) {
            ee->expValueType = EXPVALTYPE_UNSIGNED;
            ee->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID | EXP_FLAG_FIXED;
            memset(&io, 0, sizeof(io));
            memset(&in, 0, sizeof(in));
            memset(&ii, 0, sizeof(ii));
            snmp_set_var_typed_value(&io, ASN_OCTET_STR, "o138", 4);
            snmp_set_var_typed_value(&in, ASN_OCTET_STR, "noexpr", 6);
            snmp_set_var_typed_value(&ii, ASN_PRIV_IMPLIED_OBJECT_ID,
                                     zero_inst, sizeof(zero_inst));
            io.next_variable = &in;
            in.next_variable = &ii;
            res = expValueTable_getEntry(&io, MODE_GET,
                                         COLUMN_EXPVALUEUNSIGNED32VAL);
            OK(res == NULL && ee->expErrorCount == 0,
               "expValueTable_getEntry skips an empty expression silently");
            snmp_free_varbind(res);
            snmp_reset_var_buffers(&io);
            expExpression_removeEntry(er);
        }
    }

    /* DWILD set without expPrefix_len must skip discont query, not drop new_vars */
    {
        static const oid val_oid[] = { 1, 3, 6, 1, 99, 138, 1, 1 };
        static const oid dd_local[] = { 1, 3, 6, 1, 99, 138, 18, 1 };
        netsnmp_session *srv_dw = NULL, *cli_dw = NULL;
        netsnmp_tdata_row *er_dw = expExpression_createRow("o138", "dw_nopfx", 0);
        netsnmp_tdata_row *or_dw = expObject_createRow("o138", "dw_nopfx", 1, 0);
        struct expExpression *ed = er_dw ? (struct expExpression *)er_dw->data : NULL;
        struct expObject *od = or_dw ? (struct expObject *)or_dw->data : NULL;

        _t138_open_callback_pair(&srv_dw, &cli_dw);
        if (ed && od && cli_dw) {
            strlcpy(ed->expExpression, "$1", sizeof(ed->expExpression));
            ed->expValueType = EXPVALTYPE_UNSIGNED;
            ed->session = cli_dw;
            ed->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID;

            memcpy(od->expObjectID, val_oid, sizeof(val_oid));
            od->expObjectID_len = OID_LENGTH(val_oid);
            memcpy(od->expObjDeltaD, dd_local, sizeof(dd_local));
            od->expObjDeltaD_len = OID_LENGTH(dd_local);
            od->expObjectSampleType = EXPSAMPLETYPE_DELTA;
            od->flags = EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                        EXP_OBJ_FLAG_DDISC | EXP_OBJ_FLAG_DWILD;

            expObject_getData(ed, od);
            expObject_getData(ed, od);
            OK(od->vars != NULL && od->old_vars != NULL && od->dvars == NULL,
               "expObject_getData keeps sampling when DWILD lacks expPrefix_len");
        } else {
            OK(0, "setup DWILD without expPrefix_len test");
        }
        if (or_dw)
            expObject_removeEntry(or_dw);
        if (er_dw)
            expExpression_removeEntry(er_dw);
        if (cli_dw)
            snmp_close(cli_dw);
        if (srv_dw)
            snmp_close(srv_dw);
    }

    /* sum($1) keeps expPrefix empty, walks wildcard object, and returns scalar */
    {
        static const oid pfx_oid[] = { 1, 3, 6, 1, 99, 138, 1 };
        static const oid cw_pfx[]  = { 1, 3, 6, 1, 99, 138, 4 };
        static const oid zero_inst[] = { 0, 0, 0 };
        netsnmp_session *srv_s = NULL, *cli_s = NULL;
        netsnmp_tdata_row *er_s = expExpression_createRow("o138", "sum_s", 0);
        netsnmp_tdata_row *or_s1 = expObject_createRow("o138", "sum_s", 1, 0);
        netsnmp_tdata_row *or_s2 = expObject_createRow("o138", "sum_s", 2, 0);
        struct expExpression *es = er_s ? (struct expExpression *)er_s->data : NULL;
        struct expObject *os1 = or_s1 ? (struct expObject *)or_s1->data : NULL;
        struct expObject *os2 = or_s2 ? (struct expObject *)or_s2->data : NULL;

        _t138_open_callback_pair(&srv_s, &cli_s);
        if (es && os1 && os2 && cli_s) {
            netsnmp_variable_list idx_own, idx_name, idx_inst;
            netsnmp_variable_list *res;
            int saved_inst1 = _t138_inst1;
            int saved_inst2 = _t138_inst2;
            int saved_cw    = _t138_cwild_val;

            _t138_inst1 = 15;
            _t138_inst2 = 27;
            _t138_cwild_val = 1;

            strlcpy(es->expExpression, "sum($1)", sizeof(es->expExpression));
            es->expValueType = EXPVALTYPE_UNSIGNED;
            es->session = cli_s;
            es->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID;

            memcpy(os1->expObjectID, pfx_oid, sizeof(pfx_oid));
            os1->expObjectID_len = OID_LENGTH(pfx_oid);
            os1->flags = EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                         EXP_OBJ_FLAG_OWILD;

            expExpression_updatePrefix("o138", "sum_s");
            OK(es->expPrefix_len == 0 && !(os1->flags & EXP_OBJ_FLAG_PREFIX),
               "sum($1) leaves expExpressionPrefix empty");

            /* A quote in a character constant does not start a string. */
            strlcpy(es->expExpression, "('\"' == 34) * $1",
                    sizeof(es->expExpression));
            expExpression_updatePrefix("o138", "sum_s");
            OK(es->expPrefix_len == OID_LENGTH(pfx_oid),
               "expExpressionPrefix is set if a constant contains a quote");
            strlcpy(es->expExpression, "sum($1)", sizeof(es->expExpression));
            expExpression_updatePrefix("o138", "sum_s");

            expExpression_getData(0, es);
            res = expValue_evaluateExpression(es, NULL, 0);
            OK(res != NULL && res->val.integer && *res->val.integer == 42,
               "sum($1) walks wildcard object and sums all instances without expPrefix");
            snmp_free_varbind(res);

            /* Scalar expValueTable GETNEXT/GET uses .0.0 when expPrefix is empty */
            memset(&idx_own, 0, sizeof(idx_own));
            memset(&idx_name, 0, sizeof(idx_name));
            memset(&idx_inst, 0, sizeof(idx_inst));
            snmp_set_var_typed_value(&idx_own, ASN_OCTET_STR, "o138", 4);
            snmp_set_var_typed_value(&idx_name, ASN_OCTET_STR, "sum_s", 5);
            snmp_set_var_typed_value(&idx_inst, ASN_PRIV_IMPLIED_OBJECT_ID,
                                     (const u_char *)zero_inst,
                                     sizeof(zero_inst));
            idx_own.next_variable = &idx_name;
            idx_name.next_variable = &idx_inst;
            res = expValueTable_getEntry(&idx_own, MODE_GET,
                                         COLUMN_EXPVALUEUNSIGNED32VAL);
            OK(res != NULL && res->val.integer && *res->val.integer == 42,
               "expValueTable serves scalar .0.0 for sum($1) wildcard expression");
            snmp_free_varbind(res);
            snmp_reset_var_buffers(&idx_own);

            /* CWILD on sum($1) matches walked instance suffixes */
            memcpy(os1->expObjCond, cw_pfx, sizeof(cw_pfx));
            os1->expObjCond_len = OID_LENGTH(cw_pfx);
            os1->flags |= EXP_OBJ_FLAG_CWILD;
            expExpression_getData(0, es);
            res = expValue_evaluateExpression(es, NULL, 0);
            OK(res != NULL && res->val.integer && *res->val.integer == 15,
               "sum($1) applies CWILD condition per walked suffix without expPrefix");
            snmp_free_varbind(res);
            os1->flags &= ~EXP_OBJ_FLAG_CWILD;

            /* Empty wildcard expObjectID without expPrefix must not walk "." */
            {
                netsnmp_tdata_row *ewr = expExpression_createRow("o138", "sum0", 0);
                netsnmp_tdata_row *owr = expObject_createRow("o138", "sum0", 1, 0);
                struct expExpression *ew =
                    ewr ? (struct expExpression *)ewr->data : NULL;
                struct expObject *ow =
                    owr ? (struct expObject *)owr->data : NULL;

                if (ew && ow) {
                    strlcpy(ew->expExpression, "sum($1)",
                            sizeof(ew->expExpression));
                    ew->expValueType = EXPVALTYPE_UNSIGNED;
                    ew->session = cli_s;
                    ew->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                    ow->expObjectID_len = 0;
                    ow->flags = EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                                EXP_OBJ_FLAG_OWILD;
                    expExpression_updatePrefix("o138", "sum0");
                    _t138_walk_calls = 0;
                    expExpression_getData(0, ew);
                    OK(_t138_walk_calls == 0 && ow->vars == NULL,
                       "expObject_getData skips wildcard walk on empty expObjectID");

                    strlcpy(ew->expExpression, "exists(sum($1))",
                            sizeof(ew->expExpression));
                    res = expValue_evaluateExpression(ew, NULL, 0);
                    OK(res != NULL && res->type == ASN_UNSIGNED &&
                       res->val.integer && *res->val.integer == 0,
                       "exists(sum($1)) returns 0 when sum($1) has no instances");
                    snmp_free_varbind(res);

                    strlcpy(ew->expExpression, "exists(average(sum($1)))",
                            sizeof(ew->expExpression));
                    res = expValue_evaluateExpression(ew, NULL, 0);
                    OK(res != NULL && res->type == ASN_UNSIGNED &&
                       res->val.integer && *res->val.integer == 0,
                       "average(sum($1)) propagates ASN_PRIV_MISSING cleanly");
                    snmp_free_varbind(res);
                }
                if (owr)
                    expObject_removeEntry(owr);
                if (ewr)
                    expExpression_removeEntry(ewr);
            }

            /* Mixed sum($1)+$2 chooses $2 as expExpressionPrefix, not $1 */
            strlcpy(es->expExpression, "sum($1)+$2", sizeof(es->expExpression));
            memcpy(os2->expObjectID, cw_pfx, sizeof(cw_pfx));
            os2->expObjectID_len = OID_LENGTH(cw_pfx);
            os2->flags = EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                         EXP_OBJ_FLAG_OWILD;
            expExpression_updatePrefix("o138", "sum_s");
            OK(es->expPrefix_len == OID_LENGTH(cw_pfx) &&
               snmp_oid_compare(es->expPrefix, es->expPrefix_len,
                                cw_pfx, OID_LENGTH(cw_pfx)) == 0 &&
               !(os1->flags & EXP_OBJ_FLAG_PREFIX) &&
               (os2->flags & EXP_OBJ_FLAG_PREFIX),
               "sum($1)+$2 selects non-sum wildcard $2 as expExpressionPrefix");

#ifndef NETSNMP_DISABLE_MIB_LOADING
            {
                char line_sum[128];
                struct expExpression *es_conf;
                netsnmp_tdata_row *or_conf;
                struct expObject *oc;

                strlcpy(line_sum, "-tu cf_sum sum(iso.3.6.1.99.138.1)",
                        sizeof(line_sum));
                parse_expression("expression", line_sum);
                es_conf = expExpression_getEntry("snmpd.conf", "cf_sum");
                or_conf = expObject_getFirst("snmpd.conf", "cf_sum");
                oc = or_conf ? (struct expObject *)or_conf->data : NULL;
                OK(es_conf != NULL && es_conf->expPrefix_len == 0 &&
                   strcmp(es_conf->expExpression, "sum($1)") == 0 &&
                   oc != NULL && (oc->flags & EXP_OBJ_FLAG_OWILD) &&
                   !(oc->flags & EXP_OBJ_FLAG_PREFIX),
                   "parse_expression keeps expExpressionPrefix empty for sum(wildcard)");
                if (es_conf)
                    expExpression_disable(es_conf);
            }
#endif

            _t138_inst1 = saved_inst1;
            _t138_inst2 = saved_inst2;
            _t138_cwild_val = saved_cw;
        } else {
            OK(0, "setup sum($1) scalar prefix test");
        }
        if (or_s2)
            expObject_removeEntry(or_s2);
        if (or_s1)
            expObject_removeEntry(or_s1);
        if (er_s)
            expExpression_removeEntry(er_s);
        if (cli_s)
            snmp_close(cli_s);
        if (srv_s)
            snmp_close(srv_s);
    }
    /* Temporal average/minimum/maximum polling, caching, expressions, and reset */
    {
        static const oid inst1_oid[] = { 1, 3, 6, 1, 99, 138, 1, 1 };
        netsnmp_session *srv_t = NULL, *cli_t = NULL;
        netsnmp_tdata_row *er_t = expExpression_createRow("o138", "temp_p", 0);
        netsnmp_tdata_row *or_t = expObject_createRow("o138", "temp_p", 1, 0);
        struct expExpression *et = er_t ? (struct expExpression *)er_t->data : NULL;
        struct expObject *ot = or_t ? (struct expObject *)or_t->data : NULL;

        _t138_open_callback_pair(&srv_t, &cli_t);
        if (et && ot && cli_t) {
            netsnmp_variable_list *res;
            int saved_inst1 = _t138_inst1;

            et->session = cli_t;
            et->expValueType = EXPVALTYPE_UNSIGNED;
            et->expDeltaInterval = 60;
            et->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
            strlcpy(et->expExpression, "average($1 + 5)",
                    sizeof(et->expExpression));

            memcpy(ot->expObjectID, inst1_oid, sizeof(inst1_oid));
            ot->expObjectID_len = OID_LENGTH(inst1_oid);
            ot->flags = EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;

            /* Poll 1: value=5 => expr arg=10; alarm keeps count=1 across GETs */
            _t138_inst1 = 5;
            expExpression_enable_deferred(et);
            et->oneshot_reg = 0;
            expExpression_getData(1, et);
            _t138_inst1 = 999; /* must not pollute GET on cached alarm sample */
            res = expValue_evaluateExpression(et, NULL, 0);
            OK(res != NULL && res->val.integer && *res->val.integer == 10,
               "temporal average evaluates arbitrary expression on alarm poll 1");
            snmp_free_varbind(res);
            res = expValue_evaluateExpression(et, NULL, 0);
            OK(res != NULL && res->val.integer && *res->val.integer == 10,
               "repeated GET during same alarm period does not double-count sample");
            snmp_free_varbind(res);

            /* Poll 2: value=25 => expr arg=30 => avg=(10+30)/2=20 */
            _t138_inst1 = 25;
            expExpression_getData(1, et);
            res = expValue_evaluateExpression(et, NULL, 0);
            OK(res != NULL && res->val.integer && *res->val.integer == 20,
               "temporal average accumulates second alarm sample without double counting");
            snmp_free_varbind(res);

            /* Disappear during Poll 3 resets accumulation even without GET */
            _t138_inst1 = -1;
            expExpression_getData(1, et);
            OK(et->temp_samples == NULL,
               "temporal accumulation resets when object disappears on alarm poll");

            /* Reappear on Poll 4 starts fresh at count=1 */
            _t138_inst1 = 45;
            expExpression_getData(1, et);
            res = expValue_evaluateExpression(et, NULL, 0);
            OK(res != NULL && res->val.integer && *res->val.integer == 50,
               "temporal average restarts from scratch after reappearance");
            snmp_free_varbind(res);

            /* exists(average($1)) reacts cleanly to disappearance without error */
            strlcpy(et->expExpression, "exists(average($1))",
                    sizeof(et->expExpression));
            expExpression_resetTemporal(et);
            _t138_inst1 = -1;
            expExpression_getData(1, et);
            res = expValue_evaluateExpression(et, NULL, 0);
            OK(res != NULL && res->val.integer && *res->val.integer == 0,
               "exists(average($1)) returns 0 when object is missing");
            snmp_free_varbind(res);

            expExpression_disable(et);
            _t138_inst1 = saved_inst1;
        } else {
            OK(0, "setup temporal polling test");
        }
        if (or_t) expObject_removeEntry(or_t);
        if (er_t) expExpression_removeEntry(er_t);
        if (cli_t) snmp_close(cli_t);
        if (srv_t) snmp_close(srv_t);
    }

    /* Missing/uninstantiated objects do not increment expExpressionErrors */
    {
        static const oid miss_oid[] = { 1, 3, 6, 1, 99, 138, 1, 1 };
        netsnmp_session *srv_m = NULL, *cli_m = NULL;
        netsnmp_tdata_row *er_m = expExpression_createRow("o138", "miss_err", 0);
        netsnmp_tdata_row *or_m = expObject_createRow("o138", "miss_err", 1, 0);
        struct expExpression *em = er_m ? (struct expExpression *)er_m->data : NULL;
        struct expObject *om = or_m ? (struct expObject *)or_m->data : NULL;

        _t138_open_callback_pair(&srv_m, &cli_m);
        if (em && om && cli_m) {
            netsnmp_variable_list *res;
            int saved_inst1 = _t138_inst1;

            em->session = cli_m;
            em->expValueType = EXPVALTYPE_UNSIGNED;
            em->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
            strlcpy(em->expExpression, "$1 + 1", sizeof(em->expExpression));

            memcpy(om->expObjectID, miss_oid, sizeof(miss_oid));
            om->expObjectID_len = OID_LENGTH(miss_oid);
            om->flags = EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;

            _t138_inst1 = -1;
            res = expValue_evaluateExpression(em, NULL, 0);
            OK(res == NULL && em->expErrorCount == 0,
               "missing object does not increment expExpressionErrors");
            snmp_free_varbind(res);

            om->expObjectSampleType = EXPSAMPLETYPE_DELTA;
            _t138_inst1 = 10;
            expExpression_getData(0, em); /* only 1st sample, no old_vars yet */
            res = expValue_evaluateExpressionCached(em, NULL, 0);
            OK(res == NULL && em->expErrorCount == 0,
               "unready DELTA parameter does not increment expExpressionErrors");
            snmp_free_varbind(res);
            om->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;

            /* Real DIVZERO increments expErrorCount and missing keeps prior error */
            strlcpy(em->expExpression, "1/0", sizeof(em->expExpression));
            res = expValue_evaluateExpression(em, NULL, 0);
            OK(res == NULL && em->expErrorCount == 1 &&
               em->expErrorCode == EXPERRCODE_DIVZERO,
               "divideByZero increments expExpressionErrors");
            snmp_free_varbind(res);

            strlcpy(em->expExpression, "$1 + 1", sizeof(em->expExpression));
            _t138_inst1 = -1;
            res = expValue_evaluateExpression(em, NULL, 0);
            OK(res == NULL && em->expErrorCount == 1 &&
               em->expErrorCode == EXPERRCODE_DIVZERO,
               "missing object preserves prior expErrorCode and expErrorCount");
            snmp_free_varbind(res);

            /* Counter64 shifts on OCTET STRING, >16 hex octet strings, mixed agg */
            strlcpy(em->expExpression, "\"ab\" << counter64(8)",
                    sizeof(em->expExpression));
            em->expValueType = EXPVALTYPE_STRING;
            res = expValue_evaluateExpression(em, NULL, 0);
            OK(res != NULL && res->type == ASN_OCTET_STR &&
               res->val_len == 2 && res->val.string[0] == 'b' &&
               res->val.string[1] == 0,
               "OCTET STRING << accepts Counter64 shift count");
            snmp_free_varbind(res);

            strlcpy(em->expExpression, "\"ab\" >> counter64(0x100000000)",
                    sizeof(em->expExpression));
            res = expValue_evaluateExpression(em, NULL, 0);
            OK(res != NULL && res->type == ASN_OCTET_STR &&
               res->val_len == 2 && res->val.string[0] == 0 &&
               res->val.string[1] == 0,
               "OCTET STRING >> zeroes cleanly for large Counter64 shift");
            snmp_free_varbind(res);

            strlcpy(em->expExpression, "0x414243444546474849 == \"ABCDEFGHI\"",
                    sizeof(em->expExpression));
            em->expValueType = EXPVALTYPE_UNSIGNED;
            res = expValue_evaluateExpression(em, NULL, 0);
            OK(res != NULL && res->type == ASN_UNSIGNED &&
               res->val.integer && *res->val.integer == 1,
               ">16-digit hex constant evaluates as OCTET STRING bytes");
            snmp_free_varbind(res);

            {
                static const oid mx_pfx[] = { 1, 3, 6, 1, 99, 138, 17 };
                static const oid mx_v1[]  = { 1, 3, 6, 1, 99, 138, 17, 1 };
                static const oid mx_v2[]  = { 1, 3, 6, 1, 99, 138, 17, 2 };
                long s10 = 10;
                u_long u20 = 20;

                em->session = NULL;
                em->expValueType = EXPVALTYPE_UNSIGNED;
                strlcpy(em->expExpression, "sum($1)", sizeof(em->expExpression));
                om->expObjectID_len = OID_LENGTH(mx_pfx);
                memcpy(om->expObjectID, mx_pfx, sizeof(mx_pfx));
                om->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;
                om->flags = EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID |
                            EXP_OBJ_FLAG_OWILD;
                snmp_free_varbind(om->vars);
                om->vars = NULL;
                snmp_varlist_add_variable(&om->vars, mx_v1, OID_LENGTH(mx_v1),
                                          ASN_INTEGER,
                                          (const u_char *)&s10, sizeof(s10));
                snmp_varlist_add_variable(&om->vars, mx_v2, OID_LENGTH(mx_v2),
                                          ASN_UNSIGNED,
                                          (const u_char *)&u20, sizeof(u20));
                res = expValue_evaluateExpression(em, NULL, 0);
                OK(res != NULL && res->type == ASN_UNSIGNED &&
                   res->val.integer && *res->val.integer == 30,
                   "mixed signed + unsigned aggregate promotes to ASN_UNSIGNED");
                snmp_free_varbind(res);
            }

#ifndef NETSNMP_NO_WRITE_SUPPORT
            /* Modifying active periodic expression's object schedules refresh */
            {
                static const oid rf_oid[] = { 1, 3, 6, 1, 99, 138, 1 };
                static const oid obj_tbl_oid[] = { 1, 3, 6, 1, 2, 1, 90, 1, 2, 3, 1 };
                netsnmp_subtree *obj_sub =
                    netsnmp_subtree_find(obj_tbl_oid, OID_LENGTH(obj_tbl_oid),
                                         NULL, "");
                netsnmp_mib_handler *oh =
                    (obj_sub && obj_sub->reginfo) ?
                    netsnmp_find_handler_by_name(obj_sub->reginfo,
                                                 "expObjectTable") : NULL;
                netsnmp_tdata_row *or_rf =
                    expObject_createRow("o138", "miss_err", 2, 0);

                if (oh && obj_sub->reginfo && or_rf && or_rf->data) {
                    struct expObject *orf = (struct expObject *)or_rf->data;
                    netsnmp_agent_request_info *reqinfo =
                        SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                    netsnmp_agent_session asp;
                    netsnmp_pdu *spdu;
                    netsnmp_request_info *req =
                        SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                    netsnmp_table_request_info *tinfo =
                        SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                    netsnmp_variable_list vb;
                    u_long oidx2 = 2;
                    long tv_true = TV_TRUE;

                    memset(&asp, 0, sizeof(asp));
                    spdu = snmp_pdu_create(SNMP_MSG_SET);
                    if (spdu) {
#if !defined(NETSNMP_DISABLE_SNMPV2C)
                        spdu->version = SNMP_VERSION_2c;
                        spdu->community = (u_char *)strdup("public");
                        spdu->community_len = 6;
#elif !defined(NETSNMP_DISABLE_SNMPV1)
                        spdu->version = SNMP_VERSION_1;
                        spdu->community = (u_char *)strdup("public");
                        spdu->community_len = 6;
#elif !defined(NETSNMP_DISABLE_SNMPV3)
                        spdu->version = SNMP_VERSION_3;
                        spdu->securityModel = SNMP_SEC_MODEL_USM;
                        spdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                        spdu->securityName = strdup("u138");
                        spdu->securityNameLen = 4;
#endif
                        asp.pdu = spdu;
                        reqinfo->asp = &asp;
                    }

                    em->session = NULL;
                    em->expDeltaInterval = 60;
                    strlcpy(em->expExpression, "$2", sizeof(em->expExpression));
                    em->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID;
                    memcpy(orf->expObjectID, rf_oid, sizeof(rf_oid));
                    orf->expObjectID_len = OID_LENGTH(rf_oid);
                    orf->flags = EXP_OBJ_FLAG_ACTIVE | EXP_OBJ_FLAG_VALID;
                    expExpression_enable_deferred(em);
                    if (em->oneshot_reg) {
                        snmp_alarm_unregister(em->oneshot_reg);
                        em->oneshot_reg = 0;
                    }
                    snmp_varlist_add_variable(&em->pvars, rf_oid,
                                              OID_LENGTH(rf_oid),
                                              ASN_INTEGER,
                                              (const u_char *)&oidx2,
                                              sizeof(oidx2));

                    tinfo->colnum = COLUMN_EXPOBJECTIDWILDCARD;
                    snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                              ASN_OCTET_STR, "o138", 4);
                    snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                              ASN_OCTET_STR, "miss_err", 8);
                    snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                              ASN_UNSIGNED, &oidx2,
                                              sizeof(oidx2));
                    netsnmp_request_add_list_data(
                        req, netsnmp_create_data_list(TABLE_HANDLER_NAME,
                                                      tinfo, NULL));
                    _t138_insert_tdata_row(req, or_rf);
                    memset(&vb, 0, sizeof(vb));
                    snmp_set_var_typed_integer(&vb, ASN_INTEGER, tv_true);
                    req->requestvb = &vb;
                    req->agent_req_info = reqinfo;
                    reqinfo->mode = MODE_SET_COMMIT;
                    oh->access_method(oh, obj_sub->reginfo, reqinfo, req);

                    OK(em->oneshot_reg != 0 && em->pvars == NULL,
                       "expObjectTable COMMIT schedules refresh for active periodic expression");

                    expExpression_disable(em);
                    if (spdu)
                        snmp_free_pdu(spdu);
                    snmp_reset_var_buffers(&vb);
                    snmp_free_varbind(tinfo->indexes);
                    free(tinfo);
                    netsnmp_free_request_data_sets(req);
                    free(req);
                    free(reqinfo);
                } else {
                    OK(0, "setup active periodic refresh test");
                }
                if (or_rf)
                    expObject_removeEntry(or_rf);
            }
#endif

            _t138_inst1 = saved_inst1;
        } else {
            OK(0, "setup missing object expErrorCount test");
        }
        if (or_m) expObject_removeEntry(or_m);
        if (er_m) expExpression_removeEntry(er_m);
        if (cli_m) snmp_close(cli_m);
        if (srv_m) snmp_close(srv_m);
    }

    shutdown_expErrorTable();
    shutdown_expExpressionTable();
    shutdown_expObjectTable();
    shutdown_expValueTable();
    shutdown_expScalars();
    OK(expr_table_data == NULL && expObject_table_data == NULL,
       "second shutdown cleans up re-initialized DisMan Expression tables");

    init_expExpressionConf();
    init_expExpressionConf();
    init_expObjectConf();
    init_expObjectConf();
    expExpression_createRow("o138_sc", "e_sc", 0);
    expObject_createRow("o138_sc", "e_sc", 1, 0);
    OK(expr_table_data != NULL && expObject_table_data != NULL,
       "standalone conf init creates expression and object containers");
    shutdown_expExpressionConf();
    shutdown_expExpressionConf();
    shutdown_expObjectConf();
    shutdown_expObjectConf();
    shutdown_expExpression();
    shutdown_expObject();
    OK(expr_table_data == NULL && expObject_table_data == NULL,
       "standalone conf and core shutdown cleans up unused containers");

    OK(store_expETable(0, 0, NULL, NULL) == SNMPERR_SUCCESS &&
       store_expOTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS &&
       expExpression_getFirstEntry() == NULL &&
       expExpression_getNextEntry("o", "n") == NULL &&
       expExpression_getEntry("o", "n") == NULL &&
       expExpression_getEntry(NULL, NULL) == NULL &&
       expExpression_getNumEntries(0) == 0 &&
       expObject_getFirst("o", "n") == NULL &&
       expObject_getNext(NULL) == NULL,
       "expr helpers and store callbacks tolerate NULL containers and args");

    /* Trailing dot after nonzero integer is a syntax error; 0. is valid. */
    {
        netsnmp_tdata_row *er_dot;
        struct expExpression *ee_dot;
        netsnmp_variable_list *res;

        init_expr_table_data();
        er_dot = expExpression_createRow("o138", "bad_dot", 0);
        ee_dot = er_dot ? (struct expExpression *)er_dot->data : NULL;
        if (ee_dot) {
            strlcpy(ee_dot->expExpression, "1.", sizeof(ee_dot->expExpression));
            ee_dot->expValueType = EXPVALTYPE_INTEGER;
            ee_dot->flags = EXP_FLAG_ACTIVE | EXP_FLAG_VALID | EXP_FLAG_FIXED;
            res = expValue_evaluateExpression(ee_dot, NULL, 0);
            OK(res == NULL && ee_dot->expErrorCode == EXPERRCODE_SYNTAX,
               "expValue rejects trailing dot on nonzero subid (\"1.\")");
            snmp_free_varbind(res);
            expExpression_removeEntry(er_dot);
        }
        expExpression_cleanup_table();
    }

    snmp_shutdown("T138expr");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
