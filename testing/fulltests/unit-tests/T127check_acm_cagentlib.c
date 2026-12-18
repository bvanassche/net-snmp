/* HEADER Testing check_acm() and GETBULK handle_getnext_loop() */

    int test_main(void);
    return test_main();
}

int test_main(void);

#include <limits.h>
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif
#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif
#ifdef HAVE_PROCESS_H
#include <process.h>
#endif
#ifdef HAVE_SYS_SOCKET_H
#include <sys/socket.h>
#endif
#ifdef HAVE_SYS_UN_H
#include <sys/un.h>
#endif
#include <net-snmp/agent/agent_callbacks.h>
#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
#include <net-snmp/library/snmpCallbackDomain.h>
#endif
#ifdef USING_UCD_SNMP_PROXY_MODULE
#include "ucd-snmp/proxy.h"
extern void     proxy_free_config(void);
#endif
#ifdef USING_AGENTX_MASTER_MODULE
extern void real_init_master(void);
extern void agentx_register_session(netsnmp_session *session);
extern void agentx_unregister_session(netsnmp_session *session);
extern int close_agentx_session(netsnmp_session *session, int sessid);
extern int agentx_got_response(int operation, netsnmp_session *session,
                               int reqid, netsnmp_pdu *pdu, void *magic);
extern int agentx_master_handler(netsnmp_mib_handler *handler,
                                 netsnmp_handler_registration *reginfo,
                                 netsnmp_agent_request_info *reqinfo,
                                 netsnmp_request_info *requests);
#endif
extern netsnmp_agent_session *agent_delegated_list;

extern int      check_acm(netsnmp_agent_session *asp, u_char type);
extern int      netsnmp_create_subtree_cache(netsnmp_agent_session *asp);
extern int      handle_var_requests(netsnmp_agent_session *asp);
extern int      handle_getnext_loop(netsnmp_agent_session *asp);
extern int      check_delayed_request(netsnmp_agent_session *asp);
extern int      netsnmp_remove_from_delegated(netsnmp_agent_session *asp);
extern int      handle_pdu(netsnmp_agent_session *asp);
extern int      check_getnext_results(netsnmp_agent_session *asp);
extern int      netsnmp_wrap_up_request(netsnmp_agent_session *asp, int status);

static int _t127_data_free_count = 0;
#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
static int _t127_mib_40_calls = 0;
#endif

static void
_t127_data_free(void *ptr)
{
    free(ptr);
    _t127_data_free_count++;
}

static void
_t127_init_single_req(netsnmp_agent_session *asp,
                      netsnmp_variable_list *start,
                      netsnmp_variable_list *vb,
                      int orig_repeat, int repeat)
{
    asp->vbcount = 1;
    asp->requests = calloc(1, sizeof(netsnmp_request_info));
    asp->treecache_len = 1;
    asp->treecache_num = 0;
    asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
    asp->treecache[0].requests_begin = &asp->requests[0];
    asp->requests[0].requestvb_start = start;
    asp->requests[0].requestvb = vb;
    asp->requests[0].orig_repeat = orig_repeat;
    asp->requests[0].repeat = repeat;
}

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM) || \
     defined(USING_AGENTX_MASTER_MODULE))
static int
_t127_capture_cb(int op, netsnmp_session *sess, int reqid,
                 netsnmp_pdu *pdu, void *magic)
{
    netsnmp_pdu **out = magic;

    (void)sess;
    (void)reqid;

    if (op == NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE && pdu && out && !*out)
        *out = snmp_clone_pdu(pdu);
    return 1;
}
#endif

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
#ifdef NETSNMP_SECMOD_USM
static int
_t127_drop_cb(int op, netsnmp_session *sess, int reqid,
              netsnmp_pdu *pdu, void *magic)
{
    (void)op;
    (void)sess;
    (void)reqid;
    (void)pdu;
    (void)magic;
    return 1;
}
#endif
static void
_t127_configure_loopback_session(netsnmp_session *sess, const netsnmp_pdu *pdu)
{
    sess->version = pdu->version;
    if (pdu->version == SNMP_VERSION_3) {
        sess->flags |= SNMP_FLAGS_DONT_PROBE;
        free(sess->securityName);
        sess->securityName = strdup("restricted");
        sess->securityNameLen = sess->securityName ? 10 : 0;
        sess->securityModel = SNMP_SEC_MODEL_USM;
        sess->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
#ifndef NETSNMP_DISABLE_SNMPV2C
    } else {
        free(sess->community);
        sess->community = (u_char *)strdup("restricted");
        sess->community_len = sess->community ? 10 : 0;
#endif
    }
}

static int
_t127_encode_bulk_response(const netsnmp_pdu *pdu)
{
    static const u_char dummy_engine[] = { 0x80, 0x00, 0x00, 0x01, 0x01 };
    netsnmp_session sess;
    netsnmp_pdu *copy;
    u_char *pktbuf;
    size_t pktbuf_len = 2048;
    size_t offset = 0;
    int rc;

    if (!pdu)
        return 0;
#ifdef NETSNMP_DISABLE_SNMPV2C
#ifdef NETSNMP_SECMOD_USM
    if (pdu->version != SNMP_VERSION_3)
        return 0;
#else
    return 0;
#endif
#elif !defined(NETSNMP_SECMOD_USM)
    if (pdu->version != SNMP_VERSION_2c)
        return 0;
#else
    if (pdu->version != SNMP_VERSION_2c && pdu->version != SNMP_VERSION_3)
        return 0;
#endif

    copy = snmp_clone_pdu(NETSNMP_REMOVE_CONST(netsnmp_pdu *, pdu));
    pktbuf = malloc(pktbuf_len);
    if (!copy || !pktbuf) {
        snmp_free_pdu(copy);
        free(pktbuf);
        return -1;
    }

    if (copy->version == SNMP_VERSION_3) {
        if (!copy->contextName) {
            copy->contextName = strdup("");
            copy->contextNameLen = 0;
        }
        if (copy->securityEngineIDLen == 0) {
            copy->securityEngineID =
                netsnmp_memdup(dummy_engine, sizeof(dummy_engine));
            copy->securityEngineIDLen =
                copy->securityEngineID ? sizeof(dummy_engine) : 0;
        }
    }

    snmp_sess_init(&sess);
    _t127_configure_loopback_session(&sess, copy);
    rc = snmp_build(&pktbuf, &pktbuf_len, &offset, &sess, copy);
    free(sess.community);
    free(sess.securityName);
    free(pktbuf);
    snmp_free_pdu(copy);
    return rc;
}

static netsnmp_pdu *
_t127_run_bulk_session(netsnmp_pdu *pdu, int delayed_err, int wrapup_asp_err)
{
    netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
    netsnmp_agent_session *asp;
    netsnmp_pdu *req_copy, *captured = NULL;
    int reqid = 0, i;

    srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
    cli_ss = netsnmp_callback_open(srv_ss ? srv_ss->local_port : 1,
                                   NULL, NULL, NULL);
    to_cli_ss = netsnmp_callback_open(cli_ss ? cli_ss->local_port : 2,
                                      NULL, NULL, NULL);
    req_copy = pdu ? snmp_clone_pdu(pdu) : NULL;
    if (pdu && srv_ss && cli_ss && to_cli_ss && req_copy) {
        _t127_configure_loopback_session(cli_ss, pdu);
        _t127_configure_loopback_session(to_cli_ss, pdu);
        reqid = snmp_async_send(cli_ss, req_copy, _t127_capture_cb,
                                &captured);
        if (reqid != 0) {
            req_copy = NULL;
            asp = init_agent_snmp_session(to_cli_ss, pdu);
            if (asp) {
                asp->vbcount = count_varbinds(asp->pdu->variables);
                asp->requests = calloc(asp->vbcount,
                                       sizeof(netsnmp_request_info));
                netsnmp_create_subtree_cache(asp);
                asp->mode = asp->pdu->command;
                if (delayed_err != SNMP_ERR_NOERROR) {
                    asp->requests[0].status = delayed_err;
                    asp->requests[0].delegated = 0;
                    asp->pdu->reqid = reqid;
                    check_delayed_request(asp);
                } else if (wrapup_asp_err != SNMP_ERR_NOERROR) {
                    asp->status = wrapup_asp_err;
                    if (asp->pdu->variables)
                        asp->pdu->variables->type = ASN_PRIV_STOP;
                    asp->pdu->reqid = reqid;
                    netsnmp_wrap_up_request(asp, SNMP_ERR_NOERROR);
                } else {
                    handle_var_requests(asp);
                    handle_getnext_loop(asp);
                    asp->pdu->reqid = reqid;
                    netsnmp_wrap_up_request(asp, SNMP_ERR_NOERROR);
                }

                for (i = 0; i < 4 && !captured; i++) {
                    fd_set fdset;
                    struct timeval tv;
                    int numfds = 0, block = 1;

                    FD_ZERO(&fdset);
                    snmp_select_info(&numfds, &fdset, &tv, &block);
                    tv.tv_sec = 0;
                    tv.tv_usec = 100000;
                    if (select(numfds, &fdset, NULL, NULL, &tv) > 0)
                        snmp_read(&fdset);
                }
            }
        }
    }
    if (req_copy)
        snmp_free_pdu(req_copy);
    if (to_cli_ss)
        snmp_close(to_cli_ss);
    if (cli_ss)
        snmp_close(cli_ss);
    if (srv_ss)
        snmp_close(srv_ss);
    return captured;
}

static netsnmp_pdu *
_t127_run_bulk_wrapup(netsnmp_pdu *pdu)
{
    return _t127_run_bulk_session(pdu, SNMP_ERR_NOERROR, SNMP_ERR_NOERROR);
}
#endif

static int
_oid_has_prefix(const oid *name, size_t namelen,
                const oid *prefix, size_t prefixlen)
{
    return namelen >= prefixlen &&
        snmp_oid_compare(name, prefixlen, prefix, prefixlen) == 0;
}

static int
_t127_acm_callback(int majorID, int minorID, void *serverarg, void *clientarg)
{
    static const oid allow_1[] = { 1, 3, 6, 1, 99, 10 };
    static const oid allow_4[] = { 1, 3, 6, 1, 99, 40 };
    static const oid allow_7[] = { 1, 3, 6, 1, 99, 70 };
    static const oid allow_80[] = { 1, 3, 6, 1, 99, 80 };
    static const oid deny_80_1[] = { 1, 3, 6, 1, 99, 80, 1 };
    static const oid allow_81[] = { 1, 3, 6, 1, 99, 81 };
    static const oid allow_82[] = { 1, 3, 6, 1, 99, 82 };
    static const oid allow_83[] = { 1, 3, 6, 1, 99, 83 };
    static const oid allow_84[] = { 1, 3, 6, 1, 99, 84 };
    static const oid allow_85[] = { 1, 3, 6, 1, 99, 85 };
    static const oid allow_86[] = { 1, 3, 6, 1, 99, 86 };
    static const oid allow_87[] = { 1, 3, 6, 1, 99, 87 };
    static const oid allow_88[] = { 1, 3, 6, 1, 99, 88 };
    static const oid allow_89[] = { 1, 3, 6, 1, 99, 89 };
    struct view_parameters *vp = serverarg;

    (void)majorID;
    (void)minorID;
    (void)clientarg;

    if (!vp || !vp->pdu)
        return 0;

    if (vp->pdu->version == SNMP_VERSION_3) {
        if (!vp->pdu->securityName || vp->pdu->securityNameLen != 10 ||
            memcmp(vp->pdu->securityName, "restricted", 10) != 0)
            return 0;
#ifndef NETSNMP_DISABLE_SNMPV2C
    } else if (vp->pdu->version == SNMP_VERSION_2c) {
        if (!vp->pdu->community || vp->pdu->community_len != 10 ||
            memcmp(vp->pdu->community, "restricted", 10) != 0)
            return 0;
#endif
    } else {
        return 0;
    }

    if ((_oid_has_prefix(vp->name, vp->namelen, allow_1,
                         OID_LENGTH(allow_1)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_4,
                         OID_LENGTH(allow_4)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_7,
                         OID_LENGTH(allow_7)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_80,
                         OID_LENGTH(allow_80)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_81,
                         OID_LENGTH(allow_81)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_82,
                         OID_LENGTH(allow_82)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_83,
                         OID_LENGTH(allow_83)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_84,
                         OID_LENGTH(allow_84)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_85,
                         OID_LENGTH(allow_85)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_86,
                         OID_LENGTH(allow_86)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_87,
                         OID_LENGTH(allow_87)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_88,
                         OID_LENGTH(allow_88)) ||
         _oid_has_prefix(vp->name, vp->namelen, allow_89,
                         OID_LENGTH(allow_89))) &&
        !_oid_has_prefix(vp->name, vp->namelen, deny_80_1,
                         OID_LENGTH(deny_80_1)))
        vp->errorcode = VACM_SUCCESS;
    else
        vp->errorcode = VACM_NOTINVIEW;

    return 0;
}

static netsnmp_pdu *
_t127_create_restricted_pdu(int command, int non_repeaters, int max_repetitions)
{
    netsnmp_pdu *pdu = snmp_pdu_create(command);

    if (!pdu)
        return NULL;

    pdu->errstat = non_repeaters;
    pdu->errindex = max_repetitions;
#ifdef NETSNMP_DISABLE_SNMPV2C
    pdu->version = SNMP_VERSION_3;
    pdu->securityName = strdup("restricted");
    if (!pdu->securityName) {
        snmp_free_pdu(pdu);
        return NULL;
    }
    pdu->securityNameLen = 10;
#else
    pdu->version = SNMP_VERSION_2c;
    pdu->community = (u_char *)strdup("restricted");
    if (!pdu->community) {
        snmp_free_pdu(pdu);
        return NULL;
    }
    pdu->community_len = 10;
#endif
    return pdu;
}

static netsnmp_pdu *
_t127_create_v3_bulk_pdu(int non_repeaters, int max_repetitions)
{
    netsnmp_pdu *pdu = snmp_pdu_create(SNMP_MSG_GETBULK);

    if (!pdu)
        return NULL;

    pdu->version = SNMP_VERSION_3;
    pdu->errstat = non_repeaters;
    pdu->errindex = max_repetitions;
    pdu->securityName = strdup("restricted");
    if (!pdu->securityName) {
        snmp_free_pdu(pdu);
        return NULL;
    }
    pdu->securityNameLen = 10;
    return pdu;
}

static netsnmp_pdu *
_t127_create_restricted_bulk_pdu(int non_repeaters, int max_repetitions)
{
    return _t127_create_restricted_pdu(SNMP_MSG_GETBULK, non_repeaters,
                                       max_repetitions);
}

static int
_t127_mib_handler(netsnmp_mib_handler *handler,
                  netsnmp_handler_registration *reginfo,
                  netsnmp_agent_request_info *reqinfo,
                  netsnmp_request_info *requests)
{
    static const oid oid_10_1[] = { 1, 3, 6, 1, 99, 10, 1, 0 };
    static const oid oid_10_2[] = { 1, 3, 6, 1, 99, 10, 2, 0 };
    static const oid oid_20_1[] = { 1, 3, 6, 1, 99, 20, 1, 0 };
    static const oid oid_40_1[] = { 1, 3, 6, 1, 99, 40, 1, 0 };
    static const oid oid_60_1[] = { 1, 3, 6, 1, 99, 60, 1, 0 };
    static const oid oid_80_1[] = { 1, 3, 6, 1, 99, 80, 1, 0 };
    static const oid oid_81_eom[] = { 1, 3, 6, 1, 99, 20, 99, 0 };
    static const oid oid_85_1[] = { 1, 3, 6, 1, 99, 85, 1, 0 };
    static const oid oid_85_2[] = { 1, 3, 6, 1, 99, 85, 2, 0 };
    static const oid oid_85_3[] = { 1, 3, 6, 1, 99, 85, 3, 0 };
    static const oid oid_86_1[] = { 1, 3, 6, 1, 99, 86, 1, 0 };
    static const oid oid_86_2[] = { 1, 3, 6, 1, 99, 86, 2, 0 };
    netsnmp_request_info *req;

    (void)handler;

    if (reqinfo->mode == MODE_GET) {
        for (req = requests; req; req = req->next) {
            if (reginfo->rootoid_len >= 6 && reginfo->rootoid[5] == 10 &&
                snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_10_1, OID_LENGTH(oid_10_1)) == 0) {
                long gval = 11;

                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, gval);
            } else if (reginfo->rootoid_len >= 6 && reginfo->rootoid[5] == 86 &&
                       snmp_oid_compare(req->requestvb->name,
                                        req->requestvb->name_length,
                                        oid_86_1,
                                        OID_LENGTH(oid_86_1)) == 0) {
                snmp_set_var_typed_value(req->requestvb, SNMP_NOSUCHINSTANCE,
                                         NULL, 0);
            }
        }
        return SNMP_ERR_NOERROR;
    }

    if (reqinfo->mode != MODE_GETNEXT)
        return SNMP_ERR_NOERROR;

    for (req = requests; req; req = req->next) {
        long val;
        const oid *sub = reginfo->rootoid;

        if (reginfo->rootoid_len < 6)
            continue;

        if (sub[5] == 10) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_10_1, OID_LENGTH(oid_10_1)) < 0) {
                val = 11;
                snmp_set_var_objid(req->requestvb, oid_10_1,
                                   OID_LENGTH(oid_10_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else if (snmp_oid_compare(req->requestvb->name,
                                        req->requestvb->name_length,
                                        oid_10_2, OID_LENGTH(oid_10_2)) < 0) {
                val = 12;
                snmp_set_var_objid(req->requestvb, oid_10_2,
                                   OID_LENGTH(oid_10_2));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 20) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_20_1, OID_LENGTH(oid_20_1)) < 0) {
                val = 21;
                snmp_set_var_objid(req->requestvb, oid_20_1,
                                   OID_LENGTH(oid_20_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 30 || sub[5] == 50) {
            /* Empty subtree mimicking empty MIB subtree in #1198. */
            snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                     NULL, 0);
        } else if (sub[5] == 40) {
#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
            _t127_mib_40_calls++;
#endif
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_40_1, OID_LENGTH(oid_40_1)) < 0) {
                val = 41;
                snmp_set_var_objid(req->requestvb, oid_40_1,
                                   OID_LENGTH(oid_40_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 60) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_60_1, OID_LENGTH(oid_60_1)) < 0) {
                val = 61;
                snmp_set_var_objid(req->requestvb, oid_60_1,
                                   OID_LENGTH(oid_60_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 70) {
            oid long_70[100];
            size_t i;

            long_70[0] = 1;
            long_70[1] = 3;
            long_70[2] = 6;
            long_70[3] = 1;
            long_70[4] = 99;
            long_70[5] = 70;
            for (i = 6; i < sizeof(long_70) / sizeof(long_70[0]); i++)
                long_70[i] = (oid)(i + 1);
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 long_70,
                                 sizeof(long_70) / sizeof(long_70[0])) < 0) {
                val = 70;
                snmp_set_var_objid(req->requestvb, long_70,
                                   sizeof(long_70) / sizeof(long_70[0]));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 80) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_80_1, OID_LENGTH(oid_80_1)) < 0) {
                val = 80;
                snmp_set_var_objid(req->requestvb, oid_80_1,
                                   OID_LENGTH(oid_80_1));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 81) {
            snmp_set_var_objid(req->requestvb, oid_81_eom,
                               OID_LENGTH(oid_81_eom));
            snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                     NULL, 0);
        } else if (sub[5] == 82) {
            snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                     NULL, 0);
        } else if (sub[5] == 85) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_85_1, OID_LENGTH(oid_85_1)) < 0) {
                static const char s16[] = "0123456789abcdef";

                snmp_set_var_objid(req->requestvb, oid_85_1,
                                   OID_LENGTH(oid_85_1));
                snmp_set_var_typed_value(req->requestvb, ASN_OCTET_STR,
                                         s16, sizeof(s16) - 1);
            } else if (snmp_oid_compare(req->requestvb->name,
                                        req->requestvb->name_length,
                                        oid_85_2,
                                        OID_LENGTH(oid_85_2)) < 0) {
                static const char s68[] =
                    "0123456789abcdef0123456789abcdef"
                    "0123456789abcdef0123456789abcdef0123";

                snmp_set_var_objid(req->requestvb, oid_85_2,
                                   OID_LENGTH(oid_85_2));
                snmp_set_var_typed_value(req->requestvb, ASN_OCTET_STR,
                                         s68, sizeof(s68) - 1);
            } else if (snmp_oid_compare(req->requestvb->name,
                                        req->requestvb->name_length,
                                        oid_85_3,
                                        OID_LENGTH(oid_85_3)) < 0) {
                char big[500];

                memset(big, 'A', sizeof(big));
                snmp_set_var_objid(req->requestvb, oid_85_3,
                                   OID_LENGTH(oid_85_3));
                snmp_set_var_typed_value(req->requestvb, ASN_OCTET_STR,
                                         big, sizeof(big));
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 86) {
            if (snmp_oid_compare(req->requestvb->name,
                                 req->requestvb->name_length,
                                 oid_86_2, OID_LENGTH(oid_86_2)) < 0) {
                val = 86;
                snmp_set_var_objid(req->requestvb, oid_86_2,
                                   OID_LENGTH(oid_86_2));
                snmp_set_var_typed_integer(req->requestvb, ASN_INTEGER, val);
            } else {
                snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                         NULL, 0);
            }
        } else if (sub[5] == 87) {
            return SNMP_ERR_GENERR;
        } else if (sub[5] == 89) {
            req->delegated = REQUEST_IS_DELEGATED;
        } else if (sub[5] == 88) {
            snmp_set_var_typed_value(req->requestvb, SNMP_ENDOFMIBVIEW,
                                     NULL, 0);
        }
    }

    return SNMP_ERR_NOERROR;
}

static void
_fill_long_oid(oid *dst, size_t *len_out, oid group_subid)
{
    size_t i;

    dst[0] = 1;
    dst[1] = 3;
    dst[2] = 6;
    dst[3] = 1;
    dst[4] = 99;
    dst[5] = group_subid;
    for (i = 6; i < MAX_OID_LEN + 6; i++)
        dst[i] = (oid)(i + 100);
    *len_out = MAX_OID_LEN + 6;
}

#if defined(USING_UCD_SNMP_PROXY_MODULE) || defined(USING_AGENTX_MASTER_MODULE)
static const oid _t127_batch_range_end[] = { 1, 3, 6, 1, 99, 99 };

static netsnmp_agent_session *
_t127_init_delegated_batch(const oid *o1, size_t l1,
                           const oid *o2, size_t l2,
                           int mode, long transid)
{
    netsnmp_pdu *pdu;
    netsnmp_agent_session *asp;
    int msg_type = (mode == MODE_GETBULK) ? SNMP_MSG_GETBULK : SNMP_MSG_GET;

    pdu = snmp_pdu_create(msg_type);
    if (!pdu)
        return NULL;
#ifdef NETSNMP_DISABLE_SNMPV2C
    pdu->version = SNMP_VERSION_3;
#else
    pdu->version = SNMP_VERSION_2c;
#endif
    snmp_pdu_add_variable(pdu, o1, l1, ASN_NULL, NULL, 0);
    if (mode == MODE_GETBULK) {
        pdu->non_repeaters = 0;
        pdu->max_repetitions = 2;
        snmp_pdu_add_variable(pdu, NULL, 0, ASN_NULL, NULL, 0);
    }
    if (o2) {
        snmp_pdu_add_variable(pdu, o2, l2, ASN_NULL, NULL, 0);
        if (mode == MODE_GETBULK)
            snmp_pdu_add_variable(pdu, NULL, 0, ASN_NULL, NULL, 0);
    }

    asp = init_agent_snmp_session(NULL, pdu);
    snmp_free_pdu(pdu);
    if (!asp)
        return NULL;

    asp->pdu->transid = transid;
    asp->reqinfo->asp = asp;
    asp->reqinfo->mode = mode;
    asp->vbcount = o2 ? 2 : 1;
    asp->requests = calloc(asp->vbcount, sizeof(netsnmp_request_info));
    if (!asp->requests) {
        free_agent_snmp_session(asp);
        return NULL;
    }

    asp->requests[0].index = 1;
    asp->requests[0].requestvb = asp->pdu->variables;
    asp->requests[0].requestvb_start = asp->pdu->variables;
    asp->requests[0].agent_req_info = asp->reqinfo;
    asp->requests[0].delegated = REQUEST_IS_DELEGATED;
    asp->requests[0].range_end =
        NETSNMP_REMOVE_CONST(oid *, _t127_batch_range_end);
    asp->requests[0].range_end_len = OID_LENGTH(_t127_batch_range_end);
    if (mode == MODE_GETBULK) {
        asp->requests[0].orig_repeat = 1;
        asp->requests[0].repeat = 1;
    }
    if (asp->vbcount > 1) {
        netsnmp_variable_list *vb2 = (mode == MODE_GETBULK) ?
            asp->pdu->variables->next_variable->next_variable :
            asp->pdu->variables->next_variable;

        asp->requests[0].next = &asp->requests[1];
        asp->requests[1].prev = &asp->requests[0];
        asp->requests[1].index = 2;
        asp->requests[1].requestvb = vb2;
        asp->requests[1].requestvb_start = vb2;
        asp->requests[1].agent_req_info = asp->reqinfo;
        asp->requests[1].delegated = REQUEST_IS_DELEGATED;
        asp->requests[1].range_end =
            NETSNMP_REMOVE_CONST(oid *, _t127_batch_range_end);
        asp->requests[1].range_end_len = OID_LENGTH(_t127_batch_range_end);
        if (mode == MODE_GETBULK) {
            asp->requests[1].orig_repeat = 1;
            asp->requests[1].repeat = 1;
        }
    }

    asp->next = agent_delegated_list;
    agent_delegated_list = asp;
    return asp;
}
#endif

int
test_main(void)
{
    int cb_rc;

    SOCK_STARTUP;

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("T127check_acm");
    init_snmp("T127check_acm");

    cb_rc = snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                   SNMPD_CALLBACK_ACM_CHECK,
                                   _t127_acm_callback, NULL);
    OK(cb_rc == SNMPERR_SUCCESS, "registered test ACM check callback");

    /*
     * 1. check_acm() GETBULK slot, repeat, compaction, and endOfMibView tests.
     */
    {
        static const oid ok_oid_1[] = { 1, 3, 6, 1, 99, 10, 1, 0 };
        static const oid ok_oid_2[] = { 1, 3, 6, 1, 99, 10, 2, 0 };
        static const oid deny_oid_1[] = { 1, 3, 6, 1, 99, 20, 1, 0 };
        static const oid deny_oid_2[] = { 1, 3, 6, 1, 99, 30, 1, 0 };
        oid long_deny_oid[MAX_OID_LEN + 6];
        oid long_ok_oid[MAX_OID_LEN + 6];
        size_t long_deny_len, long_ok_len;
        char long_str[60];
        netsnmp_pdu *pdu;
        netsnmp_agent_session *asp;
        netsnmp_variable_list *r1_0, *r1_1, *r1_2, *r2_0;
        long val = 100;
        int ret;

        _fill_long_oid(long_deny_oid, &long_deny_len, 20);
        _fill_long_oid(long_ok_oid, &long_ok_len, 10);
        memset(long_str, 'x', sizeof(long_str) - 1);
        long_str[sizeof(long_str) - 1] = '\0';

        /* 1a. Denied last slot must leave repeat == 0 and requestvb == r1_2 */
        pdu = _t127_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for check_acm test 1a");
        r1_0 = snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                                     ASN_INTEGER, &val, sizeof(val));
        r1_1 = snmp_pdu_add_variable(pdu, ok_oid_2, OID_LENGTH(ok_oid_2),
                                     ASN_INTEGER, &val, sizeof(val));
        r1_2 = snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                     ASN_INTEGER, &val, sizeof(val));
        r2_0 = snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                                     SNMP_ENDOFMIBVIEW, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1a");
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            r2_0 = r1_2->next_variable;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_2;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].repeat = 0;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && asp->requests[0].repeat == 0 &&
               asp->requests[0].requestvb == r1_2 &&
               r1_2->type == ASN_PRIV_RETRY &&
               snmp_oid_compare(r1_2->name, r1_2->name_length,
                                deny_oid_1, OID_LENGTH(deny_oid_1)) == 0 &&
               r2_0->type == SNMP_ENDOFMIBVIEW,
               "check_acm keeps repeat == 0 when last slot is denied");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1b. Compaction with heap-allocated OIDs and >40-byte strings must
         *     not leak memory and must preserve list linkage and repeat count.
         */
        pdu = _t127_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for check_acm test 1b");
        r1_0 = snmp_pdu_add_variable(pdu, long_deny_oid, long_deny_len,
                                     ASN_OCTET_STR, long_str, strlen(long_str));
        r1_1 = snmp_pdu_add_variable(pdu, long_ok_oid, long_ok_len,
                                     ASN_OCTET_STR, long_str, strlen(long_str));
        r1_2 = snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                                     ASN_INTEGER, &val, sizeof(val));
        r2_0 = snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                     SNMP_ENDOFMIBVIEW, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1b");
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            r2_0 = r1_2->next_variable;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_2;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].repeat = 0;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 2 && asp->requests[0].repeat == 1 &&
               asp->requests[0].requestvb == r1_1 &&
               r1_0->type == ASN_OCTET_STR &&
               snmp_oid_compare(r1_0->name, r1_0->name_length,
                                long_ok_oid, long_ok_len) == 0 &&
               r1_0->val_len == strlen(long_str) &&
               r1_1->type == ASN_PRIV_RETRY &&
               snmp_oid_compare(r1_1->name, r1_1->name_length,
                                deny_oid_2, OID_LENGTH(deny_oid_2)) == 0 &&
               r1_2->type == ASN_NULL && r1_2->name_length == 0 &&
               r1_0->next_variable == r1_1 && r1_1->next_variable == r1_2 &&
               r1_2->next_variable == r2_0 && r2_0->type == SNMP_ENDOFMIBVIEW,
               "check_acm compacts accepted heap varbinds and resets tail");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1c. SNMP_ENDOFMIBVIEW on a denied OID must be skipped by check_acm().
         */
        pdu = _t127_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for check_acm test 1c");
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              SNMP_ENDOFMIBVIEW, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1c");
        if (asp) {
            r1_0 = asp->pdu->variables;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_0;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].repeat = 1;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 0 && r1_0->type == SNMP_ENDOFMIBVIEW &&
               asp->requests[0].repeat == 1,
               "check_acm skips SNMP_ENDOFMIBVIEW varbinds");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1d. [accept, deny, accept] sequence compacts trailing accepted slot
         *     into the hole and resumes after the furthest processed OID.
         */
        pdu = _t127_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for check_acm test 1d");
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_2, OID_LENGTH(ok_oid_2),
                              ASN_INTEGER, &val, sizeof(val));

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1d");
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_2;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].repeat = 0;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && asp->requests[0].repeat == 0 &&
               asp->requests[0].requestvb == r1_2 &&
               r1_0->type == ASN_INTEGER &&
               snmp_oid_compare(r1_0->name, r1_0->name_length,
                                ok_oid_1, OID_LENGTH(ok_oid_1)) == 0 &&
               r1_1->type == ASN_INTEGER &&
               snmp_oid_compare(r1_1->name, r1_1->name_length,
                                ok_oid_2, OID_LENGTH(ok_oid_2)) == 0 &&
               r1_2->type == ASN_PRIV_RETRY &&
               snmp_oid_compare(r1_2->name, r1_2->name_length,
                                ok_oid_2, OID_LENGTH(ok_oid_2)) == 0,
               "check_acm compacts [accept, deny, accept] and sets repeat=0");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1e. Single-varbind (orig_repeat == 0) SNMPv3 GETBULK check_acm().
         */
        pdu = _t127_create_v3_bulk_pdu(0, 1);
        OK(pdu != NULL, "allocated SNMPv3 PDU for check_acm test 1e");
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "allocated agent session for check_acm test 1e");
        if (asp) {
            r1_0 = asp->pdu->variables;

            asp->vbcount = 1;
            asp->requests = calloc(1, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].requestvb_start = r1_0;
            asp->requests[0].requestvb = r1_0;
            asp->requests[0].orig_repeat = 0;
            asp->requests[0].repeat = 0;

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && r1_0->type == ASN_PRIV_RETRY &&
               asp->requests[0].repeat == 0,
               "check_acm rejects denied orig_repeat == 0 under SNMPv3");

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1f. SNMP_NOSUCHOBJECT and SNMP_NOSUCHINSTANCE on excluded OIDs must
         *     still be checked against VACM (never skipped like endOfMibView).
         */
        pdu = _t127_create_restricted_bulk_pdu(0, 1);
        OK(pdu != NULL, "allocated PDU for check_acm test 1f");
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              SNMP_NOSUCHOBJECT, NULL, 0);
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            _t127_init_single_req(asp, r1_0, r1_0, 0, 0);
            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && r1_0->type == ASN_PRIV_RETRY,
               "check_acm rejects excluded SNMP_NOSUCHOBJECT varbind");
            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        pdu = _t127_create_restricted_bulk_pdu(0, 1);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              SNMP_NOSUCHINSTANCE, NULL, 0);
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            _t127_init_single_req(asp, r1_0, r1_0, 0, 0);
            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && r1_0->type == ASN_PRIV_RETRY,
               "check_acm rejects excluded SNMP_NOSUCHINSTANCE varbind");
            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1g. GET/SET check_acm(..., SNMP_NOSUCHOBJECT), NULL/RETRY skipping,
         *     and requestvb_start == NULL fallback with orig_repeat > 0.
         */
        pdu = _t127_create_restricted_bulk_pdu(0, 1);
        pdu->command = SNMP_MSG_GET;
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                              ASN_NULL, NULL, 0);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_PRIV_RETRY, NULL, 0);
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;

            asp->vbcount = 3;
            asp->requests = calloc(3, sizeof(netsnmp_request_info));
            asp->treecache_len = 1;
            asp->treecache_num = 0;
            asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp->treecache[0].requests_begin = &asp->requests[0];
            asp->requests[0].next = &asp->requests[1];
            asp->requests[1].next = &asp->requests[2];
            asp->requests[0].requestvb_start = NULL;
            asp->requests[0].requestvb = r1_0;
            asp->requests[0].orig_repeat = 2;
            asp->requests[0].inclusive = 1;
            asp->requests[1].requestvb = r1_1;
            asp->requests[2].requestvb = r1_2;

            ret = check_acm(asp, SNMP_NOSUCHOBJECT);
            OK(ret == 1 && r1_0->type == SNMP_NOSUCHOBJECT &&
               asp->requests[0].inclusive == 1 &&
               r1_1->type == ASN_NULL && r1_2->type == ASN_PRIV_RETRY,
               "check_acm handles GET/SET SNMP_NOSUCHOBJECT, NULL/RETRY, and "
               "NULL requestvb_start");
            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1h. All-denied [deny, deny, deny] and all-accepted [accept, accept].
         */
        pdu = _t127_create_restricted_bulk_pdu(0, 3);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            _t127_init_single_req(asp, r1_0, r1_2, 2, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 3 && asp->requests[0].repeat == 2 &&
               asp->requests[0].requestvb == r1_0 &&
               r1_0->type == ASN_PRIV_RETRY &&
               r1_1->type == ASN_NULL && r1_2->type == ASN_NULL,
               "check_acm handles [deny, deny, deny] without losing repeat");
            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        pdu = _t127_create_restricted_bulk_pdu(0, 2);
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_2, OID_LENGTH(ok_oid_2),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            _t127_init_single_req(asp, r1_0, r1_1, 1, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 0 && asp->requests[0].repeat == 0 &&
               r1_0->type == ASN_INTEGER && r1_1->type == ASN_INTEGER,
               "check_acm preserves [accept, accept] unchanged");
            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1i. Cleared trailing slots must immediately free heap OID, heap
         *     value, and data/dataFreeHook inside check_acm().
         */
        pdu = _t127_create_restricted_bulk_pdu(0, 3);
        snmp_pdu_add_variable(pdu, long_deny_oid, long_deny_len,
                              ASN_OCTET_STR, long_str, strlen(long_str));
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        r1_2 = snmp_pdu_add_variable(pdu, long_ok_oid, long_ok_len,
                                     ASN_OCTET_STR, long_str,
                                     strlen(long_str));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            r1_2->data = malloc(16);
            r1_2->dataFreeHook = _t127_data_free;
            _t127_data_free_count = 0;
            _t127_init_single_req(asp, r1_0, r1_2, 2, 0);

            /*
             * Mark slot 2 denied too so slot 2 is cleared as a trailing slot
             * after slot 1 compacts into slot 0 and retry moves to slot 1.
             */
            snmp_set_var_objid(r1_2, long_deny_oid, long_deny_len);
            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 2 && _t127_data_free_count == 1 &&
               r1_2->type == ASN_NULL && r1_2->name == r1_2->name_loc &&
               r1_2->name_length == 0 && r1_2->val.string == r1_2->buf &&
               r1_2->data == NULL && r1_2->dataFreeHook == NULL,
               "_reset_bulk_varbind frees heap buffers and dataFreeHook");
            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1k. Denied retry slots (both single-varbind and compacted write_vb)
         *     must free and clear varbind data/dataFreeHook.
         */
        pdu = _t127_create_restricted_bulk_pdu(0, 1);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_0->data = malloc(16);
            r1_0->dataFreeHook = _t127_data_free;
            _t127_data_free_count = 0;
            _t127_init_single_req(asp, r1_0, r1_0, 0, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && _t127_data_free_count == 1 &&
               r1_0->type == ASN_PRIV_RETRY &&
               r1_0->data == NULL && r1_0->dataFreeHook == NULL,
               "check_acm clears dataFreeHook on single-varbind retry");
            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        pdu = _t127_create_restricted_bulk_pdu(0, 2);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_0->data = malloc(16);
            r1_0->dataFreeHook = _t127_data_free;
            r1_1->data = malloc(16);
            r1_1->dataFreeHook = _t127_data_free;
            _t127_data_free_count = 0;
            _t127_init_single_req(asp, r1_0, r1_1, 1, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && _t127_data_free_count == 2 &&
               r1_0->type == ASN_INTEGER && r1_0->data == NULL &&
               r1_1->type == ASN_PRIV_RETRY &&
               r1_1->data == NULL && r1_1->dataFreeHook == NULL,
               "check_acm clears dataFreeHook on compacted retry write_vb");
            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 1j. Multi-slot compaction sequences [deny, accept, accept] and
         *     [accept, deny, deny, accept] must resume from the furthest
         *     processed OID rather than overwritten or skipped slots.
         */
        pdu = _t127_create_restricted_bulk_pdu(0, 3);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_2, OID_LENGTH(ok_oid_2),
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            _t127_init_single_req(asp, r1_0, r1_2, 2, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OK(ret == 1 && asp->requests[0].repeat == 0 &&
               asp->requests[0].requestvb == r1_2 &&
               r1_0->type == ASN_INTEGER &&
               snmp_oid_compare(r1_0->name, r1_0->name_length,
                                ok_oid_1, OID_LENGTH(ok_oid_1)) == 0 &&
               r1_1->type == ASN_INTEGER &&
               snmp_oid_compare(r1_1->name, r1_1->name_length,
                                ok_oid_2, OID_LENGTH(ok_oid_2)) == 0 &&
               r1_2->type == ASN_PRIV_RETRY &&
               snmp_oid_compare(r1_2->name, r1_2->name_length,
                                ok_oid_2, OID_LENGTH(ok_oid_2)) == 0,
               "check_acm [deny, accept, accept] resumes after last accept");
            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        {
            static const oid ok_oid_3[] = { 1, 3, 6, 1, 99, 40, 1, 0 };
            netsnmp_variable_list *r1_3;

            pdu = _t127_create_restricted_bulk_pdu(0, 4);
            snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                                  ASN_INTEGER, &val, sizeof(val));
            snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                                  ASN_INTEGER, &val, sizeof(val));
            snmp_pdu_add_variable(pdu, deny_oid_2, OID_LENGTH(deny_oid_2),
                                  ASN_INTEGER, &val, sizeof(val));
            snmp_pdu_add_variable(pdu, ok_oid_3, OID_LENGTH(ok_oid_3),
                                  ASN_INTEGER, &val, sizeof(val));
            asp = init_agent_snmp_session(NULL, pdu);
            if (asp) {
                r1_0 = asp->pdu->variables;
                r1_1 = r1_0->next_variable;
                r1_2 = r1_1->next_variable;
                r1_3 = r1_2->next_variable;
                _t127_init_single_req(asp, r1_0, r1_3, 3, 0);

                ret = check_acm(asp, ASN_PRIV_RETRY);
                OK(ret == 2 && asp->requests[0].repeat == 1 &&
                   asp->requests[0].requestvb == r1_2 &&
                   r1_0->type == ASN_INTEGER &&
                   snmp_oid_compare(r1_0->name, r1_0->name_length,
                                    ok_oid_1, OID_LENGTH(ok_oid_1)) == 0 &&
                   r1_1->type == ASN_INTEGER &&
                   snmp_oid_compare(r1_1->name, r1_1->name_length,
                                    ok_oid_3, OID_LENGTH(ok_oid_3)) == 0 &&
                   r1_2->type == ASN_PRIV_RETRY &&
                   snmp_oid_compare(r1_2->name, r1_2->name_length,
                                    ok_oid_3, OID_LENGTH(ok_oid_3)) == 0 &&
                   r1_3->type == ASN_NULL && r1_3->name_length == 0,
                   "check_acm [accept, deny, deny, accept] resumes "
                   "after last accept");
                free_agent_snmp_session(asp);
            }
            snmp_free_pdu(pdu);
        }

        /*
         * 1l. [deny, accept, long_deny] with
         *     resume_vb->name_length > MAX_OID_LEN
         *     must heap-allocate the copied resume OID on write_vb without
         *     truncation or dangling name pointers.
         */
        pdu = _t127_create_restricted_bulk_pdu(0, 3);
        snmp_pdu_add_variable(pdu, deny_oid_1, OID_LENGTH(deny_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, ok_oid_1, OID_LENGTH(ok_oid_1),
                              ASN_INTEGER, &val, sizeof(val));
        snmp_pdu_add_variable(pdu, long_deny_oid, long_deny_len,
                              ASN_INTEGER, &val, sizeof(val));
        asp = init_agent_snmp_session(NULL, pdu);
        if (asp) {
            r1_0 = asp->pdu->variables;
            r1_1 = r1_0->next_variable;
            r1_2 = r1_1->next_variable;
            _t127_init_single_req(asp, r1_0, r1_2, 2, 0);

            ret = check_acm(asp, ASN_PRIV_RETRY);
            OKF(ret == 2 && asp->requests[0].repeat == 1 &&
                asp->requests[0].requestvb == r1_1 &&
                r1_0->type == ASN_INTEGER &&
                snmp_oid_compare(r1_0->name, r1_0->name_length,
                                 ok_oid_1, OID_LENGTH(ok_oid_1)) == 0 &&
                r1_1->type == ASN_PRIV_RETRY &&
                r1_1->name != r1_1->name_loc &&
                r1_1->name_length == long_deny_len &&
                snmp_oid_compare(r1_1->name, r1_1->name_length,
                                 long_deny_oid, long_deny_len) == 0,
                ("check_acm copies long resume_vb OID (%lu) to write_vb "
                 "(ret=%d rep=%d len=%lu)",
                 (unsigned long)long_deny_len, ret, asp->requests[0].repeat,
                 (unsigned long)r1_1->name_length));
            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);
    }

    /*
     * 2. End-to-end handle_getnext_loop() with two GETBULK repeaters, denied
     *    middle subtree, and empty subtree between allowed subtrees.
     */
    {
        static const oid root_10[] = { 1, 3, 6, 1, 99, 10 };
        static const oid root_20[] = { 1, 3, 6, 1, 99, 20 };
        static const oid root_30[] = { 1, 3, 6, 1, 99, 30 };
        static const oid root_40[] = { 1, 3, 6, 1, 99, 40 };
        static const oid start_r2[] = { 1, 3, 6, 1, 99, 50 };
        static const oid root_60[] = { 1, 3, 6, 1, 99, 60 };
        static const oid exp_0[] = { 1, 3, 6, 1, 99, 10, 1, 0 };
        static const oid exp_1[] = { 1, 3, 6, 1, 99, 10, 2, 0 };
        static const oid exp_2[] = { 1, 3, 6, 1, 99, 40, 1, 0 };
        netsnmp_handler_registration *reg10, *reg20, *reg30, *reg40, *reg50;
        netsnmp_handler_registration *reg60;
        netsnmp_pdu *pdu;
        netsnmp_agent_session *asp;
        int status;

        reg10 = netsnmp_create_handler_registration("t127_10",
                                                  _t127_mib_handler,
                                                  root_10,
                                                  OID_LENGTH(root_10),
                                                  HANDLER_CAN_RONLY);
        reg20 = netsnmp_create_handler_registration("t127_20",
                                                  _t127_mib_handler,
                                                  root_20,
                                                  OID_LENGTH(root_20),
                                                  HANDLER_CAN_RONLY);
        reg30 = netsnmp_create_handler_registration("t127_30",
                                                  _t127_mib_handler,
                                                  root_30,
                                                  OID_LENGTH(root_30),
                                                  HANDLER_CAN_RONLY);
        reg40 = netsnmp_create_handler_registration("t127_40",
                                                  _t127_mib_handler,
                                                  root_40,
                                                  OID_LENGTH(root_40),
                                                  HANDLER_CAN_RONLY);
        reg50 = netsnmp_create_handler_registration("t127_50",
                                                  _t127_mib_handler,
                                                  start_r2,
                                                  OID_LENGTH(start_r2),
                                                  HANDLER_CAN_RONLY);
        reg60 = netsnmp_create_handler_registration("t127_60",
                                                  _t127_mib_handler,
                                                  root_60,
                                                  OID_LENGTH(root_60),
                                                  HANDLER_CAN_RONLY);
        OK(netsnmp_register_handler(reg10) == MIB_REGISTERED_OK &&
           netsnmp_register_handler(reg20) == MIB_REGISTERED_OK &&
           netsnmp_register_handler(reg30) == MIB_REGISTERED_OK &&
           netsnmp_register_handler(reg40) == MIB_REGISTERED_OK &&
           netsnmp_register_handler(reg50) == MIB_REGISTERED_OK,
           "registered mock subtrees for end-to-end GETBULK loop");

        /*
         * 2a. Two repeaters (Cr=3): repeater 1 skips denied .20 and empty .30
         *     without touching repeater 2's endOfMibView slot.
         */
        pdu = _t127_create_restricted_bulk_pdu(0, 3);
        OK(pdu != NULL, "allocated PDU for GETBULK loop test");
        snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                              ASN_NULL, NULL, 0);
        snmp_pdu_add_variable(pdu, start_r2, OID_LENGTH(start_r2),
                              ASN_NULL, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "created agent session for GETBULK loop test");
        if (asp) {
            asp->vbcount = count_varbinds(asp->pdu->variables);
            asp->requests = calloc(asp->vbcount, sizeof(netsnmp_request_info));
            status = netsnmp_create_subtree_cache(asp);
            OK(status == SNMP_ERR_NOERROR,
               "netsnmp_create_subtree_cache succeeded");

            asp->mode = asp->pdu->command;
            status = handle_var_requests(asp);
            OK(status == SNMP_ERR_NOERROR, "initial handle_var_requests ok");
            status = handle_getnext_loop(asp);
            OK(status == SNMP_ERR_NOERROR, "handle_getnext_loop terminated ok");

            OKF(asp->requests[0].requestvb_start == asp->bulkcache[0],
                ("GETBULK loop preserves requestvb_start (%p == %p)",
                 (const void *)asp->requests[0].requestvb_start,
                 (const void *)asp->bulkcache[0]));
            OKF(asp->requests[0].repeat == 0,
                ("GETBULK loop ends with repeat == 0 (got %d)",
                 asp->requests[0].repeat));
            OKF(asp->bulkcache[0]->type == ASN_INTEGER &&
                snmp_oid_compare(asp->bulkcache[0]->name,
                                 asp->bulkcache[0]->name_length,
                                 exp_0, OID_LENGTH(exp_0)) == 0,
                ("slot 0 returned .99.10.1.0 (type %d)",
                 asp->bulkcache[0]->type));
            OKF(asp->bulkcache[1]->type == ASN_INTEGER &&
                snmp_oid_compare(asp->bulkcache[1]->name,
                                 asp->bulkcache[1]->name_length,
                                 exp_1, OID_LENGTH(exp_1)) == 0,
                ("slot 1 returned .99.10.2.0 (type %d)",
                 asp->bulkcache[1]->type));
            OKF(asp->bulkcache[2]->type == ASN_INTEGER &&
                snmp_oid_compare(asp->bulkcache[2]->name,
                                 asp->bulkcache[2]->name_length,
                                 exp_2, OID_LENGTH(exp_2)) == 0,
                ("slot 2 skipped denied .20 and empty .30 to reach .99.40.1.0 "
                 "(type %d)", asp->bulkcache[2]->type));
            OKF(asp->requests[1].requestvb_start == asp->bulkcache[3] &&
                asp->bulkcache[3]->type == SNMP_ENDOFMIBVIEW &&
                snmp_oid_compare(asp->bulkcache[3]->name,
                                 asp->bulkcache[3]->name_length,
                                 start_r2, OID_LENGTH(start_r2)) == 0,
                ("second repeater slot 0 stays endOfMibView at .99.50 "
                 "(type %d)", asp->bulkcache[3]->type));

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

        /*
         * 2b. Mixed non-repeaters = 1 (Cn=1, starting on excluded .20) plus
         *     two repeaters (Cr=3).
         */
        pdu = _t127_create_restricted_bulk_pdu(1, 3);
        OK(pdu != NULL, "allocated mixed PDU for GETBULK loop test");
        snmp_pdu_add_variable(pdu, root_20, OID_LENGTH(root_20),
                              ASN_NULL, NULL, 0);
        snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                              ASN_NULL, NULL, 0);
        snmp_pdu_add_variable(pdu, start_r2, OID_LENGTH(start_r2),
                              ASN_NULL, NULL, 0);

        asp = init_agent_snmp_session(NULL, pdu);
        OK(asp != NULL, "created agent session for mixed GETBULK loop test");
        if (asp) {
            asp->vbcount = count_varbinds(asp->pdu->variables);
            asp->requests = calloc(asp->vbcount, sizeof(netsnmp_request_info));
            status = netsnmp_create_subtree_cache(asp);
            OK(status == SNMP_ERR_NOERROR,
               "netsnmp_create_subtree_cache succeeded for mixed PDU");

            asp->mode = asp->pdu->command;
            status = handle_var_requests(asp);
            OK(status == SNMP_ERR_NOERROR,
               "initial handle_var_requests ok for mixed PDU");
            status = handle_getnext_loop(asp);
            OK(status == SNMP_ERR_NOERROR,
               "handle_getnext_loop terminated ok for mixed PDU");

            OKF(asp->requests[0].orig_repeat == 0 &&
                asp->requests[0].repeat == 0 &&
                asp->requests[0].requestvb->type == ASN_INTEGER &&
                snmp_oid_compare(asp->requests[0].requestvb->name,
                                 asp->requests[0].requestvb->name_length,
                                 exp_2, OID_LENGTH(exp_2)) == 0 &&
                asp->requests[1].requestvb_start == asp->bulkcache[0] &&
                asp->requests[1].repeat == 0 &&
                asp->bulkcache[2]->type == ASN_INTEGER &&
                snmp_oid_compare(asp->bulkcache[2]->name,
                                 asp->bulkcache[2]->name_length,
                                 exp_2, OID_LENGTH(exp_2)) == 0 &&
                asp->requests[2].requestvb_start == asp->bulkcache[3] &&
                asp->bulkcache[3]->type == SNMP_ENDOFMIBVIEW,
                ("mixed Cn=1 Cr=3 GETBULK resolves non-repeater and preserves "
                 "repeater bounds"));

            free_agent_snmp_session(asp);
        }
        snmp_free_pdu(pdu);

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
        OK(netsnmp_register_handler(reg60) == MIB_REGISTERED_OK,
           "registered excluded tail subtree .99.60 for reorder tests");

        /*
         * 2c. _reorder_getbulk() via netsnmp_wrap_up_request(): Cn=2 Cr=2
         *     where non-repeater 1 traverses excluded .99.60.1.0 before
         *     hitting endOfMibView and repeater i=0 hits endOfMibView.
         */
        {
            netsnmp_pdu *captured = NULL;

            pdu = _t127_create_restricted_bulk_pdu(2, 2);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_60, OID_LENGTH(root_60),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, start_r2, OID_LENGTH(start_r2),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                captured = _t127_run_bulk_wrapup(pdu);
                snmp_free_pdu(pdu);
            }
            OK(captured != NULL && count_varbinds(captured->variables) == 6,
               "captured reordered Cn=2 Cr=2 response");
            if (captured && count_varbinds(captured->variables) == 6) {
                netsnmp_variable_list *v0 = captured->variables;
                netsnmp_variable_list *v1 = v0->next_variable;
                netsnmp_variable_list *v2 = v1->next_variable;
                netsnmp_variable_list *v3 = v2->next_variable;
                netsnmp_variable_list *v4 = v3->next_variable;
                netsnmp_variable_list *v5 = v4->next_variable;

                OK(v0->type == ASN_INTEGER &&
                   snmp_oid_compare(v0->name, v0->name_length,
                                    exp_0, OID_LENGTH(exp_0)) == 0 &&
                   v1->type == SNMP_ENDOFMIBVIEW &&
                   snmp_oid_compare(v1->name, v1->name_length,
                                    root_60, OID_LENGTH(root_60)) == 0 &&
                   v2->type == SNMP_ENDOFMIBVIEW &&
                   snmp_oid_compare(v2->name, v2->name_length,
                                    start_r2, OID_LENGTH(start_r2)) == 0 &&
                   v3->type == ASN_INTEGER &&
                   snmp_oid_compare(v3->name, v3->name_length,
                                    exp_0, OID_LENGTH(exp_0)) == 0 &&
                   v4->type == SNMP_ENDOFMIBVIEW &&
                   snmp_oid_compare(v4->name, v4->name_length,
                                    start_r2, OID_LENGTH(start_r2)) == 0 &&
                   v5->type == ASN_INTEGER &&
                   snmp_oid_compare(v5->name, v5->name_length,
                                    exp_1, OID_LENGTH(exp_1)) == 0,
                   "_reorder_getbulk restores Cn=2 non-repeater and i=0 "
                   "endOfMibView OIDs without truncating row 1");
            }
            if (captured)
                snmp_free_pdu(captured);

            /*
             * 2d. _reorder_getbulk() with r == 0 (Cn=1, 1 varbind) restores
             *     the non-repeater orig_pdu OID instead of excluded .99.60.1.0.
             */
            captured = NULL;
            pdu = _t127_create_restricted_bulk_pdu(1, 1);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_60, OID_LENGTH(root_60),
                                      ASN_NULL, NULL, 0);
                captured = _t127_run_bulk_wrapup(pdu);
                snmp_free_pdu(pdu);
            }
            OK(captured != NULL && captured->variables &&
               captured->variables->type == SNMP_ENDOFMIBVIEW &&
               snmp_oid_compare(captured->variables->name,
                                captured->variables->name_length,
                                root_60, OID_LENGTH(root_60)) == 0,
               "_reorder_getbulk restores non-repeater endOfMibView OID "
               "when r == 0");
            if (captured)
                snmp_free_pdu(captured);

            /*
             * 2e-2g. msgMaxSize truncation on GETBULK must normalize earlier
             *        ASN_PRIV_RETRY and ASN_NULL (name_length > 0) entries to
             *        endOfMibView with orig_pdu OIDs without leaving detached
             *        repeaters leaked.
             */
            {
                static const oid root_70[] = { 1, 3, 6, 1, 99, 70 };
                static const oid root_80[] = { 1, 3, 6, 1, 99, 80 };
                static const oid deny_80[] = { 1, 3, 6, 1, 99, 80, 1, 0 };
                static const oid root_81[] = { 1, 3, 6, 1, 99, 81 };
                static const oid eom_81[] = { 1, 3, 6, 1, 99, 20, 99, 0 };
                netsnmp_handler_registration *reg70, *reg80, *reg81;

                reg70 = netsnmp_create_handler_registration("t127_70",
                                                            _t127_mib_handler,
                                                            root_70,
                                                            OID_LENGTH(root_70),
                                                            HANDLER_CAN_RONLY);
                reg80 = netsnmp_create_handler_registration("t127_80",
                                                            _t127_mib_handler,
                                                            root_80,
                                                            OID_LENGTH(root_80),
                                                            HANDLER_CAN_RONLY);
                reg81 = netsnmp_create_handler_registration("t127_81",
                                                            _t127_mib_handler,
                                                            root_81,
                                                            OID_LENGTH(root_81),
                                                            HANDLER_CAN_RONLY);
                OK(netsnmp_register_handler(reg70) == MIB_REGISTERED_OK &&
                   netsnmp_register_handler(reg80) == MIB_REGISTERED_OK &&
                   netsnmp_register_handler(reg81) == MIB_REGISTERED_OK,
                   "registered .99.70-.99.81 subtrees for msgMaxSize tests");

                /* 2e: ASN_PRIV_RETRY before ASN_PRIV_STOP */
                {
                    int enc;
                    uint32_t reqvars_before, reqvars_after;

                    captured = NULL;
                    reqvars_before =
                        snmp_get_statistic(STAT_SNMPINTOTALREQVARS);
                    pdu = _t127_create_restricted_bulk_pdu(0, 2);
                    if (pdu) {
                        pdu->msgMaxSize = 90;
                        snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_80, OID_LENGTH(root_80),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_70, OID_LENGTH(root_70),
                                              ASN_NULL, NULL, 0);
                        captured = _t127_run_bulk_wrapup(pdu);
                        snmp_free_pdu(pdu);
                    }
                    reqvars_after =
                        snmp_get_statistic(STAT_SNMPINTOTALREQVARS);
                    enc = _t127_encode_bulk_response(captured);
                    OKF(captured != NULL &&
                        captured->errstat == SNMP_ERR_NOERROR &&
                        captured->variables &&
                        captured->variables->next_variable &&
                        captured->variables->next_variable->next_variable ==
                            NULL &&
                        captured->variables->type == ASN_INTEGER &&
                        snmp_oid_compare(captured->variables->name,
                                         captured->variables->name_length,
                                         exp_0, OID_LENGTH(exp_0)) == 0 &&
                        captured->variables->next_variable->type ==
                        SNMP_ENDOFMIBVIEW &&
                        snmp_oid_compare(
                            captured->variables->next_variable->name,
                            captured->variables->next_variable->name_length,
                            deny_80, OID_LENGTH(deny_80)) != 0 &&
                        snmp_oid_compare(
                            captured->variables->next_variable->name,
                            captured->variables->next_variable->name_length,
                            root_80, OID_LENGTH(root_80)) == 0 &&
                        reqvars_after - reqvars_before == 2 && enc == 0,
                        ("msgMaxSize converts ASN_PRIV_RETRY to endOfMibView "
                         "and strips ASN_PRIV_STOP "
                         "(cap=%p err=%ld v0t=%d v1t=%d cnt=%d dstat=%u "
                         "enc=%d)",
                         (const void *)captured,
                         captured ? captured->errstat : -1,
                         (captured && captured->variables) ?
                         captured->variables->type : -1,
                         (captured && captured->variables &&
                          captured->variables->next_variable) ?
                         captured->variables->next_variable->type : -1,
                         captured ? count_varbinds(captured->variables) : -1,
                         (unsigned)(reqvars_after - reqvars_before), enc));
#ifdef USING_AGENTX_MASTER_MODULE
                    if (captured) {
                        netsnmp_session ax_s;
                        netsnmp_pdu *ax_pdu = snmp_clone_pdu(captured);
                        u_char *ax_buf = NULL;
                        size_t ax_blen = 0, ax_olen = 0;
                        int ax_rc = 0;

                        snmp_sess_init(&ax_s);
                        ax_s.version = AGENTX_VERSION_1;
                        if (ax_pdu) {
                            ax_pdu->version = AGENTX_VERSION_1;
                            ax_pdu->command = AGENTX_MSG_RESPONSE;
                            ax_rc = agentx_realloc_build(&ax_s, ax_pdu,
                                                         &ax_buf, &ax_blen,
                                                         &ax_olen);
                            snmp_free_pdu(ax_pdu);
                        }
                        OKF(ax_rc == 0 && ax_olen > 0,
                            ("agentx_realloc_build encodes truncated GETBULK "
                             "without ASN_PRIV_STOP (rc=%d len=%lu)",
                             ax_rc, (unsigned long)ax_olen));
                        free(ax_buf);
                    }
#endif /* USING_AGENTX_MASTER_MODULE */
                    if (captured)
                        snmp_free_pdu(captured);
                }

                /* 2f: ASN_NULL (from SNMP_ENDOFMIBVIEW w/ excluded OID) */
                {
                    int enc;

                    captured = NULL;
                    pdu = _t127_create_restricted_bulk_pdu(0, 2);
                    if (pdu) {
                        pdu->msgMaxSize = 90;
                        snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_81, OID_LENGTH(root_81),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_70, OID_LENGTH(root_70),
                                              ASN_NULL, NULL, 0);
                        captured = _t127_run_bulk_wrapup(pdu);
                        snmp_free_pdu(pdu);
                    }
                    enc = _t127_encode_bulk_response(captured);
                    OKF(captured != NULL &&
                        captured->errstat == SNMP_ERR_NOERROR &&
                        captured->variables &&
                        captured->variables->next_variable &&
                        captured->variables->next_variable->next_variable ==
                            NULL &&
                        captured->variables->next_variable->type ==
                        SNMP_ENDOFMIBVIEW &&
                        snmp_oid_compare(
                            captured->variables->next_variable->name,
                            captured->variables->next_variable->name_length,
                            eom_81, OID_LENGTH(eom_81)) != 0 &&
                        snmp_oid_compare(
                            captured->variables->next_variable->name,
                            captured->variables->next_variable->name_length,
                            root_81, OID_LENGTH(root_81)) == 0 && enc == 0,
                        ("msgMaxSize suppresses excluded ASN_NULL OID leak "
                         "(cap=%p err=%ld v1t=%d cnt=%d enc=%d)",
                         (const void *)captured,
                         captured ? captured->errstat : -1,
                         (captured && captured->variables &&
                          captured->variables->next_variable) ?
                         captured->variables->next_variable->type : -1,
                         captured ? count_varbinds(captured->variables) : -1,
                         enc));
                    if (captured)
                        snmp_free_pdu(captured);
                }

                /* 2g: Truncation at bulkcache[0] after Cn=1 does not leak */
                {
                    int enc;

                    captured = NULL;
                    pdu = _t127_create_restricted_bulk_pdu(1, 2);
                    if (pdu) {
                        pdu->msgMaxSize = 90;
                        snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_70, OID_LENGTH(root_70),
                                              ASN_NULL, NULL, 0);
                        captured = _t127_run_bulk_wrapup(pdu);
                        snmp_free_pdu(pdu);
                    }
                    enc = _t127_encode_bulk_response(captured);
                    OKF(captured != NULL &&
                        captured->errstat == SNMP_ERR_NOERROR &&
                        captured->variables &&
                        captured->variables->next_variable == NULL &&
                        captured->variables->type == ASN_INTEGER &&
                        snmp_oid_compare(captured->variables->name,
                                         captured->variables->name_length,
                                         exp_0, OID_LENGTH(exp_0)) == 0 &&
                        enc == 0,
                        ("msgMaxSize truncation after non-repeater clean "
                         "(cap=%p err=%ld v0t=%d cnt=%d enc=%d)",
                         (const void *)captured,
                         captured ? captured->errstat : -1,
                         (captured && captured->variables) ?
                         captured->variables->type : -1,
                         captured ? count_varbinds(captured->variables) : -1,
                         enc));
                    if (captured)
                        snmp_free_pdu(captured);
                }

                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_70),
                               OID_LENGTH(root_70));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_80),
                               OID_LENGTH(root_80));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_81),
                               OID_LENGTH(root_81));
            }

            /*
             * 2h. check_delayed_request() with SNMP_ERR_GENERR must not walk
             *     into subsequent subtrees, and netsnmp_wrap_up_request() must
             *     honor non-zero asp->status even when status == 0.
             */
            _t127_mib_40_calls = 0;
            captured = NULL;
            pdu = _t127_create_restricted_bulk_pdu(0, 2);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_30, OID_LENGTH(root_30),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                captured = _t127_run_bulk_session(pdu, SNMP_ERR_GENERR,
                                                  SNMP_ERR_NOERROR);
                snmp_free_pdu(pdu);
            }
            OKF(captured != NULL && captured->errstat == SNMP_ERR_GENERR &&
                _t127_mib_40_calls == 0 &&
                captured->variables &&
                snmp_oid_compare(captured->variables->name,
                                 captured->variables->name_length,
                                 root_30, OID_LENGTH(root_30)) == 0,
                ("check_delayed_request aborts walk on SNMP_ERR_GENERR "
                 "(cap=%p err=%ld calls=%d)",
                 (const void *)captured,
                 captured ? captured->errstat : -1, _t127_mib_40_calls));
            if (captured)
                snmp_free_pdu(captured);

            captured = NULL;
            pdu = _t127_create_restricted_bulk_pdu(0, 2);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_30, OID_LENGTH(root_30),
                                      ASN_NULL, NULL, 0);
                captured = _t127_run_bulk_session(pdu, SNMP_ERR_NOERROR,
                                                  SNMP_ERR_GENERR);
                snmp_free_pdu(pdu);
            }
            OKF(captured != NULL && captured->errstat == SNMP_ERR_GENERR &&
                captured->variables &&
                captured->variables->type == ASN_NULL &&
                snmp_oid_compare(captured->variables->name,
                                 captured->variables->name_length,
                                 root_30, OID_LENGTH(root_30)) == 0,
                ("netsnmp_wrap_up_request uses orig_pdu on bad asp->status "
                 "(cap=%p err=%ld type=%d)",
                 (const void *)captured,
                 captured ? captured->errstat : -1,
                 (captured && captured->variables) ?
                 captured->variables->type : -1));
            if (captured)
                snmp_free_pdu(captured);

            /* 2h-next. Async MODE_GETNEXT error abort in delayed handler. */
            _t127_mib_40_calls = 0;
            captured = NULL;
            pdu = _t127_create_restricted_pdu(SNMP_MSG_GETNEXT, 0, 0);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_30, OID_LENGTH(root_30),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                captured = _t127_run_bulk_session(pdu, SNMP_ERR_GENERR,
                                                  SNMP_ERR_NOERROR);
                snmp_free_pdu(pdu);
            }
            OKF(captured != NULL && captured->errstat == SNMP_ERR_GENERR &&
                _t127_mib_40_calls == 0 &&
                captured->variables &&
                snmp_oid_compare(captured->variables->name,
                                 captured->variables->name_length,
                                 root_30, OID_LENGTH(root_30)) == 0,
                ("check_delayed_request aborts GETNEXT on SNMP_ERR_GENERR "
                 "(cap=%p err=%ld calls=%d)",
                 (const void *)captured,
                 captured ? captured->errstat : -1, _t127_mib_40_calls));
            if (captured)
                snmp_free_pdu(captured);

            /*
             * 2i. Cr=0 strips repeaters in netsnmp_create_subtree_cache()
             *     for both Cn=0 (empty response) and Cn=1 (non-repeater only).
             */
            captured = NULL;
            pdu = _t127_create_restricted_bulk_pdu(0, 0);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_30, OID_LENGTH(root_30),
                                      ASN_NULL, NULL, 0);
                captured = _t127_run_bulk_wrapup(pdu);
                snmp_free_pdu(pdu);
            }
            OKF(captured != NULL && captured->errstat == SNMP_ERR_NOERROR &&
                captured->variables == NULL,
                ("GETBULK Cn=0 Cr=0 strips all repeaters (cap=%p vars=%p)",
                 (const void *)captured,
                 (const void *)(captured ? captured->variables : NULL)));
            if (captured)
                snmp_free_pdu(captured);

            captured = NULL;
            pdu = _t127_create_restricted_bulk_pdu(1, 0);
            if (pdu) {
                snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(pdu, root_30, OID_LENGTH(root_30),
                                      ASN_NULL, NULL, 0);
                captured = _t127_run_bulk_wrapup(pdu);
                snmp_free_pdu(pdu);
            }
            OKF(captured != NULL && captured->errstat == SNMP_ERR_NOERROR &&
                captured->variables != NULL &&
                captured->variables->type == ASN_INTEGER &&
                captured->variables->next_variable == NULL &&
                snmp_oid_compare(captured->variables->name,
                                 captured->variables->name_length,
                                 exp_0, OID_LENGTH(exp_0)) == 0,
                ("GETBULK Cn=1 Cr=0 resolves non-repeater and strips repeaters "
                 "(cap=%p err=%ld next=%p)",
                 (const void *)captured,
                 captured ? captured->errstat : -1,
                 (const void *)((captured && captured->variables) ?
                                captured->variables->next_variable : NULL)));
            if (captured)
                snmp_free_pdu(captured);

#ifndef NETSNMP_FEATURE_REMOVE_REGISTER_INT_INSTANCE
            /*
             * 2j. Empty subtree (.99.82 -> SNMP_ENDOFMIBVIEW) setting
             *     inclusive=1 followed by instance helpers (.99.83.1.0,
             *     .99.84.1.0) must clear request->inclusive on slot advance so
             *     subsequent repetitions advance rather than repeating .83.1.0.
             */
            {
                static const oid root_82[] = { 1, 3, 6, 1, 99, 82 };
                static const oid oid_83_1[] = { 1, 3, 6, 1, 99, 83, 1, 0 };
                static const oid oid_84_1[] = { 1, 3, 6, 1, 99, 84, 1, 0 };
                static int inst_83 = 83;
                static int inst_84 = 84;
                netsnmp_handler_registration *reg82;
                netsnmp_variable_list *v0, *v1, *v2;

                reg82 = netsnmp_create_handler_registration("t127_82",
                                                            _t127_mib_handler,
                                                            root_82,
                                                            OID_LENGTH(root_82),
                                                            HANDLER_CAN_RONLY);
                OK(netsnmp_register_handler(reg82) == MIB_REGISTERED_OK &&
                   netsnmp_register_int_instance("t127_83", oid_83_1,
                                                 OID_LENGTH(oid_83_1),
                                                 &inst_83, NULL) ==
                   MIB_REGISTERED_OK &&
                   netsnmp_register_int_instance("t127_84", oid_84_1,
                                                 OID_LENGTH(oid_84_1),
                                                 &inst_84, NULL) ==
                   MIB_REGISTERED_OK,
                   "registered empty .99.82 and int instances .83/.84");

                captured = NULL;
                pdu = _t127_create_restricted_bulk_pdu(0, 3);
                if (pdu) {
                    snmp_pdu_add_variable(pdu, root_82, OID_LENGTH(root_82),
                                          ASN_NULL, NULL, 0);
                    captured = _t127_run_bulk_wrapup(pdu);
                    snmp_free_pdu(pdu);
                }
                v0 = captured ? captured->variables : NULL;
                v1 = v0 ? v0->next_variable : NULL;
                v2 = v1 ? v1->next_variable : NULL;
                OKF(captured != NULL &&
                    captured->errstat == SNMP_ERR_NOERROR &&
                    v0 && v1 && v2 &&
                    v0->type == ASN_INTEGER &&
                    v0->val.integer && *v0->val.integer == 83 &&
                    snmp_oid_compare(v0->name, v0->name_length,
                                     oid_83_1, OID_LENGTH(oid_83_1)) == 0 &&
                    v1->type == ASN_INTEGER &&
                    v1->val.integer && *v1->val.integer == 84 &&
                    snmp_oid_compare(v1->name, v1->name_length,
                                     oid_84_1, OID_LENGTH(oid_84_1)) == 0 &&
                    v2->type == SNMP_ENDOFMIBVIEW,
                    ("GETBULK clears inclusive after empty subtree -> "
                     "instance helper (v0t=%d v1t=%d v2t=%d)",
                     v0 ? v0->type : -1, v1 ? v1->type : -1,
                     v2 ? v2->type : -1));
                if (captured)
                    snmp_free_pdu(captured);

                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_82),
                               OID_LENGTH(root_82));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, oid_83_1),
                               OID_LENGTH(oid_83_1));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, oid_84_1),
                               OID_LENGTH(oid_84_1));
            }
#endif

            /*
             * 2k. check_delayed_request() preserves handle_getnext_loop()
             *     non-zero status while another request in asp stays delegated.
             */
            {
                static const oid root_86[] = { 1, 3, 6, 1, 99, 86 };
                static const oid root_87[] = { 1, 3, 6, 1, 99, 87 };
                static const oid root_88[] = { 1, 3, 6, 1, 99, 88 };
                static const oid root_89[] = { 1, 3, 6, 1, 99, 89 };
                netsnmp_handler_registration *reg86, *reg87, *reg88, *reg89;
                netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                netsnmp_pdu *req_copy;
                int reqid = 0, i;

                reg86 = netsnmp_create_handler_registration(
                    "t127_86", _t127_mib_handler, root_86, OID_LENGTH(root_86),
                    HANDLER_CAN_RONLY);
                reg87 = netsnmp_create_handler_registration(
                    "t127_87", _t127_mib_handler, root_87, OID_LENGTH(root_87),
                    HANDLER_CAN_RONLY);
                reg88 = netsnmp_create_handler_registration(
                    "t127_88", _t127_mib_handler, root_88, OID_LENGTH(root_88),
                    HANDLER_CAN_RONLY);
                reg89 = netsnmp_create_handler_registration(
                    "t127_89", _t127_mib_handler, root_89, OID_LENGTH(root_89),
                    HANDLER_CAN_RONLY);
                OK(netsnmp_register_handler(reg86) == MIB_REGISTERED_OK &&
                   netsnmp_register_handler(reg87) == MIB_REGISTERED_OK &&
                   netsnmp_register_handler(reg88) == MIB_REGISTERED_OK &&
                   netsnmp_register_handler(reg89) == MIB_REGISTERED_OK,
                   "registered subtrees .99.86-.99.89 for co-delegated test");

                captured = NULL;
                srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
                cli_ss = netsnmp_callback_open(srv_ss ? srv_ss->local_port : 1,
                                               NULL, NULL, NULL);
                to_cli_ss = netsnmp_callback_open(
                    cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                pdu = _t127_create_restricted_bulk_pdu(0, 1);
                if (pdu) {
                    snmp_pdu_add_variable(pdu, root_86, OID_LENGTH(root_86),
                                          ASN_NULL, NULL, 0);
                    snmp_pdu_add_variable(pdu, root_88, OID_LENGTH(root_88),
                                          ASN_NULL, NULL, 0);
                }
                req_copy = pdu ? snmp_clone_pdu(pdu) : NULL;
                if (pdu && srv_ss && cli_ss && to_cli_ss && req_copy) {
                    _t127_configure_loopback_session(cli_ss, pdu);
                    _t127_configure_loopback_session(to_cli_ss, pdu);
                    reqid = snmp_async_send(cli_ss, req_copy, _t127_capture_cb,
                                            &captured);
                    if (reqid != 0) {
                        req_copy = NULL;
                        asp = init_agent_snmp_session(to_cli_ss, pdu);
                        if (asp) {
                            asp->vbcount = count_varbinds(asp->pdu->variables);
                            asp->requests =
                                calloc(asp->vbcount,
                                       sizeof(netsnmp_request_info));
                            netsnmp_create_subtree_cache(asp);
                            asp->mode = asp->pdu->command;
                            asp->pdu->reqid = reqid;
                            asp->next = agent_delegated_list;
                            agent_delegated_list = asp;
                            handle_var_requests(asp);
                            asp->requests[0].requestvb->type = ASN_NULL;
                            asp->requests[1].requestvb->type = ASN_NULL;
                            check_delayed_request(asp);
                            OK(asp->status == SNMP_ERR_GENERR &&
                               captured == NULL,
                               "check_delayed_request saves error while "
                               "co-delegated request remains active");
                            asp->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp->requests[1].status = SNMP_ERR_NOERROR;
                            check_delayed_request(asp);
                            for (i = 0; i < 4 && !captured; i++) {
                                fd_set fdset;
                                struct timeval tv;
                                int numfds = 0, block = 1;

                                FD_ZERO(&fdset);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                tv.tv_sec = 0;
                                tv.tv_usec = 100000;
                                if (select(numfds, &fdset, NULL, NULL,
                                           &tv) > 0)
                                    snmp_read(&fdset);
                            }
                        }
                    }
                }
                OK(captured != NULL && captured->errstat == SNMP_ERR_GENERR,
                   "preserved check_delayed_request status delivered in PDU");
                if (captured)
                    snmp_free_pdu(captured);
                if (req_copy)
                    snmp_free_pdu(req_copy);
                if (pdu)
                    snmp_free_pdu(pdu);
                if (to_cli_ss)
                    snmp_close(to_cli_ss);
                if (cli_ss)
                    snmp_close(cli_ss);
                if (srv_ss)
                    snmp_close(srv_ss);
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_86),
                               OID_LENGTH(root_86));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_87),
                               OID_LENGTH(root_87));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_88),
                               OID_LENGTH(root_88));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_89),
                               OID_LENGTH(root_89));
            }

            /*
             * 2l. rough_size applies only to GETBULK (never GETNEXT), accounts
             *     val_len, and checks varbinds in row-major order.
             */
            {
                static const oid root_70[] = { 1, 3, 6, 1, 99, 70 };
                static const oid root_85[] = { 1, 3, 6, 1, 99, 85 };
                static const oid oid_85_1[] = { 1, 3, 6, 1, 99, 85, 1, 0 };
                netsnmp_handler_registration *reg70, *reg85;
                netsnmp_variable_list *v0, *v1, *v2;

                reg70 = netsnmp_create_handler_registration(
                    "t127_70n", _t127_mib_handler, root_70,
                    OID_LENGTH(root_70), HANDLER_CAN_RONLY);
                reg85 = netsnmp_create_handler_registration(
                    "t127_85", _t127_mib_handler, root_85,
                    OID_LENGTH(root_85), HANDLER_CAN_RONLY);
                OK(netsnmp_register_handler(reg70) == MIB_REGISTERED_OK &&
                   netsnmp_register_handler(reg85) == MIB_REGISTERED_OK,
                   "registered .99.70 and .99.85 for rough_size tests");

                captured = NULL;
                pdu = _t127_create_restricted_pdu(SNMP_MSG_GETNEXT, 0, 0);
                if (pdu) {
                    pdu->msgMaxSize = 90;
                    snmp_pdu_add_variable(pdu, root_70, OID_LENGTH(root_70),
                                          ASN_NULL, NULL, 0);
                    captured = _t127_run_bulk_wrapup(pdu);
                    snmp_free_pdu(pdu);
                }
                OK(captured != NULL && captured->variables &&
                   captured->variables->type == ASN_INTEGER &&
                   !(captured->flags & UCD_MSG_FLAG_BULK_TOOBIG),
                   "handle_getnext_loop skips rough_size on GETNEXT");
                if (captured)
                    snmp_free_pdu(captured);

                captured = NULL;
                pdu = _t127_create_restricted_bulk_pdu(0, 3);
                if (pdu) {
                    pdu->msgMaxSize = 100;
                    snmp_pdu_add_variable(pdu, root_85, OID_LENGTH(root_85),
                                          ASN_NULL, NULL, 0);
                    snmp_pdu_add_variable(pdu, root_10, OID_LENGTH(root_10),
                                          ASN_NULL, NULL, 0);
                    captured = _t127_run_bulk_wrapup(pdu);
                    snmp_free_pdu(pdu);
                }
                v0 = captured ? captured->variables : NULL;
                v1 = v0 ? v0->next_variable : NULL;
                v2 = v1 ? v1->next_variable : NULL;
                OK(captured != NULL && v0 && v1 && v2 == NULL &&
                   v0->type == ASN_OCTET_STR &&
                   snmp_oid_compare(v0->name, v0->name_length,
                                    oid_85_1, OID_LENGTH(oid_85_1)) == 0 &&
                   v1->type == ASN_INTEGER &&
                   snmp_oid_compare(v1->name, v1->name_length,
                                    exp_0, OID_LENGTH(exp_0)) == 0 &&
                   _t127_encode_bulk_response(captured) == 0,
                   "rough_size accounts val_len and truncates row-major");
                if (captured)
                    snmp_free_pdu(captured);

                /*
                 * 2l-bis. Unresolved non-repeaters are never stopped early as
                 *         SNMP_ENDOFMIBVIEW by rough_size.
                 */
                {
                    static const oid exp_40[] = { 1, 3, 6, 1, 99, 40, 1, 0 };

                    captured = NULL;
                    pdu = _t127_create_restricted_bulk_pdu(1, 3);
                    if (pdu) {
                        pdu->msgMaxSize = 100;
                        snmp_pdu_add_variable(pdu, root_20, OID_LENGTH(root_20),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_85, OID_LENGTH(root_85),
                                              ASN_NULL, NULL, 0);
                        captured = _t127_run_bulk_wrapup(pdu);
                        snmp_free_pdu(pdu);
                    }
                    v0 = captured ? captured->variables : NULL;
                    v1 = v0 ? v0->next_variable : NULL;
                    v2 = v1 ? v1->next_variable : NULL;
                    OK(captured != NULL && v0 && v1 && v2 == NULL &&
                       v0->type == ASN_INTEGER &&
                       snmp_oid_compare(v0->name, v0->name_length,
                                        exp_40, OID_LENGTH(exp_40)) == 0 &&
                       v1->type == ASN_OCTET_STR &&
                       snmp_oid_compare(v1->name, v1->name_length,
                                        oid_85_1, OID_LENGTH(oid_85_1)) == 0 &&
                       _t127_encode_bulk_response(captured) == 0,
                       "rough_size preserves unresolved non-repeaters");
                    if (captured)
                        snmp_free_pdu(captured);

                    /*
                     * 2l-ter. Unresolved active repeaters must retry before
                     *         a later repeater triggers msgMaxSize STOP.
                     */
                    captured = NULL;
                    pdu = _t127_create_restricted_bulk_pdu(0, 2);
                    if (pdu) {
                        pdu->msgMaxSize = 100;
                        snmp_pdu_add_variable(pdu, root_20, OID_LENGTH(root_20),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_70, OID_LENGTH(root_70),
                                              ASN_NULL, NULL, 0);
                        captured = _t127_run_bulk_wrapup(pdu);
                        snmp_free_pdu(pdu);
                    }
                    v0 = captured ? captured->variables : NULL;
                    v1 = v0 ? v0->next_variable : NULL;
                    OK(captured != NULL && v0 && v1 == NULL &&
                       v0->type == ASN_INTEGER &&
                       v0->val.integer && *v0->val.integer == 41 &&
                       snmp_oid_compare(v0->name, v0->name_length,
                                        exp_40, OID_LENGTH(exp_40)) == 0 &&
                       _t127_encode_bulk_response(captured) == 0,
                       "rough_size retries unresolved active repeaters");
                    if (captured)
                        snmp_free_pdu(captured);

                    /*
                     * 2l-quater. Cn=1 Cr=1 still truncates overflowing
                     *            repeater after final non-repeater resolve.
                     */
                    captured = NULL;
                    pdu = _t127_create_restricted_bulk_pdu(1, 1);
                    if (pdu) {
                        pdu->msgMaxSize = 100;
                        snmp_pdu_add_variable(pdu, root_20, OID_LENGTH(root_20),
                                              ASN_NULL, NULL, 0);
                        snmp_pdu_add_variable(pdu, root_70, OID_LENGTH(root_70),
                                              ASN_NULL, NULL, 0);
                        captured = _t127_run_bulk_wrapup(pdu);
                        snmp_free_pdu(pdu);
                    }
                    v0 = captured ? captured->variables : NULL;
                    v1 = v0 ? v0->next_variable : NULL;
                    OK(captured != NULL && v0 && v1 == NULL &&
                       v0->type == ASN_INTEGER &&
                       v0->val.integer && *v0->val.integer == 41 &&
                       snmp_oid_compare(v0->name, v0->name_length,
                                        exp_40, OID_LENGTH(exp_40)) == 0 &&
                       _t127_encode_bulk_response(captured) == 0,
                       "rough_size truncates Cr=1 repeater on final pass");
                    if (captured)
                        snmp_free_pdu(captured);

                    /*
                     * 2l-quinquies. First resolved varbind (*count == 1) must
                     *               never be replaced with ASN_PRIV_STOP so
                     *               an oversized first varbind triggers normal
                     *               encoding/tooBig instead of a 0-varbind
                     *               SNMP_ERR_NOERROR GETBULK response.
                     */
                    {
                        static const oid oid_85_2[] = {
                            1, 3, 6, 1, 99, 85, 2, 0
                        };
                        static const oid oid_85_3[] = {
                            1, 3, 6, 1, 99, 85, 3, 0
                        };
                        u_char small_buf[SNMP_MIN_MAX_LEN];
                        size_t small_len = sizeof(small_buf);
                        u_char *built;

                        captured = NULL;
                        pdu = _t127_create_restricted_bulk_pdu(0, 1);
                        if (pdu) {
                            pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                            snmp_pdu_add_variable(pdu, oid_85_2,
                                                  OID_LENGTH(oid_85_2),
                                                  ASN_NULL, NULL, 0);
                            captured = _t127_run_bulk_wrapup(pdu);
                            snmp_free_pdu(pdu);
                        }
                        v0 = captured ? captured->variables : NULL;
                        built = captured ?
                            snmp_pdu_build(captured, small_buf, &small_len) :
                            NULL;
                        OK(captured != NULL && v0 &&
                           v0->type == ASN_OCTET_STR && v0->val_len == 500 &&
                           snmp_oid_compare(v0->name, v0->name_length,
                                            oid_85_3,
                                            OID_LENGTH(oid_85_3)) == 0 &&
                           built == NULL,
                           "rough_size keeps oversized first varbind for "
                           "tooBig instead of 0-varbind NOERROR (Cr=1)");
                        if (captured)
                            snmp_free_pdu(captured);

                        captured = NULL;
                        pdu = _t127_create_restricted_bulk_pdu(0, 2);
                        if (pdu) {
                            pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                            snmp_pdu_add_variable(pdu, oid_85_2,
                                                  OID_LENGTH(oid_85_2),
                                                  ASN_NULL, NULL, 0);
                            captured = _t127_run_bulk_wrapup(pdu);
                            snmp_free_pdu(pdu);
                        }
                        v0 = captured ? captured->variables : NULL;
                        v1 = v0 ? v0->next_variable : NULL;
                        small_len = sizeof(small_buf);
                        built = captured ?
                            snmp_pdu_build(captured, small_buf, &small_len) :
                            NULL;
                        OK(captured != NULL && v0 && v1 == NULL &&
                           v0->type == ASN_OCTET_STR && v0->val_len == 500 &&
                           snmp_oid_compare(v0->name, v0->name_length,
                                            oid_85_3,
                                            OID_LENGTH(oid_85_3)) == 0 &&
                           built == NULL,
                           "rough_size retains slot 0 and stops at slot 1 "
                           "(Cr=2)");
                        if (captured)
                            snmp_free_pdu(captured);
                    }
                }

                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_70),
                               OID_LENGTH(root_70));
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_85),
                               OID_LENGTH(root_85));
            }

            /*
             * 2m. Inclusive GETBULK preserves Pass-1 exact matches and restores
             *     GETBULK mode for repetitions (sync via handle_pdu and async
             *     via check_delayed_request).
             */
            {
                netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                netsnmp_pdu *req_copy;
                netsnmp_variable_list *v0, *v1, *v2;
                int reqid = 0, i;

                captured = NULL;
                srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
                cli_ss = netsnmp_callback_open(srv_ss ? srv_ss->local_port : 1,
                                               NULL, NULL, NULL);
                to_cli_ss = netsnmp_callback_open(
                    cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                pdu = _t127_create_restricted_bulk_pdu(0, 3);
                if (pdu) {
                    snmp_pdu_add_variable(pdu, exp_0, OID_LENGTH(exp_0),
                                          ASN_PRIV_INCL_RANGE, NULL, 0);
                }
                req_copy = pdu ? snmp_clone_pdu(pdu) : NULL;
                if (pdu && srv_ss && cli_ss && to_cli_ss && req_copy) {
                    _t127_configure_loopback_session(cli_ss, pdu);
                    _t127_configure_loopback_session(to_cli_ss, pdu);
                    reqid = snmp_async_send(cli_ss, req_copy, _t127_capture_cb,
                                            &captured);
                    if (reqid != 0) {
                        req_copy = NULL;
                        asp = init_agent_snmp_session(to_cli_ss, pdu);
                        if (asp) {
                            int rc;

                            asp->pdu->reqid = reqid;
                            rc = handle_pdu(asp);
                            netsnmp_wrap_up_request(asp, rc);
                            for (i = 0; i < 4 && !captured; i++) {
                                fd_set fdset;
                                struct timeval tv;
                                int numfds = 0, block = 1;

                                FD_ZERO(&fdset);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                tv.tv_sec = 0;
                                tv.tv_usec = 100000;
                                if (select(numfds, &fdset, NULL, NULL,
                                           &tv) > 0)
                                    snmp_read(&fdset);
                            }
                        }
                    }
                }
                v0 = captured ? captured->variables : NULL;
                v1 = v0 ? v0->next_variable : NULL;
                v2 = v1 ? v1->next_variable : NULL;
                OK(captured != NULL && v0 && v1 && v2 &&
                   v0->type == ASN_INTEGER &&
                   v0->val.integer && *v0->val.integer == 11 &&
                   snmp_oid_compare(v0->name, v0->name_length,
                                    exp_0, OID_LENGTH(exp_0)) == 0 &&
                   v1->type == ASN_INTEGER &&
                   v1->val.integer && *v1->val.integer == 12 &&
                   snmp_oid_compare(v1->name, v1->name_length,
                                    exp_1, OID_LENGTH(exp_1)) == 0 &&
                   v2->type == ASN_INTEGER &&
                   v2->val.integer && *v2->val.integer == 41 &&
                   snmp_oid_compare(v2->name, v2->name_length,
                                    exp_2, OID_LENGTH(exp_2)) == 0,
                   "sync inclusive GETBULK restores reqinfo->mode and repeats");
                if (captured)
                    snmp_free_pdu(captured);
                if (req_copy)
                    snmp_free_pdu(req_copy);

                captured = NULL;
                reqid = 0;
                req_copy = pdu ? snmp_clone_pdu(pdu) : NULL;
                if (pdu && srv_ss && cli_ss && to_cli_ss && req_copy) {
                    reqid = snmp_async_send(cli_ss, req_copy, _t127_capture_cb,
                                            &captured);
                    if (reqid != 0) {
                        req_copy = NULL;
                        asp = init_agent_snmp_session(to_cli_ss, pdu);
                        if (asp) {
                            long gval = 11;

                            asp->vbcount = count_varbinds(asp->pdu->variables);
                            asp->requests =
                                calloc(asp->vbcount,
                                       sizeof(netsnmp_request_info));
                            netsnmp_create_subtree_cache(asp);
                            asp->oldmode = asp->pdu->command;
                            asp->mode = SNMP_MSG_GET;
                            asp->reqinfo->asp = asp;
                            asp->reqinfo->mode = MODE_GET;
                            asp->requests[0].inclusive = 1;
                            snmp_set_var_typed_integer(
                                asp->requests[0].requestvb, ASN_INTEGER, gval);
                            asp->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp->pdu->reqid = reqid;
                            asp->next = agent_delegated_list;
                            agent_delegated_list = asp;
                            check_delayed_request(asp);
                            for (i = 0; i < 4 && !captured; i++) {
                                fd_set fdset;
                                struct timeval tv;
                                int numfds = 0, block = 1;

                                FD_ZERO(&fdset);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                tv.tv_sec = 0;
                                tv.tv_usec = 100000;
                                if (select(numfds, &fdset, NULL, NULL,
                                           &tv) > 0)
                                    snmp_read(&fdset);
                            }
                        }
                    }
                }
                v0 = captured ? captured->variables : NULL;
                v1 = v0 ? v0->next_variable : NULL;
                v2 = v1 ? v1->next_variable : NULL;
                OK(captured != NULL && v0 && v1 && v2 &&
                   v0->type == ASN_INTEGER &&
                   v0->val.integer && *v0->val.integer == 11 &&
                   snmp_oid_compare(v0->name, v0->name_length,
                                    exp_0, OID_LENGTH(exp_0)) == 0 &&
                   v1->type == ASN_INTEGER &&
                   v1->val.integer && *v1->val.integer == 12 &&
                   snmp_oid_compare(v1->name, v1->name_length,
                                    exp_1, OID_LENGTH(exp_1)) == 0 &&
                   v2->type == ASN_INTEGER &&
                   v2->val.integer && *v2->val.integer == 41 &&
                   snmp_oid_compare(v2->name, v2->name_length,
                                    exp_2, OID_LENGTH(exp_2)) == 0,
                   "async inclusive GETBULK resumes in check_delayed_request");
                if (captured)
                    snmp_free_pdu(captured);
                if (req_copy)
                    snmp_free_pdu(req_copy);
                if (pdu)
                    snmp_free_pdu(pdu);
                if (to_cli_ss)
                    snmp_close(to_cli_ss);
                if (cli_ss)
                    snmp_close(cli_ss);
                if (srv_ss)
                    snmp_close(srv_ss);
            }
        }
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_60),
                       OID_LENGTH(root_60));
#else
        netsnmp_handler_registration_free(reg60);
#endif

        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_10),
                       OID_LENGTH(root_10));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_20),
                       OID_LENGTH(root_20));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_30),
                       OID_LENGTH(root_30));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, root_40),
                       OID_LENGTH(root_40));
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, start_r2),
                       OID_LENGTH(start_r2));
    }

#if defined(USING_UCD_SNMP_PROXY_MODULE) || defined(USING_AGENTX_MASTER_MODULE)
    /*
     * 3. Batched proxy_got_response() and agentx_got_response() error-index,
     *    varbind-count mismatch, and OID-length overflow delegated cleanup.
     */
    {
        static const oid p_oid1[] = { 1, 3, 6, 1, 99, 90, 1, 0 };
        static const oid p_oid2[] = { 1, 3, 6, 1, 99, 90, 2, 0 };
        netsnmp_session d_sess;
        netsnmp_agent_session *asp;
        netsnmp_delegated_cache *cache;
        netsnmp_pdu *resp_pdu;
        long v = 1;

        memset(&d_sess, 0, sizeof(d_sess));

#ifdef USING_UCD_SNMP_PROXY_MODULE
        {
            static const oid p_base[] = { 1, 3, 6, 1, 99, 90 };
            static const oid r_base[] = { 1, 3, 6, 1, 99, 91 };
            static const oid r_resp[] = { 1, 3, 6, 1, 99, 91, 1, 2, 3, 4 };
            struct simple_proxy sp;
            size_t i;

            memset(&sp, 0, sizeof(sp));
            memcpy(sp.name, p_base, sizeof(p_base));
            sp.name_len = OID_LENGTH(p_base);
            memcpy(sp.base, p_base, sizeof(p_base));
            sp.base_len = OID_LENGTH(p_base);
            sp.sess = &d_sess;

            /* 3a. Proxy out-of-bounds errindex clears all delegated flags. */
            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9001);
            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (asp && resp_pdu) {
                resp_pdu->errstat = SNMP_ERR_GENERR;
                resp_pdu->errindex = 99;
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                       &d_sess, 1, resp_pdu, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR,
                   "proxy_got_response clears all delegated on bad errindex");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /*
             * 3b. Proxy mismatched varbind count (1 vb vs 2 requests, GETBULK).
             */
            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GETBULK, 9002);
            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (asp && resp_pdu) {
                static const oid p_oid1_next[] = { 1, 3, 6, 1, 99, 90, 1, 1 };

                resp_pdu->errstat = SNMP_ERR_NOERROR;
                resp_pdu->errindex = 0;
                snmp_pdu_add_variable(resp_pdu, p_oid1_next,
                                      OID_LENGTH(p_oid1_next),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                       &d_sess, 2, resp_pdu, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   asp->requests[0].requestvb->next_variable->type ==
                   ASN_NULL &&
                   asp->requests[1].requestvb->next_variable->type ==
                   ASN_NULL,
                   "proxy_got_response clears all delegated on vb mismatch");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /*
             * 3c. Proxy remapped OID length overflow in 2-req batch fails
             *     cleanly across all requests.
             */
            memset(&sp, 0, sizeof(sp));
            for (i = 0; i < MAX_OID_LEN - 2; i++)
                sp.name[i] = (i < 4) ? r_base[i] : (oid)(i + 1);
            sp.name_len = MAX_OID_LEN - 2;
            memcpy(sp.base, r_base, sizeof(r_base));
            sp.base_len = OID_LENGTH(r_base);
            sp.sess = &d_sess;

            asp = _t127_init_delegated_batch(r_base, OID_LENGTH(r_base),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GETBULK, 9003);
            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (asp && resp_pdu) {
                resp_pdu->errstat = SNMP_ERR_NOERROR;
                resp_pdu->errindex = 0;
                snmp_pdu_add_variable(resp_pdu, r_resp, OID_LENGTH(r_resp),
                                      ASN_INTEGER, &v, sizeof(v));
                snmp_pdu_add_variable(resp_pdu, r_resp, OID_LENGTH(r_resp),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                       &d_sess, 3, resp_pdu, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   asp->requests[0].requestvb->next_variable->type == ASN_NULL,
                   "proxy_got_response fails safely on myname_len overflow");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /*
             * 3f. Proxy MODE_GETBULK timeout & SNMPv1 NOSUCHNAME advance
             *     cleanly.
             */
            memset(&sp, 0, sizeof(sp));
            memcpy(sp.name, p_base, sizeof(p_base));
            sp.name_len = OID_LENGTH(p_base);
            memcpy(sp.base, p_base, sizeof(p_base));
            sp.base_len = OID_LENGTH(p_base);
            sp.sess = &d_sess;

            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GETBULK, 9006);
            if (asp) {
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_TIMED_OUT,
                                       &d_sess, 6, NULL, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_NOERROR &&
                   asp->requests[1].status == SNMP_ERR_NOERROR,
                   "proxy_got_response clears delegated on GETBULK timeout");
            }
            free_agent_snmp_session(asp);

            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GETBULK, 9007);
            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (asp && resp_pdu) {
                resp_pdu->errstat = SNMP_ERR_NOSUCHNAME;
                resp_pdu->errindex = 1;
                snmp_pdu_add_variable(resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                      ASN_NULL, NULL, 0);
                snmp_pdu_add_variable(resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                      ASN_NULL, NULL, 0);
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                       &d_sess, 7, resp_pdu, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_NOERROR &&
                   asp->requests[1].status == SNMP_ERR_NOERROR,
                   "proxy_got_response ignores NOSUCHNAME in MODE_GETBULK");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /*
             * 3g. Proxy SEND_FAILED / DISCONNECT / SEC_ERROR clear delegated.
             */
            {
                static const int fail_ops[] = {
                    NETSNMP_CALLBACK_OP_SEND_FAILED,
                    NETSNMP_CALLBACK_OP_DISCONNECT,
                    NETSNMP_CALLBACK_OP_SEC_ERROR,
                    999
                };
                size_t oi;

                for (oi = 0; oi < sizeof(fail_ops) / sizeof(fail_ops[0]);
                     oi++) {
                    asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                                     p_oid2, OID_LENGTH(p_oid2),
                                                     MODE_GET, 9008 + (long)oi);
                    if (asp) {
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache) {
                            proxy_got_response(fail_ops[oi], &d_sess,
                                               8 + (int)oi, NULL, cache);
                        }
                        OKF(asp->requests[0].delegated ==
                            REQUEST_IS_NOT_DELEGATED &&
                            asp->requests[1].delegated ==
                            REQUEST_IS_NOT_DELEGATED &&
                            asp->requests[0].status == SNMP_ERR_GENERR &&
                            asp->requests[1].status == SNMP_ERR_GENERR,
                            ("proxy_got_response clears delegated on op=%d",
                             fail_ops[oi]));
                    }
                    free_agent_snmp_session(asp);
                }
            }

            /* 3h. Proxy invalid value length & MODE_GET OID mismatch fail. */
            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9012);
            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (asp && resp_pdu) {
                static const u_char bad_int[7] = { 1, 2, 3, 4, 5, 6, 7 };

                resp_pdu->errstat = SNMP_ERR_NOERROR;
                snmp_pdu_add_variable(resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                      ASN_INTEGER, bad_int, sizeof(bad_int));
                snmp_pdu_add_variable(resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                       &d_sess, 12, resp_pdu, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   asp->requests[0].requestvb->type == ASN_NULL,
                   "proxy_got_response fails safely on bad int val_len");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9013);
            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (asp && resp_pdu) {
                static const oid p_wrong[] = { 1, 3, 6, 1, 99, 90, 9, 0 };

                resp_pdu->errstat = SNMP_ERR_NOERROR;
                snmp_pdu_add_variable(resp_pdu, p_wrong, OID_LENGTH(p_wrong),
                                      ASN_INTEGER, &v, sizeof(v));
                snmp_pdu_add_variable(resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], &sp);
                if (cache) {
                    proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                       &d_sess, 13, resp_pdu, cache);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   snmp_oid_compare(asp->requests[0].requestvb->name,
                                    asp->requests[0].requestvb->name_length,
                                    p_oid1, OID_LENGTH(p_oid1)) == 0,
                   "proxy_got_response rejects MODE_GET OID mismatch");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /* 3i. proxy_handler() batch OID overflow & send failure cleanup. */
            {
                static const oid long_req_oid[] = {
                    1, 3, 6, 1, 99, 90, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10
                };
                netsnmp_mib_handler h;
                netsnmp_handler_registration rinfo;

                memset(&sp, 0, sizeof(sp));
                for (i = 0; i < MAX_OID_LEN - 2; i++)
                    sp.base[i] = (i < 4) ? p_base[i] : (oid)(i + 1);
                sp.base_len = MAX_OID_LEN - 2;
                memcpy(sp.name, p_base, sizeof(p_base));
                sp.name_len = OID_LENGTH(p_base);
                sp.sess = &d_sess;
                d_sess.version = SNMP_DEFAULT_VERSION;
                memset(&h, 0, sizeof(h));
                memset(&rinfo, 0, sizeof(rinfo));
                h.myvoid = &sp;

                asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                                 long_req_oid,
                                                 OID_LENGTH(long_req_oid),
                                                 MODE_GET, 9014);
                if (asp) {
                    asp->requests[0].delegated = REQUEST_IS_NOT_DELEGATED;
                    asp->requests[1].delegated = REQUEST_IS_NOT_DELEGATED;
                    proxy_handler(&h, &rinfo, asp->reqinfo, asp->requests);
                    OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[0].status == SNMP_ERR_GENERR &&
                       asp->requests[1].status == SNMP_ERR_GENERR,
                       "proxy_handler fails cleanly on batch vb 2 overflow");
                }
                free_agent_snmp_session(asp);

                memset(&sp, 0, sizeof(sp));
                memcpy(sp.name, p_base, sizeof(p_base));
                sp.name_len = OID_LENGTH(p_base);
                memcpy(sp.base, p_base, sizeof(p_base));
                sp.base_len = OID_LENGTH(p_base);
                sp.sess = &d_sess;
                asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                                 p_oid2, OID_LENGTH(p_oid2),
                                                 MODE_GET, 9015);
                if (asp) {
                    asp->requests[0].delegated = REQUEST_IS_NOT_DELEGATED;
                    asp->requests[1].delegated = REQUEST_IS_NOT_DELEGATED;
                    proxy_handler(&h, &rinfo, asp->reqinfo, asp->requests);
                    OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[0].status == SNMP_ERR_GENERR &&
                       asp->requests[1].status == SNMP_ERR_GENERR,
                       "proxy_handler cleans up on snmp_async_send_cp failure");
                }
                free_agent_snmp_session(asp);

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
                /*
                 * 3i-bis. proxy_handler() synchronous send failure callback,
                 *         OP_RESEND with expired cache -> late response, and
                 *         SNMP_MSG_REPORT double callback lifecycle.
                 */
                {
                    netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                    netsnmp_pdu *cap = NULL, *orig_cap = NULL, *resp_pdu;
                    struct timeval tv;

                    srv_ss = netsnmp_callback_open(0, _t127_capture_cb, NULL,
                                                   NULL);
                    if (srv_ss)
                        srv_ss->callback_magic = &cap;
                    cli_ss = netsnmp_callback_open(
                        srv_ss ? srv_ss->local_port : 1, NULL, NULL, NULL);
                    to_cli_ss = netsnmp_callback_open(
                        cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                    if (srv_ss && cli_ss && to_cli_ss) {
#ifndef NETSNMP_DISABLE_SNMPV2C
                        cli_ss->version = SNMP_VERSION_2c;
                        free(cli_ss->community);
                        cli_ss->community = (u_char *)strdup("restricted");
                        cli_ss->community_len = cli_ss->community ? 10 : 0;
                        to_cli_ss->version = SNMP_VERSION_2c;
                        free(to_cli_ss->community);
                        to_cli_ss->community = (u_char *)strdup("restricted");
                        to_cli_ss->community_len =
                            to_cli_ss->community ? 10 : 0;
#else
                        cli_ss->version = SNMP_VERSION_3;
                        cli_ss->flags |= SNMP_FLAGS_DONT_PROBE;
                        free(cli_ss->securityName);
                        cli_ss->securityName = strdup("restricted");
                        cli_ss->securityNameLen =
                            cli_ss->securityName ? 10 : 0;
                        cli_ss->securityModel = SNMP_SEC_MODEL_USM;
                        cli_ss->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                        to_cli_ss->version = SNMP_VERSION_3;
                        to_cli_ss->flags |= SNMP_FLAGS_DONT_PROBE;
                        free(to_cli_ss->securityName);
                        to_cli_ss->securityName = strdup("restricted");
                        to_cli_ss->securityNameLen =
                            to_cli_ss->securityName ? 10 : 0;
                        to_cli_ss->securityModel = SNMP_SEC_MODEL_USM;
                        to_cli_ss->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
#endif
                        /* Synchronous send failure inside _sess_async_send. */
                        {
                            netsnmp_session *gone_srv, *bad_cli;

                            gone_srv = netsnmp_callback_open(0, NULL, NULL,
                                                             NULL);
                            bad_cli = gone_srv ?
                                netsnmp_callback_open(gone_srv->local_port,
                                                      NULL, NULL, NULL) : NULL;
                            if (gone_srv)
                                snmp_close(gone_srv);
                            if (bad_cli) {
#ifndef NETSNMP_DISABLE_SNMPV2C
                                bad_cli->version = SNMP_VERSION_2c;
                                free(bad_cli->community);
                                bad_cli->community =
                                    (u_char *)strdup("restricted");
                                bad_cli->community_len =
                                    bad_cli->community ? 10 : 0;
#else
                                bad_cli->version = SNMP_VERSION_3;
                                bad_cli->flags |= SNMP_FLAGS_DONT_PROBE;
                                free(bad_cli->securityName);
                                bad_cli->securityName = strdup("restricted");
                                bad_cli->securityNameLen =
                                    bad_cli->securityName ? 10 : 0;
                                bad_cli->securityModel = SNMP_SEC_MODEL_USM;
                                bad_cli->securityLevel =
                                    SNMP_SEC_LEVEL_NOAUTH;
#endif
                                sp.sess = bad_cli;
                                asp = _t127_init_delegated_batch(
                                    p_oid1, OID_LENGTH(p_oid1),
                                    p_oid2, OID_LENGTH(p_oid2), MODE_GET,
                                    9022);
                                if (asp) {
                                    asp->requests[0].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    asp->requests[1].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    proxy_handler(&h, &rinfo, asp->reqinfo,
                                                  asp->requests);
                                    OK(asp->requests[0].delegated ==
                                           REQUEST_IS_NOT_DELEGATED &&
                                       asp->requests[1].delegated ==
                                           REQUEST_IS_NOT_DELEGATED &&
                                       asp->requests[0].status ==
                                           SNMP_ERR_GENERR &&
                                       asp->requests[1].status ==
                                           SNMP_ERR_GENERR,
                                       "proxy_handler cleans up on sync "
                                       "send failure");
                                }
                                free_agent_snmp_session(asp);
                                snmp_close(bad_cli);
                            }
                        }

                        /* OP_RESEND when cache expired, then late response. */
                        sp.sess = cli_ss;
                        cli_ss->retries = 1;
                        cli_ss->timeout = 1;
                        asp = _t127_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1),
                            p_oid2, OID_LENGTH(p_oid2), MODE_GET, 9023);
                        if (asp) {
                            asp->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            proxy_handler(&h, &rinfo, asp->reqinfo,
                                          asp->requests);
                            for (i = 0; i < 4 && !cap; i++) {
                                fd_set fdset;
                                int numfds = 0, block = 1;

                                FD_ZERO(&fdset);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                tv.tv_sec = 0;
                                tv.tv_usec = 100000;
                                if (select(numfds, &fdset, NULL, NULL,
                                           &tv) > 0)
                                    snmp_read(&fdset);
                            }
                        }
                        orig_cap = cap;
                        cap = NULL;
                        free_agent_snmp_session(asp);
                        asp = NULL;
#ifdef WIN32
                        Sleep(20);
#else
                        tv.tv_sec = 0;
                        tv.tv_usec = 2000;
                        select(0, NULL, NULL, NULL, &tv);
#endif
                        snmp_timeout();
                        for (i = 0; i < 4 && !cap; i++) {
                            fd_set fdset;
                            int numfds = 0, block = 1;

                            FD_ZERO(&fdset);
                            snmp_select_info(&numfds, &fdset, &tv, &block);
                            tv.tv_sec = 0;
                            tv.tv_usec = 50000;
                            if (select(numfds, &fdset, NULL, NULL, &tv) > 0)
                                snmp_read(&fdset);
                        }
                        OK(orig_cap != NULL && cap != NULL &&
                           cap->reqid == orig_cap->reqid,
                           "proxy handles OP_RESEND after cache expiry and "
                           "late reply");
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (cap && resp_pdu) {
                            resp_pdu->reqid = cap->reqid;
                            resp_pdu->msgid = cap->msgid;
                            snmp_pdu_add_variable(resp_pdu, p_oid1,
                                                  OID_LENGTH(p_oid1),
                                                  ASN_INTEGER, &v, sizeof(v));
                            snmp_pdu_add_variable(resp_pdu, p_oid2,
                                                  OID_LENGTH(p_oid2),
                                                  ASN_INTEGER, &v, sizeof(v));
                            if (snmp_send(to_cli_ss, resp_pdu)) {
                                int j;

                                resp_pdu = NULL;
                                for (j = 0; j < 4; j++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 50000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                            }
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        if (orig_cap) {
                            snmp_free_pdu(orig_cap);
                            orig_cap = NULL;
                        }
                        if (cap) {
                            snmp_free_pdu(cap);
                            cap = NULL;
                        }

                        /* SNMP_MSG_REPORT double callback cleanup. */
                        cli_ss->retries = 0;
                        cli_ss->timeout = 1000000;
                        asp = _t127_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1),
                            p_oid2, OID_LENGTH(p_oid2), MODE_GET, 9024);
                        if (asp) {
                            asp->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            proxy_handler(&h, &rinfo, asp->reqinfo,
                                          asp->requests);
                            for (i = 0; i < 4 && !cap; i++) {
                                fd_set fdset;
                                int numfds = 0, block = 1;

                                FD_ZERO(&fdset);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                tv.tv_sec = 0;
                                tv.tv_usec = 100000;
                                if (select(numfds, &fdset, NULL, NULL,
                                           &tv) > 0)
                                    snmp_read(&fdset);
                            }
                        }
                        resp_pdu = snmp_pdu_create(SNMP_MSG_REPORT);
                        if (asp && cap && resp_pdu) {
                            static const oid rep_oid[] = {
                                1, 3, 6, 1, 6, 3, 15, 1, 1, 3, 0
                            };
                            u_long cnt = 1;

                            resp_pdu->reqid = cap->reqid;
                            resp_pdu->msgid = cap->msgid;
                            snmp_pdu_add_variable(resp_pdu, rep_oid,
                                                  OID_LENGTH(rep_oid),
                                                  ASN_COUNTER, &cnt,
                                                  sizeof(cnt));
                            if (snmp_send(to_cli_ss, resp_pdu)) {
                                int j;

                                resp_pdu = NULL;
                                for (j = 0; j < 4 &&
                                         asp->requests[0].delegated;
                                     j++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 50000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                            }
                        }
                        OK(asp && cap &&
                           asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR,
                           "proxy handles SNMP_MSG_REPORT double callback "
                           "safely");
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        if (cap)
                            snmp_free_pdu(cap);
                        free_agent_snmp_session(asp);
                    }
                    if (to_cli_ss)
                        snmp_close(to_cli_ss);
                    if (cli_ss)
                        snmp_close(cli_ss);
                    if (srv_ss)
                        snmp_close(srv_ss);
                }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN && (!DISABLE_SNMPV2C || USM) */

                /*
                 * 3m. Proxy GETNEXT/GETBULK bounds, progress, and
                 *     SNMP_ENDOFMIBVIEW OID preservation.
                 */
                {
                    static const oid p_pre[] = { 1, 3, 6, 1, 99 };
                    static const oid o_low[] = { 1, 3, 6, 1, 99, 89, 1, 0 };
                    static const oid o_eom[] = { 1, 3, 6, 1, 99, 90, 0, 0 };
                    static const oid p2_next[] = { 1, 3, 6, 1, 99, 90, 2, 1 };
                    netsnmp_subtree sub;

                    memset(&sp, 0, sizeof(sp));
                    memcpy(sp.name, p_pre, sizeof(p_pre));
                    sp.name_len = OID_LENGTH(p_pre);
                    memcpy(sp.base, p_pre, sizeof(p_pre));
                    sp.base_len = OID_LENGTH(p_pre);
                    sp.sess = &d_sess;
                    d_sess.version = SNMP_DEFAULT_VERSION;

                    memset(&sub, 0, sizeof(sub));
                    sub.start_a = NETSNMP_REMOVE_CONST(oid *, p_base);
                    sub.start_len = OID_LENGTH(p_base);

                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GETBULK, 9030);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        asp->requests[0].subtree = &sub;
                        asp->requests[1].subtree = &sub;
                        snmp_pdu_add_variable(resp_pdu, o_low,
                                              OID_LENGTH(o_low),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p2_next,
                                              OID_LENGTH(p2_next),
                                              ASN_INTEGER, &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                30, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[0].requestvb->type == ASN_NULL,
                           "proxy rejects GETBULK OID below subtree->start_a");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    memset(&sp, 0, sizeof(sp));
                    memcpy(sp.name, p_base, sizeof(p_base));
                    sp.name_len = OID_LENGTH(p_base);
                    memcpy(sp.base, p_base, sizeof(p_base));
                    sp.base_len = OID_LENGTH(p_base);
                    sp.sess = &d_sess;

                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GETNEXT, 9031);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, p_oid1,
                                              OID_LENGTH(p_oid1), ASN_INTEGER,
                                              &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p2_next,
                                              OID_LENGTH(p2_next),
                                              ASN_INTEGER, &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                31, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[0].requestvb->type == ASN_NULL,
                           "proxy rejects non-progressing GETNEXT OID");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GETBULK, 9032);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, o_eom,
                                              OID_LENGTH(o_eom),
                                              SNMP_ENDOFMIBVIEW, NULL, 0);
                        snmp_pdu_add_variable(resp_pdu, p2_next,
                                              OID_LENGTH(p2_next),
                                              ASN_INTEGER, &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                32, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_NOERROR &&
                           asp->requests[1].status == SNMP_ERR_NOERROR &&
                           asp->requests[0].requestvb->type ==
                               SNMP_ENDOFMIBVIEW &&
                           snmp_oid_compare(
                               asp->requests[0].requestvb->name,
                               asp->requests[0].requestvb->name_length,
                               p_oid1, OID_LENGTH(p_oid1)) == 0 &&
                           asp->requests[0].repeat == 1 &&
                           asp->requests[1].repeat == 0,
                           "proxy preserves request OID on SNMP_ENDOFMIBVIEW");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);
                }

                /*
                 * 3n. Proxy _proxy_set_requests_error() errindex <= 0 and
                 *     errstat validation.
                 */
                {
#ifndef NETSNMP_NO_WRITE_SUPPORT
                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_SET_ACTION, 9033);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_READONLY;
                        resp_pdu->errindex = 0;
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                33, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_READONLY &&
                           asp->requests[1].status == SNMP_ERR_READONLY,
                           "proxy SET applies errindex==0 error to all "
                           "requests");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    /* Negative errindex applies error to all requests. */
                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_SET_ACTION, 90330);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_WRONGVALUE;
                        resp_pdu->errindex = -1;
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                330, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_WRONGVALUE &&
                           asp->requests[1].status == SNMP_ERR_WRONGVALUE,
                           "proxy SET applies negative errindex error to all "
                           "requests");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);
#endif /* NETSNMP_NO_WRITE_SUPPORT */

                    /* Overlong response (3 varbinds for 2 requests). */
                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GET, 90331);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, p_oid1,
                                              OID_LENGTH(p_oid1),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p_oid2,
                                              OID_LENGTH(p_oid2),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p_oid2,
                                              OID_LENGTH(p_oid2),
                                              ASN_INTEGER, &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                331, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR,
                           "proxy rejects overlong response varbind list");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GET, 9034);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ENDOFMIBVIEW;
                        resp_pdu->errindex = 2;
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                34, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[1].requestvb->type == ASN_NULL,
                           "proxy maps errstat 130 (ENDOFMIBVIEW) to GENERR");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GET, 9035);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
#if LONG_MAX > INT_MAX
                        resp_pdu->errstat = (long)INT_MAX + 5;
#else
                        resp_pdu->errstat = -1;
#endif
                        resp_pdu->errindex = 1;
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                35, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR,
                           "proxy maps out-of-int-range errstat to GENERR");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

#ifndef NETSNMP_NO_WRITE_SUPPORT
                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_SET_ACTION, 9049);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, p_oid1,
                                              OID_LENGTH(p_oid1), ASN_INTEGER,
                                              &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p_oid2,
                                              OID_LENGTH(p_oid2), ASN_INTEGER,
                                              &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                49, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_NOERROR &&
                           asp->requests[1].status == SNMP_ERR_NOERROR,
                           "proxy accepts matching OID on MODE_SET_ACTION "
                           "response");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);
#endif /* NETSNMP_NO_WRITE_SUPPORT */
                }

                /*
                 * 3o. Proxy rejects out-of-range MODE_GET response OIDs.
                 */
                {
                    static const oid o_out[] = { 1, 3, 6, 1, 99, 88, 1, 0 };

                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GET, 9036);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, o_out,
                                              OID_LENGTH(o_out),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p_oid2,
                                              OID_LENGTH(p_oid2), ASN_INTEGER,
                                              &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                36, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[0].requestvb->type == ASN_NULL,
                           "proxy rejects out-of-range MODE_GET OID with "
                           "GENERR");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    sp.base_len = 0;
                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GET, 9039);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, o_out,
                                              OID_LENGTH(o_out),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p_oid2,
                                              OID_LENGTH(p_oid2), ASN_INTEGER,
                                              &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &d_sess,
                                39, resp_pdu, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[0].requestvb->type == ASN_NULL,
                           "proxy rejects out-of-range unremapped MODE_GET "
                           "OID");
                    }
                    sp.base_len = OID_LENGTH(p_base);
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);
                }

                /*
                 * 3p. Proxy ignores timeout & NOSUCHNAME on inclusive Pass-1
                 *     GETNEXT/GETBULK (asp->oldmode).
                 */
                asp = _t127_init_delegated_batch(
                    p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                    MODE_GET, 9037);
                if (asp) {
                    asp->oldmode = SNMP_MSG_GETBULK;
                    cache = netsnmp_create_delegated_cache(
                        NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                    if (cache)
                        proxy_got_response(NETSNMP_CALLBACK_OP_TIMED_OUT,
                                           &d_sess, 37, NULL, cache);
                    OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[0].status == SNMP_ERR_NOERROR &&
                       asp->requests[1].status == SNMP_ERR_NOERROR,
                       "proxy ignores timeout on inclusive Pass-1 GETBULK");
                }
                free_agent_snmp_session(asp);

                asp = _t127_init_delegated_batch(
                    p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                    MODE_GET, 9038);
                resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (asp && resp_pdu) {
                    asp->oldmode = SNMP_MSG_GETNEXT;
                    resp_pdu->errstat = SNMP_ERR_NOSUCHNAME;
                    resp_pdu->errindex = 1;
                    snmp_pdu_add_variable(resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                          ASN_NULL, NULL, 0);
                    snmp_pdu_add_variable(resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                          ASN_NULL, NULL, 0);
                    cache = netsnmp_create_delegated_cache(
                        NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                    if (cache)
                        proxy_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                           &d_sess, 38, resp_pdu, cache);
                    OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[0].status == SNMP_ERR_NOERROR &&
                       asp->requests[1].status == SNMP_ERR_NOERROR,
                       "proxy ignores NOSUCHNAME on inclusive Pass-1 GETNEXT");
                }
                if (resp_pdu)
                    snmp_free_pdu(resp_pdu);
                free_agent_snmp_session(asp);

                /*
                 * 3q. Proxy rejects bad varbind types and IpAddress length.
                 */
                {
                    static const oid p1_next[] = { 1, 3, 6, 1, 99, 90, 1, 1 };
                    static const oid p2_next[] = { 1, 3, 6, 1, 99, 90, 2, 1 };
                    static const u_char bad_ip[2] = { 127, 1 };
                    static const struct {
                        int         mode;
                        u_char      type;
                        const char *label;
                    } bad_cases[] = {
                        { MODE_GET, ASN_IPADDRESS, "bad IpAddress len" },
                        { MODE_GET, ASN_NULL, "ASN_NULL on success" },
                        { MODE_GET, ASN_PRIV_INCL_RANGE,
                          "ASN_PRIV_INCL_RANGE" },
                        { MODE_GET, SNMP_ENDOFMIBVIEW, "ENDOFMIBVIEW on GET" },
                        { MODE_GETBULK, SNMP_NOSUCHOBJECT,
                          "NOSUCHOBJECT on GETBULK" },
                        { MODE_GETNEXT, SNMP_NOSUCHINSTANCE,
                          "NOSUCHINSTANCE on GETNEXT" }
                    };
                    size_t ci;

                    for (ci = 0; ci < sizeof(bad_cases) / sizeof(bad_cases[0]);
                         ci++) {
                        asp = _t127_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1),
                            p_oid2, OID_LENGTH(p_oid2),
                            bad_cases[ci].mode, (int)(9040 + ci));
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            const oid *o0 =
                                (bad_cases[ci].mode == MODE_GET) ? p_oid1 :
                                                                   p1_next;
                            const oid *o1 =
                                (bad_cases[ci].mode == MODE_GET) ? p_oid2 :
                                                                   p2_next;

                            if (bad_cases[ci].type == ASN_IPADDRESS) {
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                      ASN_OCTET_STR, bad_ip,
                                                      sizeof(bad_ip));
                                resp_pdu->variables->type = ASN_IPADDRESS;
                            } else if (bad_cases[ci].type ==
                                       ASN_PRIV_INCL_RANGE) {
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                      ASN_PRIV_INCL_RANGE,
                                                      NULL, 0);
                            } else {
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                      bad_cases[ci].type,
                                                      NULL, 0);
                            }
                            snmp_pdu_add_variable(resp_pdu, o1, 8, ASN_INTEGER,
                                                  &v, sizeof(v));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo,
                                &asp->requests[0], &sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, (int)(40 + ci), resp_pdu, cache);
                            OKF(asp->requests[0].delegated ==
                                    REQUEST_IS_NOT_DELEGATED &&
                                asp->requests[1].delegated ==
                                    REQUEST_IS_NOT_DELEGATED &&
                                asp->requests[0].status == SNMP_ERR_GENERR &&
                                asp->requests[1].status == SNMP_ERR_GENERR &&
                                asp->requests[0].requestvb->type == ASN_NULL,
                                ("proxy rejects invalid response (%s)",
                                 bad_cases[ci].label));
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }
                }

                /*
                 * 3r. Proxy rejects errstat > MAX_SNMP_ERR (19, 127) and
                 *     maps them to SNMP_ERR_GENERR.
                 */
                {
                    static const long bad_proxy_errs[] = { 19, 127 };
                    size_t ei;

                    for (ei = 0;
                         ei < sizeof(bad_proxy_errs) /
                                  sizeof(bad_proxy_errs[0]);
                         ei++) {
                        asp = _t127_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1),
                            p_oid2, OID_LENGTH(p_oid2), MODE_GET,
                            (int)(9110 + ei));
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            resp_pdu->errstat = bad_proxy_errs[ei];
                            resp_pdu->errindex = 1;
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, (int)(110 + ei), resp_pdu, cache);
                            OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                               asp->requests[1].status == SNMP_ERR_NOERROR &&
                               asp->requests[0].delegated ==
                                   REQUEST_IS_NOT_DELEGATED &&
                               asp->requests[1].delegated ==
                                   REQUEST_IS_NOT_DELEGATED,
                               "proxy maps invalid errstat > MAX_SNMP_ERR to "
                               "GENERR");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }
                }

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
                /*
                 * 3r-2. proxy_handler() predecessor OID calculation (.1,
                 *       ...1, ...0, unremapped < sp->name) and inclusive
                 *       GETNEXT boundary handling.
                 */
                {
                    static const oid b_one[] = { 1 };
                    static const oid b_two[] = { 2 };
                    static const oid b_one_zero[] = { 1, 0 };
                    static const oid b_two_zero[] = { 2, 0 };
                    static const oid exp_b_one[] = { 0, 39, MAX_SUBID };
                    static const oid exp_b_two[] = { 1, 39, MAX_SUBID };
                    static const oid b_end1[] = { 1, 3, 6, 1, 99, 1 };
                    static const oid exp_end1[] = {
                        1, 3, 6, 1, 99, 0, MAX_SUBID
                    };
                    static const oid b_end0[] = { 1, 3, 6, 1, 99, 0 };
                    static const oid exp_end0[] = { 1, 3, 6, 1, 99 };
                    static const oid u_name[] = { 1, 3, 6, 1, 99, 90, 1 };
                    static const oid exp_uname[] = {
                        1, 3, 6, 1, 99, 90, 0, MAX_SUBID
                    };
                    static const oid req_low[] = { 1, 3, 6, 1, 99, 89 };
                    static const oid req_sub0[] = { 0, 5 };
                    static const oid req_sub1[] = { 1, 5 };
                    static const oid u_one_zero_rep[] = { 1, 0, 1 };
                    static const oid u_two_zero_rep[] = { 2, 0, 1 };
                    static const oid inc_name[] = { 1, 3, 6, 1, 99, 90, 1, 0 };
                    static const oid inc_base[] = { 1, 3, 6, 1, 99, 2, 0 };
                    static const oid exp_inc_base[] = { 1, 3, 6, 1, 99, 2 };
                    static const oid exp_inc_unremap[] = {
                        1, 3, 6, 1, 99, 90, 1
                    };
                    oid b_max[MAX_OID_LEN], exp_b_max[MAX_OID_LEN];
                    size_t mi;
                    netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                    netsnmp_pdu *cap = NULL;

                    for (mi = 0; mi < MAX_OID_LEN - 1; mi++) {
                        b_max[mi] = (mi == 0) ? 1 : ((mi == 1) ? 3 : 1);
                        exp_b_max[mi] = b_max[mi];
                    }
                    b_max[MAX_OID_LEN - 1] = 2;
                    exp_b_max[MAX_OID_LEN - 1] = 1;

                    srv_ss = netsnmp_callback_open(0, _t127_capture_cb, NULL,
                                                   NULL);
                    if (srv_ss)
                        srv_ss->callback_magic = &cap;
                    cli_ss = netsnmp_callback_open(
                        srv_ss ? srv_ss->local_port : 1, NULL, NULL, NULL);
                    to_cli_ss = netsnmp_callback_open(
                        cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                    if (srv_ss && cli_ss && to_cli_ss) {
                        netsnmp_mib_handler p_h;
                        netsnmp_handler_registration p_r;
                        struct timeval tv;
                        static const struct {
                            const oid  *name;
                            size_t      name_len;
                            const oid  *base;
                            size_t      base_len;
                            const oid  *req;
                            size_t      req_len;
                            int         inclusive;
                            const oid  *exp_wire;
                            size_t      exp_wire_len;
                            const oid  *reply_oid;
                            size_t      reply_len;
                            const char *label;
                        } p_cases[] = {
                            { p_base, OID_LENGTH(p_base), b_one,
                              OID_LENGTH(b_one), req_low, OID_LENGTH(req_low),
                              0, exp_b_one, OID_LENGTH(exp_b_one), p_oid1,
                              OID_LENGTH(p_oid1), "sp->base = .1 predecessor" },
                            { p_base, OID_LENGTH(p_base), b_two,
                              OID_LENGTH(b_two), req_low, OID_LENGTH(req_low),
                              0, exp_b_two, OID_LENGTH(exp_b_two), p_oid1,
                              OID_LENGTH(p_oid1), "sp->base = .2 predecessor" },
                            { p_base, OID_LENGTH(p_base), b_one_zero,
                              OID_LENGTH(b_one_zero), req_low,
                              OID_LENGTH(req_low), 0, exp_b_one,
                              OID_LENGTH(exp_b_one), p_oid1,
                              OID_LENGTH(p_oid1),
                              "sp->base = .1.0 predecessor" },
                            { p_base, OID_LENGTH(p_base), b_two_zero,
                              OID_LENGTH(b_two_zero), req_low,
                              OID_LENGTH(req_low), 0, exp_b_two,
                              OID_LENGTH(exp_b_two), p_oid1,
                              OID_LENGTH(p_oid1),
                              "sp->base = .2.0 predecessor" },
                            { b_one_zero, OID_LENGTH(b_one_zero), NULL, 0,
                              req_sub0, OID_LENGTH(req_sub0), 0, exp_b_one,
                              OID_LENGTH(exp_b_one), u_one_zero_rep,
                              OID_LENGTH(u_one_zero_rep),
                              "unremapped .1.0 predecessor" },
                            { b_two_zero, OID_LENGTH(b_two_zero), NULL, 0,
                              req_sub1, OID_LENGTH(req_sub1), 0, exp_b_two,
                              OID_LENGTH(exp_b_two), u_two_zero_rep,
                              OID_LENGTH(u_two_zero_rep),
                              "unremapped .2.0 predecessor" },
                            { p_base, OID_LENGTH(p_base), b_end1,
                              OID_LENGTH(b_end1), req_low, OID_LENGTH(req_low),
                              0, exp_end1, OID_LENGTH(exp_end1), p_oid1,
                              OID_LENGTH(p_oid1),
                              "sp->base ending in 1 predecessor" },
                            { p_base, OID_LENGTH(p_base), b_end0,
                              OID_LENGTH(b_end0), req_low, OID_LENGTH(req_low),
                              0, exp_end0, OID_LENGTH(exp_end0), p_oid1,
                              OID_LENGTH(p_oid1),
                              "sp->base ending in 0 predecessor" },
                            { u_name, OID_LENGTH(u_name), NULL, 0, req_low,
                              OID_LENGTH(req_low), 0, exp_uname,
                              OID_LENGTH(exp_uname), p_oid1, OID_LENGTH(p_oid1),
                              "unremapped ourname < sp->name predecessor" },
                            { inc_name, OID_LENGTH(inc_name), inc_base,
                              OID_LENGTH(inc_base), inc_name,
                              OID_LENGTH(inc_name), 2, exp_inc_base,
                              OID_LENGTH(exp_inc_base), inc_base,
                              OID_LENGTH(inc_base),
                              "remapped inclusive=2 boundary GETNEXT" },
                            { inc_name, OID_LENGTH(inc_name), NULL, 0, inc_name,
                              OID_LENGTH(inc_name), 2, exp_inc_unremap,
                              OID_LENGTH(exp_inc_unremap), inc_name,
                              OID_LENGTH(inc_name),
                              "unremapped inclusive=2 boundary GETNEXT" }
                        };
                        size_t pi;

                        memset(&p_h, 0, sizeof(p_h));
                        memset(&p_r, 0, sizeof(p_r));
                        p_h.myvoid = &sp;
                        cli_ss->retries = 0;
                        cli_ss->timeout = 1000000;
                        {
                            netsnmp_pdu *dummy_pdu =
                                _t127_create_restricted_bulk_pdu(0, 1);
                            if (dummy_pdu) {
                                _t127_configure_loopback_session(cli_ss,
                                                                 dummy_pdu);
                                _t127_configure_loopback_session(to_cli_ss,
                                                                 dummy_pdu);
                                snmp_free_pdu(dummy_pdu);
                            }
                        }

                        for (pi = 0;
                             pi <= sizeof(p_cases) / sizeof(p_cases[0]); pi++) {
                            const oid *c_name, *c_base, *c_req, *c_exp, *c_rep;
                            size_t c_name_len, c_base_len, c_req_len;
                            size_t c_exp_len, c_rep_len;
                            int c_incl;
                            const char *c_label;
                            int step;
                            int ber_ok = 0;

                            if (pi < sizeof(p_cases) / sizeof(p_cases[0])) {
                                c_name = p_cases[pi].name;
                                c_name_len = p_cases[pi].name_len;
                                c_base = p_cases[pi].base;
                                c_base_len = p_cases[pi].base_len;
                                c_req = p_cases[pi].req;
                                c_req_len = p_cases[pi].req_len;
                                c_incl = p_cases[pi].inclusive;
                                c_exp = p_cases[pi].exp_wire;
                                c_exp_len = p_cases[pi].exp_wire_len;
                                c_rep = p_cases[pi].reply_oid;
                                c_rep_len = p_cases[pi].reply_len;
                                c_label = p_cases[pi].label;
                            } else {
                                c_name = p_base;
                                c_name_len = OID_LENGTH(p_base);
                                c_base = b_max;
                                c_base_len = MAX_OID_LEN;
                                c_req = req_low;
                                c_req_len = OID_LENGTH(req_low);
                                c_incl = 0;
                                c_exp = exp_b_max;
                                c_exp_len = MAX_OID_LEN;
                                c_rep = p_oid1;
                                c_rep_len = OID_LENGTH(p_oid1);
                                c_label = "sp->base MAX_OID_LEN predecessor";
                            }

                            memset(&sp, 0, sizeof(sp));
                            memcpy(sp.name, c_name, c_name_len * sizeof(oid));
                            sp.name_len = c_name_len;
                            if (c_base_len > 0) {
                                memcpy(sp.base, c_base,
                                       c_base_len * sizeof(oid));
                                sp.base_len = c_base_len;
                                if (sp.base_len < MAX_OID_LEN)
                                    sp.base[sp.base_len] = 0xdead;
                            }
                            sp.sess = cli_ss;

                            cap = NULL;
                            asp = _t127_init_delegated_batch(
                                c_req, c_req_len, NULL, 0, MODE_GETNEXT,
                                (long)(9120 + pi));
                            if (asp) {
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp->requests[0].inclusive = c_incl;
                                proxy_handler(&p_h, &p_r, asp->reqinfo,
                                              asp->requests);
                                for (step = 0; step < 4 && !cap; step++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 100000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                                if (cap && cap->variables) {
                                    u_char ber_buf[1024];
                                    size_t ber_len = sizeof(ber_buf);
                                    u_char *bp;

                                    bp = asn_build_objid(
                                        ber_buf, &ber_len, ASN_OBJECT_ID,
                                        cap->variables->name,
                                        cap->variables->name_length);
                                    if (bp) {
                                        oid dec[MAX_OID_LEN];
                                        size_t dec_len = MAX_OID_LEN;
                                        size_t parse_len =
                                            (size_t)(bp - ber_buf);
                                        u_char obj_type = 0;

                                        if (asn_parse_objid(ber_buf, &parse_len,
                                                            &obj_type, dec,
                                                            &dec_len) &&
                                            dec_len == c_exp_len &&
                                            snmp_oid_compare(dec, dec_len,
                                                             c_exp,
                                                             c_exp_len) == 0)
                                            ber_ok = 1;
                                    }
                                }
                                OKF(cap != NULL && cap->variables && ber_ok &&
                                    cap->variables->name_length == c_exp_len &&
                                    snmp_oid_compare(
                                        cap->variables->name,
                                        cap->variables->name_length, c_exp,
                                        c_exp_len) == 0 &&
                                    (sp.base_len == 0 ||
                                     sp.base_len >= MAX_OID_LEN ||
                                     sp.base[sp.base_len] == 0xdead),
                                    ("proxy_handler: %s", c_label));

                                resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                                if (cap && resp_pdu) {
                                    resp_pdu->reqid = cap->reqid;
                                    resp_pdu->msgid = cap->msgid;
                                    snmp_pdu_add_variable(
                                        resp_pdu, c_rep, c_rep_len,
                                        ASN_INTEGER, &v, sizeof(v));
                                    if (snmp_send(to_cli_ss, resp_pdu)) {
                                        resp_pdu = NULL;
                                        for (step = 0;
                                             step < 4 &&
                                                 asp->requests[0].delegated;
                                             step++) {
                                            fd_set fdset;
                                            int numfds = 0, block = 1;

                                            FD_ZERO(&fdset);
                                            snmp_select_info(&numfds, &fdset,
                                                             &tv, &block);
                                            tv.tv_sec = 0;
                                            tv.tv_usec = 50000;
                                            if (select(numfds, &fdset, NULL,
                                                       NULL, &tv) > 0)
                                                snmp_read(&fdset);
                                        }
                                    }
                                }
                                if (c_incl) {
                                    OKF(asp->requests[0].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[0].status ==
                                            SNMP_ERR_NOERROR &&
                                        asp->requests[0].inclusive == 0 &&
                                        snmp_oid_compare(
                                            asp->requests[0].requestvb->name,
                                            asp->requests[0].requestvb->
                                                name_length,
                                            c_req, c_req_len) == 0,
                                        ("proxy_got_response: %s", c_label));
                                }
                                if (resp_pdu)
                                    snmp_free_pdu(resp_pdu);
                                if (cap) {
                                    snmp_free_pdu(cap);
                                    cap = NULL;
                                }
                                free_agent_snmp_session(asp);
                            }
                        }
                    }
                    if (to_cli_ss)
                        snmp_close(to_cli_ss);
                    if (cli_ss)
                        snmp_close(cli_ss);
                    if (srv_ss)
                        snmp_close(srv_ss);
                }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN && (!DISABLE_SNMPV2C || USM) */

#ifndef NETSNMP_NO_WRITE_SUPPORT
                /*
                 * 3c-2. Proxy MODE_SET_ACTION must reject out-of-range and
                 *       mismatched response OIDs instead of leaving ASN_NULL
                 *       or mutating requestvb->name.
                 */
                {
                    static const oid ps_req1[] = { 1, 3, 6, 1, 99, 90, 1, 0 };
                    static const oid ps_req2[] = { 1, 3, 6, 1, 99, 90, 2, 0 };
                    static const oid ps_out[] = { 1, 3, 6, 1, 99, 88, 1, 0 };
                    static const oid ps_mis[] = { 1, 3, 6, 1, 99, 90, 9, 0 };
                    struct simple_proxy set_sp;

                    memset(&set_sp, 0, sizeof(set_sp));
                    memcpy(set_sp.name, ps_req1, 6 * sizeof(oid));
                    set_sp.name_len = 6;

                    asp = _t127_init_delegated_batch(
                        ps_req1, OID_LENGTH(ps_req1),
                        ps_req2, OID_LENGTH(ps_req2), MODE_SET_ACTION, 9095);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, ps_out,
                                              OID_LENGTH(ps_out),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, ps_req2,
                                              OID_LENGTH(ps_req2),
                                              ASN_INTEGER, &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0],
                            &set_sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 95, resp_pdu, cache);
                        OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED,
                           "proxy rejects out-of-range SET_ACTION OID");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t127_init_delegated_batch(
                        ps_req1, OID_LENGTH(ps_req1),
                        ps_req2, OID_LENGTH(ps_req2), MODE_SET_ACTION, 9096);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, ps_mis,
                                              OID_LENGTH(ps_mis),
                                              ASN_INTEGER, &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, ps_req2,
                                              OID_LENGTH(ps_req2),
                                              ASN_INTEGER, &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0],
                            &set_sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 96, resp_pdu, cache);
                        OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           snmp_oid_compare(asp->requests[0].requestvb->name,
                                            asp->requests[0].requestvb->
                                                name_length,
                                            ps_mis, OID_LENGTH(ps_mis)) != 0,
                           "proxy rejects mismatched SET_ACTION OID");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    /* Remapped (base_len > 0) MODE_SET_ACTION validation. */
                    {
                        static const oid ps_base[] = { 1, 3, 6, 1, 99, 70 };
                        static const oid ps_rem1[] = {
                            1, 3, 6, 1, 99, 70, 1, 0
                        };
                        static const oid ps_rem2[] = {
                            1, 3, 6, 1, 99, 70, 2, 0
                        };
                        static const oid ps_rem_bad[] = {
                            1, 3, 6, 1, 99, 70, 9, 0
                        };

                        memcpy(set_sp.base, ps_base, sizeof(ps_base));
                        set_sp.base_len = OID_LENGTH(ps_base);
                        asp = _t127_init_delegated_batch(
                            ps_req1, OID_LENGTH(ps_req1),
                            ps_req2, OID_LENGTH(ps_req2),
                            MODE_SET_ACTION, 90961);
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            resp_pdu->errstat = SNMP_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, ps_rem_bad,
                                                  OID_LENGTH(ps_rem_bad),
                                                  ASN_INTEGER, &v, sizeof(v));
                            snmp_pdu_add_variable(resp_pdu, ps_rem2,
                                                  OID_LENGTH(ps_rem2),
                                                  ASN_INTEGER, &v, sizeof(v));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &set_sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 961, resp_pdu, cache);
                            OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                               asp->requests[1].status == SNMP_ERR_GENERR,
                               "proxy rejects mismatched remapped SET_ACTION "
                               "OID");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);

                        asp = _t127_init_delegated_batch(
                            ps_req1, OID_LENGTH(ps_req1),
                            ps_req2, OID_LENGTH(ps_req2),
                            MODE_SET_ACTION, 90962);
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            resp_pdu->errstat = SNMP_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, ps_rem1,
                                                  OID_LENGTH(ps_rem1),
                                                  ASN_INTEGER, &v, sizeof(v));
                            snmp_pdu_add_variable(resp_pdu, ps_rem2,
                                                  OID_LENGTH(ps_rem2),
                                                  ASN_INTEGER, &v, sizeof(v));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &set_sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 962, resp_pdu, cache);
                            OK(asp->requests[0].status == SNMP_ERR_NOERROR &&
                               asp->requests[1].status == SNMP_ERR_NOERROR &&
                               snmp_oid_compare(
                                   asp->requests[0].requestvb->name,
                                   asp->requests[0].requestvb->name_length,
                                   ps_req1, OID_LENGTH(ps_req1)) == 0,
                               "proxy accepts matching remapped SET_ACTION "
                               "OIDs");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }
                }

                /*
                 * 3c-3. Batched proxy MODE_SET_ACTION failure on vb 2 must not
                 *       be overwritten by SNMP_ERR_UNDOFAILED in MODE_SET_UNDO;
                 *       MODE_SET_UNDO only reports UNDOFAILED if all succeeded.
                 */
                {
                    static const oid ps_b1[] = { 1, 3, 6, 1, 99, 90, 3, 0 };
                    static const oid ps_b2[] = { 1, 3, 6, 1, 99, 90, 4, 0 };
                    netsnmp_mib_handler p_hnd;
                    netsnmp_handler_registration p_reg;
                    int undo_rc;

                    memset(&p_hnd, 0, sizeof(p_hnd));
                    memset(&p_reg, 0, sizeof(p_reg));

                    asp = _t127_init_delegated_batch(
                        ps_b1, OID_LENGTH(ps_b1), ps_b2, OID_LENGTH(ps_b2),
                        MODE_SET_ACTION, 9097);
                    resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = SNMP_ERR_WRONGVALUE;
                        resp_pdu->errindex = 2;
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 97, resp_pdu, cache);
                        asp->mode = MODE_SET_UNDO;
                        asp->reqinfo->mode = MODE_SET_UNDO;
                        undo_rc = proxy_handler(&p_hnd, &p_reg, asp->reqinfo,
                                                asp->requests);
                        OK(undo_rc == SNMP_ERR_NOERROR &&
                           asp->requests[0].status == SNMP_ERR_NOERROR &&
                           asp->requests[1].status == SNMP_ERR_WRONGVALUE,
                           "proxy UNDO preserves vb2 WRONGVALUE in batch");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t127_init_delegated_batch(
                        ps_b1, OID_LENGTH(ps_b1), ps_b2, OID_LENGTH(ps_b2),
                        MODE_SET_UNDO, 9098);
                    if (asp) {
                        undo_rc = proxy_handler(&p_hnd, &p_reg, asp->reqinfo,
                                                asp->requests);
                        OK(undo_rc == SNMP_ERR_UNDOFAILED &&
                           asp->requests[0].status == SNMP_ERR_UNDOFAILED,
                           "proxy UNDO returns UNDOFAILED when all succeeded");
                    }
                    free_agent_snmp_session(asp);

                    asp = _t127_init_delegated_batch(
                        ps_b1, OID_LENGTH(ps_b1), ps_b2, OID_LENGTH(ps_b2),
                        MODE_SET_ACTION, 9099);
                    if (asp) {
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], &sp);
                        if (cache)
                            proxy_got_response(
                                NETSNMP_CALLBACK_OP_TIMED_OUT,
                                &d_sess, 99, NULL, cache);
                        OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR &&
                           asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED,
                           "proxy OP_TIMED_OUT fails all SET_ACTION requests");
                    }
                    free_agent_snmp_session(asp);

                    asp = _t127_init_delegated_batch(
                        ps_b1, OID_LENGTH(ps_b1), ps_b2, OID_LENGTH(ps_b2),
                        MODE_SET_ACTION, 9100);
                    if (asp) {
                        proxy_handler(&p_hnd, &p_reg, asp->reqinfo,
                                      asp->requests);
                        OK(asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR,
                           "proxy_handler !sp fails all SET_ACTION requests");
                    }
                    free_agent_snmp_session(asp);
                }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
                /*
                 * 3c-4. proxy_handler() split-subtree start_a lower-bound
                 *       clamping and proxy_fill_in_session() community
                 *       copy/cleanup.
                 */
                {
                    static const oid ps_root[] = { 1, 3, 6, 1, 99, 90 };
                    static const oid ps_start[] = { 1, 3, 6, 1, 99, 90, 5 };
                    static const oid ps_req[] = { 1, 3, 6, 1, 99, 90, 2 };
                    static const oid ps_u_wire[] = {
                        1, 3, 6, 1, 99, 90, 4, MAX_SUBID
                    };
                    static const oid ps_u_rep[] = {
                        1, 3, 6, 1, 99, 90, 5, 0
                    };
                    static const oid ps_base[] = { 1, 3, 6, 1, 99, 200 };
                    static const oid ps_r_wire[] = {
                        1, 3, 6, 1, 99, 200, 4, MAX_SUBID
                    };
                    static const oid ps_r_rep[] = {
                        1, 3, 6, 1, 99, 200, 5, 0
                    };
                    static const struct {
                        const oid  *base;
                        size_t      base_len;
                        const oid  *exp_wire;
                        size_t      exp_wire_len;
                        const oid  *rep_oid;
                        size_t      rep_len;
                        const char *label;
                    } split_cases[] = {
                        { NULL, 0, ps_u_wire, OID_LENGTH(ps_u_wire),
                          ps_u_rep, OID_LENGTH(ps_u_rep),
                          "unremapped split subtree start_a clamp" },
                        { ps_base, OID_LENGTH(ps_base), ps_r_wire,
                          OID_LENGTH(ps_r_wire), ps_r_rep, OID_LENGTH(ps_r_rep),
                          "remapped split subtree start_a clamp" }
                    };
                    netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                    netsnmp_pdu *cap = NULL;

                    srv_ss = netsnmp_callback_open(0, _t127_capture_cb, NULL,
                                                   NULL);
                    if (srv_ss)
                        srv_ss->callback_magic = &cap;
                    cli_ss = netsnmp_callback_open(
                        srv_ss ? srv_ss->local_port : 1, NULL, NULL, NULL);
                    to_cli_ss = netsnmp_callback_open(
                        cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                    if (srv_ss && cli_ss && to_cli_ss) {
                        netsnmp_mib_handler p_h;
                        netsnmp_handler_registration p_r;
                        netsnmp_subtree split_sub;
                        struct timeval tv;
                        size_t si;

                        memset(&p_h, 0, sizeof(p_h));
                        memset(&p_r, 0, sizeof(p_r));
                        memset(&split_sub, 0, sizeof(split_sub));
                        split_sub.start_a = NETSNMP_REMOVE_CONST(oid *,
                                                                 ps_start);
                        split_sub.start_len = OID_LENGTH(ps_start);
                        p_h.myvoid = &sp;
                        cli_ss->retries = 0;
                        cli_ss->timeout = 1000000;
                        {
                            netsnmp_pdu *dummy_pdu =
                                _t127_create_restricted_bulk_pdu(0, 1);
                            if (dummy_pdu) {
                                _t127_configure_loopback_session(cli_ss,
                                                                 dummy_pdu);
                                _t127_configure_loopback_session(to_cli_ss,
                                                                 dummy_pdu);
                                snmp_free_pdu(dummy_pdu);
                            }
                        }

                        for (si = 0;
                             si < sizeof(split_cases) / sizeof(split_cases[0]);
                             si++) {
                            int step;

                            memset(&sp, 0, sizeof(sp));
                            memcpy(sp.name, ps_root, sizeof(ps_root));
                            sp.name_len = OID_LENGTH(ps_root);
                            if (split_cases[si].base_len > 0) {
                                memcpy(sp.base, split_cases[si].base,
                                       split_cases[si].base_len * sizeof(oid));
                                sp.base_len = split_cases[si].base_len;
                            }
                            sp.sess = cli_ss;
                            cap = NULL;

                            asp = _t127_init_delegated_batch(
                                ps_req, OID_LENGTH(ps_req), NULL, 0,
                                MODE_GETNEXT, (long)(9130 + si));
                            if (asp) {
                                asp->requests[0].subtree = &split_sub;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                proxy_handler(&p_h, &p_r, asp->reqinfo,
                                              asp->requests);
                                for (step = 0; step < 4 && !cap; step++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 100000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                                OKF(cap != NULL && cap->variables &&
                                    cap->variables->name_length ==
                                        split_cases[si].exp_wire_len &&
                                    snmp_oid_compare(
                                        cap->variables->name,
                                        cap->variables->name_length,
                                        split_cases[si].exp_wire,
                                        split_cases[si].exp_wire_len) == 0,
                                    ("proxy_handler: %s",
                                     split_cases[si].label));

                                resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                                if (cap && resp_pdu) {
                                    resp_pdu->reqid = cap->reqid;
                                    resp_pdu->msgid = cap->msgid;
                                    snmp_pdu_add_variable(
                                        resp_pdu, split_cases[si].rep_oid,
                                        split_cases[si].rep_len, ASN_INTEGER,
                                        &v, sizeof(v));
                                    if (snmp_send(to_cli_ss, resp_pdu)) {
                                        resp_pdu = NULL;
                                        for (step = 0;
                                             step < 4 &&
                                                 asp->requests[0].delegated;
                                             step++) {
                                            fd_set fdset;
                                            int numfds = 0, block = 1;

                                            FD_ZERO(&fdset);
                                            snmp_select_info(&numfds, &fdset,
                                                             &tv, &block);
                                            tv.tv_sec = 0;
                                            tv.tv_usec = 50000;
                                            if (select(numfds, &fdset, NULL,
                                                       NULL, &tv) > 0)
                                                snmp_read(&fdset);
                                        }
                                    }
                                }
                                OKF(asp->requests[0].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR &&
                                    snmp_oid_compare(
                                        asp->requests[0].requestvb->name,
                                        asp->requests[0].requestvb->name_length,
                                        ps_u_rep, OID_LENGTH(ps_u_rep)) == 0,
                                    ("proxy_got_response: %s",
                                     split_cases[si].label));
                                if (resp_pdu)
                                    snmp_free_pdu(resp_pdu);
                                if (cap) {
                                    snmp_free_pdu(cap);
                                    cap = NULL;
                                }
                                free_agent_snmp_session(asp);
                            }
                        }

#if !defined(NETSNMP_DISABLE_SNMPV2C) || !defined(NETSNMP_DISABLE_SNMPV1)
                        {
                            int c_ver =
#ifndef NETSNMP_DISABLE_SNMPV2C
                                SNMP_VERSION_2c;
#else
                                SNMP_VERSION_1;
#endif
                            int ci;

                            cli_ss->version = c_ver;
                            to_cli_ss->version = c_ver;
                            free(to_cli_ss->community);
                            to_cli_ss->community = (u_char *)strdup("proxycom");
                            to_cli_ss->community_len =
                                to_cli_ss->community ? 8 : 0;

                            memset(&sp, 0, sizeof(sp));
                            memcpy(sp.name, ps_root, sizeof(ps_root));
                            sp.name_len = OID_LENGTH(ps_root);
                            sp.sess = cli_ss;

                            /* Case 0: empty PDU community fails cleanly. */
                            free(cli_ss->community);
                            cli_ss->community = NULL;
                            cli_ss->community_len = 0;
                            cap = NULL;
                            asp = _t127_init_delegated_batch(
                                ps_u_rep, OID_LENGTH(ps_u_rep), NULL, 0,
                                MODE_GET, 9135);
                            if (asp) {
                                asp->pdu->version = c_ver;
                                free(asp->pdu->community);
                                asp->pdu->community = NULL;
                                asp->pdu->community_len = 0;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                proxy_handler(&p_h, &p_r, asp->reqinfo,
                                              asp->requests);
                                OK(cap == NULL &&
                                   asp->requests[0].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[0].status == SNMP_ERR_GENERR &&
                                   cli_ss->community == NULL &&
                                   cli_ss->community_len == 0,
                                   "proxy_fill_in_session fails when PDU "
                                   "lacks community");
                                free_agent_snmp_session(asp);
                            }

                            /*
                             * Cases 1-2: NULL community and -Cc strdup("")
                             * community copy PDU community without leaking.
                             */
                            for (ci = 0; ci < 2; ci++) {
                                int step;

                                free(cli_ss->community);
                                cli_ss->community =
                                    ci ? (u_char *)strdup("") : NULL;
                                cli_ss->community_len = 0;
                                cap = NULL;
                                asp = _t127_init_delegated_batch(
                                    ps_u_rep, OID_LENGTH(ps_u_rep), NULL, 0,
                                    MODE_GET, (long)(9136 + ci));
                                if (asp) {
                                    asp->pdu->version = c_ver;
                                    free(asp->pdu->community);
                                    asp->pdu->community =
                                        (u_char *)strdup("proxycom");
                                    asp->pdu->community_len =
                                        asp->pdu->community ? 8 : 0;
                                    asp->requests[0].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    proxy_handler(&p_h, &p_r, asp->reqinfo,
                                                  asp->requests);
                                    for (step = 0; step < 4 && !cap; step++) {
                                        fd_set fdset;
                                        int numfds = 0, block = 1;

                                        FD_ZERO(&fdset);
                                        snmp_select_info(&numfds, &fdset, &tv,
                                                         &block);
                                        tv.tv_sec = 0;
                                        tv.tv_usec = 100000;
                                        if (select(numfds, &fdset, NULL, NULL,
                                                   &tv) > 0)
                                            snmp_read(&fdset);
                                    }
                                    OKF(cap != NULL &&
                                        cap->community_len == 8 &&
                                        memcmp(cap->community, "proxycom",
                                               8) == 0 &&
                                        cli_ss->community == NULL &&
                                        cli_ss->community_len == 0,
                                        ("proxy_fill_in_session copies PDU "
                                         "community (%s)",
                                         ci ? "-Cc empty string" : "NULL"));
                                    resp_pdu = snmp_pdu_create(
                                        SNMP_MSG_RESPONSE);
                                    if (cap && resp_pdu) {
                                        resp_pdu->reqid = cap->reqid;
                                        resp_pdu->msgid = cap->msgid;
                                        snmp_pdu_add_variable(
                                            resp_pdu, ps_u_rep,
                                            OID_LENGTH(ps_u_rep), ASN_INTEGER,
                                            &v, sizeof(v));
                                        if (snmp_send(to_cli_ss, resp_pdu)) {
                                            resp_pdu = NULL;
                                            for (step = 0;
                                                 step < 4 &&
                                                     asp->requests[0].delegated;
                                                 step++) {
                                                fd_set fdset;
                                                int numfds = 0, block = 1;

                                                FD_ZERO(&fdset);
                                                snmp_select_info(&numfds,
                                                                 &fdset, &tv,
                                                                 &block);
                                                tv.tv_sec = 0;
                                                tv.tv_usec = 50000;
                                                if (select(numfds, &fdset, NULL,
                                                           NULL, &tv) > 0)
                                                    snmp_read(&fdset);
                                            }
                                        }
                                    }
                                    OKF(asp->requests[0].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[0].status ==
                                            SNMP_ERR_NOERROR,
                                        ("proxy_fill_in_session response "
                                         "completed (%s)",
                                         ci ? "-Cc empty string" : "NULL"));
                                    if (resp_pdu)
                                        snmp_free_pdu(resp_pdu);
                                    if (cap) {
                                        snmp_free_pdu(cap);
                                        cap = NULL;
                                    }
                                    free_agent_snmp_session(asp);
                                }
                            }
                        }
#endif /* !NETSNMP_DISABLE_SNMPV2C || !NETSNMP_DISABLE_SNMPV1 */

                        /*
                         * 3c-5. Pass-1 inclusive MODE_GET with requestvb->name
                         *       below lower_oid must skip backend send, set
                         *       SNMP_NOSUCHOBJECT, and align mixed batches.
                         */
                        {
                            static const oid lo_short[] = { 1, 3, 6, 0 };
                            static const oid lo_in_range[] = {
                                1, 3, 6, 1, 99, 90, 2, 0
                            };
                            netsnmp_pdu tmp_pdu;
                            size_t pass_i;

                            memset(&tmp_pdu, 0, sizeof(tmp_pdu));
                            cli_ss->version =
#ifndef NETSNMP_DISABLE_SNMPV2C
                                SNMP_VERSION_2c;
#else
                                SNMP_VERSION_3;
#endif
                            to_cli_ss->version = cli_ss->version;
                            tmp_pdu.version = cli_ss->version;
                            _t127_configure_loopback_session(cli_ss, &tmp_pdu);
                            _t127_configure_loopback_session(to_cli_ss,
                                                             &tmp_pdu);

                            for (pass_i = 0; pass_i < 2; pass_i++) {
                                memset(&sp, 0, sizeof(sp));
                                memcpy(sp.name, ps_root, sizeof(ps_root));
                                sp.name_len = OID_LENGTH(ps_root);
                                if (pass_i == 1) {
                                    memcpy(sp.base, p_base, sizeof(p_base));
                                    sp.base_len = OID_LENGTH(p_base);
                                }
                                sp.sess = cli_ss;
                                cap = NULL;
                                asp = _t127_init_delegated_batch(
                                    lo_short, OID_LENGTH(lo_short), NULL, 0,
                                    MODE_GET, (long)(9140 + pass_i));
                                if (asp) {
                                    asp->oldmode = SNMP_MSG_GETNEXT;
                                    asp->requests[0].inclusive = 1;
                                    asp->requests[0].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    proxy_handler(&p_h, &p_r, asp->reqinfo,
                                                  asp->requests);
                                    OKF(cap == NULL &&
                                        asp->requests[0].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[0].status ==
                                            SNMP_ERR_NOERROR &&
                                        asp->requests[0].inclusive == 1 &&
                                        asp->requests[0].requestvb->type ==
                                            SNMP_NOSUCHOBJECT,
                                        ("proxy Pass-1 MODE_GET < lower_oid "
                                         "returns NOSUCHOBJECT (%s)",
                                         pass_i ? "remapped short" :
                                                  "unremapped"));
                                    free_agent_snmp_session(asp);
                                }
                            }

                            /* Mixed batch: vb0 < lower_oid, vb1 >= lower_oid */
                            for (pass_i = 0; pass_i < 2; pass_i++) {
                                int step;

                                memset(&sp, 0, sizeof(sp));
                                memcpy(sp.name, ps_root, sizeof(ps_root));
                                sp.name_len = OID_LENGTH(ps_root);
                                sp.sess = cli_ss;
                                cap = NULL;
                                asp = _t127_init_delegated_batch(
                                    lo_short, OID_LENGTH(lo_short),
                                    lo_in_range, OID_LENGTH(lo_in_range),
                                    MODE_GET, (long)(9142 + pass_i));
                                if (asp) {
                                    asp->oldmode = SNMP_MSG_GETNEXT;
                                    asp->requests[0].inclusive = 1;
                                    asp->requests[1].inclusive = 1;
                                    asp->requests[0].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    asp->requests[1].delegated =
                                        REQUEST_IS_NOT_DELEGATED;
                                    proxy_handler(&p_h, &p_r, asp->reqinfo,
                                                  asp->requests);
                                    for (step = 0; step < 4 && !cap; step++) {
                                        fd_set fdset;
                                        int numfds = 0, block = 1;

                                        FD_ZERO(&fdset);
                                        snmp_select_info(&numfds, &fdset, &tv,
                                                         &block);
                                        tv.tv_sec = 0;
                                        tv.tv_usec = 100000;
                                        if (select(numfds, &fdset, NULL, NULL,
                                                   &tv) > 0)
                                            snmp_read(&fdset);
                                    }
                                    resp_pdu =
                                        snmp_pdu_create(SNMP_MSG_RESPONSE);
                                    if (cap && resp_pdu) {
                                        resp_pdu->reqid = cap->reqid;
                                        resp_pdu->msgid = cap->msgid;
                                        if (pass_i == 0) {
                                            snmp_pdu_add_variable(
                                                resp_pdu, lo_in_range,
                                                OID_LENGTH(lo_in_range),
                                                ASN_INTEGER, &v, sizeof(v));
                                        } else {
                                            resp_pdu->errstat = SNMP_ERR_GENERR;
                                            resp_pdu->errindex = 1;
                                            snmp_pdu_add_variable(
                                                resp_pdu, lo_in_range,
                                                OID_LENGTH(lo_in_range),
                                                ASN_NULL, NULL, 0);
                                        }
                                        if (snmp_send(to_cli_ss, resp_pdu)) {
                                            resp_pdu = NULL;
                                            for (step = 0;
                                                 step < 4 &&
                                                     asp->requests[1].delegated;
                                                 step++) {
                                                fd_set fdset;
                                                int numfds = 0, block = 1;

                                                FD_ZERO(&fdset);
                                                snmp_select_info(&numfds,
                                                                 &fdset, &tv,
                                                                 &block);
                                                tv.tv_sec = 0;
                                                tv.tv_usec = 50000;
                                                if (select(numfds, &fdset, NULL,
                                                           NULL, &tv) > 0)
                                                    snmp_read(&fdset);
                                            }
                                        }
                                    }
                                    OKF(cap != NULL && cap->variables &&
                                        cap->variables->next_variable == NULL &&
                                        asp->requests[0].requestvb->type ==
                                            SNMP_NOSUCHOBJECT &&
                                        asp->requests[0].status ==
                                            SNMP_ERR_NOERROR &&
                                        asp->requests[1].delegated ==
                                            REQUEST_IS_NOT_DELEGATED &&
                                        asp->requests[1].status ==
                                            (pass_i ? SNMP_ERR_GENERR :
                                                      SNMP_ERR_NOERROR),
                                        ("proxy Pass-1 mixed batch < lower_oid "
                                         "(%s)", pass_i ? "errindex=1" :
                                                          "reply"));
                                    if (resp_pdu)
                                        snmp_free_pdu(resp_pdu);
                                    if (cap) {
                                        snmp_free_pdu(cap);
                                        cap = NULL;
                                    }
                                    free_agent_snmp_session(asp);
                                }
                            }

                            /* Mixed batch vb mismatch preserves unsent vb0 */
                            memset(&sp, 0, sizeof(sp));
                            memcpy(sp.name, ps_root, sizeof(ps_root));
                            sp.name_len = OID_LENGTH(ps_root);
                            sp.sess = cli_ss;
                            asp = _t127_init_delegated_batch(
                                lo_short, OID_LENGTH(lo_short),
                                lo_in_range, OID_LENGTH(lo_in_range),
                                MODE_GET, 9144);
                            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                netsnmp_delegated_cache *pcache;

                                asp->oldmode = SNMP_MSG_GETNEXT;
                                asp->requests[0].inclusive = 1;
                                asp->requests[1].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp->requests[1].delegated =
                                    REQUEST_IS_DELEGATED;
                                snmp_set_var_typed_value(
                                    asp->requests[0].requestvb,
                                    SNMP_NOSUCHOBJECT, NULL, 0);
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(
                                    resp_pdu, lo_in_range,
                                    OID_LENGTH(lo_in_range),
                                    ASN_INTEGER, &v, sizeof(v));
                                snmp_pdu_add_variable(
                                    resp_pdu, lo_in_range,
                                    OID_LENGTH(lo_in_range),
                                    ASN_INTEGER, &v, sizeof(v));
                                pcache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo,
                                    &asp->requests[0], &sp);
                                if (pcache)
                                    proxy_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        cli_ss, 9144, resp_pdu, pcache);
                                OKF(asp->requests[0].requestvb->type ==
                                        SNMP_NOSUCHOBJECT &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR &&
                                    asp->requests[0].inclusive == 1 &&
                                    asp->requests[1].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[1].status == SNMP_ERR_GENERR,
                                    ("proxy_got_response vb mismatch skips "
                                     "unsent Pass-1 MODE_GET OID "
                                     "(t0=%u s0=%d s1=%d)",
                                     (unsigned)asp->requests[0].requestvb->type,
                                     asp->requests[0].status,
                                     asp->requests[1].status));
                            } else {
                                OK(0, "allocated proxy Pass-1 mismatch test");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }

#ifdef NETSNMP_SECMOD_USM
                        /*
                         * 3c-6. Synchronous SNMPv3 probe OP_TIMED_OUT inside
                         *       snmp_async_send_cp() returning 0 preserves
                         *       SNMP_ERR_NOERROR on walks (both off and on
                         *       agent_delegated_list) and errors on MODE_GET.
                         */
                        {
                            netsnmp_session *v3_srv, *v3_cli;

                            v3_srv = netsnmp_callback_open(0, _t127_drop_cb,
                                                           NULL, NULL);
                            v3_cli = v3_srv ?
                                netsnmp_callback_open(v3_srv->local_port, NULL,
                                                      NULL, NULL) : NULL;
                            if (v3_srv && v3_cli) {
                                int m_i;
                                static const int tm_modes[3] = {
                                    MODE_GETNEXT, MODE_GETNEXT, MODE_GET
                                };

                                memset(&sp, 0, sizeof(sp));
                                memcpy(sp.name, ps_root, sizeof(ps_root));
                                sp.name_len = OID_LENGTH(ps_root);
                                sp.sess = v3_cli;
                                v3_cli->version = SNMP_VERSION_3;
                                v3_cli->retries = 0;
                                v3_cli->timeout = 1000;
                                free(v3_cli->securityName);
                                v3_cli->securityName = strdup("u1");
                                v3_cli->securityNameLen =
                                    v3_cli->securityName ? 2 : 0;
                                v3_cli->securityModel = SNMP_SEC_MODEL_USM;
                                v3_cli->securityLevel = SNMP_SEC_LEVEL_NOAUTH;

                                for (m_i = 0; m_i < 3; m_i++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;
                                    struct timeval dtv;

                                    v3_cli->flags &= ~SNMP_FLAGS_DONT_PROBE;
                                    v3_cli->securityEngineIDLen = 0;
                                    SNMP_FREE(v3_cli->securityEngineID);
                                    asp = _t127_init_delegated_batch(
                                        ps_u_rep, OID_LENGTH(ps_u_rep), NULL, 0,
                                        tm_modes[m_i], (long)(9145 + m_i));
                                    if (asp) {
                                        if (m_i == 0)
                                            netsnmp_remove_from_delegated(asp);
                                        asp->requests[0].delegated =
                                            REQUEST_IS_NOT_DELEGATED;
                                        proxy_handler(&p_h, &p_r, asp->reqinfo,
                                                      asp->requests);
                                        OKF(asp->requests[0].delegated ==
                                                REQUEST_IS_NOT_DELEGATED &&
                                            asp->requests[0].status ==
                                                (tm_modes[m_i] == MODE_GET ?
                                                 SNMP_ERR_GENERR :
                                                 SNMP_ERR_NOERROR),
                                            ("proxy sync v3 OP_TIMED_OUT "
                                             "case %d", m_i));
                                        free_agent_snmp_session(asp);
                                    }
                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &dtv,
                                                     &block);
                                    dtv.tv_sec = 0;
                                    dtv.tv_usec = 10000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &dtv) > 0)
                                        snmp_read(&fdset);
                                }
                            }
                            if (v3_cli)
                                snmp_close(v3_cli);
                            if (v3_srv)
                                snmp_close(v3_srv);
                        }
#endif /* NETSNMP_SECMOD_USM */
                    }
                    if (to_cli_ss)
                        snmp_close(to_cli_ss);
                    if (cli_ss)
                        snmp_close(cli_ss);
                    if (srv_ss)
                        snmp_close(srv_ss);
                }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN && (!DISABLE_SNMPV2C || USM) */

#if defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && \
    !defined(NETSNMP_DISABLE_SNMPV2C) && !defined(WIN32)
                /*
                 * 3c-7. Invalid proxy config closes ss without leaking, and
                 *       OP_DISCONNECT + proxy_free_config() preserves
                 *       simple_proxy across pending OP_TIMED_OUT reaping.
                 */
                {
                    static const oid px_oid[] = { 1, 3, 6, 1, 3, 127 };
                    static const oid px_q[] = { 1, 3, 6, 1, 3, 127, 1, 0 };
                    netsnmp_transport *listener;
                    struct sockaddr_in sin;
                    socklen_t sinlen = sizeof(sin);
                    char px_line[128];

                    memset(&sin, 0, sizeof(sin));
                    listener = netsnmp_tdomain_transport("tcp:127.0.0.1:0", 1,
                                                         "tcp");
                    if (listener &&
                        getsockname(listener->sock, (struct sockaddr *)&sin,
                                    &sinlen) == 0) {
                        int cfd;
                        netsnmp_subtree *px_sub;
                        netsnmp_mib_handler *px_hnd;
                        struct simple_proxy *px_sp;
                        char cfg_line[128];

                        snprintf(px_line, sizeof(px_line),
                                 "-v2c -c public tcp:127.0.0.1:%d "
                                 ".1.3.bad..oid", ntohs(sin.sin_port));
                        strcpy(cfg_line, px_line);
                        proxy_parse_config("proxy", cfg_line);
                        {
                            fd_set afd;
                            struct timeval atv;

                            FD_ZERO(&afd);
                            FD_SET(listener->sock, &afd);
                            atv.tv_sec = 0;
                            atv.tv_usec = 50000;
                            if (select(listener->sock + 1, &afd, NULL, NULL,
                                       &atv) > 0) {
                                int tmp_fd = listener->f_accept(listener);
                                if (tmp_fd >= 0)
                                    close(tmp_fd);
                            }
                        }
                        px_sub = netsnmp_subtree_find(px_oid,
                                                      OID_LENGTH(px_oid), NULL,
                                                      "");
                        OK(px_sub == NULL ||
                           snmp_oid_compare(px_sub->name_a, px_sub->namelen,
                                            px_oid, OID_LENGTH(px_oid)) != 0,
                           "proxy_parse_config cleans up ss on bad OID");

                        snprintf(px_line, sizeof(px_line),
                                 "-v2c -c public tcp:127.0.0.1:%d "
                                 ".1.3.6.1.3.127",
                                 ntohs(sin.sin_port));
                        strcpy(cfg_line, px_line);
                        proxy_parse_config("proxy", cfg_line);
                        cfd = listener->f_accept(listener);
                        px_sub = netsnmp_subtree_find(px_oid,
                                                      OID_LENGTH(px_oid), NULL,
                                                      "");
                        px_hnd = px_sub ?
                            netsnmp_find_handler_by_name(px_sub->reginfo,
                                                         "proxy") : NULL;
                        px_sp = px_hnd ? px_hnd->myvoid : NULL;
                        if (cfd >= 0 && px_sp && px_sp->sess) {
                            int step;

                            asp = _t127_init_delegated_batch(
                                px_q, OID_LENGTH(px_q), NULL, 0, MODE_GETNEXT,
                                9149);
                            if (asp) {
                                asp->requests[0].subtree = px_sub;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                proxy_handler(px_hnd, px_sub->reginfo,
                                              asp->reqinfo, asp->requests);
                                close(cfd);
                                cfd = -1;
                                for (step = 0; step < 20 && px_sp->sess;
                                     step++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;
                                    struct timeval ptv;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &ptv,
                                                     &block);
                                    ptv.tv_sec = 0;
                                    ptv.tv_usec = 100000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &ptv) > 0)
                                        snmp_read(&fdset);
                                }
                                OK(px_sp->sess == NULL,
                                   "OP_DISCONNECT clears proxy sess before "
                                   "reconfig");
                                proxy_free_config();
                                {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;
                                    struct timeval ptv;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &ptv,
                                                     &block);
                                }
                                OK(asp->requests[0].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[0].subtree == NULL,
                                   "OP_DISCONNECT + proxy_free_config + "
                                   "OP_TIMED_OUT finishes safely");
                                free_agent_snmp_session(asp);
                            }
                        } else {
                            OK(0, "setup TCP proxy OP_DISCONNECT test");
                        }
                        if (cfd >= 0)
                            close(cfd);
                        proxy_free_config();
                    }
                    if (listener) {
                        listener->f_close(listener);
                        netsnmp_transport_free(listener);
                    }
                }
#endif /* NETSNMP_TRANSPORT_TCP_DOMAIN && !DISABLE_SNMPV2C && !WIN32 */

                /*
                 * 3c-8. proxy_got_response() rejects < prefix OID regressions on
                 *     GETNEXT/GETBULK and treats OP_TIMED_OUT with NULL
                 *     localinfo as SNMP_ERR_GENERR.
                 */
                {
                    static const oid low_oid[] = { 1, 3, 6, 1, 4, 1, 1, 0 };
                    static const int wmodes[2] = {
                        MODE_GETNEXT, MODE_GETBULK
                    };
                    size_t wi;
                    long iv = 77;

                    memset(&sp, 0, sizeof(sp));
                    memcpy(sp.name, p_base, sizeof(p_base));
                    sp.name_len = OID_LENGTH(p_base);
                    memcpy(sp.base, p_base, sizeof(p_base));
                    sp.base_len = OID_LENGTH(p_base);
                    sp.sess = &d_sess;

                    for (wi = 0; wi < 2; wi++) {
                        asp = _t127_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1), NULL, 0,
                            wmodes[wi], (long)(9170 + wi));
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            resp_pdu->errstat = SNMP_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, low_oid,
                                                  OID_LENGTH(low_oid),
                                                  ASN_INTEGER, &iv, sizeof(iv));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, (int)(70 + wi), resp_pdu, cache);
                            OKF(asp->requests[0].delegated ==
                                    REQUEST_IS_NOT_DELEGATED &&
                                asp->requests[0].status == SNMP_ERR_GENERR &&
                                asp->requests[0].requestvb->type == ASN_NULL,
                                ("proxy_got_response rejects < prefix OID "
                                 "(mode=%d)", wmodes[wi]));
                        } else {
                            OK(0, "allocated proxy < prefix regression test");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }

                    /*
                     * Compliant OID inside (pred(prefix), prefix) is skipped
                     * as ASN_NULL without failing, while <= pred(prefix) fails.
                     */
                    {
                        static const oid gap_oid[] = {
                            1, 3, 6, 1, 99, 89, MAX_SUBID, 0
                        };
                        static const oid at_pred_oid[] = {
                            1, 3, 6, 1, 99, 89, MAX_SUBID
                        };

                        for (wi = 0; wi < 2; wi++) {
                            asp = _t127_init_delegated_batch(
                                p_oid1, OID_LENGTH(p_oid1), NULL, 0,
                                wmodes[wi], (long)(9166 + wi));
                            resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                resp_pdu->errstat = SNMP_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                asp->requests[0].inclusive = 1;
                                snmp_pdu_add_variable(resp_pdu, gap_oid,
                                                      OID_LENGTH(gap_oid),
                                                      ASN_INTEGER, &iv,
                                                      sizeof(iv));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo, &asp->requests[0],
                                    &sp);
                                if (cache)
                                    proxy_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, (int)(66 + wi), resp_pdu,
                                        cache);
                                OKF(asp->requests[0].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR &&
                                    asp->requests[0].inclusive == 0 &&
                                    asp->requests[0].requestvb->type ==
                                        ASN_NULL,
                                    ("proxy_got_response skips compliant OID "
                                     "in (pred, prefix) gap (mode=%d)",
                                     wmodes[wi]));
                            } else {
                                OK(0, "allocated proxy gap OID test");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }

                        asp = _t127_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1), NULL, 0, MODE_GETNEXT,
                            9168);
                        resp_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                        if (asp && resp_pdu) {
                            resp_pdu->errstat = SNMP_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, at_pred_oid,
                                                  OID_LENGTH(at_pred_oid),
                                                  ASN_INTEGER, &iv,
                                                  sizeof(iv));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo, &asp->requests[0],
                                &sp);
                            if (cache)
                                proxy_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 68, resp_pdu, cache);
                            OK(asp->requests[0].delegated ==
                                   REQUEST_IS_NOT_DELEGATED &&
                               asp->requests[0].status == SNMP_ERR_GENERR &&
                               asp->requests[0].requestvb->type == ASN_NULL,
                               "proxy_got_response rejects <= pred(prefix) "
                               "regression");
                        } else {
                            OK(0, "allocated proxy pred boundary test");
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }

                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), NULL, 0, MODE_GETNEXT,
                        9172);
                    if (asp) {
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], NULL);
                        if (cache)
                            proxy_got_response(NETSNMP_CALLBACK_OP_TIMED_OUT,
                                               &d_sess, 72, NULL, cache);
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR,
                           "proxy_got_response fails OP_TIMED_OUT when "
                           "localinfo is NULL");
                        free_agent_snmp_session(asp);
                    }
                }

#if defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && defined(NETSNMP_SECMOD_USM) && \
    !defined(WIN32)
                /*
                 * 3c-9. TCP SNMPv3 engineID-probe disconnect must forward
                 *       OP_DISCONNECT to proxy_session_callback() so sp->sess
                 *       is cleared before snmp_select_info2() frees it.
                 */
                {
                    static const oid p3_oid[] = { 1, 3, 6, 1, 3, 128 };
                    static const oid p3_q[] = { 1, 3, 6, 1, 3, 128, 1, 0 };
                    netsnmp_transport *listener;
                    struct sockaddr_in sin;
                    socklen_t sinlen = sizeof(sin);

                    memset(&sin, 0, sizeof(sin));
                    listener = netsnmp_tdomain_transport("tcp:127.0.0.1:0", 1,
                                                         "tcp");
                    if (listener &&
                        getsockname(listener->sock, (struct sockaddr *)&sin,
                                    &sinlen) == 0) {
                        char cfg_line[160];
                        int cfd;
                        netsnmp_subtree *px_sub;
                        netsnmp_mib_handler *px_hnd;
                        struct simple_proxy *px_sp;

                        snprintf(cfg_line, sizeof(cfg_line),
                                 "-v3 -l noAuthNoPriv -u t127probe -t 1 -r 0 "
                                 "tcp:127.0.0.1:%d .1.3.6.1.3.128",
                                 ntohs(sin.sin_port));
                        proxy_parse_config("proxy", cfg_line);
                        cfd = listener->f_accept(listener);
                        px_sub = netsnmp_subtree_find(p3_oid,
                                                      OID_LENGTH(p3_oid), NULL,
                                                      "");
                        px_hnd = px_sub ?
                            netsnmp_find_handler_by_name(px_sub->reginfo,
                                                         "proxy") : NULL;
                        px_sp = px_hnd ? px_hnd->myvoid : NULL;
                        if (cfd >= 0 && px_sp && px_sp->sess) {
                            int cleared_immediately;
                            fd_set fds;
                            int numfds = 0, block = 1;
                            struct timeval ptv;

                            close(cfd);
                            cfd = -1;
                            asp = _t127_init_delegated_batch(
                                p3_q, OID_LENGTH(p3_q), NULL, 0, MODE_GET,
                                9173);
                            if (asp) {
                                asp->requests[0].subtree = px_sub;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                proxy_handler(px_hnd, px_sub->reginfo,
                                              asp->reqinfo, asp->requests);
                                free_agent_snmp_session(asp);
                            }
                            cleared_immediately = (px_sp->sess == NULL);
                            FD_ZERO(&fds);
                            snmp_select_info(&numfds, &fds, &ptv, &block);
                            asp = _t127_init_delegated_batch(
                                p3_q, OID_LENGTH(p3_q), NULL, 0, MODE_GET,
                                9174);
                            if (asp) {
                                asp->requests[0].subtree = px_sub;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                proxy_handler(px_hnd, px_sub->reginfo,
                                              asp->reqinfo, asp->requests);
                                free_agent_snmp_session(asp);
                            }
                            proxy_free_config();
                            OK(cleared_immediately,
                               "TCP SNMPv3 engineID-probe disconnect clears "
                               "proxy sp->sess without UAF");
                        } else {
                            OK(0, "setup TCP SNMPv3 proxy probe test");
                            if (cfd >= 0)
                                close(cfd);
                            proxy_free_config();
                        }
                    }
                    if (listener) {
                        listener->f_close(listener);
                        netsnmp_transport_free(listener);
                    }
                }
#endif /* NETSNMP_TRANSPORT_TCP_DOMAIN && NETSNMP_SECMOD_USM && !WIN32 */
            }
        }
#endif /* USING_UCD_SNMP_PROXY_MODULE */

#ifdef USING_AGENTX_MASTER_MODULE
        {
            netsnmp_refcnt_void *cache_box;

            /* 3d. AgentX out-of-bounds errindex clears all delegated flags. */
            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9004);
            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
            if (asp && resp_pdu) {
                resp_pdu->errstat = AGENTX_ERR_PROCESSING_ERROR;
                resp_pdu->errindex = 99;
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 4, resp_pdu, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR,
                   "agentx_got_response clears all delegated on bad errindex");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /*
             * 3e. AgentX mismatched varbind count (1 vb vs 2 requests,
             *     GETBULK).
             */
            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GETBULK, 9005);
            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
            if (asp && resp_pdu) {
                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                resp_pdu->errindex = 0;
                snmp_pdu_add_variable(resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 5, resp_pdu, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   asp->requests[0].requestvb->next_variable->type ==
                   ASN_NULL &&
                   asp->requests[1].requestvb->next_variable->type ==
                   ASN_NULL,
                   "agentx_got_response clears all delegated on vb mismatch");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /*
             * 3j. AgentX SNMP_ENDOFMIBVIEW preserves previous OID in GETBULK.
             */
            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GETBULK, 9016);
            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
            if (asp && resp_pdu) {
                static const oid eom_oid[] = { 1, 3, 6, 1, 99, 90, 99, 0 };
                static const oid p_oid2_next[] = { 1, 3, 6, 1, 99, 90, 2, 1 };

                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                snmp_pdu_add_variable(resp_pdu, eom_oid, OID_LENGTH(eom_oid),
                                      SNMP_ENDOFMIBVIEW, NULL, 0);
                snmp_pdu_add_variable(resp_pdu, p_oid2_next,
                                      OID_LENGTH(p_oid2_next),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 16, resp_pdu, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].repeat == 1 &&
                   snmp_oid_compare(asp->requests[0].requestvb->name,
                                    asp->requests[0].requestvb->name_length,
                                    p_oid1, OID_LENGTH(p_oid1)) == 0 &&
                   asp->requests[1].repeat == 0 &&
                   asp->requests[1].requestvb->type == ASN_PRIV_RETRY,
                   "agentx_got_response preserves OID on SNMP_ENDOFMIBVIEW");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            /* 3k. AgentX default: unknown op & late response raw_cache free. */
            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9017);
            if (asp) {
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(999, &d_sess, 17, NULL, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR,
                   "agentx_got_response clears delegated on unknown op");
            }
            free_agent_snmp_session(asp);

            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             NULL, 0, MODE_GET, 9018);
            if (asp) {
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache->transaction_id = 999999;
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 18, NULL, cache_box);
                    OK(1, "agentx_got_response frees raw_cache on late "
                       "response");
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                    OK(0, "allocated late-response cache/box");
                }
            }
            free_agent_snmp_session(asp);

            /* 3l. AgentX bad val_len, MODE_GET mismatch, and send fail. */
            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9019);
            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
            if (asp && resp_pdu) {
                static const u_char bad_int[7] = { 1, 2, 3, 4, 5, 6, 7 };

                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                snmp_pdu_add_variable(resp_pdu, p_oid1, OID_LENGTH(p_oid1),
                                      ASN_INTEGER, bad_int, sizeof(bad_int));
                snmp_pdu_add_variable(resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 19, resp_pdu, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   asp->requests[0].requestvb->type == ASN_NULL,
                   "agentx_got_response fails safely on bad int val_len");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                             p_oid2, OID_LENGTH(p_oid2),
                                             MODE_GET, 9020);
            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
            if (asp && resp_pdu) {
                static const oid a_wrong[] = { 1, 3, 6, 1, 99, 90, 9, 0 };

                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                snmp_pdu_add_variable(resp_pdu, a_wrong, OID_LENGTH(a_wrong),
                                      ASN_INTEGER, &v, sizeof(v));
                snmp_pdu_add_variable(resp_pdu, p_oid2, OID_LENGTH(p_oid2),
                                      ASN_INTEGER, &v, sizeof(v));
                cache = netsnmp_create_delegated_cache(NULL, NULL, asp->reqinfo,
                                                       &asp->requests[0], NULL);
                cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                if (cache && cache_box) {
                    cache_box->refcnt = 1;
                    cache_box->val = cache;
                    agentx_got_response(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 20, resp_pdu, cache_box);
                } else {
                    netsnmp_free_delegated_cache(cache);
                    SNMP_FREE(cache_box);
                }
                OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                   asp->requests[0].status == SNMP_ERR_GENERR &&
                   asp->requests[1].status == SNMP_ERR_GENERR &&
                   snmp_oid_compare(asp->requests[0].requestvb->name,
                                    asp->requests[0].requestvb->name_length,
                                    p_oid1, OID_LENGTH(p_oid1)) == 0,
                   "agentx_got_response rejects MODE_GET OID mismatch");
            }
            if (resp_pdu)
                snmp_free_pdu(resp_pdu);
            free_agent_snmp_session(asp);

            {
                netsnmp_mib_handler ah;
                netsnmp_handler_registration ar;
                netsnmp_session d_subsess;

                memset(&d_sess, 0, sizeof(d_sess));
                memset(&d_subsess, 0, sizeof(d_subsess));
                d_subsess.sessid = 1;
                d_sess.version = AGENTX_VERSION_1;
                d_sess.subsession = &d_subsess;
                memset(&ah, 0, sizeof(ah));
                memset(&ar, 0, sizeof(ar));
                ah.myvoid = &d_sess;
                asp = _t127_init_delegated_batch(p_oid1, OID_LENGTH(p_oid1),
                                                 p_oid2, OID_LENGTH(p_oid2),
                                                 MODE_GET, 9021);
                if (asp) {
                    asp->requests[0].delegated = REQUEST_IS_NOT_DELEGATED;
                    asp->requests[1].delegated = REQUEST_IS_NOT_DELEGATED;
                    agentx_master_handler(&ah, &ar, asp->reqinfo,
                                          asp->requests);
                    OK(asp->requests[0].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[1].delegated == REQUEST_IS_NOT_DELEGATED &&
                       asp->requests[0].status == SNMP_ERR_GENERR &&
                       asp->requests[1].status == SNMP_ERR_GENERR,
                       "agentx_master_handler cleans up on send failure");
                }
                free_agent_snmp_session(asp);

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
                {
                    netsnmp_session *gone_srv, *ax_cb_ss;

                    gone_srv = netsnmp_callback_open(0, NULL, NULL, NULL);
                    ax_cb_ss = gone_srv ?
                        netsnmp_callback_open(gone_srv->local_port, NULL, NULL,
                                              NULL) : NULL;
                    if (gone_srv)
                        snmp_close(gone_srv);
                    if (ax_cb_ss) {
                        ax_cb_ss->version = AGENTX_VERSION_1;
                        ax_cb_ss->subsession = &d_subsess;
                        ah.myvoid = ax_cb_ss;
                        asp = _t127_init_delegated_batch(
                            p_oid1, OID_LENGTH(p_oid1),
                            p_oid2, OID_LENGTH(p_oid2), MODE_GET, 9025);
                        if (asp) {
                            asp->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            agentx_master_handler(&ah, &ar, asp->reqinfo,
                                                  asp->requests);
                            OK(asp->requests[0].delegated ==
                                   REQUEST_IS_NOT_DELEGATED &&
                               asp->requests[1].delegated ==
                                   REQUEST_IS_NOT_DELEGATED &&
                               asp->requests[0].status == SNMP_ERR_GENERR &&
                               asp->requests[1].status == SNMP_ERR_GENERR,
                               "agentx_master_handler cleans up on sync send "
                               "failure");
                        }
                        free_agent_snmp_session(asp);
                        ax_cb_ss->subsession = NULL;
                        snmp_close(ax_cb_ss);
                    }
                }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN */

                /*
                 * 3r-3. AgentX ignores OP_RESEND when cache already expired.
                 */
                {
                    int rc1 = -1, rc2 = -1;

                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GET, 9050);
                    if (asp) {
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (cache && cache_box) {
                            cache->transaction_id = 999999;
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            rc1 = agentx_got_response(
                                NETSNMP_CALLBACK_OP_RESEND, &d_sess, 50, NULL,
                                cache_box);
                            OK(rc1 == 0 && cache_box->val == cache &&
                               cache_box->refcnt == 1,
                               "agentx_got_response keeps box on expired "
                               "OP_RESEND");
                            rc2 = agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 50, NULL, cache_box);
                            OK(rc2 == 1,
                               "agentx_got_response frees expired box on late "
                               "reply");
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                    }
                    free_agent_snmp_session(asp);
                }

                /*
                 * 3s. AgentX GETNEXT/GETBULK OID bounds, progress, and
                 *     inclusive state handling.
                 */
                {
                    static const oid ax_base[] = { 1, 3, 6, 1, 99, 90 };
                    static const oid ax_low[] = { 1, 3, 6, 1, 99, 89, 1, 0 };
                    static const oid p1_next[] = { 1, 3, 6, 1, 99, 90, 1, 1 };
                    static const oid p2_next[] = { 1, 3, 6, 1, 99, 90, 2, 1 };
                    netsnmp_subtree sub;

                    memset(&sub, 0, sizeof(sub));
                    sub.start_a = NETSNMP_REMOVE_CONST(oid *, ax_base);
                    sub.start_len = OID_LENGTH(ax_base);

                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GETNEXT, 9051);
                    resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = AGENTX_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        asp->requests[0].subtree = &sub;
                        asp->requests[1].subtree = &sub;
                        snmp_pdu_add_variable(resp_pdu, ax_low,
                                              OID_LENGTH(ax_low), ASN_INTEGER,
                                              &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p2_next,
                                              OID_LENGTH(p2_next), ASN_INTEGER,
                                              &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (cache && cache_box) {
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 51, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR,
                           "agentx rejects GETNEXT OID below subtree->start_a");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GETBULK, 9052);
                    resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = AGENTX_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        snmp_pdu_add_variable(resp_pdu, p_oid1,
                                              OID_LENGTH(p_oid1), ASN_INTEGER,
                                              &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p2_next,
                                              OID_LENGTH(p2_next), ASN_INTEGER,
                                              &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (cache && cache_box) {
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 52, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_GENERR &&
                           asp->requests[1].status == SNMP_ERR_GENERR,
                           "agentx rejects non-inclusive GETBULK equal OID");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), p_oid2, OID_LENGTH(p_oid2),
                        MODE_GETBULK, 9053);
                    resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        resp_pdu->errstat = AGENTX_ERR_NOERROR;
                        resp_pdu->errindex = 0;
                        asp->requests[0].inclusive = 1;
                        asp->requests[0].subtree = &sub;
                        asp->requests[1].subtree = &sub;
                        snmp_pdu_add_variable(resp_pdu, p_oid1,
                                              OID_LENGTH(p_oid1), ASN_INTEGER,
                                              &v, sizeof(v));
                        snmp_pdu_add_variable(resp_pdu, p2_next,
                                              OID_LENGTH(p2_next), ASN_INTEGER,
                                              &v, sizeof(v));
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp->reqinfo, &asp->requests[0], NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (cache && cache_box) {
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 53, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp->requests[0].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[1].delegated ==
                               REQUEST_IS_NOT_DELEGATED &&
                           asp->requests[0].status == SNMP_ERR_NOERROR &&
                           asp->requests[1].status == SNMP_ERR_NOERROR &&
                           asp->requests[0].inclusive == 0 &&
                           asp->requests[1].inclusive == 0 &&
                           asp->requests[0].repeat == 0 &&
                           asp->requests[1].repeat == 0,
                           "agentx accepts equal OID when inclusive and "
                           "clears inclusive");
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

                    /*
                     * AgentX Pass-1 inclusive MODE_GET must preserve
                     * request->inclusive so check_getnext_results() keeps the
                     * exact match and advances GETBULK cleanly.
                     */
                    asp = _t127_init_delegated_batch(
                        p_oid1, OID_LENGTH(p_oid1), NULL, 0,
                        MODE_GETBULK, 9055);
                    resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                    if (asp && resp_pdu) {
                        asp->treecache = calloc(1, sizeof(netsnmp_tree_cache));
                        if (asp->treecache) {
                            int incl_ok = 0;

                            asp->treecache_len = 1;
                            asp->treecache_num = 0;
                            asp->treecache[0].subtree = &sub;
                            asp->treecache[0].requests_begin =
                                &asp->requests[0];
                            asp->treecache[0].requests_end = &asp->requests[0];
                            asp->mode = SNMP_MSG_GET;
                            asp->oldmode = SNMP_MSG_GETBULK;
                            asp->reqinfo->mode = MODE_GET;
                            asp->requests[0].inclusive = 1;
                            asp->requests[0].subtree = &sub;
                            resp_pdu->errstat = AGENTX_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, p_oid1,
                                                  OID_LENGTH(p_oid1),
                                                  ASN_INTEGER, &v, sizeof(v));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo,
                                &asp->requests[0], NULL);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (cache && cache_box) {
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 55, resp_pdu, cache_box);
                                incl_ok = (asp->requests[0].inclusive == 1);
                                check_getnext_results(asp);
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                            }
                            OK(incl_ok &&
                               asp->mode == SNMP_MSG_GETBULK &&
                               asp->reqinfo->mode == MODE_GETBULK &&
                               asp->requests[0].requestvb_start &&
                               asp->requests[0].requestvb_start->type ==
                                   ASN_INTEGER &&
                               asp->requests[0].requestvb ==
                                   asp->requests[0].
                                       requestvb_start->next_variable &&
                               asp->requests[0].requestvb->type ==
                                   ASN_PRIV_RETRY &&
                               asp->requests[0].inclusive == 0 &&
                               asp->requests[0].repeat == 0,
                               "agentx preserves Pass-1 inclusive GETBULK "
                               "match");
                        }
                    }
                    if (resp_pdu)
                        snmp_free_pdu(resp_pdu);
                    free_agent_snmp_session(asp);

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
                    {
                        static const oid ax_end[] = { 1, 3, 6, 1, 99, 91 };
                        netsnmp_session *gone_srv, *ax_cb_ss;

                        gone_srv = netsnmp_callback_open(0, NULL, NULL, NULL);
                        ax_cb_ss = gone_srv ?
                            netsnmp_callback_open(gone_srv->local_port, NULL,
                                                  NULL, NULL) : NULL;
                        if (gone_srv)
                            snmp_close(gone_srv);
                        if (ax_cb_ss) {
                            ax_cb_ss->version = AGENTX_VERSION_1;
                            ax_cb_ss->subsession = &d_subsess;
                            ah.myvoid = ax_cb_ss;
                            asp = _t127_init_delegated_batch(
                                p_oid1, OID_LENGTH(p_oid1),
                                p_oid2, OID_LENGTH(p_oid2),
                                MODE_GETNEXT, 9054);
                            if (asp) {
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].subtree = &sub;
                                asp->requests[0].range_end =
                                    NETSNMP_REMOVE_CONST(oid *, ax_end);
                                asp->requests[0].range_end_len =
                                    OID_LENGTH(ax_end);
                                asp->requests[1].subtree = &sub;
                                asp->requests[1].range_end =
                                    NETSNMP_REMOVE_CONST(oid *, ax_end);
                                asp->requests[1].range_end_len =
                                    OID_LENGTH(ax_end);
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp->requests[1].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                agentx_master_handler(&ah, &ar, asp->reqinfo,
                                                      asp->requests);
                                OK(asp->requests[0].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[1].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[0].status == SNMP_ERR_GENERR &&
                                   asp->requests[1].status == SNMP_ERR_GENERR &&
                                   asp->requests[0].inclusive == 0,
                                   "agentx_master_handler clears inclusive on "
                                   "sync send failure");
                                asp->requests[0].range_end = NULL;
                                asp->requests[0].range_end_len = 0;
                                asp->requests[1].range_end = NULL;
                                asp->requests[1].range_end_len = 0;
                            }
                            free_agent_snmp_session(asp);
                            ax_cb_ss->subsession = NULL;
                            snmp_close(ax_cb_ss);
                        }
                    }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN */

                    /*
                     * 3t. AgentX rejects invalid response varbind types and
                     *     IpAddress length.
                     */
                    {
                        static const u_char bad_ip[2] = { 127, 1 };
                        static const struct {
                            int         mode;
                            u_char      type;
                            const char *label;
                        } ax_bad[] = {
                            { MODE_GET, ASN_IPADDRESS, "bad IpAddress len" },
                            { MODE_GET, ASN_NULL, "ASN_NULL on success" },
                            { MODE_GET, ASN_PRIV_INCL_RANGE,
                              "ASN_PRIV_INCL_RANGE" },
                            { MODE_GET, SNMP_ENDOFMIBVIEW,
                              "ENDOFMIBVIEW on GET" },
                            { MODE_GETBULK, SNMP_NOSUCHOBJECT,
                              "NOSUCHOBJECT on GETBULK" },
                            { MODE_GETNEXT, SNMP_NOSUCHINSTANCE,
                              "NOSUCHINSTANCE on GETNEXT" }
                        };
                        size_t ci;

                        for (ci = 0; ci < sizeof(ax_bad) / sizeof(ax_bad[0]);
                             ci++) {
                            asp = _t127_init_delegated_batch(
                                p_oid1, OID_LENGTH(p_oid1),
                                p_oid2, OID_LENGTH(p_oid2),
                                ax_bad[ci].mode, (int)(9060 + ci));
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                const oid *o0 =
                                    (ax_bad[ci].mode == MODE_GET) ? p_oid1 :
                                                                    p1_next;
                                const oid *o1 =
                                    (ax_bad[ci].mode == MODE_GET) ? p_oid2 :
                                                                    p2_next;

                                if (ax_bad[ci].type == ASN_IPADDRESS) {
                                    resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                          ASN_OCTET_STR,
                                                          bad_ip,
                                                          sizeof(bad_ip));
                                    resp_pdu->variables->type = ASN_IPADDRESS;
                                } else if (ax_bad[ci].type ==
                                           ASN_PRIV_INCL_RANGE) {
                                    resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                          ASN_PRIV_INCL_RANGE,
                                                          NULL, 0);
                                } else {
                                    resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                    resp_pdu->errindex = 0;
                                    snmp_pdu_add_variable(resp_pdu, o0, 8,
                                                          ax_bad[ci].type,
                                                          NULL, 0);
                                }
                                snmp_pdu_add_variable(resp_pdu, o1, 8,
                                                      ASN_INTEGER, &v,
                                                      sizeof(v));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo,
                                    &asp->requests[0], NULL);
                                cache_box =
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                                if (cache && cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, (int)(60 + ci), resp_pdu,
                                        cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                    SNMP_FREE(cache_box);
                                }
                                OKF(asp->requests[0].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[1].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_GENERR &&
                                    asp->requests[1].status ==
                                        SNMP_ERR_GENERR,
                                    ("agentx rejects invalid response (%s)",
                                     ax_bad[ci].label));
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }
                    }

                    /*
                     * 3u. Unregistering or splitting a subtree updates/clears
                     *     live delegated request subtree & range_end pointers.
                     */
                    {
                        static const oid r91[] = { 1, 3, 6, 1, 99, 91 };
                        static const oid r91_next[] = {
                            1, 3, 6, 1, 99, 91, 1, 0
                        };
                        static const oid r92[] = { 1, 3, 6, 1, 99, 92 };
                        static const oid r92_child[] = {
                            1, 3, 6, 1, 99, 92, 5
                        };
                        static const oid r92_next[] = {
                            1, 3, 6, 1, 99, 92, 1, 0
                        };
                        netsnmp_handler_registration *reg91, *reg92, *reg92c;
                        netsnmp_subtree *tp91, *tp92;

                        reg91 = netsnmp_create_handler_registration(
                            "t127_91", _t127_mib_handler, r91,
                            OID_LENGTH(r91), HANDLER_CAN_RONLY);
                        OK(netsnmp_register_handler(reg91) == MIB_REGISTERED_OK,
                           "registered .99.91 for unregister UAF test");
                        tp91 = netsnmp_subtree_find(r91, OID_LENGTH(r91), NULL,
                                                    "");
                        asp = _t127_init_delegated_batch(
                            r91, OID_LENGTH(r91), NULL, 0, MODE_GETNEXT, 9070);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        if (asp && resp_pdu && tp91) {
                            asp->requests[0].subtree = tp91;
                            asp->requests[0].range_end = tp91->end_a;
                            asp->requests[0].range_end_len = tp91->end_len;
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r91),
                                           OID_LENGTH(r91));
                            resp_pdu->errstat = AGENTX_ERR_NOERROR;
                            resp_pdu->errindex = 0;
                            snmp_pdu_add_variable(resp_pdu, r91_next,
                                                  OID_LENGTH(r91_next),
                                                  ASN_INTEGER, &v, sizeof(v));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp->reqinfo,
                                &asp->requests[0], NULL);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (cache && cache_box) {
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, 70, resp_pdu, cache_box);
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                            }
                            OK(asp->requests[0].subtree == NULL &&
                               asp->requests[0].range_end == NULL &&
                               asp->requests[0].status == SNMP_ERR_GENERR,
                               "unregister invalidates live delegated "
                               "subtree");
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r91),
                                           OID_LENGTH(r91));
                        }
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);

                        reg92 = netsnmp_create_handler_registration(
                            "t127_92", _t127_mib_handler, r92,
                            OID_LENGTH(r92), HANDLER_CAN_RONLY);
                        reg92c = netsnmp_create_handler_registration(
                            "t127_92c", _t127_mib_handler, r92_child,
                            OID_LENGTH(r92_child), HANDLER_CAN_RONLY);
                        OK(netsnmp_register_handler(reg92) == MIB_REGISTERED_OK,
                           "registered .99.92 for subtree split test");
                        tp92 = netsnmp_subtree_find(r92, OID_LENGTH(r92), NULL,
                                                    "");
                        asp = _t127_init_delegated_batch(
                            r92, OID_LENGTH(r92), NULL, 0, MODE_GETNEXT, 9071);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        if (asp && resp_pdu && tp92) {
                            asp->treecache =
                                calloc(1, sizeof(netsnmp_tree_cache));
                            if (asp->treecache) {
                                asp->treecache_len = 1;
                                asp->treecache_num = 0;
                                asp->treecache[0].subtree = tp92;
                                asp->treecache[0].requests_begin =
                                    &asp->requests[0];
                                asp->treecache[0].requests_end =
                                    &asp->requests[0];
                                asp->requests[0].subtree = tp92;
                                asp->requests[0].range_end = tp92->end_a;
                                asp->requests[0].range_end_len = tp92->end_len;
                                OK(netsnmp_register_handler(reg92c) ==
                                       MIB_REGISTERED_OK,
                                   "registered child splitting .99.92");
                                reg92c = NULL;
                                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(
                                    resp_pdu, r92_next, OID_LENGTH(r92_next),
                                    ASN_INTEGER, &v, sizeof(v));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo,
                                    &asp->requests[0], NULL);
                                cache_box =
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                                if (cache && cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        &d_sess, 71, resp_pdu, cache_box);
                                    check_getnext_results(asp);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                    SNMP_FREE(cache_box);
                                }
                                OK(asp->requests[0].range_end == tp92->end_a &&
                                   asp->requests[0].status == SNMP_ERR_NOERROR,
                                   "subtree split updates delegated range_end");
                            }
                        }
                        if (reg92c)
                            netsnmp_handler_registration_free(reg92c);
                        else
                            unregister_mib(
                                NETSNMP_REMOVE_CONST(oid *, r92_child),
                                OID_LENGTH(r92_child));
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r92),
                                       OID_LENGTH(r92));
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
                    /*
                     * 3v. AgentX OP_TIMED_OUT must unregister closed sessions
                     *     from master_sessions before snmp_select_info() frees
                     *     them so shutdown_master_callback() does not UAF.
                     */
                    {
                        static const oid r93[] = { 1, 3, 6, 1, 99, 93 };
                        netsnmp_transport *ct = netsnmp_callback_transport(0);
                        netsnmp_session to_init, *to_sess = NULL;
                        int orig_role = netsnmp_ds_get_boolean(
                            NETSNMP_DS_APPLICATION_ID, NETSNMP_DS_AGENT_ROLE);
                        int orig_noroot = netsnmp_ds_get_boolean(
                            NETSNMP_DS_APPLICATION_ID,
                            NETSNMP_DS_AGENT_NO_ROOT_ACCESS);
                        const char *xsock = netsnmp_ds_get_string(
                            NETSNMP_DS_APPLICATION_ID,
                            NETSNMP_DS_AGENT_X_SOCKET);
                        char *orig_xsock = xsock ? strdup(xsock) : NULL;
                        const char *tmpdir = getenv("SNMP_TMPDIR");
                        char ax_sock[256];

                        if (!tmpdir || !tmpdir[0])
                            tmpdir = getenv("TMPDIR");
                        if (!tmpdir || !tmpdir[0])
                            tmpdir = getenv("TEMP");
                        if (!tmpdir || !tmpdir[0])
                            tmpdir = "/tmp";
                        snprintf(ax_sock, sizeof(ax_sock),
                                 "%s/t127_ax_%ld", tmpdir, (long)getpid());
#if defined(AF_UNIX) && defined(HAVE_SYS_UN_H)
                        if (strlen(ax_sock) >=
                            sizeof(((struct sockaddr_un *)0)->sun_path))
                            snprintf(ax_sock, sizeof(ax_sock),
                                     "/tmp/t127_ax_%ld", (long)getpid());
#endif
                        netsnmp_ds_set_boolean(NETSNMP_DS_APPLICATION_ID,
                                               NETSNMP_DS_AGENT_ROLE, 0);
                        netsnmp_ds_set_boolean(NETSNMP_DS_APPLICATION_ID,
                                               NETSNMP_DS_AGENT_NO_ROOT_ACCESS,
                                               1);
                        netsnmp_ds_set_string(NETSNMP_DS_APPLICATION_ID,
                                              NETSNMP_DS_AGENT_X_SOCKET,
                                              ax_sock);
                        real_init_master();
                        remove(ax_sock);
                        netsnmp_ds_set_boolean(NETSNMP_DS_APPLICATION_ID,
                                               NETSNMP_DS_AGENT_ROLE,
                                               orig_role);
                        netsnmp_ds_set_boolean(NETSNMP_DS_APPLICATION_ID,
                                               NETSNMP_DS_AGENT_NO_ROOT_ACCESS,
                                               orig_noroot);
                        netsnmp_ds_set_string(NETSNMP_DS_APPLICATION_ID,
                                              NETSNMP_DS_AGENT_X_SOCKET,
                                              orig_xsock);
                        free(orig_xsock);

                        snmp_sess_init(&to_init);
                        to_init.version = AGENTX_VERSION_1;
                        if (ct)
                            to_sess = snmp_add(&to_init, ct, NULL, NULL);
                        OK(to_sess != NULL,
                           "created callback AgentX session for timeout test");
                        if (to_sess) {
                            asp = _t127_init_delegated_batch(
                                r93, OID_LENGTH(r93), NULL, 0, MODE_GET, 9072);
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp ? asp->reqinfo : NULL,
                                asp ? &asp->requests[0] : NULL, to_sess);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (asp && cache && cache_box) {
                                struct session_list *slp;
                                fd_set fdset;
                                struct timeval tv;
                                int numfds = 0, block = 1;

                                agentx_register_session(to_sess);
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_TIMED_OUT,
                                    to_sess, 72, NULL, cache_box);
                                slp = snmp_sess_pointer(to_sess);
                                if (slp) {
                                    netsnmp_transport *t =
                                        snmp_sess_transport(slp);
                                    if (t)
                                        t->sock = NETSNMP_INVALID_SOCKET;
                                }
                                FD_ZERO(&fdset);
                                timerclear(&tv);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                OK(snmp_sess_pointer(to_sess) == NULL &&
                                   asp->requests[0].status == SNMP_ERR_GENERR,
                                   "OP_TIMED_OUT unregisters session before "
                                   "select teardown");
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                                if (to_sess)
                                    snmp_close(to_sess);
                            }
                            free_agent_snmp_session(asp);
                        }
                    }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN */

                    /*
                     * 3w. AgentX response error codes outside 1..MAX_SNMP_ERR
                     *     (128..130 exceptions, 19, 257, <0) must map to
                     *     SNMP_ERR_GENERR instead of mutating varbinds or
                     *     forwarding non-SNMP errors.
                     */
                    {
                        static const oid r94[] = { 1, 3, 6, 1, 99, 94 };
                        static const long bad_errs[] = {
                            SNMP_NOSUCHOBJECT,
                            SNMP_NOSUCHINSTANCE,
                            SNMP_ENDOFMIBVIEW,
                            MAX_SNMP_ERR + 1,
                            AGENTX_ERR_NOT_OPEN,
                            -1
                        };
                        size_t ei;

                        for (ei = 0;
                             ei < sizeof(bad_errs) / sizeof(bad_errs[0]);
                             ei++) {
                            asp = _t127_init_delegated_batch(
                                r94, OID_LENGTH(r94), NULL, 0, MODE_GET,
                                (int)(9080 + ei));
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp ? asp->reqinfo : NULL,
                                asp ? &asp->requests[0] : NULL, NULL);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (asp && resp_pdu && cache && cache_box) {
                                resp_pdu->errstat = bad_errs[ei];
                                resp_pdu->errindex = 1;
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                    &d_sess, (int)(80 + ei), resp_pdu,
                                    cache_box);
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                            }
                            OK(asp &&
                               asp->requests[0].status == SNMP_ERR_GENERR &&
                               asp->requests[0].requestvb->type == ASN_NULL,
                               "agentx maps invalid errstat to GENERR");
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                        }

                        asp = _t127_init_delegated_batch(
                            r94, OID_LENGTH(r94), NULL, 0, MODE_GET, 9089);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp ? asp->reqinfo : NULL,
                            asp ? &asp->requests[0] : NULL, NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (asp && resp_pdu && cache && cache_box) {
                            resp_pdu->errstat = SNMP_ERR_RESOURCEUNAVAILABLE;
                            resp_pdu->errindex = 1;
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 89, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp &&
                           asp->requests[0].status ==
                           SNMP_ERR_RESOURCEUNAVAILABLE,
                           "agentx preserves valid SNMP errstat <= MAX");
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);

                        asp = _t127_init_delegated_batch(
                            r94, OID_LENGTH(r94), NULL, 0, MODE_GET, 9088);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp ? asp->reqinfo : NULL,
                            asp ? &asp->requests[0] : NULL, NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (asp && resp_pdu && cache && cache_box) {
                            resp_pdu->errstat = SNMP_ERR_NOTWRITABLE;
                            resp_pdu->errindex = 0;
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 88, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_NOTWRITABLE,
                           "agentx preserves validated errstat when "
                           "errindex == 0");
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
                    /*
                     * 3x. AgentX MODE_SET_UNDO error paths must set
                     *     SNMP_ERR_UNDOFAILED instead of SNMP_ERR_GENERR.
                     */
                    {
                        static const oid r95[] = { 1, 3, 6, 1, 99, 95 };
                        netsnmp_mib_handler null_handler;

                        memset(&null_handler, 0, sizeof(null_handler));
                        asp = _t127_init_delegated_batch(
                            r95, OID_LENGTH(r95), NULL, 0, MODE_SET_UNDO, 9090);
                        if (asp) {
                            netsnmp_handler_registration reg95;

                            memset(&reg95, 0, sizeof(reg95));
                            agentx_master_handler(&null_handler, &reg95,
                                                  asp->reqinfo, asp->requests);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_UNDOFAILED,
                           "agentx_master_handler !ax_session UNDOFAILED");
                        free_agent_snmp_session(asp);

                        asp = _t127_init_delegated_batch(
                            r95, OID_LENGTH(r95), NULL, 0, MODE_SET_UNDO, 9091);
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp ? asp->reqinfo : NULL,
                            asp ? &asp->requests[0] : NULL, NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (asp && cache && cache_box) {
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_TIMED_OUT,
                                &d_sess, 91, NULL, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_UNDOFAILED,
                           "agentx OP_TIMED_OUT sets UNDOFAILED in UNDO");
                        free_agent_snmp_session(asp);

                        asp = _t127_init_delegated_batch(
                            r95, OID_LENGTH(r95), NULL, 0, MODE_SET_UNDO, 9092);
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp ? asp->reqinfo : NULL,
                            asp ? &asp->requests[0] : NULL, NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (asp && cache && cache_box) {
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_SEND_FAILED,
                                &d_sess, 92, NULL, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_UNDOFAILED,
                           "agentx OP_SEND_FAILED sets UNDOFAILED in UNDO");
                        free_agent_snmp_session(asp);

                        asp = _t127_init_delegated_batch(
                            r95, OID_LENGTH(r95), NULL, 0, MODE_SET_UNDO, 9093);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp ? asp->reqinfo : NULL,
                            asp ? &asp->requests[0] : NULL, NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (asp && resp_pdu && cache && cache_box) {
                            resp_pdu->errstat = AGENTX_ERR_PROCESSING_ERROR;
                            resp_pdu->errindex = 1;
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 93, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_UNDOFAILED,
                           "agentx UNDOSET errstat maps to UNDOFAILED");
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);

                        asp = _t127_init_delegated_batch(
                            r95, OID_LENGTH(r95), NULL, 0, MODE_SET_UNDO, 9094);
                        resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                        cache = netsnmp_create_delegated_cache(
                            NULL, NULL, asp ? asp->reqinfo : NULL,
                            asp ? &asp->requests[0] : NULL, NULL);
                        cache_box = SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                        if (asp && resp_pdu && cache && cache_box) {
                            resp_pdu->errstat = SNMP_ERR_GENERR;
                            resp_pdu->errindex = 0;
                            cache_box->refcnt = 1;
                            cache_box->val = cache;
                            agentx_got_response(
                                NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                &d_sess, 94, resp_pdu, cache_box);
                        } else {
                            netsnmp_free_delegated_cache(cache);
                            SNMP_FREE(cache_box);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_UNDOFAILED,
                           "agentx UNDOSET errindex 0 maps to UNDOFAILED");
                        if (resp_pdu)
                            snmp_free_pdu(resp_pdu);
                        free_agent_snmp_session(asp);
                    }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
                    /*
                     * 3y. AgentX OP_DISCONNECT and OP_SEND_FAILED unregister
                     *     master_sessions, OP_SEND_FAILED closes the
                     *     transport, and a live session registered before
                     *     exit exercises shutdown_master_callback().
                     */
                    {
                        static const oid r95d[] = { 1, 3, 6, 1, 99, 95, 1 };
                        static const int test_modes[] = {
                            MODE_GET,
#ifndef NETSNMP_NO_WRITE_SUPPORT
                            MODE_SET_UNDO,
#endif
                        };
                        static const int exp_errs[] = {
                            SNMP_ERR_GENERR,
#ifndef NETSNMP_NO_WRITE_SUPPORT
                            SNMP_ERR_UNDOFAILED,
#endif
                        };
                        size_t mi;

                        for (mi = 0;
                             mi < sizeof(test_modes) / sizeof(test_modes[0]);
                             mi++) {
                            netsnmp_transport *ct =
                                netsnmp_callback_transport(0);
                            netsnmp_session s_init, *s_live = NULL;

                            snmp_sess_init(&s_init);
                            s_init.version = AGENTX_VERSION_1;
                            if (ct)
                                s_live = snmp_add(&s_init, ct, NULL, NULL);
                            asp = _t127_init_delegated_batch(
                                r95d, OID_LENGTH(r95d), NULL, 0,
                                test_modes[mi], (long)(9140 + mi));
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp ? asp->reqinfo : NULL,
                                asp ? &asp->requests[0] : NULL, s_live);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (s_live && asp && cache && cache_box) {
                                struct session_list *slp;
                                fd_set fdset;
                                struct timeval tv;
                                int numfds = 0, block = 1, closed_ok = 0;

                                agentx_register_session(s_live);
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_SEND_FAILED,
                                    s_live, (int)(140 + mi), NULL, cache_box);
                                slp = snmp_sess_pointer(s_live);
                                if (slp) {
                                    netsnmp_transport *t =
                                        snmp_sess_transport(slp);
                                    if (t) {
#if defined(HAVE_FCNTL_H) && !defined(WIN32)
                                        closed_ok =
                                            (fcntl(t->sock, F_GETFD) == -1);
#else
                                        closed_ok = 1;
#endif
                                        t->sock = NETSNMP_INVALID_SOCKET;
                                    }
                                }
                                FD_ZERO(&fdset);
                                timerclear(&tv);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                OKF(closed_ok &&
                                    snmp_sess_pointer(s_live) == NULL &&
                                    asp->requests[0].status == exp_errs[mi],
                                    ("OP_SEND_FAILED closes transport and maps "
                                     "mode %d", test_modes[mi]));
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                                if (s_live)
                                    snmp_close(s_live);
                            }
                            free_agent_snmp_session(asp);
                        }

                        {
                            netsnmp_transport *ct =
                                netsnmp_callback_transport(0);
                            netsnmp_session d_init, *d_live = NULL;

                            snmp_sess_init(&d_init);
                            d_init.version = AGENTX_VERSION_1;
                            if (ct)
                                d_live = snmp_add(&d_init, ct, NULL, NULL);
                            asp = _t127_init_delegated_batch(
                                r95d, OID_LENGTH(r95d), NULL, 0, MODE_GET,
                                9145);
                            cache = netsnmp_create_delegated_cache(
                                NULL, NULL, asp ? asp->reqinfo : NULL,
                                asp ? &asp->requests[0] : NULL, d_live);
                            cache_box =
                                SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void);
                            if (d_live && asp && cache && cache_box) {
                                struct session_list *slp;
                                fd_set fdset;
                                struct timeval tv;
                                int numfds = 0, block = 1;

                                agentx_register_session(d_live);
                                cache_box->refcnt = 1;
                                cache_box->val = cache;
                                agentx_got_response(
                                    NETSNMP_CALLBACK_OP_DISCONNECT,
                                    d_live, 145, NULL, cache_box);
                                slp = snmp_sess_pointer(d_live);
                                if (slp) {
                                    netsnmp_transport *t =
                                        snmp_sess_transport(slp);
                                    if (t)
                                        t->sock = NETSNMP_INVALID_SOCKET;
                                }
                                FD_ZERO(&fdset);
                                timerclear(&tv);
                                snmp_select_info(&numfds, &fdset, &tv, &block);
                                OK(snmp_sess_pointer(d_live) == NULL &&
                                   asp->requests[0].status == SNMP_ERR_GENERR,
                                   "OP_DISCONNECT unregisters session cleanly");
                            } else {
                                netsnmp_free_delegated_cache(cache);
                                SNMP_FREE(cache_box);
                                if (d_live)
                                    snmp_close(d_live);
                            }
                            free_agent_snmp_session(asp);
                        }

                        {
                            netsnmp_transport *ct =
                                netsnmp_callback_transport(0);
                            netsnmp_session k_init, *k_live = NULL;

                            snmp_sess_init(&k_init);
                            k_init.version = AGENTX_VERSION_1;
                            if (ct)
                                k_live = snmp_add(&k_init, ct, NULL, NULL);
                            OK(k_live != NULL,
                               "registered live AgentX session for shutdown "
                               "teardown");
                            if (k_live)
                                agentx_register_session(k_live);
                        }
                    }

                    /*
                     * 3z. AgentX contextName, CLEANUPSET / MODE_SET_COMMIT
                     *     errors, and deferred teardown on sync send fail.
                     */
                    {
                        static const oid r95z[] = { 1, 3, 6, 1, 99, 95, 40 };
                        netsnmp_session z_subsess;
                        netsnmp_mib_handler z_h;
                        netsnmp_handler_registration z_r;
                        netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
                        netsnmp_pdu *cap = NULL;
                        struct timeval tv;

                        memset(&z_subsess, 0, sizeof(z_subsess));
                        z_subsess.sessid = 1;

#ifndef NETSNMP_NO_WRITE_SUPPORT
                        memset(&z_h, 0, sizeof(z_h));
                        memset(&z_r, 0, sizeof(z_r));
                        asp = _t127_init_delegated_batch(
                            r95z, OID_LENGTH(r95z), NULL, 0, MODE_SET_COMMIT,
                            9150);
                        if (asp) {
                            agentx_master_handler(&z_h, &z_r, asp->reqinfo,
                                                  asp->requests);
                        }
                        OK(asp &&
                           asp->requests[0].status == SNMP_ERR_COMMITFAILED,
                           "agentx_master_handler !ax_session COMMITFAILED");
                        free_agent_snmp_session(asp);

                        asp = _t127_init_delegated_batch(
                            r95z, OID_LENGTH(r95z), NULL, 0, MODE_SET_FREE,
                            9150);
                        if (asp) {
                            asp->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            agentx_master_handler(&z_h, &z_r, asp->reqinfo,
                                                  asp->requests);
                        }
                        OK(asp && asp->requests[0].status == SNMP_ERR_NOERROR,
                           "agentx_master_handler !ax_session preserves "
                           "MODE_SET_FREE");
                        free_agent_snmp_session(asp);

                        {
                            netsnmp_session *gone_srv, *c_cb_ss;

                            gone_srv = netsnmp_callback_open(0, NULL, NULL,
                                                             NULL);
                            c_cb_ss = gone_srv ?
                                netsnmp_callback_open(gone_srv->local_port,
                                                      NULL, NULL, NULL) : NULL;
                            if (gone_srv)
                                snmp_close(gone_srv);
                            if (c_cb_ss) {
                                static const int cm_modes[2] = {
                                    MODE_SET_COMMIT, MODE_SET_FREE
                                };
                                size_t cmi;

                                c_cb_ss->version = AGENTX_VERSION_1;
                                c_cb_ss->subsession = &z_subsess;
                                z_h.myvoid = c_cb_ss;
                                for (cmi = 0; cmi < 2; cmi++) {
                                    asp = _t127_init_delegated_batch(
                                        r95z, OID_LENGTH(r95z), NULL, 0,
                                        cm_modes[cmi], (long)(9151 + cmi));
                                    if (asp) {
                                        asp->requests[0].delegated =
                                            REQUEST_IS_NOT_DELEGATED;
                                        agentx_master_handler(
                                            &z_h, &z_r, asp->reqinfo,
                                            asp->requests);
                                        OKF(asp->requests[0].delegated ==
                                                REQUEST_IS_NOT_DELEGATED &&
                                            asp->requests[0].status ==
                                                (cm_modes[cmi] ==
                                                     MODE_SET_COMMIT ?
                                                 SNMP_ERR_COMMITFAILED :
                                                 SNMP_ERR_NOERROR),
                                            ("agentx CLEANUPSET sync fail "
                                             "mode=%d", cm_modes[cmi]));
                                    }
                                    free_agent_snmp_session(asp);
                                }
                                c_cb_ss->subsession = NULL;
                                snmp_close(c_cb_ss);
                            }
                        }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

                        srv_ss = netsnmp_callback_open(0, _t127_capture_cb,
                                                       NULL, NULL);
                        if (srv_ss)
                            srv_ss->callback_magic = &cap;
                        cli_ss = netsnmp_callback_open(
                            srv_ss ? srv_ss->local_port : 1, NULL, NULL, NULL);
                        to_cli_ss = netsnmp_callback_open(
                            cli_ss ? cli_ss->local_port : 2, NULL, NULL, NULL);
                        if (srv_ss && cli_ss && to_cli_ss) {
                            int step;

                            cli_ss->version = AGENTX_VERSION_1;
                            cli_ss->retries = 0;
                            cli_ss->timeout = 1000000;
                            cli_ss->subsession = &z_subsess;
                            to_cli_ss->version = AGENTX_VERSION_1;
                            memset(&z_h, 0, sizeof(z_h));
                            memset(&z_r, 0, sizeof(z_r));
                            z_h.myvoid = cli_ss;
                            z_r.contextName = NETSNMP_REMOVE_CONST(char *,
                                                                     "ctx1");
                            cap = NULL;
                            asp = _t127_init_delegated_batch(
                                r95z, OID_LENGTH(r95z), NULL, 0, MODE_GET,
                                9153);
                            if (asp) {
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                agentx_master_handler(&z_h, &z_r, asp->reqinfo,
                                                      asp->requests);
                                for (step = 0; step < 4 && !cap; step++) {
                                    fd_set fdset;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &tv,
                                                     &block);
                                    tv.tv_sec = 0;
                                    tv.tv_usec = 100000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &tv) > 0)
                                        snmp_read(&fdset);
                                }
                                OK(cap != NULL &&
                                   (cap->flags &
                                    AGENTX_MSG_FLAG_NON_DEFAULT_CONTEXT) &&
                                   cap->community_len == 4 &&
                                   cap->community &&
                                   memcmp(cap->community, "ctx1", 4) == 0,
                                   "agentx_master_handler encodes contextName");
                                resp_pdu =
                                    snmp_pdu_create(AGENTX_MSG_RESPONSE);
                                if (cap && resp_pdu) {
                                    resp_pdu->version = AGENTX_VERSION_1;
                                    resp_pdu->flags &=
                                        ~UCD_MSG_FLAG_EXPECT_RESPONSE;
                                    resp_pdu->reqid = cap->reqid;
                                    resp_pdu->msgid = cap->msgid;
                                    resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                    snmp_pdu_add_variable(
                                        resp_pdu, r95z, OID_LENGTH(r95z),
                                        ASN_INTEGER, &v, sizeof(v));
                                    if (snmp_send(to_cli_ss, resp_pdu)) {
                                        resp_pdu = NULL;
                                        for (step = 0;
                                             step < 4 &&
                                                 asp->requests[0].delegated;
                                             step++) {
                                            fd_set fdset;
                                            int numfds = 0, block = 1;

                                            FD_ZERO(&fdset);
                                            snmp_select_info(&numfds, &fdset,
                                                             &tv, &block);
                                            tv.tv_sec = 0;
                                            tv.tv_usec = 50000;
                                            if (select(numfds, &fdset, NULL,
                                                       NULL, &tv) > 0)
                                                snmp_read(&fdset);
                                        }
                                    }
                                }
                                if (resp_pdu)
                                    snmp_free_pdu(resp_pdu);
                                if (cap) {
                                    snmp_free_pdu(cap);
                                    cap = NULL;
                                }
                                free_agent_snmp_session(asp);
                            }

#ifndef NETSNMP_NO_WRITE_SUPPORT
                            {
                                static const int cu_modes[4] = {
                                    MODE_SET_COMMIT, MODE_SET_FREE,
                                    MODE_SET_ACTION, MODE_SET_UNDO
                                };
                                static const int cu_cmds[4] = {
                                    AGENTX_MSG_CLEANUPSET,
                                    AGENTX_MSG_CLEANUPSET,
                                    AGENTX_MSG_COMMITSET,
                                    AGENTX_MSG_UNDOSET
                                };
                                size_t cui;

                                for (cui = 0; cui < 4; cui++) {
                                    int want_del =
                                        (cu_cmds[cui] !=
                                         AGENTX_MSG_CLEANUPSET) ?
                                        REQUEST_IS_DELEGATED :
                                        REQUEST_IS_NOT_DELEGATED;

                                    z_r.contextName = cui ?
                                        NETSNMP_REMOVE_CONST(char *, "ctx1") :
                                        NULL;
                                    cap = NULL;
                                    asp = _t127_init_delegated_batch(
                                        r95z, OID_LENGTH(r95z), NULL, 0,
                                        cu_modes[cui], (long)(9154 + cui));
                                    if (asp) {
                                        asp->requests[0].delegated = 1;
                                        agentx_master_handler(
                                            &z_h, &z_r, asp->reqinfo,
                                            asp->requests);
                                        for (step = 0; step < 4 && !cap;
                                             step++) {
                                            fd_set fdset;
                                            int numfds = 0, block = 1;

                                            FD_ZERO(&fdset);
                                            snmp_select_info(&numfds, &fdset,
                                                             &tv, &block);
                                            tv.tv_sec = 0;
                                            tv.tv_usec = 100000;
                                            if (select(numfds, &fdset, NULL,
                                                       NULL, &tv) > 0)
                                                snmp_read(&fdset);
                                        }
                                        OKF(cap != NULL &&
                                            cap->command == cu_cmds[cui] &&
                                            cap->community == NULL &&
                                            cap->community_len == 0 &&
                                            !(cap->flags &
                                              AGENTX_MSG_FLAG_NON_DEFAULT_CONTEXT) &&
                                            cap->variables == NULL &&
                                            asp->requests[0].delegated ==
                                                want_del &&
                                            asp->requests[0].status ==
                                                SNMP_ERR_NOERROR,
                                            ("agentx sends empty SET PDU "
                                             "mode=%d cmd=%d",
                                             cu_modes[cui], cu_cmds[cui]));
                                        if (cap &&
                                            want_del == REQUEST_IS_DELEGATED) {
                                            resp_pdu = snmp_pdu_create(
                                                AGENTX_MSG_RESPONSE);
                                            if (resp_pdu) {
                                                resp_pdu->version =
                                                    AGENTX_VERSION_1;
                                                resp_pdu->flags &=
                                                    ~UCD_MSG_FLAG_EXPECT_RESPONSE;
                                                resp_pdu->reqid = cap->reqid;
                                                resp_pdu->msgid = cap->msgid;
                                                resp_pdu->errstat =
                                                    AGENTX_ERR_NOERROR;
                                                if (snmp_send(to_cli_ss,
                                                              resp_pdu)) {
                                                    resp_pdu = NULL;
                                                    for (step = 0;
                                                         step < 4 &&
                                                             asp->requests[0].
                                                                 delegated;
                                                         step++) {
                                                        fd_set fdset;
                                                        int numfds = 0;
                                                        int block = 1;

                                                        FD_ZERO(&fdset);
                                                        snmp_select_info(
                                                            &numfds, &fdset,
                                                            &tv, &block);
                                                        tv.tv_sec = 0;
                                                        tv.tv_usec = 50000;
                                                        if (select(numfds,
                                                                   &fdset, NULL,
                                                                   NULL, &tv) >
                                                            0)
                                                            snmp_read(&fdset);
                                                    }
                                                }
                                                if (resp_pdu)
                                                    snmp_free_pdu(resp_pdu);
                                            }
                                        }
                                        if (cap) {
                                            snmp_free_pdu(cap);
                                            cap = NULL;
                                        }
                                        free_agent_snmp_session(asp);
                                    }
                                }
                            }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
                            cli_ss->subsession = NULL;
                        }
                        if (to_cli_ss)
                            snmp_close(to_cli_ss);
                        if (cli_ss)
                            snmp_close(cli_ss);
                        if (srv_ss)
                            snmp_close(srv_ss);

                        /*
                         * Deferred teardown of registered master_sessions on
                         * synchronous send failure (both non-delegated !cache
                         * and live delegated asp on agent_delegated_list).
                         */
                        {
                            int sync_i;

                            for (sync_i = 0; sync_i < 2; sync_i++) {
                                oid r_ax[7];
                                netsnmp_session *sub_ax;
                                netsnmp_session *gone_srv, *reg_ss;
                                netsnmp_handler_registration *reg_ax;
                                netsnmp_subtree *tp_ax;

                                memcpy(r_ax, r95z, sizeof(r_ax));
                                r_ax[6] = (oid)(50 + sync_i);
                                gone_srv = netsnmp_callback_open(0, NULL, NULL,
                                                                 NULL);
                                reg_ss = gone_srv ?
                                    netsnmp_callback_open(gone_srv->local_port,
                                                          NULL, NULL, NULL) :
                                    NULL;
                                if (gone_srv)
                                    snmp_close(gone_srv);
                                sub_ax = calloc(1, sizeof(*sub_ax));
                                reg_ax = netsnmp_create_handler_registration(
                                    "t127_ax_sync", agentx_master_handler,
                                    r_ax, OID_LENGTH(r_ax),
                                    HANDLER_CAN_RWRITE | HANDLER_CAN_GETBULK);
                                if (reg_ss && reg_ax && sub_ax) {
                                    sub_ax->sessid = 1;
                                    sub_ax->flags = SNMP_FLAGS_SUBSESSION;
                                    sub_ax->subsession = reg_ss;
                                    reg_ss->version = AGENTX_VERSION_1;
                                    reg_ss->subsession = sub_ax;
                                    reg_ax->handler->myvoid = reg_ss;
                                }
                                if (reg_ss && reg_ax && sub_ax &&
                                    netsnmp_register_handler(reg_ax) ==
                                        MIB_REGISTERED_OK) {
                                    tp_ax = netsnmp_subtree_find(
                                        r_ax, OID_LENGTH(r_ax), NULL, "");
                                    if (tp_ax &&
                                        snmp_oid_compare(tp_ax->name_a,
                                                         tp_ax->namelen,
                                                         r_ax,
                                                         OID_LENGTH(r_ax)) ==
                                            0) {
                                        tp_ax->session = sub_ax;
                                    }
                                    agentx_register_session(reg_ss);
                                    asp = _t127_init_delegated_batch(
                                        r_ax, OID_LENGTH(r_ax), NULL, 0,
                                        MODE_GET, (long)(9158 + sync_i));
                                    if (asp) {
                                        if (sync_i == 0) {
                                            netsnmp_remove_from_delegated(asp);
                                            asp->next = NULL;
                                        }
                                        asp->requests[0].delegated =
                                            REQUEST_IS_NOT_DELEGATED;
                                        netsnmp_call_handlers(
                                            reg_ax, asp->reqinfo,
                                            asp->requests);
                                        OKF(asp->requests[0].status ==
                                                SNMP_ERR_GENERR &&
                                            asp->requests[0].delegated ==
                                                REQUEST_IS_NOT_DELEGATED &&
                                            snmp_sess_pointer(reg_ss) != NULL,
                                            ("agentx sync send failure "
                                             "defers close (%s)",
                                             sync_i ? "delegated" :
                                                      "non-delegated"));
                                        {
                                            int step;

                                            for (step = 0;
                                                 step < 5 &&
                                                 snmp_sess_pointer(reg_ss) !=
                                                     NULL;
                                                 step++) {
#ifdef WIN32
                                                Sleep(1);
#else
                                                struct timeval dt_tv;

                                                dt_tv.tv_sec = 0;
                                                dt_tv.tv_usec = 1000;
                                                select(0, NULL, NULL, NULL,
                                                       &dt_tv);
#endif
                                                run_alarms();
                                            }
                                        }
                                        tp_ax = netsnmp_subtree_find(
                                            r_ax, OID_LENGTH(r_ax), NULL, "");
                                        OKF(snmp_sess_pointer(reg_ss) == NULL &&
                                            (tp_ax == NULL ||
                                             snmp_oid_compare(
                                                 tp_ax->name_a,
                                                 tp_ax->namelen, r_ax,
                                                 OID_LENGTH(r_ax)) != 0),
                                            ("agentx deferred close cleans "
                                             "session and MIBs (%s)",
                                             sync_i ? "delegated" :
                                                      "non-delegated"));
                                        free_agent_snmp_session(asp);
                                    } else {
                                        agentx_unregister_session(reg_ss);
                                        unregister_mib(r_ax, OID_LENGTH(r_ax));
                                        snmp_close(reg_ss);
                                    }
                                } else {
                                    if (!reg_ss || reg_ss->subsession != sub_ax)
                                        free(sub_ax);
                                    if (reg_ax && (!reg_ss || !sub_ax))
                                        netsnmp_handler_registration_free(
                                            reg_ax);
                                    if (reg_ss)
                                        snmp_close(reg_ss);
                                }
                            }

                            /*
                             * Synchronous build failure (e.g., SET with
                             * ASN_BIT_STR or ASN_NSAP unsupported by AgentX)
                             * must NOT close or unregister a healthy AgentX
                             * master session.
                             */
#ifndef NETSNMP_NO_WRITE_SUPPORT
                            {
                                oid r_ax[7];
                                netsnmp_session *alive_srv, *reg_ss = NULL;
                                netsnmp_session sess_tmpl;
                                netsnmp_session *sub_ax;
                                netsnmp_transport *ax_tr = NULL;
                                netsnmp_handler_registration *reg_ax;
                                netsnmp_subtree *tp_ax;
                                static const u_char bs_val[] = { 0x00, 0x80 };
                                static const u_char nsap_val[] = { 0x01 };
                                int ti;

                                memcpy(r_ax, r95z, sizeof(r_ax));
                                r_ax[6] = 52;
                                alive_srv = netsnmp_callback_open(0, NULL, NULL,
                                                                  NULL);
                                if (alive_srv) {
                                    ax_tr = netsnmp_callback_transport(
                                        alive_srv->local_port);
                                    if (ax_tr) {
                                        snmp_sess_init(&sess_tmpl);
                                        sess_tmpl.version = AGENTX_VERSION_1;
                                        reg_ss = snmp_add_full(
                                            &sess_tmpl, ax_tr, NULL,
                                            agentx_parse, NULL, NULL,
                                            agentx_realloc_build,
                                            agentx_check_packet, NULL);
                                    }
                                }
                                sub_ax = calloc(1, sizeof(*sub_ax));
                                reg_ax = netsnmp_create_handler_registration(
                                    "t127_ax_build_err", agentx_master_handler,
                                    r_ax, OID_LENGTH(r_ax),
                                    HANDLER_CAN_RWRITE | HANDLER_CAN_GETBULK);
                                if (reg_ss && reg_ax && sub_ax) {
                                    sub_ax->sessid = 1;
                                    sub_ax->flags = SNMP_FLAGS_SUBSESSION;
                                    sub_ax->subsession = reg_ss;
                                    reg_ss->version = AGENTX_VERSION_1;
                                    reg_ss->subsession = sub_ax;
                                    reg_ax->handler->myvoid = reg_ss;
                                }
                                if (reg_ss && reg_ax && sub_ax &&
                                    netsnmp_register_handler(reg_ax) ==
                                        MIB_REGISTERED_OK) {
                                    tp_ax = netsnmp_subtree_find(
                                        r_ax, OID_LENGTH(r_ax), NULL, "");
                                    if (tp_ax &&
                                        snmp_oid_compare(tp_ax->name_a,
                                                         tp_ax->namelen,
                                                         r_ax,
                                                         OID_LENGTH(r_ax)) ==
                                            0) {
                                        tp_ax->session = sub_ax;
                                    }
                                    agentx_register_session(reg_ss);
                                    for (ti = 0; ti < 2; ti++) {
                                        u_char bad_type = ti == 0 ?
                                            ASN_BIT_STR : ASN_NSAP;
                                        const u_char *bad_val = ti == 0 ?
                                            bs_val : nsap_val;
                                        size_t bad_len = ti == 0 ?
                                            sizeof(bs_val) : sizeof(nsap_val);

                                        asp = _t127_init_delegated_batch(
                                            r_ax, OID_LENGTH(r_ax), NULL, 0,
                                            MODE_SET_RESERVE1,
                                            (long)(9160 + ti));
                                        if (asp) {
                                            int step;

                                            netsnmp_remove_from_delegated(asp);
                                            asp->next = NULL;
                                            asp->requests[0].delegated =
                                                REQUEST_IS_NOT_DELEGATED;
                                            snmp_set_var_typed_value(
                                                asp->requests[0].requestvb,
                                                bad_type, bad_val, bad_len);
                                            netsnmp_call_handlers(
                                                reg_ax, asp->reqinfo,
                                                asp->requests);
                                            for (step = 0; step < 3; step++) {
#ifdef WIN32
                                                Sleep(1);
#else
                                                struct timeval dt_tv;

                                                dt_tv.tv_sec = 0;
                                                dt_tv.tv_usec = 1000;
                                                select(0, NULL, NULL, NULL,
                                                       &dt_tv);
#endif
                                                run_alarms();
                                            }
                                            tp_ax = netsnmp_subtree_find(
                                                r_ax, OID_LENGTH(r_ax), NULL,
                                                "");
                                            OKF(asp->requests[0].status ==
                                                    SNMP_ERR_GENERR &&
                                                asp->requests[0].delegated ==
                                                    REQUEST_IS_NOT_DELEGATED &&
                                                snmp_sess_pointer(reg_ss) !=
                                                    NULL &&
                                                tp_ax != NULL &&
                                                snmp_oid_compare(
                                                    tp_ax->name_a,
                                                    tp_ax->namelen, r_ax,
                                                    OID_LENGTH(r_ax)) == 0,
                                                ("agentx SET %s build error "
                                                 "keeps healthy session alive",
                                                 ti == 0 ? "ASN_BIT_STR" :
                                                           "ASN_NSAP"));
                                            free_agent_snmp_session(asp);
                                        } else {
                                            OK(0, "allocated AgentX SET build "
                                                  "error asp");
                                        }
                                    }
                                    agentx_unregister_session(reg_ss);
                                    close_agentx_session(reg_ss, -1);
                                    snmp_close(reg_ss);
                                } else {
                                    if (!reg_ss || reg_ss->subsession != sub_ax)
                                        free(sub_ax);
                                    if (reg_ax && (!reg_ss || !sub_ax))
                                        netsnmp_handler_registration_free(
                                            reg_ax);
                                    if (reg_ss)
                                        snmp_close(reg_ss);
                                }
                                if (alive_srv)
                                    snmp_close(alive_srv);
                            }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

                            /*
                             * Unregistering a session before run_alarms()
                             * cancels the scheduled deferred-close alarm
                             * cleanly without UAF.
                             */
                            {
                                oid r_ax[7];
                                netsnmp_session *sub_ax;
                                netsnmp_session *gone_srv, *reg_ss;
                                netsnmp_handler_registration *reg_ax;
                                netsnmp_subtree *tp_ax;

                                memcpy(r_ax, r95z, sizeof(r_ax));
                                r_ax[6] = 53;
                                gone_srv = netsnmp_callback_open(0, NULL, NULL,
                                                                 NULL);
                                reg_ss = gone_srv ?
                                    netsnmp_callback_open(gone_srv->local_port,
                                                          NULL, NULL, NULL) :
                                    NULL;
                                if (gone_srv)
                                    snmp_close(gone_srv);
                                sub_ax = calloc(1, sizeof(*sub_ax));
                                reg_ax = netsnmp_create_handler_registration(
                                    "t127_ax_cancel", agentx_master_handler,
                                    r_ax, OID_LENGTH(r_ax),
                                    HANDLER_CAN_RWRITE | HANDLER_CAN_GETBULK);
                                if (reg_ss && reg_ax && sub_ax) {
                                    sub_ax->sessid = 1;
                                    sub_ax->flags = SNMP_FLAGS_SUBSESSION;
                                    sub_ax->subsession = reg_ss;
                                    reg_ss->version = AGENTX_VERSION_1;
                                    reg_ss->subsession = sub_ax;
                                    reg_ax->handler->myvoid = reg_ss;
                                }
                                if (reg_ss && reg_ax && sub_ax &&
                                    netsnmp_register_handler(reg_ax) ==
                                        MIB_REGISTERED_OK) {
                                    tp_ax = netsnmp_subtree_find(
                                        r_ax, OID_LENGTH(r_ax), NULL, "");
                                    if (tp_ax &&
                                        snmp_oid_compare(tp_ax->name_a,
                                                         tp_ax->namelen,
                                                         r_ax,
                                                         OID_LENGTH(r_ax)) ==
                                            0) {
                                        tp_ax->session = sub_ax;
                                    }
                                    agentx_register_session(reg_ss);
                                    asp = _t127_init_delegated_batch(
                                        r_ax, OID_LENGTH(r_ax), NULL, 0,
                                        MODE_GET, 9162);
                                    if (asp) {
                                        int step;

                                        netsnmp_remove_from_delegated(asp);
                                        asp->next = NULL;
                                        asp->requests[0].delegated =
                                            REQUEST_IS_NOT_DELEGATED;
                                        netsnmp_call_handlers(
                                            reg_ax, asp->reqinfo,
                                            asp->requests);
                                        /* Cancel alarm before it fires. */
                                        agentx_unregister_session(reg_ss);
                                        close_agentx_session(reg_ss, -1);
                                        snmp_close(reg_ss);
                                        for (step = 0; step < 3; step++) {
#ifdef WIN32
                                            Sleep(1);
#else
                                            struct timeval dt_tv;

                                            dt_tv.tv_sec = 0;
                                            dt_tv.tv_usec = 1000;
                                            select(0, NULL, NULL, NULL, &dt_tv);
#endif
                                            run_alarms();
                                        }
                                        /* ASan/Valgrind validates run_alarms() does not UAF. */
                                        OK(snmp_sess_pointer(reg_ss) == NULL,
                                           "agentx_unregister_session cancels "
                                           "deferred close alarm cleanly");
                                        free_agent_snmp_session(asp);
                                    } else {
                                        agentx_unregister_session(reg_ss);
                                        close_agentx_session(reg_ss, -1);
                                        snmp_close(reg_ss);
                                    }
                                } else {
                                    if (!reg_ss || reg_ss->subsession != sub_ax)
                                        free(sub_ax);
                                    if (reg_ax && (!reg_ss || !sub_ax))
                                        netsnmp_handler_registration_free(
                                            reg_ax);
                                    if (reg_ss)
                                        snmp_close(reg_ss);
                                }
                            }
                        }
                    }

                    /*
                     * 3aa. AgentX Pass-1 inclusive MODE_GET skips OIDs < start_a
                     *      with SNMP_NOSUCHOBJECT, keeps errindex aligned on
                     *      batched requests, and rejects MODE_GET responses
                     *      below start_a.
                     */
                    {
                        static const oid ax_pre[] = {
                            1, 3, 6, 1, 99, 94, 0
                        };
                        static const oid ax_st[] = {
                            1, 3, 6, 1, 99, 95
                        };
                        static const oid ax_in[] = {
                            1, 3, 6, 1, 99, 95, 1, 0
                        };
                        netsnmp_session *p_srv, *p_cli = NULL;
                        netsnmp_session p_subsess;
                        netsnmp_pdu *p_cap = NULL;
                        netsnmp_subtree p_st;
                        netsnmp_mib_handler p_h;
                        netsnmp_handler_registration p_r;
                        int step;

                        memset(&p_subsess, 0, sizeof(p_subsess));
                        memset(&p_st, 0, sizeof(p_st));
                        memset(&p_h, 0, sizeof(p_h));
                        memset(&p_r, 0, sizeof(p_r));
                        p_subsess.sessid = 1;
                        p_st.start_a = NETSNMP_REMOVE_CONST(oid *, ax_st);
                        p_st.start_len = OID_LENGTH(ax_st);
                        p_st.name_a = p_st.start_a;
                        p_st.namelen = p_st.start_len;
                        p_srv = netsnmp_callback_open(0, _t127_capture_cb,
                                                      NULL, NULL);
                        if (p_srv) {
                            p_srv->callback_magic = &p_cap;
                            p_srv->version = AGENTX_VERSION_1;
                            p_cli = netsnmp_callback_open(
                                p_srv->local_port, NULL, NULL, NULL);
                        }
                        if (p_cli) {
                            p_cli->version = AGENTX_VERSION_1;
                            p_cli->timeout = 1000000;
                            p_cli->subsession = &p_subsess;
                            p_h.myvoid = p_cli;

                            /* Single < start_a request: skipped, nothing sent */
                            asp = _t127_init_delegated_batch(
                                ax_pre, OID_LENGTH(ax_pre), NULL, 0, MODE_GET,
                                9180);
                            if (asp) {
                                asp->oldmode = SNMP_MSG_GETBULK;
                                asp->requests[0].subtree = &p_st;
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                agentx_master_handler(&p_h, &p_r, asp->reqinfo,
                                                      asp->requests);
                                {
                                    fd_set fdset;
                                    struct timeval ptv;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &ptv,
                                                     &block);
                                    ptv.tv_sec = 0;
                                    ptv.tv_usec = 10000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &ptv) > 0)
                                        snmp_read(&fdset);
                                }
                                OK(p_cap == NULL &&
                                   asp->requests[0].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[0].requestvb->type ==
                                       SNMP_NOSUCHOBJECT,
                                   "agentx skips single inclusive MODE_GET "
                                   "OID < start_a");
                                free_agent_snmp_session(asp);
                            }

                            /* Batched [< start_a, >= start_a]: sends only r1 */
                            asp = _t127_init_delegated_batch(
                                ax_pre, OID_LENGTH(ax_pre), ax_in,
                                OID_LENGTH(ax_in), MODE_GET, 9181);
                            if (asp) {
                                asp->oldmode = SNMP_MSG_GETBULK;
                                asp->requests[0].subtree = &p_st;
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp->requests[1].subtree = &p_st;
                                asp->requests[1].inclusive = 1;
                                asp->requests[1].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                agentx_master_handler(&p_h, &p_r, asp->reqinfo,
                                                      asp->requests);
                                for (step = 0; step < 4 && !p_cap; step++) {
                                    fd_set fdset;
                                    struct timeval ptv;
                                    int numfds = 0, block = 1;

                                    FD_ZERO(&fdset);
                                    snmp_select_info(&numfds, &fdset, &ptv,
                                                     &block);
                                    ptv.tv_sec = 0;
                                    ptv.tv_usec = 50000;
                                    if (select(numfds, &fdset, NULL, NULL,
                                               &ptv) > 0)
                                        snmp_read(&fdset);
                                }
                                OK(p_cap != NULL &&
                                   count_varbinds(p_cap->variables) == 1 &&
                                   snmp_oid_compare(
                                       p_cap->variables->name,
                                       p_cap->variables->name_length,
                                       ax_in, OID_LENGTH(ax_in)) == 0 &&
                                   asp->requests[0].requestvb->type ==
                                       SNMP_NOSUCHOBJECT &&
                                   asp->requests[0].delegated ==
                                       REQUEST_IS_NOT_DELEGATED &&
                                   asp->requests[1].delegated ==
                                       REQUEST_IS_DELEGATED,
                                   "agentx sends only >= start_a in batched "
                                   "inclusive MODE_GET");
                                if (p_cap) {
                                    snmp_free_pdu(p_cap);
                                    p_cap = NULL;
                                }
                                free_agent_snmp_session(asp);
                            }

                            /* Batched [< start_a, >= start_a]: errindex=1 -> r1 */
                            asp = _t127_init_delegated_batch(
                                ax_pre, OID_LENGTH(ax_pre), ax_in,
                                OID_LENGTH(ax_in), MODE_GET, 9183);
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                asp->oldmode = SNMP_MSG_GETBULK;
                                asp->requests[0].subtree = &p_st;
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                snmp_set_var_typed_value(
                                    asp->requests[0].requestvb,
                                    SNMP_NOSUCHOBJECT, NULL, 0);
                                asp->requests[1].subtree = &p_st;
                                asp->requests[1].inclusive = 1;
                                asp->requests[1].delegated =
                                    REQUEST_IS_DELEGATED;
                                resp_pdu->errstat = SNMP_ERR_GENERR;
                                resp_pdu->errindex = 1;
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo, &asp->requests[0],
                                    p_cli);
                                cache_box = cache ?
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void) :
                                    NULL;
                                if (cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        p_cli, 83, resp_pdu, cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                }
                                OKF(asp->requests[1].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[1].status ==
                                        SNMP_ERR_GENERR &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR,
                                    ("agentx aligns errindex after skipped "
                                     "inclusive MODE_GET OID "
                                     "(d1=%d s0=%d s1=%d)",
                                     asp->requests[1].delegated,
                                     asp->requests[0].status,
                                     asp->requests[1].status));
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);

                            /* Batched timeout blames first sent r1, not r0 */
                            asp = _t127_init_delegated_batch(
                                ax_pre, OID_LENGTH(ax_pre), ax_in,
                                OID_LENGTH(ax_in), MODE_GET, 9184);
                            if (asp) {
                                asp->oldmode = SNMP_MSG_GETBULK;
                                asp->requests[0].subtree = &p_st;
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                snmp_set_var_typed_value(
                                    asp->requests[0].requestvb,
                                    SNMP_NOSUCHOBJECT, NULL, 0);
                                asp->requests[1].subtree = &p_st;
                                asp->requests[1].inclusive = 1;
                                asp->requests[1].delegated =
                                    REQUEST_IS_DELEGATED;
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo, &asp->requests[0],
                                    p_cli);
                                cache_box = cache ?
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void) :
                                    NULL;
                                if (cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_TIMED_OUT,
                                        &d_sess, 84, NULL, cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                }
                                OKF(asp->requests[1].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[1].status ==
                                        SNMP_ERR_GENERR &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR,
                                    ("agentx timeout blames first sent "
                                     "inclusive MODE_GET OID "
                                     "(d1=%d s0=%d s1=%d)",
                                     asp->requests[1].delegated,
                                     asp->requests[0].status,
                                     asp->requests[1].status));
                                free_agent_snmp_session(asp);
                            }

                            /* MODE_GET response OID < start_a rejected */
                            asp = _t127_init_delegated_batch(
                                ax_pre, OID_LENGTH(ax_pre), NULL, 0, MODE_GET,
                                9182);
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                long iv = 5;

                                asp->requests[0].subtree = &p_st;
                                snmp_pdu_add_variable(
                                    resp_pdu, ax_pre, OID_LENGTH(ax_pre),
                                    ASN_INTEGER, &iv, sizeof(iv));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo, &asp->requests[0],
                                    p_cli);
                                cache_box = cache ?
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void) :
                                    NULL;
                                if (cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        p_cli, 82, resp_pdu, cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                }
                                OK(asp->requests[0].status == SNMP_ERR_GENERR,
                                   "agentx_got_response rejects MODE_GET OID "
                                   "< start_a");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);

                            /* Mixed batch vb mismatch skips unsent vb0 */
                            asp = _t127_init_delegated_batch(
                                ax_pre, OID_LENGTH(ax_pre), ax_in,
                                OID_LENGTH(ax_in), MODE_GET, 9185);
                            resp_pdu = snmp_pdu_create(AGENTX_MSG_RESPONSE);
                            if (asp && resp_pdu) {
                                long iv = 6;

                                asp->oldmode = SNMP_MSG_GETBULK;
                                asp->requests[0].subtree = &p_st;
                                asp->requests[0].inclusive = 1;
                                asp->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                snmp_set_var_typed_value(
                                    asp->requests[0].requestvb,
                                    SNMP_NOSUCHOBJECT, NULL, 0);
                                asp->requests[1].subtree = &p_st;
                                asp->requests[1].inclusive = 1;
                                asp->requests[1].delegated =
                                    REQUEST_IS_DELEGATED;
                                resp_pdu->errstat = AGENTX_ERR_NOERROR;
                                resp_pdu->errindex = 0;
                                snmp_pdu_add_variable(
                                    resp_pdu, ax_in, OID_LENGTH(ax_in),
                                    ASN_INTEGER, &iv, sizeof(iv));
                                snmp_pdu_add_variable(
                                    resp_pdu, ax_in, OID_LENGTH(ax_in),
                                    ASN_INTEGER, &iv, sizeof(iv));
                                cache = netsnmp_create_delegated_cache(
                                    NULL, NULL, asp->reqinfo, &asp->requests[0],
                                    p_cli);
                                cache_box = cache ?
                                    SNMP_MALLOC_TYPEDEF(netsnmp_refcnt_void) :
                                    NULL;
                                if (cache_box) {
                                    cache_box->refcnt = 1;
                                    cache_box->val = cache;
                                    agentx_got_response(
                                        NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE,
                                        p_cli, 85, resp_pdu, cache_box);
                                } else {
                                    netsnmp_free_delegated_cache(cache);
                                }
                                OKF(asp->requests[0].requestvb->type ==
                                        SNMP_NOSUCHOBJECT &&
                                    asp->requests[0].status ==
                                        SNMP_ERR_NOERROR &&
                                    asp->requests[0].inclusive == 1 &&
                                    asp->requests[1].delegated ==
                                        REQUEST_IS_NOT_DELEGATED &&
                                    asp->requests[1].status == SNMP_ERR_GENERR,
                                    ("agentx_got_response vb mismatch skips "
                                     "unsent Pass-1 MODE_GET OID "
                                     "(t0=%u s0=%d s1=%d)",
                                     (unsigned)asp->requests[0].requestvb->type,
                                     asp->requests[0].status,
                                     asp->requests[1].status));
                            } else {
                                OK(0, "allocated agentx Pass-1 mismatch test");
                            }
                            if (resp_pdu)
                                snmp_free_pdu(resp_pdu);
                            free_agent_snmp_session(asp);
                            p_cli->subsession = NULL;
                        } else {
                            OK(0, "setup agentx inclusive MODE_GET test");
                        }
                        if (p_cli)
                            snmp_close(p_cli);
                        if (p_srv)
                            snmp_close(p_srv);
                    }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN */
                }
            }
        }
#endif /* USING_AGENTX_MASTER_MODULE */
    }
#endif /* USING_UCD_SNMP_PROXY_MODULE || USING_AGENTX_MASTER_MODULE */

    snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                             SNMPD_CALLBACK_ACM_CHECK,
                             _t127_acm_callback, NULL, 0);
    snmp_shutdown("T127check_acm");
    shutdown_agent();
    SOCK_CLEANUP;
