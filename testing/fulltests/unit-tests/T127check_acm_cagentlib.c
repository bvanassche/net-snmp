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
#include <net-snmp/library/snmptsm.h>
#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
#include <net-snmp/library/snmpCallbackDomain.h>
#endif
#ifdef NETSNMP_SECMOD_USM
extern int      snmpv3_engineID_probe(struct session_list *slp,
                                      netsnmp_session *in_session);
#endif
#if defined(USING_NOTIFICATION_SNMPNOTIFYTABLE_DATA_MODULE) && \
    defined(USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_DATA_MODULE) && \
    defined(USING_TARGET_SNMPTARGETADDRENTRY_DATA_MODULE) && \
    defined(USING_TARGET_SNMPTARGETPARAMSENTRY_DATA_MODULE) && \
    !defined(NETSNMP_DISABLE_SNMPV2C) && \
    defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && !defined(WIN32)
#include "notification/snmpNotifyTable_data.h"
#include "target/snmpTargetAddrEntry_data.h"
#include "target/snmpTargetParamsEntry_data.h"
#endif
extern int      handle_disconnect_packet(int operation,
                                         netsnmp_session *session,
                                         int reqid, netsnmp_pdu *pdu,
                                         void *magic);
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
extern void     netsnmp_check_delegated_requests(void);
extern int      netsnmp_check_for_delegated(netsnmp_agent_session *asp);
extern int      netsnmp_remove_from_delegated(netsnmp_agent_session *asp);
extern int      handle_pdu(netsnmp_agent_session *asp);
extern int      check_getnext_results(netsnmp_agent_session *asp);
extern int      netsnmp_wrap_up_request(netsnmp_agent_session *asp, int status);
extern int      netsnmp_handle_request(netsnmp_agent_session *asp, int status);
extern int      netsnmp_reassign_requests(netsnmp_agent_session *asp);
extern void     netsnmp_check_outstanding_agent_requests(void);
extern int      netsnmp_check_all_requests_status(netsnmp_agent_session *asp,
                                                  int look_for_specific);
#ifndef NETSNMP_NO_WRITE_SUPPORT
extern netsnmp_agent_session *netsnmp_processing_set;
static const oid _t127_ser_r1[] = { 1, 3, 6, 1, 99, 98, 12, 1 };
static const oid _t127_ser_r2[] = { 1, 3, 6, 1, 99, 98, 12, 2 };
static int _t127_ser_calls = 0;
static int _t127_ser_req0_ret = SNMP_ERR_NOERROR;
static int _t127_ser_unreg_mode = -1;

static int
_t127_ser_handler(netsnmp_mib_handler *handler,
                  netsnmp_handler_registration *reginfo,
                  netsnmp_agent_request_info *reqinfo,
                  netsnmp_request_info *requests)
{
    netsnmp_request_info *r;

    (void)handler;
    (void)reginfo;
    for (r = requests; r; r = r->next) {
        _t127_ser_calls++;
        if (reqinfo->mode == _t127_ser_unreg_mode && r->index == 1) {
            unregister_mib(NETSNMP_REMOVE_CONST(oid *, _t127_ser_r2),
                           OID_LENGTH(_t127_ser_r2));
            if (_t127_ser_req0_ret != SNMP_ERR_NOERROR)
                netsnmp_set_request_error(reqinfo, r, _t127_ser_req0_ret);
            return _t127_ser_req0_ret;
        }
    }
    return SNMP_ERR_NOERROR;
}
#endif
#if !defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM)
static int _t127_trap_sink1_sends = 0;
static int _t127_trap_sink2_sends = 0;
static netsnmp_session *_t127_trap_self_sess = NULL;

static int
_t127_trap_self_disconnect_send(netsnmp_transport *t, const void *buf,
                                int size, void **opaque, int *olength)
{
    (void)t;
    (void)buf;
    (void)opaque;
    (void)olength;
    _t127_trap_sink1_sends++;
    if (_t127_trap_self_sess) {
        handle_disconnect_packet(NETSNMP_CALLBACK_OP_DISCONNECT,
                                 _t127_trap_self_sess, 0, NULL, NULL);
        _t127_trap_self_sess = NULL;
    }
    return size;
}

static int
_t127_trap_sink2_send(netsnmp_transport *t, const void *buf, int size,
                      void **opaque, int *olength)
{
    (void)t;
    (void)buf;
    (void)opaque;
    (void)olength;
    _t127_trap_sink2_sends++;
    return size;
}
#endif /* !NETSNMP_DISABLE_SNMPV2C || NETSNMP_SECMOD_USM */
extern void     netsnmp_subtree_join(netsnmp_subtree *root);
extern void     netsnmp_subtree_free(netsnmp_subtree *a);

static int _t127_data_free_count = 0;
static int _t127_cap_send_len = 0;
static int _t127_cap_send_calls = 0;
static u_char _t127_cap_send_buf[4096];

static int
_t127_cap_send(netsnmp_transport *t, const void *buf, int size,
               void **opaque, int *olength)
{
    (void)t;
    (void)opaque;
    (void)olength;
    _t127_cap_send_calls++;
    _t127_cap_send_len = size;
    if (buf && size > 0) {
        size_t copy_len = (size_t)size;

        if (copy_len > sizeof(_t127_cap_send_buf))
            copy_len = sizeof(_t127_cap_send_buf);
        memcpy(_t127_cap_send_buf, buf, copy_len);
    }
    return size;
}

static int
_t127_cap_close(netsnmp_transport *t)
{
    (void)t;
    return 0;
}

static int
_t127_pos_hook_build(netsnmp_session *sp, netsnmp_pdu *pdu, u_char *buf,
                     size_t *len)
{
    (void)sp;
    (void)pdu;
    if (buf && *len >= 300) {
        memset(buf, 0x30, 300);
        *len = 300;
    }
    return 1;
}

static int
_t127_post_build_close_hook(netsnmp_session *sp, netsnmp_pdu *pdu,
                            u_char *buf, size_t *len)
{
    _t127_pos_hook_build(sp, pdu, buf, len);
    if (sp)
        snmp_close(sp);
    return 1;
}

static int
_t127_err_hook_rbuild(netsnmp_session *sp, netsnmp_pdu *pdu, u_char **buf,
                      size_t *buf_len, size_t *out_len)
{
    (void)pdu;
    (void)buf;
    (void)buf_len;
    *out_len = 700;
    if (sp)
        sp->s_snmp_errno = SNMPERR_GENERR;
    return -1;
}

static int _t127_close_cb_op = -1;

static int
_t127_close_on_err_cb(int op, netsnmp_session *sp, int reqid,
                      netsnmp_pdu *pdu, void *magic)
{
    int *fired = magic;

    (void)reqid;
    (void)pdu;
    _t127_close_cb_op = op;
    if (fired)
        (*fired)++;
    if (sp)
        snmp_close(sp);
    return 1;
}

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
static int _t127_tsm_err_logs = 0;

static int
_t127_tsm_log_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    const struct snmp_log_message *slm = serverarg;

    (void)majorID;
    (void)minorID;
    (void)clientarg;
    if (slm && slm->msg &&
        strstr(slm->msg, "needed to free transport data") != NULL)
        _t127_tsm_err_logs++;
    return 0;
}
#endif /* NETSNMP_USE_REVERSE_ASNENCODING */
#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
static int _t127_mib_40_calls = 0;
#endif
static netsnmp_agent_session *_t127_watch_asp = NULL;
static int _t127_gc_calls = 0;
static int _t127_gc_requests = 0;

static const oid _t127_mut_root[] = { 1, 3, 6, 1, 99, 98, 9 };
static const oid _t127_mut_child[] = { 1, 3, 6, 1, 99, 98, 9, 5 };
static int _t127_mut_action = 0; /* 1 = unregister, 2 = split */
static int _t127_mut_fired = 0;
static int _t127_mut_pdu_freed = 0;

#if !defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM)
static int
_t127_mut_send(netsnmp_transport *t, const void *buf, int size,
               void **opaque, int *olength)
{
    (void)t;
    (void)buf;
    (void)opaque;
    (void)olength;
    return size;
}

static int
_t127_mut_close(netsnmp_transport *t)
{
    (void)t;
    return 0;
}
#endif /* !NETSNMP_DISABLE_SNMPV2C || NETSNMP_SECMOD_USM */

static int
_t127_free_mutate_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_agent_session *asp = serverarg;

    (void)majorID;
    (void)minorID;
    (void)clientarg;

    if (!asp || asp != _t127_watch_asp)
        return 0;
    _t127_mut_fired++;
    _t127_mut_pdu_freed = (asp->pdu == NULL);
    if (_t127_mut_action == 1) {
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, _t127_mut_root),
                       OID_LENGTH(_t127_mut_root));
    } else if (_t127_mut_action == 2) {
        netsnmp_handler_registration *reg_c;

        reg_c = netsnmp_create_handler_registration(
            "t127_mut_c", NULL, _t127_mut_child, OID_LENGTH(_t127_mut_child),
            HANDLER_CAN_RONLY);
        if (reg_c)
            netsnmp_register_handler(reg_c);
    }
    return 0;
}

static int
_t127_gc_handler(netsnmp_mib_handler *handler,
                 netsnmp_handler_registration *reginfo,
                 netsnmp_agent_request_info *reqinfo,
                 netsnmp_request_info *requests)
{
    netsnmp_request_info *r;

    (void)handler;
    (void)reginfo;
    (void)reqinfo;

    _t127_gc_calls++;
    for (r = requests; r; r = r->next)
        _t127_gc_requests++;
    return SNMP_ERR_NOERROR;
}

#ifndef NETSNMP_NO_WRITE_SUPPORT
static int _t127_watch_status = -1;
static int _t127_watch_index = -1;

static int
_t127_free_sess_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_agent_session *asp = serverarg;

    (void)majorID;
    (void)minorID;
    (void)clientarg;

    if (asp && asp == _t127_watch_asp) {
        _t127_watch_status = asp->status;
        _t127_watch_index = asp->index;
    }
    return 0;
}

static int
_t127_fail_free_handler(netsnmp_mib_handler *handler,
                        netsnmp_handler_registration *reginfo,
                        netsnmp_agent_request_info *reqinfo,
                        netsnmp_request_info *requests)
{
    (void)handler;
    (void)reginfo;

    if (reqinfo->mode == MODE_SET_FREE && requests) {
        netsnmp_request_set_error(requests, SNMP_ERR_GENERR);
        return SNMP_ERR_GENERR;
    }
    return SNMP_ERR_NOERROR;
}

#ifndef NETSNMP_DISABLE_SET_SUPPORT
static int
_t127_fail_action_handler(netsnmp_mib_handler *handler,
                          netsnmp_handler_registration *reginfo,
                          netsnmp_agent_request_info *reqinfo,
                          netsnmp_request_info *requests)
{
    (void)handler;
    (void)reginfo;

    if (reqinfo->mode == MODE_SET_ACTION && requests)
        netsnmp_request_set_error(requests, SNMP_ERR_WRONGVALUE);
    return SNMP_ERR_NOERROR;
}

static int
_t127_delegate_undo_handler(netsnmp_mib_handler *handler,
                            netsnmp_handler_registration *reginfo,
                            netsnmp_agent_request_info *reqinfo,
                            netsnmp_request_info *requests)
{
    (void)handler;
    (void)reginfo;

    if (reqinfo->mode == MODE_SET_UNDO && requests)
        requests->delegated = REQUEST_IS_DELEGATED;
    return SNMP_ERR_NOERROR;
}
#endif /* !NETSNMP_DISABLE_SET_SUPPORT */
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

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

    /*
     * 4. Subtree split non-rewind, subtree join, Sets lifecycle, completed vs
     *    active invalidation, and session-close error preservation.
     */
    {
        /*
         * 4a. Splitting a subtree below requestvb->name must migrate the
         *     request onto the upper split subtree rather than clamping
         *     range_end backwards, and joining must repoint to root.
         */
        static const oid r97[] = { 1, 3, 6, 1, 99, 97 };
        static const oid r97_c[] = { 1, 3, 6, 1, 99, 97, 5 };
        static const oid r97_low[] = { 1, 3, 6, 1, 99, 97, 2, 0 };
        static const oid r97_x[] = { 1, 3, 6, 1, 99, 97, 7, 0 };
        static const oid r97_ans[] = { 1, 3, 6, 1, 99, 97, 7, 1 };
        netsnmp_handler_registration *reg97, *reg97c;
        netsnmp_subtree *tp97, *tp97_up;
        netsnmp_agent_session *asp_split, *asp_low;
        long iv = 42;

        reg97 = netsnmp_create_handler_registration(
            "t127_97", _t127_mib_handler, r97, OID_LENGTH(r97),
            HANDLER_CAN_RONLY);
        reg97c = netsnmp_create_handler_registration(
            "t127_97c", _t127_mib_handler, r97_c, OID_LENGTH(r97_c),
            HANDLER_CAN_RONLY);
        OK(netsnmp_register_handler(reg97) == MIB_REGISTERED_OK,
           "registered .99.97 for split non-rewind and join test");
        tp97 = netsnmp_subtree_find(r97, OID_LENGTH(r97), NULL, "");
        asp_split = _t127_init_delegated_batch(r97_x, OID_LENGTH(r97_x),
                                               NULL, 0, MODE_GETNEXT, 9150);
        asp_low = _t127_init_delegated_batch(r97_low, OID_LENGTH(r97_low),
                                             r97_low, OID_LENGTH(r97_low),
                                             MODE_GETNEXT, 9151);
        if (asp_split && asp_low && tp97) {
            asp_split->mode = MODE_GETNEXT;
            asp_split->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            asp_low->mode = MODE_GETNEXT;
            asp_low->treecache = calloc(1, sizeof(netsnmp_tree_cache));
            if (asp_split->treecache && asp_low->treecache) {
                asp_split->treecache_len = 1;
                asp_split->treecache_num = 0;
                asp_split->treecache[0].subtree = tp97;
                asp_split->treecache[0].requests_begin =
                    &asp_split->requests[0];
                asp_split->treecache[0].requests_end = &asp_split->requests[0];
                asp_split->requests[0].subtree = tp97;
                asp_split->requests[0].range_end = tp97->end_a;
                asp_split->requests[0].range_end_len = tp97->end_len;

                asp_low->treecache_len = 1;
                asp_low->treecache_num = 0;
                asp_low->treecache[0].subtree = tp97;
                asp_low->treecache[0].requests_begin = &asp_low->requests[0];
                asp_low->treecache[0].requests_end = &asp_low->requests[1];
                asp_low->requests[0].subtree = tp97;
                asp_low->requests[0].range_end = tp97->end_a;
                asp_low->requests[0].range_end_len = tp97->end_len;
                /* Non-matching subtree pointer sharing old_end. */
                asp_low->requests[1].subtree = NULL;
                asp_low->requests[1].range_end = tp97->end_a;
                asp_low->requests[1].range_end_len = tp97->end_len;

                OK(netsnmp_register_handler(reg97c) == MIB_REGISTERED_OK,
                   "registered child splitting .99.97 at .5");
                reg97c = NULL;
                tp97_up = asp_split->requests[0].subtree;
                OK(tp97_up != NULL && tp97_up != tp97 &&
                   asp_split->treecache[0].subtree == tp97_up &&
                   asp_split->requests[0].range_end == tp97_up->end_a &&
                   snmp_oid_compare(asp_split->requests[0].range_end,
                                    asp_split->requests[0].range_end_len,
                                    r97_x, OID_LENGTH(r97_x)) > 0,
                   "subtree split moves >= end_a request to upper half "
                   "without rewinding");
                OK(asp_low->requests[0].subtree == tp97 &&
                   asp_low->requests[0].range_end == tp97->end_a &&
                   snmp_oid_compare(asp_low->requests[0].range_end,
                                    asp_low->requests[0].range_end_len,
                                    r97_c, OID_LENGTH(r97_c)) == 0 &&
                   asp_low->requests[1].subtree == NULL &&
                   asp_low->requests[1].range_end == tp97->end_a,
                   "subtree split keeps < end_a request and updates shared "
                   "old_end");

                asp_split->requests[0].delegated = REQUEST_IS_NOT_DELEGATED;
                snmp_set_var_objid(asp_split->requests[0].requestvb,
                                   r97_ans, OID_LENGTH(r97_ans));
                snmp_set_var_typed_value(asp_split->requests[0].requestvb,
                                         ASN_INTEGER, &iv, sizeof(iv));
                check_getnext_results(asp_split);
                OK(asp_split->requests[0].status == SNMP_ERR_NOERROR &&
                   asp_split->requests[0].inclusive == 0 &&
                   snmp_oid_compare(asp_split->requests[0].requestvb->name,
                                    asp_split->requests[0].requestvb->
                                        name_length,
                                    r97_ans, OID_LENGTH(r97_ans)) == 0,
                   "check_getnext_results preserves upper answer without "
                   "rewind");

                unregister_mib(NETSNMP_REMOVE_CONST(oid *, r97_c),
                               OID_LENGTH(r97_c));
                {
                    static const oid j_s[] = { 1, 3, 6, 1, 99, 97, 1 };
                    static const oid j_m[] = { 1, 3, 6, 1, 99, 97, 2 };
                    static const oid j_n[] = { 1, 3, 6, 1, 99, 97, 3 };
                    static const oid j_e[] = { 1, 3, 6, 1, 99, 97, 4 };
                    netsnmp_subtree *jr = calloc(1, sizeof(netsnmp_subtree));
                    netsnmp_subtree *jm = calloc(1, sizeof(netsnmp_subtree));
                    netsnmp_subtree *js = calloc(1, sizeof(netsnmp_subtree));

                    if (jr && jm && js) {
                        jr->start_a = snmp_duplicate_objid(j_s,
                                                           OID_LENGTH(j_s));
                        jr->start_len = OID_LENGTH(j_s);
                        jr->end_a = snmp_duplicate_objid(j_m, OID_LENGTH(j_m));
                        jr->end_len = OID_LENGTH(j_m);
                        jm->start_a = snmp_duplicate_objid(j_m,
                                                           OID_LENGTH(j_m));
                        jm->start_len = OID_LENGTH(j_m);
                        jm->end_a = snmp_duplicate_objid(j_n, OID_LENGTH(j_n));
                        jm->end_len = OID_LENGTH(j_n);
                        js->start_a = snmp_duplicate_objid(j_n,
                                                           OID_LENGTH(j_n));
                        js->start_len = OID_LENGTH(j_n);
                        js->end_a = snmp_duplicate_objid(j_e, OID_LENGTH(j_e));
                        js->end_len = OID_LENGTH(j_e);
                        jr->next = jm;
                        jm->prev = jr;
                        jm->next = js;
                        js->prev = jm;

                        asp_split->requests[0].delegated = REQUEST_IS_DELEGATED;
                        asp_split->requests[0].subtree = js;
                        asp_split->treecache[0].subtree = js;
                        asp_split->requests[0].range_end = js->end_a;
                        asp_split->requests[0].range_end_len = js->end_len;
                        netsnmp_subtree_join(jr);
                        OK(asp_split->requests[0].subtree == jr &&
                           asp_split->treecache[0].subtree == jr &&
                           asp_split->requests[0].range_end == jr->end_a,
                           "subtree join updates live request pointers to "
                           "root");
                        snmp_set_var_objid(asp_split->requests[0].requestvb,
                                           j_e, OID_LENGTH(j_e));
                        netsnmp_agent_update_subtree_end(jr, j_e, NULL);
                        OK(asp_split->requests[0].subtree == jr &&
                           asp_split->requests[0].range_end == NULL &&
                           asp_split->requests[0].range_end_len == 0,
                           "update_subtree_end clears range_end when new_tp "
                           "is NULL");
                        netsnmp_subtree_free(jr);
                    } else {
                        netsnmp_subtree_free(jr);
                        netsnmp_subtree_free(jm);
                        netsnmp_subtree_free(js);
                    }
                }
            }
        }
        if (reg97c)
            netsnmp_handler_registration_free(reg97c);
        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r97), OID_LENGTH(r97));
        free_agent_snmp_session(asp_split);
        free_agent_snmp_session(asp_low);

#ifndef NETSNMP_NO_WRITE_SUPPORT
#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM))
        /*
         * 4b. Sets (agent_set_cache) entries tolerate subtree split, join,
         *     and free without UAF, mapping invalidated COMMIT/UNDO to
         *     COMMITFAILED/UNDOFAILED.
         */
        {
            static const oid r96[] = { 1, 3, 6, 1, 99, 96 };
            static const oid r96_v[] = { 1, 3, 6, 1, 99, 96, 1, 0 };
            static const oid r96_c[] = { 1, 3, 6, 1, 99, 96, 5 };
            static const struct {
                int   phase2;
                int   exp_err;
                long  transid;
                const char *label;
            } sets_cases[] = {
                { SNMP_MSG_INTERNAL_SET_UNDO, SNMP_ERR_UNDOFAILED, 9161,
                  "Sets invalidation maps INTERNAL_SET_UNDO to UNDOFAILED" },
                { SNMP_MSG_INTERNAL_SET_COMMIT, SNMP_ERR_COMMITFAILED, 9162,
                  "Sets invalidation maps INTERNAL_SET_COMMIT to COMMITFAILED" }
            };
            netsnmp_session *srv_ss, *cli_ss, *to_cli_ss;
            size_t si;

            srv_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
            cli_ss = netsnmp_callback_open(srv_ss ? srv_ss->local_port : 1,
                                           NULL, NULL, NULL);
            to_cli_ss = netsnmp_callback_open(cli_ss ? cli_ss->local_port : 2,
                                              NULL, NULL, NULL);
            if (srv_ss && cli_ss && to_cli_ss) {
                netsnmp_pdu *dummy = _t127_create_restricted_bulk_pdu(0, 1);

                if (dummy) {
                    _t127_configure_loopback_session(cli_ss, dummy);
                    _t127_configure_loopback_session(to_cli_ss, dummy);
                    snmp_free_pdu(dummy);
                }
                for (si = 0; si < sizeof(sets_cases) / sizeof(sets_cases[0]);
                     si++) {
                    netsnmp_handler_registration *reg96, *reg96c;
                    netsnmp_pdu *s_pdu, *u_pdu;
                    netsnmp_agent_session *asp_s;
                    int st = -1;

                    reg96 = netsnmp_create_handler_registration(
                        "t127_96", _t127_mib_handler, r96, OID_LENGTH(r96),
                        HANDLER_CAN_RWRITE);
                    reg96c = netsnmp_create_handler_registration(
                        "t127_96c", _t127_mib_handler, r96_c, OID_LENGTH(r96_c),
                        HANDLER_CAN_RWRITE);
                    netsnmp_register_handler(reg96);

                    s_pdu = snmp_pdu_create(SNMP_MSG_INTERNAL_SET_RESERVE1);
                    if (s_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                        s_pdu->version = SNMP_VERSION_3;
#else
                        s_pdu->version = SNMP_VERSION_2c;
#endif
                        s_pdu->transid = sets_cases[si].transid;
                        snmp_pdu_add_variable(s_pdu, r96_v, OID_LENGTH(r96_v),
                                              ASN_INTEGER, &iv, sizeof(iv));
                        asp_s = init_agent_snmp_session(to_cli_ss, s_pdu);
                        snmp_free_pdu(s_pdu);
                        if (asp_s) {
                            handle_pdu(asp_s);
                            netsnmp_wrap_up_request(asp_s, SNMP_ERR_NOERROR);
                        }
                    }

                    /* Split, replace, and free subtree while cached in Sets. */
                    if (reg96c &&
                        netsnmp_register_handler(reg96c) == MIB_REGISTERED_OK) {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r96_c),
                                       OID_LENGTH(r96_c));
                    }
                    {
                        netsnmp_subtree *tp96 = netsnmp_subtree_find(
                            r96, OID_LENGTH(r96), NULL, "");
                        static const oid r96_alt[] = { 1, 3, 6, 1, 99, 96, 8 };
                        netsnmp_handler_registration *reg96a;
                        netsnmp_subtree *tp96a;

                        reg96a = netsnmp_create_handler_registration(
                            "t127_96a", _t127_mib_handler, r96_alt,
                            OID_LENGTH(r96_alt), HANDLER_CAN_RWRITE);
                        if (reg96a &&
                            netsnmp_register_handler(reg96a) ==
                                MIB_REGISTERED_OK) {
                            tp96a = netsnmp_subtree_find(
                                r96_alt, OID_LENGTH(r96_alt), NULL, "");
                            if (tp96 && tp96a)
                                netsnmp_agent_replace_subtree(tp96, tp96->end_a,
                                                              tp96a);
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r96_alt),
                                           OID_LENGTH(r96_alt));
                        }
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r96),
                                   OID_LENGTH(r96));

                    u_pdu = snmp_pdu_create(sets_cases[si].phase2);
                    if (u_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                        u_pdu->version = SNMP_VERSION_3;
#else
                        u_pdu->version = SNMP_VERSION_2c;
#endif
                        u_pdu->transid = sets_cases[si].transid;
                        asp_s = init_agent_snmp_session(to_cli_ss, u_pdu);
                        snmp_free_pdu(u_pdu);
                        if (asp_s) {
                            st = handle_pdu(asp_s);
                            free_agent_snmp_session(asp_s);
                        }
                    }
                    OKF(st == sets_cases[si].exp_err,
                        ("%s (got %d)", sets_cases[si].label, st));
                }

                /*
                 * 4d. Multi-subtree Sets invalidation refreshes agent_req_info
                 *     on non-first treecache buckets instead of UAF.
                 */
                for (si = 0; si < sizeof(sets_cases) / sizeof(sets_cases[0]);
                     si++) {
                    static const oid r99a[] = { 1, 3, 6, 1, 99, 99, 10 };
                    static const oid r99b[] = { 1, 3, 6, 1, 99, 99, 20 };
                    static const oid r99a_v[] = { 1, 3, 6, 1, 99, 99, 10, 0 };
                    static const oid r99b_v[] = { 1, 3, 6, 1, 99, 99, 20, 0 };
                    netsnmp_handler_registration *reg99a, *reg99b;
                    netsnmp_pdu *s_pdu, *u_pdu;
                    netsnmp_agent_session *asp_s;
                    int st = -1;
                    int vb1_ref_ok = 0;
                    int vb1_st = -1;

                    reg99a = netsnmp_create_handler_registration(
                        "t127_99a", _t127_mib_handler, r99a, OID_LENGTH(r99a),
                        HANDLER_CAN_RWRITE);
                    reg99b = netsnmp_create_handler_registration(
                        "t127_99b", _t127_mib_handler, r99b, OID_LENGTH(r99b),
                        HANDLER_CAN_RWRITE);
                    netsnmp_register_handler(reg99a);
                    netsnmp_register_handler(reg99b);

                    s_pdu = snmp_pdu_create(SNMP_MSG_INTERNAL_SET_RESERVE1);
                    if (s_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                        s_pdu->version = SNMP_VERSION_3;
#else
                        s_pdu->version = SNMP_VERSION_2c;
#endif
                        s_pdu->transid = sets_cases[si].transid + 100;
                        snmp_pdu_add_variable(s_pdu, r99a_v, OID_LENGTH(r99a_v),
                                              ASN_INTEGER, &iv, sizeof(iv));
                        snmp_pdu_add_variable(s_pdu, r99b_v, OID_LENGTH(r99b_v),
                                              ASN_INTEGER, &iv, sizeof(iv));
                        asp_s = init_agent_snmp_session(to_cli_ss, s_pdu);
                        snmp_free_pdu(s_pdu);
                        if (asp_s) {
                            handle_pdu(asp_s);
                            netsnmp_wrap_up_request(asp_s, SNMP_ERR_NOERROR);
                        }
                    }

                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r99b),
                                   OID_LENGTH(r99b));

                    u_pdu = snmp_pdu_create(sets_cases[si].phase2);
                    if (u_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                        u_pdu->version = SNMP_VERSION_3;
#else
                        u_pdu->version = SNMP_VERSION_2c;
#endif
                        u_pdu->transid = sets_cases[si].transid + 100;
                        asp_s = init_agent_snmp_session(to_cli_ss, u_pdu);
                        snmp_free_pdu(u_pdu);
                        if (asp_s) {
                            st = handle_pdu(asp_s);
                            if (asp_s->requests && asp_s->vbcount >= 2) {
                                vb1_ref_ok =
                                    (asp_s->requests[1].agent_req_info ==
                                     asp_s->reqinfo);
                                vb1_st = asp_s->requests[1].status;
                            }
                            free_agent_snmp_session(asp_s);
                        }
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r99a),
                                   OID_LENGTH(r99a));
                    OKF(st == sets_cases[si].exp_err && vb1_ref_ok &&
                        vb1_st == sets_cases[si].exp_err,
                        ("multi-subtree %s refreshes reqinfo (got %d)",
                         sets_cases[si].label, st));
                }

                /*
                 * 4d-2. Shared global_cacheid Sets invalidation preserves
                 *       surviving subtree handler execution without
                 *       dispatching invalidated requests.
                 */
                {
                    static const oid r99c[] = { 1, 3, 6, 1, 99, 99, 30 };
                    static const oid r99d[] = { 1, 3, 6, 1, 99, 99, 40 };
                    static const oid r99c_v[] = { 1, 3, 6, 1, 99, 99, 30, 0 };
                    static const oid r99d_v[] = { 1, 3, 6, 1, 99, 99, 40, 0 };
                    static const struct {
                        int         phase2;
                        int         exp_err;
                        long        transid;
                        const char *label;
                    } gc_sets[] = {
                        { SNMP_MSG_INTERNAL_SET_RESERVE2, SNMP_ERR_GENERR, 9286,
                          "INTERNAL_SET_RESERVE2" },
                        { SNMP_MSG_INTERNAL_SET_ACTION, SNMP_ERR_GENERR, 9287,
                          "INTERNAL_SET_ACTION" },
                        { SNMP_MSG_INTERNAL_SET_COMMIT, SNMP_ERR_COMMITFAILED,
                          9288, "INTERNAL_SET_COMMIT" },
                        { SNMP_MSG_INTERNAL_SET_UNDO, SNMP_ERR_UNDOFAILED, 9289,
                          "INTERNAL_SET_UNDO" },
                        { SNMP_MSG_INTERNAL_SET_FREE, SNMP_ERR_GENERR, 9290,
                          "INTERNAL_SET_FREE" }
                    };
                    size_t gsi;

                    for (gsi = 0; gsi < sizeof(gc_sets) / sizeof(gc_sets[0]);
                         gsi++) {
                        netsnmp_handler_registration *reg99c, *reg99d;
                        netsnmp_pdu *s_pdu, *u_pdu;
                        netsnmp_agent_session *asp_s;
                        int st = -1, vb0_st = -1, vb1_st = -1;

                        reg99c = netsnmp_create_handler_registration(
                            "t127_99c", _t127_mib_handler, r99c,
                            OID_LENGTH(r99c), HANDLER_CAN_RWRITE);
                        reg99d = netsnmp_create_handler_registration(
                            "t127_99d", _t127_gc_handler, r99d,
                            OID_LENGTH(r99d), HANDLER_CAN_RWRITE);
                        if (reg99c && reg99d) {
                            reg99c->global_cacheid = 9989;
                            reg99d->global_cacheid = 9989;
                        }
                        netsnmp_register_handler(reg99c);
                        netsnmp_register_handler(reg99d);

                        s_pdu = snmp_pdu_create(SNMP_MSG_INTERNAL_SET_RESERVE1);
                        if (s_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                            s_pdu->version = SNMP_VERSION_3;
#else
                            s_pdu->version = SNMP_VERSION_2c;
#endif
                            s_pdu->transid = gc_sets[gsi].transid;
                            snmp_pdu_add_variable(
                                s_pdu, r99c_v, OID_LENGTH(r99c_v), ASN_INTEGER,
                                &iv, sizeof(iv));
                            snmp_pdu_add_variable(
                                s_pdu, r99d_v, OID_LENGTH(r99d_v), ASN_INTEGER,
                                &iv, sizeof(iv));
                            asp_s = init_agent_snmp_session(to_cli_ss, s_pdu);
                            snmp_free_pdu(s_pdu);
                            if (asp_s) {
                                handle_pdu(asp_s);
                                netsnmp_wrap_up_request(asp_s,
                                                        SNMP_ERR_NOERROR);
                            }
                        }

                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r99c),
                                       OID_LENGTH(r99c));
                        _t127_gc_calls = 0;
                        _t127_gc_requests = 0;
                        u_pdu = snmp_pdu_create(gc_sets[gsi].phase2);
                        if (u_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                            u_pdu->version = SNMP_VERSION_3;
#else
                            u_pdu->version = SNMP_VERSION_2c;
#endif
                            u_pdu->transid = gc_sets[gsi].transid;
                            asp_s = init_agent_snmp_session(to_cli_ss, u_pdu);
                            snmp_free_pdu(u_pdu);
                            if (asp_s) {
                                st = handle_pdu(asp_s);
                                if (asp_s->requests && asp_s->vbcount >= 2) {
                                    vb0_st = asp_s->requests[0].status;
                                    vb1_st = asp_s->requests[1].status;
                                }
                                free_agent_snmp_session(asp_s);
                            }
                        }
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r99d),
                                       OID_LENGTH(r99d));
                        OKF(st == gc_sets[gsi].exp_err &&
                            _t127_gc_calls == 1 && _t127_gc_requests == 1 &&
                            vb0_st == gc_sets[gsi].exp_err &&
                            vb1_st == SNMP_ERR_NOERROR,
                            ("shared global_cacheid Sets %s isolates dead vb "
                             "(st=%d calls=%d reqs=%d)",
                             gc_sets[gsi].label, st, _t127_gc_calls,
                             _t127_gc_requests));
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
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

        /*
         * 4c. Completed vs active _invalidate_subtree_request() handling,
         *     handle_getnext_loop() CANCEL_IN_PROGRESS abort, and co-delegated
         *     MODE_SET_UNDO / MODE_SET_COMMIT survival.
         */
        {
            static const oid r98a[] = { 1, 3, 6, 1, 99, 98, 1 };
            static const oid r98b[] = { 1, 3, 6, 1, 99, 98, 2 };
            static const oid r98a_v[] = { 1, 3, 6, 1, 99, 98, 1, 0 };
            static const oid r98b_v[] = { 1, 3, 6, 1, 99, 98, 2, 0 };
            netsnmp_handler_registration *reg98a, *reg98b;
            netsnmp_subtree *tp98a, *tp98b;
            netsnmp_agent_session *asp_m;

            /* Completed MODE_GET and MODE_GETNEXT requests are not errored. */
            reg98a = netsnmp_create_handler_registration(
                "t127_98a", _t127_mib_handler, r98a, OID_LENGTH(r98a),
                HANDLER_CAN_RWRITE);
            reg98b = netsnmp_create_handler_registration(
                "t127_98b", _t127_mib_handler, r98b, OID_LENGTH(r98b),
                HANDLER_CAN_RWRITE);
            netsnmp_register_handler(reg98a);
            netsnmp_register_handler(reg98b);
            tp98a = netsnmp_subtree_find(r98a, OID_LENGTH(r98a), NULL, "");
            tp98b = netsnmp_subtree_find(r98b, OID_LENGTH(r98b), NULL, "");
            asp_m = _t127_init_delegated_batch(
                r98a_v, OID_LENGTH(r98a_v), r98b_v, OID_LENGTH(r98b_v),
                MODE_GETNEXT, 9170);
            if (asp_m && tp98a && tp98b) {
                asp_m->pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                asp_m->mode = MODE_GETNEXT;
                asp_m->treecache = calloc(2, sizeof(netsnmp_tree_cache));
                if (asp_m->treecache) {
                    asp_m->treecache_len = 2;
                    asp_m->treecache_num = 1;
                    asp_m->treecache[0].subtree = tp98a;
                    asp_m->treecache[0].requests_begin = &asp_m->requests[0];
                    asp_m->treecache[1].subtree = tp98b;
                    asp_m->treecache[1].requests_begin = &asp_m->requests[1];
                    asp_m->requests[0].next = NULL;
                    asp_m->requests[1].prev = NULL;
                    asp_m->requests[0].subtree = tp98a;
                    asp_m->requests[0].range_end = tp98a->end_a;
                    asp_m->requests[0].range_end_len = tp98a->end_len;
                    asp_m->requests[0].delegated = REQUEST_IS_NOT_DELEGATED;
                    snmp_set_var_typed_value(asp_m->requests[0].requestvb,
                                             ASN_INTEGER, &iv, sizeof(iv));
                    asp_m->requests[1].subtree = tp98b;
                    asp_m->requests[1].range_end = tp98b->end_a;
                    asp_m->requests[1].range_end_len = tp98b->end_len;
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                                   OID_LENGTH(r98a));
                    OK(asp_m->requests[0].status == SNMP_ERR_NOERROR &&
                       asp_m->requests[0].subtree == NULL &&
                       (asp_m->flags & SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS) ==
                           0 &&
                       netsnmp_check_for_delegated(asp_m) == 1,
                       "unregister preserves already-completed GETNEXT "
                       "request");
                }
            } else {
                unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                               OID_LENGTH(r98a));
            }
            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98b), OID_LENGTH(r98b));
            free_agent_snmp_session(asp_m);

            /* handle_getnext_loop aborts cleanly on CANCEL_IN_PROGRESS. */
            asp_m = _t127_init_delegated_batch(
                r98a_v, OID_LENGTH(r98a_v), NULL, 0, MODE_GETNEXT, 9171);
            if (asp_m) {
                asp_m->mode = MODE_GETNEXT;
                asp_m->treecache = calloc(1, sizeof(netsnmp_tree_cache));
                if (asp_m->treecache) {
                    reg98a = netsnmp_create_handler_registration(
                        "t127_98a2", _t127_mib_handler, r98a, OID_LENGTH(r98a),
                        HANDLER_CAN_RONLY);
                    netsnmp_register_handler(reg98a);
                    tp98a = netsnmp_subtree_find(r98a, OID_LENGTH(r98a),
                                                 NULL, "");
                    asp_m->treecache_len = 1;
                    asp_m->treecache_num = 0;
                    asp_m->treecache[0].subtree = tp98a;
                    asp_m->treecache[0].requests_begin = &asp_m->requests[0];
                    asp_m->requests[0].subtree = tp98a;
                    asp_m->requests[0].range_end = tp98a ? tp98a->end_a : NULL;
                    asp_m->requests[0].range_end_len =
                        tp98a ? tp98a->end_len : 0;
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                                   OID_LENGTH(r98a));
                    OK(handle_getnext_loop(asp_m) == SNMP_ERR_GENERR &&
                       (asp_m->flags & SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS),
                       "handle_getnext_loop aborts on CANCEL_IN_PROGRESS");
                }
            }
            free_agent_snmp_session(asp_m);

#ifndef NETSNMP_NO_WRITE_SUPPORT
            /*
             * Co-delegated MODE_SET_UNDO / MODE_SET_COMMIT survival on
             * subtree invalidation and registered subagent session close.
             */
            {
                static const struct {
                    int mode;
                    int exp_err;
                    const char *label;
                } set_modes[] = {
                    { MODE_SET_UNDO, SNMP_ERR_UNDOFAILED, "MODE_SET_UNDO" },
                    { MODE_SET_COMMIT, SNMP_ERR_COMMITFAILED,
                      "MODE_SET_COMMIT" }
                };
                netsnmp_session sessA, sessB;
                size_t smi;

                memset(&sessA, 0, sizeof(sessA));
                memset(&sessB, 0, sizeof(sessB));
                for (smi = 0;
                     smi < sizeof(set_modes) / sizeof(set_modes[0]); smi++) {
                    /* Subtree invalidation preserves co-delegated request. */
                    reg98a = netsnmp_create_handler_registration(
                        "t127_98sa", _t127_mib_handler, r98a, OID_LENGTH(r98a),
                        HANDLER_CAN_RWRITE);
                    reg98b = netsnmp_create_handler_registration(
                        "t127_98sb", _t127_mib_handler, r98b, OID_LENGTH(r98b),
                        HANDLER_CAN_RWRITE);
                    netsnmp_register_handler(reg98a);
                    netsnmp_register_handler(reg98b);
                    tp98a = netsnmp_subtree_find(r98a, OID_LENGTH(r98a),
                                                 NULL, "");
                    tp98b = netsnmp_subtree_find(r98b, OID_LENGTH(r98b),
                                                 NULL, "");
                    asp_m = _t127_init_delegated_batch(
                        r98a_v, OID_LENGTH(r98a_v), r98b_v, OID_LENGTH(r98b_v),
                        set_modes[smi].mode, (long)(9180 + smi));
                    if (asp_m && tp98a && tp98b) {
                        asp_m->mode = set_modes[smi].mode;
                        asp_m->status = SNMP_ERR_RESOURCEUNAVAILABLE;
                        asp_m->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_m->treecache) {
                            asp_m->treecache_len = 2;
                            asp_m->treecache_num = 1;
                            asp_m->treecache[0].subtree = tp98a;
                            asp_m->treecache[0].requests_begin =
                                &asp_m->requests[0];
                            asp_m->treecache[1].subtree = tp98b;
                            asp_m->treecache[1].requests_begin =
                                &asp_m->requests[1];
                            asp_m->requests[0].next = NULL;
                            asp_m->requests[1].prev = NULL;
                            asp_m->requests[0].subtree = tp98a;
                            asp_m->requests[1].subtree = tp98b;
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                                           OID_LENGTH(r98a));
                            OKF(asp_m->requests[0].status ==
                                    set_modes[smi].exp_err &&
                                asp_m->requests[0].delegated ==
                                    REQUEST_IS_NOT_DELEGATED &&
                                asp_m->requests[1].delegated ==
                                    REQUEST_IS_DELEGATED &&
                                netsnmp_check_for_delegated(asp_m) == 1 &&
                                (asp_m->flags &
                                 SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS) == 0,
                                ("subtree invalidation preserves co-delegated "
                                 "%s", set_modes[smi].label));
                        }
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                                       OID_LENGTH(r98a));
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98b),
                                   OID_LENGTH(r98b));
                    free_agent_snmp_session(asp_m);

                    /* Session close preserves error and terminates cleanly. */
                    reg98a = netsnmp_create_handler_registration(
                        "t127_98ra", _t127_mib_handler, r98a, OID_LENGTH(r98a),
                        HANDLER_CAN_RWRITE);
                    reg98b = netsnmp_create_handler_registration(
                        "t127_98rb", _t127_mib_handler, r98b, OID_LENGTH(r98b),
                        HANDLER_CAN_RWRITE);
                    netsnmp_register_handler(reg98a);
                    netsnmp_register_handler(reg98b);
                    tp98a = netsnmp_subtree_find(r98a, OID_LENGTH(r98a),
                                                 NULL, "");
                    tp98b = netsnmp_subtree_find(r98b, OID_LENGTH(r98b),
                                                 NULL, "");
                    if (tp98a)
                        tp98a->session = &sessA;
                    if (tp98b)
                        tp98b->session = &sessB;
                    asp_m = _t127_init_delegated_batch(
                        r98a_v, OID_LENGTH(r98a_v), r98b_v, OID_LENGTH(r98b_v),
                        set_modes[smi].mode, (long)(9190 + smi));
                    if (asp_m && tp98a && tp98b) {
                        int rc1, rc2, final_rc;

                        asp_m->mode = set_modes[smi].mode;
                        asp_m->status = SNMP_ERR_RESOURCEUNAVAILABLE;
                        asp_m->index = 2;
                        asp_m->requests[1].status =
                            SNMP_ERR_RESOURCEUNAVAILABLE;
                        asp_m->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_m->treecache) {
                            asp_m->treecache_len = 2;
                            asp_m->treecache_num = 1;
                            asp_m->treecache[0].subtree = tp98a;
                            asp_m->treecache[0].requests_begin =
                                &asp_m->requests[0];
                            asp_m->treecache[1].subtree = tp98b;
                            asp_m->treecache[1].requests_begin =
                                &asp_m->requests[1];
                            asp_m->requests[0].next = NULL;
                            asp_m->requests[1].prev = NULL;
                            asp_m->requests[0].subtree = tp98a;
                            asp_m->requests[1].subtree = tp98b;

                            rc1 = netsnmp_remove_delegated_requests_for_session(
                                &sessA);
                            rc2 = netsnmp_remove_delegated_requests_for_session(
                                &sessA);
                            OKF(rc1 == 1 && rc2 == 0 &&
                                asp_m->requests[0].status ==
                                    set_modes[smi].exp_err &&
                                asp_m->requests[0].delegated ==
                                    REQUEST_IS_NOT_DELEGATED &&
                                asp_m->requests[1].delegated ==
                                    REQUEST_IS_DELEGATED &&
                                netsnmp_check_for_delegated(asp_m) == 1,
                                ("session close preserves %s error and waits",
                                 set_modes[smi].label));

                            _t127_watch_status = -1;
                            _t127_watch_asp = asp_m;
                            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                                   SNMP_CALLBACK_FREE_SESSION,
                                                   _t127_free_sess_cb, NULL);
                            asp_m->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            final_rc = check_delayed_request(asp_m);
                            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                                     SNMP_CALLBACK_FREE_SESSION,
                                                     _t127_free_sess_cb, NULL,
                                                     0);
                            _t127_watch_asp = NULL;
                            OKF(final_rc == 1 &&
                                _t127_watch_status == set_modes[smi].exp_err,
                                ("co-delegated %s finishes with expected "
                                 "status %d", set_modes[smi].label,
                                 _t127_watch_status));
                            asp_m = NULL; /* Freed by check_delayed_request */
                        }
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98a),
                                   OID_LENGTH(r98a));
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98b),
                                   OID_LENGTH(r98b));
                    free_agent_snmp_session(asp_m);
                }
            }

            /*
             * 4e. Shared global_cacheid partial subtree invalidation reassigns
             *     treecache[0].subtree to surviving subtree so UNDO/FREE run.
             */
            {
                static const oid r98c[] = { 1, 3, 6, 1, 99, 98, 30 };
                static const oid r98d[] = { 1, 3, 6, 1, 99, 98, 40 };
                static const oid r98c_v[] = { 1, 3, 6, 1, 99, 98, 30, 0 };
                static const oid r98d_v[] = { 1, 3, 6, 1, 99, 98, 40, 0 };
                static const struct {
                    int mode;
                    int exp_err;
                    const char *label;
                } gc_modes[] = {
                    { MODE_SET_UNDO, SNMP_ERR_UNDOFAILED, "MODE_SET_UNDO" },
                    { MODE_SET_FREE, SNMP_ERR_GENERR, "MODE_SET_FREE" }
                };
                size_t gmi;

                for (gmi = 0; gmi < sizeof(gc_modes) / sizeof(gc_modes[0]);
                     gmi++) {
                    netsnmp_handler_registration *reg98c, *reg98d;
                    netsnmp_subtree *tp98c, *tp98d;
                    netsnmp_agent_session *asp_gc;

                    reg98c = netsnmp_create_handler_registration(
                        "t127_98c", _t127_mib_handler, r98c, OID_LENGTH(r98c),
                        HANDLER_CAN_RWRITE);
                    reg98d = netsnmp_create_handler_registration(
                        "t127_98d", _t127_gc_handler, r98d, OID_LENGTH(r98d),
                        HANDLER_CAN_RWRITE);
                    if (reg98c && reg98d) {
                        reg98c->global_cacheid = 9988;
                        reg98d->global_cacheid = 9988;
                    }
                    netsnmp_register_handler(reg98c);
                    netsnmp_register_handler(reg98d);
                    tp98c = netsnmp_subtree_find(r98c, OID_LENGTH(r98c),
                                                 NULL, "");
                    tp98d = netsnmp_subtree_find(r98d, OID_LENGTH(r98d),
                                                 NULL, "");
                    asp_gc = _t127_init_delegated_batch(
                        r98c_v, OID_LENGTH(r98c_v), r98d_v, OID_LENGTH(r98d_v),
                        gc_modes[gmi].mode, (long)(9210 + gmi));
                    if (asp_gc && tp98c && tp98d) {
                        int hv_rc;

                        asp_gc->treecache =
                            calloc(1, sizeof(netsnmp_tree_cache));
                        if (asp_gc->treecache) {
                            asp_gc->treecache_len = 1;
                            asp_gc->treecache_num = 0;
                            asp_gc->treecache[0].subtree = tp98c;
                            asp_gc->treecache[0].requests_begin =
                                &asp_gc->requests[0];
                            asp_gc->requests[0].subtree = tp98c;
                            asp_gc->requests[1].subtree = tp98d;
                            asp_gc->mode = gc_modes[gmi].mode;
                            asp_gc->reqinfo->mode = gc_modes[gmi].mode;

                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98c),
                                           OID_LENGTH(r98c));
                            _t127_gc_calls = 0;
                            _t127_gc_requests = 0;
                            asp_gc->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            hv_rc = handle_var_requests(asp_gc);
                            OKF(asp_gc->treecache[0].subtree == tp98d &&
                                asp_gc->requests[0].status ==
                                    gc_modes[gmi].exp_err &&
                                asp_gc->requests[1].subtree == tp98d &&
                                _t127_gc_calls == 1 &&
                                _t127_gc_requests == 1 &&
                                hv_rc == gc_modes[gmi].exp_err,
                                ("shared global_cacheid keeps surviving %s",
                                 gc_modes[gmi].label));
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98c),
                                           OID_LENGTH(r98c));
                        }
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98c),
                                       OID_LENGTH(r98c));
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98d),
                                   OID_LENGTH(r98d));
                    free_agent_snmp_session(asp_gc);
                }

                /*
                 * Simulate live MODE_SET_ACTION -> MODE_SET_UNDO mixed-bucket
                 * transition on an unsplit treecache[0].
                 */
                {
                    netsnmp_handler_registration *reg98c, *reg98d;
                    netsnmp_subtree *tp98c, *tp98d;
                    netsnmp_agent_session *asp_gc;

                    reg98c = netsnmp_create_handler_registration(
                        "t127_98c_lu", _t127_mib_handler, r98c,
                        OID_LENGTH(r98c), HANDLER_CAN_RWRITE);
                    reg98d = netsnmp_create_handler_registration(
                        "t127_98d_lu", _t127_gc_handler, r98d,
                        OID_LENGTH(r98d), HANDLER_CAN_RWRITE);
                    if (reg98c && reg98d) {
                        reg98c->global_cacheid = 9987;
                        reg98d->global_cacheid = 9987;
                    }
                    netsnmp_register_handler(reg98c);
                    netsnmp_register_handler(reg98d);
                    tp98c = netsnmp_subtree_find(r98c, OID_LENGTH(r98c),
                                                 NULL, "");
                    tp98d = netsnmp_subtree_find(r98d, OID_LENGTH(r98d),
                                                 NULL, "");
                    asp_gc = _t127_init_delegated_batch(
                        r98c_v, OID_LENGTH(r98c_v), r98d_v, OID_LENGTH(r98d_v),
                        MODE_SET_ACTION, 9215);
                    if (asp_gc && tp98c && tp98d) {
                        asp_gc->treecache =
                            calloc(1, sizeof(netsnmp_tree_cache));
                        if (asp_gc->treecache) {
                            int hv_rc;

                            asp_gc->treecache_len = 1;
                            asp_gc->treecache_num = 0;
                            asp_gc->treecache[0].subtree = tp98c;
                            asp_gc->treecache[0].requests_begin =
                                &asp_gc->requests[0];
                            asp_gc->requests[0].subtree = tp98c;
                            asp_gc->requests[1].subtree = tp98d;
                            asp_gc->mode = MODE_SET_ACTION;
                            asp_gc->reqinfo->mode = MODE_SET_ACTION;

                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98c),
                                           OID_LENGTH(r98c));
                            asp_gc->mode = MODE_SET_UNDO;
                            asp_gc->reqinfo->mode = MODE_SET_UNDO;
                            asp_gc->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            _t127_gc_calls = 0;
                            _t127_gc_requests = 0;
                            hv_rc = handle_var_requests(asp_gc);
                            OK(asp_gc->treecache[0].subtree == tp98d &&
                               asp_gc->requests[0].status ==
                                   SNMP_ERR_UNDOFAILED &&
                               asp_gc->requests[1].status ==
                                   SNMP_ERR_NOERROR &&
                               _t127_gc_calls == 1 &&
                               _t127_gc_requests == 1 &&
                               hv_rc == SNMP_ERR_UNDOFAILED,
                               "live ACTION->UNDO mixed bucket sets "
                               "UNDOFAILED on dead vb");
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98c),
                                           OID_LENGTH(r98c));
                        }
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98c),
                                       OID_LENGTH(r98c));
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98d),
                                   OID_LENGTH(r98d));
                    free_agent_snmp_session(asp_gc);
                }

                /*
                 * Orphaned inv_head in asp->requests[] and delegated SET
                 * COMMIT / UNDO completion preserve COMMITFAILED / UNDOFAILED
                 * over earlier errors; netsnmp_handle_request() preserves
                 * asp->status when SET first delegates in MODE_SET_UNDO.
                 */
                {
                    static const struct {
                        int mode;
                        int spec;
                        int surv_err;
                        int inv_err;
                        int init_status;
                        int init_index;
                        int exp_err;
                        const char *label;
                    } del_cases[] = {
                        { MODE_SET_UNDO, SNMP_ERR_UNDOFAILED,
                          SNMP_ERR_WRONGVALUE, SNMP_ERR_UNDOFAILED,
                          SNMP_ERR_UNDOFAILED, 2, SNMP_ERR_UNDOFAILED,
                          "UNDO orphaned UNDOFAILED" },
                        { MODE_SET_COMMIT, SNMP_ERR_COMMITFAILED,
                          SNMP_ERR_GENERR, SNMP_ERR_COMMITFAILED,
                          SNMP_ERR_COMMITFAILED, 2, SNMP_ERR_COMMITFAILED,
                          "COMMIT orphaned COMMITFAILED" },
                        { MODE_SET_UNDO, SNMP_ERR_UNDOFAILED,
                          SNMP_ERR_WRONGVALUE, SNMP_ERR_NOERROR,
                          SNMP_ERR_WRONGVALUE, 1, SNMP_ERR_WRONGVALUE,
                          "UNDO preserves ACTION error" }
                    };
                    size_t dci;

                    for (dci = 0;
                         dci < sizeof(del_cases) / sizeof(del_cases[0]);
                         dci++) {
                        netsnmp_agent_session *asp_d;

                        asp_d = _t127_init_delegated_batch(
                            r98c_v, OID_LENGTH(r98c_v),
                            r98d_v, OID_LENGTH(r98d_v),
                            MODE_GET, (long)(9216 + dci));
                        if (asp_d) {
                            asp_d->treecache =
                                calloc(1, sizeof(netsnmp_tree_cache));
                            if (asp_d->treecache) {
                                int all_rc;

                                asp_d->treecache_len = 1;
                                asp_d->treecache_num = 0;
                                asp_d->treecache[0].requests_begin =
                                    &asp_d->requests[0];
                                asp_d->treecache[0].requests_end =
                                    &asp_d->requests[0];
                                asp_d->requests[0].next = NULL;
                                asp_d->requests[1].prev = NULL;
                                asp_d->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp_d->requests[1].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp_d->requests[0].status =
                                    del_cases[dci].surv_err;
                                asp_d->requests[1].status =
                                    del_cases[dci].inv_err;
                                asp_d->mode = del_cases[dci].mode;
                                asp_d->reqinfo->mode = del_cases[dci].mode;
                                asp_d->status = del_cases[dci].init_status;
                                asp_d->index = del_cases[dci].init_index;
                                all_rc = netsnmp_check_all_requests_status(
                                    asp_d, del_cases[dci].spec);

                                asp_d->status = del_cases[dci].init_status;
                                asp_d->index = del_cases[dci].init_index;
                                _t127_watch_status = -1;
                                _t127_watch_asp = asp_d;
                                snmp_register_callback(
                                    SNMP_CALLBACK_APPLICATION,
                                    SNMP_CALLBACK_FREE_SESSION,
                                    _t127_free_sess_cb, NULL);
                                netsnmp_check_delegated_requests();
                                snmp_unregister_callback(
                                    SNMP_CALLBACK_APPLICATION,
                                    SNMP_CALLBACK_FREE_SESSION,
                                    _t127_free_sess_cb, NULL, 0);
                                _t127_watch_asp = NULL;
                                OKF(all_rc == del_cases[dci].exp_err &&
                                    _t127_watch_status ==
                                        del_cases[dci].exp_err,
                                    ("%s status=%d", del_cases[dci].label,
                                     _t127_watch_status));
                                asp_d = NULL;
                            }
                            free_agent_snmp_session(asp_d);
                        } else {
                            OK(0, "allocated delegated SET check session");
                        }
                    }

#ifndef NETSNMP_DISABLE_SET_SUPPORT
                    {
                        static const oid r98e[] = { 1, 3, 6, 1, 99, 98, 45 };
                        static const oid r98f[] = { 1, 3, 6, 1, 99, 98, 46 };
                        static const oid r98e_v[] = {
                            1, 3, 6, 1, 99, 98, 45, 0
                        };
                        static const oid r98f_v[] = {
                            1, 3, 6, 1, 99, 98, 46, 0
                        };
                        netsnmp_handler_registration *reg98e, *reg98f;
                        netsnmp_pdu *set_pdu;
                        netsnmp_agent_session *asp_hr = NULL;

                        reg98e = netsnmp_create_handler_registration(
                            "t127_98e", _t127_fail_action_handler,
                            r98e, OID_LENGTH(r98e), HANDLER_CAN_RWRITE);
                        reg98f = netsnmp_create_handler_registration(
                            "t127_98f", _t127_delegate_undo_handler,
                            r98f, OID_LENGTH(r98f), HANDLER_CAN_RWRITE);
                        netsnmp_register_handler(reg98e);
                        netsnmp_register_handler(reg98f);
                        set_pdu = snmp_pdu_create(SNMP_MSG_SET);
                        if (set_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                            set_pdu->version = SNMP_VERSION_3;
#else
                            set_pdu->version = SNMP_VERSION_2c;
#endif
                            set_pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                            snmp_pdu_add_variable(set_pdu, r98e_v,
                                                  OID_LENGTH(r98e_v),
                                                  ASN_INTEGER, &iv, sizeof(iv));
                            snmp_pdu_add_variable(set_pdu, r98f_v,
                                                  OID_LENGTH(r98f_v),
                                                  ASN_INTEGER, &iv, sizeof(iv));
                            asp_hr = init_agent_snmp_session(NULL, set_pdu);
                            snmp_free_pdu(set_pdu);
                        }
                        if (asp_hr) {
                            int hr_rc;

                            hr_rc = netsnmp_handle_request(asp_hr,
                                                           SNMP_ERR_NOERROR);
                            OK(hr_rc == 1 &&
                               asp_hr->mode == MODE_SET_UNDO &&
                               asp_hr->status == SNMP_ERR_WRONGVALUE &&
                               asp_hr->index == 1 &&
                               netsnmp_check_for_delegated(asp_hr) == 1,
                               "netsnmp_handle_request preserves status on "
                               "first SET UNDO delegation");
                            if (netsnmp_processing_set == asp_hr)
                                netsnmp_processing_set = NULL;
                            free_agent_snmp_session(asp_hr);
                        } else {
                            OK(0, "initialized netsnmp_handle_request SET asp");
                        }
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98e),
                                       OID_LENGTH(r98e));
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98f),
                                       OID_LENGTH(r98f));
                    }
#endif /* !NETSNMP_DISABLE_SET_SUPPORT */
                }
            }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

            /*
             * 4f. Pass-1 inclusive GETBULK invalidation keeps repeat > 0
             *     errored while repeat == 0 remains completed.
             */
            {
                static const oid r98g[] = { 1, 3, 6, 1, 99, 98, 50 };
                static const oid r98h[] = { 1, 3, 6, 1, 99, 98, 60 };
                static const oid r98g_v[] = { 1, 3, 6, 1, 99, 98, 50, 0 };
                static const oid r98h_v[] = { 1, 3, 6, 1, 99, 98, 60, 0 };
                static const int rep_vals[] = { 2, 0 };
                size_t ri;

                for (ri = 0; ri < sizeof(rep_vals) / sizeof(rep_vals[0]);
                     ri++) {
                    netsnmp_handler_registration *reg98g, *reg98h;
                    netsnmp_subtree *tp98g, *tp98h;
                    netsnmp_agent_session *asp_gb;

                    reg98g = netsnmp_create_handler_registration(
                        "t127_98g", _t127_mib_handler, r98g, OID_LENGTH(r98g),
                        HANDLER_CAN_RONLY);
                    reg98h = netsnmp_create_handler_registration(
                        "t127_98h", _t127_mib_handler, r98h, OID_LENGTH(r98h),
                        HANDLER_CAN_RONLY);
                    netsnmp_register_handler(reg98g);
                    netsnmp_register_handler(reg98h);
                    tp98g = netsnmp_subtree_find(r98g, OID_LENGTH(r98g),
                                                 NULL, "");
                    tp98h = netsnmp_subtree_find(r98h, OID_LENGTH(r98h),
                                                 NULL, "");
                    asp_gb = _t127_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_GETBULK, (long)(9220 + ri));
                    if (asp_gb && tp98g && tp98h) {
                        asp_gb->pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        asp_gb->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_gb->treecache) {
                            asp_gb->treecache_len = 2;
                            asp_gb->treecache_num = 1;
                            asp_gb->treecache[0].subtree = tp98g;
                            asp_gb->treecache[0].requests_begin =
                                &asp_gb->requests[0];
                            asp_gb->treecache[1].subtree = tp98h;
                            asp_gb->treecache[1].requests_begin =
                                &asp_gb->requests[1];
                            asp_gb->requests[0].next = NULL;
                            asp_gb->requests[1].prev = NULL;
                            asp_gb->requests[0].subtree = tp98g;
                            asp_gb->requests[0].range_end = tp98g->end_a;
                            asp_gb->requests[0].range_end_len = tp98g->end_len;
                            asp_gb->requests[0].inclusive = 1;
                            asp_gb->requests[0].orig_repeat = rep_vals[ri];
                            asp_gb->requests[0].repeat = rep_vals[ri];
                            asp_gb->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            snmp_set_var_typed_value(
                                asp_gb->requests[0].requestvb, ASN_INTEGER, &iv,
                                sizeof(iv));
                            asp_gb->requests[1].subtree = tp98h;
                            asp_gb->requests[1].range_end = tp98h->end_a;
                            asp_gb->requests[1].range_end_len = tp98h->end_len;
                            asp_gb->mode = MODE_GET;
                            asp_gb->oldmode = SNMP_MSG_GETBULK;

                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                           OID_LENGTH(r98g));
                            if (rep_vals[ri] > 0) {
                                OK(asp_gb->requests[0].status ==
                                       SNMP_ERR_GENERR &&
                                   asp_gb->requests[0].range_end == NULL &&
                                   (asp_gb->flags &
                                    SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS) != 0,
                                   "Pass-1 inclusive GETBULK repeat > 0 "
                                   "invalidates cleanly");
                            } else {
                                OK(asp_gb->requests[0].status ==
                                       SNMP_ERR_NOERROR &&
                                   asp_gb->requests[0].range_end == NULL &&
                                   (asp_gb->flags &
                                    SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS) == 0,
                                   "Pass-1 inclusive GETBULK repeat == 0 "
                                   "stays completed");
                            }
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                           OID_LENGTH(r98g));
                        }
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                       OID_LENGTH(r98g));
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98h),
                                   OID_LENGTH(r98h));
                    free_agent_snmp_session(asp_gb);
                }

                /* Pass-1 inclusive GETNEXT completion vs NOSUCHOBJECT. */
                {
                    static const u_char gn_types[] = {
                        ASN_INTEGER, SNMP_NOSUCHOBJECT
                    };
                    size_t gi;

                    for (gi = 0; gi < sizeof(gn_types) / sizeof(gn_types[0]);
                         gi++) {
                        netsnmp_handler_registration *reg98g;
                        netsnmp_subtree *tp98g;
                        netsnmp_agent_session *asp_gn;

                        reg98g = netsnmp_create_handler_registration(
                            "t127_98gn", _t127_mib_handler, r98g,
                            OID_LENGTH(r98g), HANDLER_CAN_RONLY);
                        netsnmp_register_handler(reg98g);
                        tp98g = netsnmp_subtree_find(r98g, OID_LENGTH(r98g),
                                                     NULL, "");
                        asp_gn = _t127_init_delegated_batch(
                            r98g_v, OID_LENGTH(r98g_v), NULL, 0,
                            MODE_GETNEXT, (long)(9225 + gi));
                        if (asp_gn && tp98g) {
                            asp_gn->pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                            asp_gn->treecache =
                                calloc(1, sizeof(netsnmp_tree_cache));
                            if (asp_gn->treecache) {
                                asp_gn->treecache_len = 1;
                                asp_gn->treecache_num = 0;
                                asp_gn->treecache[0].subtree = tp98g;
                                asp_gn->treecache[0].requests_begin =
                                    &asp_gn->requests[0];
                                asp_gn->requests[0].subtree = tp98g;
                                asp_gn->requests[0].range_end = tp98g->end_a;
                                asp_gn->requests[0].range_end_len =
                                    tp98g->end_len;
                                asp_gn->requests[0].inclusive = 1;
                                asp_gn->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                snmp_set_var_typed_value(
                                    asp_gn->requests[0].requestvb,
                                    gn_types[gi],
                                    gn_types[gi] == ASN_INTEGER ? &iv : NULL,
                                    gn_types[gi] == ASN_INTEGER ?
                                        sizeof(iv) : 0);
                                asp_gn->mode = MODE_GET;
                                asp_gn->oldmode = SNMP_MSG_GETNEXT;

                                unregister_mib(
                                    NETSNMP_REMOVE_CONST(oid *, r98g),
                                    OID_LENGTH(r98g));
                                if (gn_types[gi] == ASN_INTEGER) {
                                    OK(asp_gn->requests[0].status ==
                                           SNMP_ERR_NOERROR &&
                                       (asp_gn->flags &
                                        SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS)
                                           == 0,
                                       "Pass-1 inclusive GETNEXT answer stays "
                                       "completed");
                                } else {
                                    OK(asp_gn->requests[0].status ==
                                           SNMP_ERR_GENERR &&
                                       (asp_gn->flags &
                                        SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS)
                                           != 0,
                                       "Pass-1 inclusive GETNEXT miss "
                                       "invalidates cleanly");
                                }
                            } else {
                                unregister_mib(
                                    NETSNMP_REMOVE_CONST(oid *, r98g),
                                    OID_LENGTH(r98g));
                            }
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                           OID_LENGTH(r98g));
                        }
                        free_agent_snmp_session(asp_gn);
                    }
                }

                /*
                 * 4g. Pre-VACM out-of-view synchronous GETNEXT, GETBULK
                 *     (including multi-slot orig_repeat > 0), and Pass-1
                 *     inclusive MODE_GET must invalidate cleanly with
                 *     asp->index set instead of clearing subtree as completed,
                 *     and netsnmp_reassign_requests() must set asp->index on
                 *     NULL subtree.
                 */
                {
                    static const oid allow_40_v[] = {
                        1, 3, 6, 1, 99, 40, 1, 0
                    };
                    static const struct {
                        int mode;
                        int oldmode;
                        int inclusive;
                        int multi_slot;
                        const char *label;
                    } vacm_cases[] = {
                        { MODE_GETNEXT, 0, 0, 0, "GETNEXT" },
                        { MODE_GETBULK, 0, 0, 0, "GETBULK repeat==0" },
                        { MODE_GETBULK, 0, 0, 1, "GETBULK multi-slot" },
                        { MODE_GET, SNMP_MSG_GETNEXT, 1, 0,
                          "Pass-1 inclusive GETNEXT" }
                    };
                    size_t vi;

                    for (vi = 0;
                         vi < sizeof(vacm_cases) / sizeof(vacm_cases[0]);
                         vi++) {
                        netsnmp_handler_registration *reg98g, *reg98h;
                        netsnmp_subtree *tp98g, *tp98h;
                        netsnmp_agent_session *asp_v;

                        reg98g = netsnmp_create_handler_registration(
                            "t127_98vg", _t127_mib_handler, r98g,
                            OID_LENGTH(r98g), HANDLER_CAN_RONLY);
                        reg98h = netsnmp_create_handler_registration(
                            "t127_98vh", _t127_mib_handler, r98h,
                            OID_LENGTH(r98h), HANDLER_CAN_RONLY);
                        netsnmp_register_handler(reg98g);
                        netsnmp_register_handler(reg98h);
                        tp98g = netsnmp_subtree_find(r98g, OID_LENGTH(r98g),
                                                     NULL, "");
                        tp98h = netsnmp_subtree_find(r98h, OID_LENGTH(r98h),
                                                     NULL, "");
                        asp_v = _t127_init_delegated_batch(
                            r98g_v, OID_LENGTH(r98g_v), r98h_v,
                            OID_LENGTH(r98h_v),
                            vacm_cases[vi].multi_slot ? MODE_GETBULK :
                                MODE_GETNEXT,
                            (long)(9230 + vi));
                        if (asp_v && tp98g && tp98h) {
                            asp_v->treecache =
                                calloc(2, sizeof(netsnmp_tree_cache));
                            if (asp_v->treecache) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                                SNMP_FREE(asp_v->pdu->securityName);
                                asp_v->pdu->securityName = strdup("restricted");
                                asp_v->pdu->securityNameLen =
                                    asp_v->pdu->securityName ? 10 : 0;
#else
                                SNMP_FREE(asp_v->pdu->community);
                                asp_v->pdu->community =
                                    (u_char *)strdup("restricted");
                                asp_v->pdu->community_len =
                                    asp_v->pdu->community ? 10 : 0;
#endif
                                asp_v->treecache_len = 2;
                                asp_v->treecache_num = 1;
                                asp_v->treecache[0].subtree = tp98g;
                                asp_v->treecache[0].requests_begin =
                                    &asp_v->requests[0];
                                asp_v->treecache[1].subtree = tp98h;
                                asp_v->treecache[1].requests_begin =
                                    &asp_v->requests[1];
                                asp_v->requests[0].next = NULL;
                                asp_v->requests[1].prev = NULL;
                                asp_v->requests[0].subtree = tp98g;
                                asp_v->requests[0].range_end = tp98g->end_a;
                                asp_v->requests[0].range_end_len =
                                    tp98g->end_len;
                                asp_v->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp_v->requests[0].inclusive =
                                    vacm_cases[vi].inclusive;
                                asp_v->requests[0].repeat = 0;
                                snmp_set_var_typed_value(
                                    asp_v->requests[0].requestvb, ASN_INTEGER,
                                    &iv, sizeof(iv));
                                if (vacm_cases[vi].multi_slot) {
                                    netsnmp_variable_list *slot1 =
                                        asp_v->requests[0].requestvb->
                                            next_variable;

                                    snmp_set_var_objid(slot1, allow_40_v,
                                                       OID_LENGTH(allow_40_v));
                                    snmp_set_var_typed_value(slot1, ASN_INTEGER,
                                                             &iv, sizeof(iv));
                                    asp_v->requests[0].requestvb = slot1;
                                }
                                asp_v->requests[1].subtree = tp98h;
                                asp_v->requests[1].range_end = tp98h->end_a;
                                asp_v->requests[1].range_end_len =
                                    tp98h->end_len;
                                asp_v->mode = vacm_cases[vi].mode;
                                asp_v->oldmode = vacm_cases[vi].oldmode;
                                asp_v->reqinfo->mode = vacm_cases[vi].mode;

                                unregister_mib(
                                    NETSNMP_REMOVE_CONST(oid *, r98g),
                                    OID_LENGTH(r98g));
                                OKF(asp_v->requests[0].status ==
                                        SNMP_ERR_GENERR &&
                                    asp_v->status == SNMP_ERR_GENERR &&
                                    asp_v->index == 1 &&
                                    (asp_v->flags &
                                     SNMP_AGENT_FLAGS_CANCEL_IN_PROGRESS) != 0,
                                    ("pre-VACM %s invalidation sets GENERR "
                                     "and index 1", vacm_cases[vi].label));
                            } else {
                                unregister_mib(
                                    NETSNMP_REMOVE_CONST(oid *, r98g),
                                    OID_LENGTH(r98g));
                            }
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                           OID_LENGTH(r98g));
                        }
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98h),
                                       OID_LENGTH(r98h));
                        free_agent_snmp_session(asp_v);
                    }

                    /* Defensive netsnmp_reassign_requests NULL subtree. */
                    {
                        static const u_char retry_types[] = {
                            ASN_NULL, ASN_PRIV_RETRY
                        };
                        size_t rti;

                        for (rti = 0;
                             rti < sizeof(retry_types) / sizeof(retry_types[0]);
                             rti++) {
                            netsnmp_agent_session *asp_ra;

                            asp_ra = _t127_init_delegated_batch(
                                r98g_v, OID_LENGTH(r98g_v), r98h_v,
                                OID_LENGTH(r98h_v), MODE_GETNEXT,
                                (long)(9240 + rti));
                            if (asp_ra) {
                                int ra_rc;

                                asp_ra->treecache =
                                    calloc(1, sizeof(netsnmp_tree_cache));
                                asp_ra->treecache_len = 1;
                                asp_ra->treecache_num = -1;
                                asp_ra->requests[0].subtree = NULL;
                                snmp_set_var_typed_value(
                                    asp_ra->requests[0].requestvb, ASN_INTEGER,
                                    &iv, sizeof(iv));
                                asp_ra->requests[1].subtree = NULL;
                                asp_ra->requests[1].requestvb->type =
                                    retry_types[rti];
                                ra_rc = netsnmp_reassign_requests(asp_ra);
                                OKF(ra_rc == SNMP_ERR_GENERR &&
                                    asp_ra->status == SNMP_ERR_GENERR &&
                                    asp_ra->index == 2 &&
                                    asp_ra->requests[1].status ==
                                        SNMP_ERR_GENERR,
                                    ("reassign NULL subtree sets index 2 "
                                     "(type=0x%02x)", retry_types[rti]));
                                free_agent_snmp_session(asp_ra);
                            } else {
                                OK(0, "allocated reassign NULL subtree asp");
                            }
                        }
                    }
                }

#ifndef NETSNMP_NO_WRITE_SUPPORT
                /*
                 * 4h. Non-terminal SET invalidation preserves prior per-request
                 *     errors, and MODE_SET_FREE subtree invalidation (solo and
                 *     mixed bucket) preserves prior RESERVE1/RESERVE2 status
                 *     and index.
                 */
                {
                    netsnmp_handler_registration *reg98g, *reg98h;
                    netsnmp_subtree *tp98g, *tp98h;
                    netsnmp_agent_session *asp_s;

                    reg98g = netsnmp_create_handler_registration(
                        "t127_98sg", _t127_mib_handler, r98g, OID_LENGTH(r98g),
                        HANDLER_CAN_RWRITE);
                    reg98h = netsnmp_create_handler_registration(
                        "t127_98sh", _t127_gc_handler, r98h, OID_LENGTH(r98h),
                        HANDLER_CAN_RWRITE);
                    if (reg98g && reg98h) {
                        reg98g->global_cacheid = 9985;
                        reg98h->global_cacheid = 9985;
                    }
                    netsnmp_register_handler(reg98g);
                    netsnmp_register_handler(reg98h);
                    tp98g = netsnmp_subtree_find(r98g, OID_LENGTH(r98g),
                                                 NULL, "");
                    tp98h = netsnmp_subtree_find(r98h, OID_LENGTH(r98h),
                                                 NULL, "");
                    asp_s = _t127_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_SET_RESERVE1, 9245);
                    if (asp_s && tp98g && tp98h) {
                        asp_s->treecache =
                            calloc(1, sizeof(netsnmp_tree_cache));
                        if (asp_s->treecache) {
                            int hv_rc;

                            asp_s->treecache_len = 1;
                            asp_s->treecache_num = 0;
                            asp_s->treecache[0].subtree = tp98g;
                            asp_s->treecache[0].requests_begin =
                                &asp_s->requests[0];
                            asp_s->requests[0].subtree = tp98g;
                            asp_s->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_s->requests[0].status = SNMP_ERR_WRONGVALUE;
                            asp_s->requests[1].subtree = tp98h;
                            asp_s->mode = MODE_SET_RESERVE1;
                            asp_s->reqinfo->mode = MODE_SET_RESERVE1;
                            asp_s->status = SNMP_ERR_WRONGVALUE;
                            asp_s->index = 1;

                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                           OID_LENGTH(r98g));
                            OK(asp_s->requests[0].status ==
                                   SNMP_ERR_WRONGVALUE &&
                               asp_s->status == SNMP_ERR_WRONGVALUE &&
                               asp_s->index == 1,
                               "RESERVE1 invalidation preserves prior "
                               "WRONGVALUE");

                            asp_s->mode = MODE_SET_FREE;
                            asp_s->reqinfo->mode = MODE_SET_FREE;
                            asp_s->status = SNMP_ERR_INCONSISTENTVALUE;
                            asp_s->index = 2;
                            asp_s->requests[0].status = SNMP_ERR_NOERROR;
                            asp_s->requests[1].status =
                                SNMP_ERR_INCONSISTENTVALUE;
                            asp_s->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            _t127_gc_calls = 0;
                            _t127_gc_requests = 0;
                            hv_rc = handle_var_requests(asp_s);
                            OK(hv_rc == SNMP_ERR_INCONSISTENTVALUE &&
                               asp_s->status == SNMP_ERR_INCONSISTENTVALUE &&
                               asp_s->index == 2 &&
                               _t127_gc_calls == 1 &&
                               _t127_gc_requests == 1,
                               "MODE_SET_FREE mixed-bucket invalidation "
                               "preserves prior RESERVE error and index");
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                           OID_LENGTH(r98g));
                        }
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                       OID_LENGTH(r98g));
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98h),
                                   OID_LENGTH(r98h));
                    free_agent_snmp_session(asp_s);
                }

                /*
                 * 4i. Queued session on netsnmp_agent_queued_list drains
                 *     cleanly after its target subtree is unregistered.
                 */
                {
                    netsnmp_handler_registration *reg98q;
                    netsnmp_pdu *q_pdu;
                    netsnmp_agent_session *asp_q = NULL, *busy_set = NULL;

                    reg98q = netsnmp_create_handler_registration(
                        "t127_98q", _t127_mib_handler, r98g, OID_LENGTH(r98g),
                        HANDLER_CAN_RONLY);
                    netsnmp_register_handler(reg98q);
                    busy_set = _t127_init_delegated_batch(
                        r98h_v, OID_LENGTH(r98h_v), NULL, 0, MODE_SET_ACTION,
                        9248);
                    if (busy_set) {
                        netsnmp_remove_from_delegated(busy_set);
                        busy_set->next = NULL;
                    }
                    q_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (q_pdu) {
#ifdef NETSNMP_DISABLE_SNMPV2C
                        q_pdu->version = SNMP_VERSION_3;
#else
                        q_pdu->version = SNMP_VERSION_2c;
#endif
                        q_pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        snmp_pdu_add_variable(q_pdu, r98g_v, OID_LENGTH(r98g_v),
                                              ASN_NULL, NULL, 0);
                        asp_q = init_agent_snmp_session(NULL, q_pdu);
                        snmp_free_pdu(q_pdu);
                    }
                    if (asp_q && busy_set) {
                        int q_rc;

                        netsnmp_processing_set = busy_set;
                        q_rc = netsnmp_handle_request(asp_q, SNMP_ERR_NOERROR);
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                       OID_LENGTH(r98g));
                        netsnmp_processing_set = NULL;
                        _t127_watch_status = -1;
                        _t127_watch_asp = asp_q;
                        snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                               SNMP_CALLBACK_FREE_SESSION,
                                               _t127_free_sess_cb, NULL);
                        netsnmp_check_outstanding_agent_requests();
                        snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                                 SNMP_CALLBACK_FREE_SESSION,
                                                 _t127_free_sess_cb, NULL, 0);
                        _t127_watch_asp = NULL;
                        OK(q_rc == 1 && _t127_watch_status == SNMP_ERR_NOERROR,
                           "queued session drains cleanly after unregister");
                        asp_q = NULL;
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                       OID_LENGTH(r98g));
                        OK(0, "allocated queued session test");
                    }
                    free_agent_snmp_session(asp_q);
                    free_agent_snmp_session(busy_set);
                }

#endif /* !NETSNMP_NO_WRITE_SUPPORT */

                /*
                 * 4i-2. Subtree free or split triggered from
                 *       SNMP_CALLBACK_FREE_SESSION during
                 *       netsnmp_wrap_up_request() must not UAF freed
                 *       asp->pdu varbinds via agent_live_list.
                 */
                {
                    static const oid r_mut_v[] = {
                        1, 3, 6, 1, 99, 98, 9, 1, 0
                    };
#ifndef NETSNMP_DISABLE_SNMPV2C
                    static u_char m_comm[] = "t127";
#elif defined(NETSNMP_SECMOD_USM)
                    static u_char m_eng[] = {
                        0x80, 0x00, 0x1f, 0x88, 0x80, 0x09
                    };
                    static char m_user[] = "t127mut";
#endif
                    netsnmp_session *m_ss = NULL;
                    int mi;

#if !defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM)
                    {
                        netsnmp_session m_tmpl;
                        netsnmp_transport *m_tr;

                        m_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                        if (m_tr) {
                            m_tr->sock = NETSNMP_INVALID_SOCKET;
                            m_tr->msgMaxSize = 65507;
                            m_tr->f_send = _t127_mut_send;
                            m_tr->f_close = _t127_mut_close;
                            snmp_sess_init(&m_tmpl);
#ifndef NETSNMP_DISABLE_SNMPV2C
                            m_tmpl.version = SNMP_VERSION_2c;
                            m_tmpl.community = m_comm;
                            m_tmpl.community_len = 4;
#else
                            m_tmpl.version = SNMP_VERSION_3;
                            m_tmpl.securityModel = SNMP_SEC_MODEL_USM;
                            m_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                            m_tmpl.securityName = m_user;
                            m_tmpl.securityNameLen = strlen(m_user);
                            m_tmpl.securityEngineID = m_eng;
                            m_tmpl.securityEngineIDLen = sizeof(m_eng);
#endif
                            m_ss = snmp_add(&m_tmpl, m_tr, NULL, NULL);
                        }
                    }
#endif /* !NETSNMP_DISABLE_SNMPV2C || NETSNMP_SECMOD_USM */

                    for (mi = 1; mi <= 2; mi++) {
                        netsnmp_handler_registration *reg_m;
                        netsnmp_pdu *m_pdu;
                        netsnmp_agent_session *asp_m;

                        reg_m = netsnmp_create_handler_registration(
                            "t127_mut_r", _t127_mib_handler, _t127_mut_root,
                            OID_LENGTH(_t127_mut_root), HANDLER_CAN_RONLY);
                        if (reg_m)
                            netsnmp_register_handler(reg_m);
                        m_pdu = snmp_pdu_create(SNMP_MSG_GET);
                        if (m_pdu) {
#ifndef NETSNMP_DISABLE_SNMPV2C
                            m_pdu->version = SNMP_VERSION_2c;
                            m_pdu->community = netsnmp_memdup(m_comm, 4);
                            m_pdu->community_len = 4;
#elif defined(NETSNMP_SECMOD_USM)
                            m_pdu->version = SNMP_VERSION_3;
                            m_pdu->securityModel = SNMP_SEC_MODEL_USM;
                            m_pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                            m_pdu->securityName = strdup(m_user);
                            m_pdu->securityNameLen = strlen(m_user);
                            m_pdu->securityEngineID =
                                netsnmp_memdup(m_eng, sizeof(m_eng));
                            m_pdu->securityEngineIDLen = sizeof(m_eng);
                            m_pdu->contextEngineID =
                                netsnmp_memdup(m_eng, sizeof(m_eng));
                            m_pdu->contextEngineIDLen = sizeof(m_eng);
#else
                            m_pdu->version = SNMP_VERSION_3;
#endif
                            m_pdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                            snmp_add_null_var(m_pdu, r_mut_v,
                                              OID_LENGTH(r_mut_v));
                            asp_m = init_agent_snmp_session(m_ss, m_pdu);
                            snmp_free_pdu(m_pdu);
                            if (asp_m) {
                                _t127_mut_action = mi;
                                _t127_mut_fired = 0;
                                _t127_mut_pdu_freed = 0;
                                _t127_watch_asp = asp_m;
                                snmp_register_callback(
                                    SNMP_CALLBACK_APPLICATION,
                                    SNMP_CALLBACK_FREE_SESSION,
                                    _t127_free_mutate_cb, NULL);
                                handle_pdu(asp_m);
                                netsnmp_wrap_up_request(asp_m,
                                                        SNMP_ERR_NOERROR);
                                snmp_unregister_callback(
                                    SNMP_CALLBACK_APPLICATION,
                                    SNMP_CALLBACK_FREE_SESSION,
                                    _t127_free_mutate_cb, NULL, 0);
                                _t127_watch_asp = NULL;
                                {
                                    int mut_ok;

#if !defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM)
                                    mut_ok = (_t127_mut_fired == 1 &&
                                              m_ss != NULL &&
                                              _t127_mut_pdu_freed == 1);
#else
                                    mut_ok = (_t127_mut_fired == 1 &&
                                              (!m_ss ||
                                               _t127_mut_pdu_freed == 1));
#endif
                                    OKF(mut_ok,
                                        ("SNMP_CALLBACK_FREE_SESSION subtree %s"
                                         " avoids agent_live_list UAF",
                                         mi == 1 ? "free" : "split"));
                                }
                            } else {
                                OK(0, "allocated free-session mutate asp");
                            }
                        } else {
                            OK(0, "allocated free-session mutate PDU");
                        }
                        if (mi == 2) {
                            unregister_mib(
                                NETSNMP_REMOVE_CONST(oid *, _t127_mut_child),
                                OID_LENGTH(_t127_mut_child));
                            unregister_mib(
                                NETSNMP_REMOVE_CONST(oid *, _t127_mut_root),
                                OID_LENGTH(_t127_mut_root));
                        }
                    }
                    if (m_ss)
                        snmp_close(m_ss);
                }

                /*
                 * 4i-3. handle_var_requests() still isolates and dispatches a
                 *       surviving request when treecache[0].subtree is NULL
                 *       (e.g., req0->next temporarily unlinked by serialize or
                 *       row_merge while tp1 was freed).
                 */
                {
                    static const oid r_mix1[] = { 1, 3, 6, 1, 99, 98, 10, 1 };
                    static const oid r_mix2[] = { 1, 3, 6, 1, 99, 98, 10, 2 };
                    netsnmp_handler_registration *reg1, *reg2;
                    netsnmp_pdu *mpdu;
                    netsnmp_agent_session *asp_mix;

                    reg1 = netsnmp_create_handler_registration(
                        "t127_mix1", _t127_mib_handler, r_mix1,
                        OID_LENGTH(r_mix1), HANDLER_CAN_RONLY);
                    reg2 = netsnmp_create_handler_registration(
                        "t127_mix2", _t127_gc_handler, r_mix2,
                        OID_LENGTH(r_mix2), HANDLER_CAN_RONLY);
                    if (reg1)
                        netsnmp_register_handler(reg1);
                    if (reg2)
                        netsnmp_register_handler(reg2);
                    mpdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (mpdu) {
                        mpdu->flags |= UCD_MSG_FLAG_ALWAYS_IN_VIEW;
                        snmp_add_null_var(mpdu, r_mix1, OID_LENGTH(r_mix1));
                        snmp_add_null_var(mpdu, r_mix2, OID_LENGTH(r_mix2));
                        asp_mix = init_agent_snmp_session(NULL, mpdu);
                        snmp_free_pdu(mpdu);
                    } else {
                        asp_mix = NULL;
                    }
                    if (asp_mix) {
                        netsnmp_subtree *tp1, *tp2;

                        asp_mix->mode = MODE_GET;
                        asp_mix->reqinfo->mode = MODE_GET;
                        asp_mix->vbcount = 2;
                        asp_mix->requests = calloc(
                            2, sizeof(netsnmp_request_info));
                        tp1 = netsnmp_subtree_find(r_mix1, OID_LENGTH(r_mix1),
                                                   NULL, "");
                        tp2 = netsnmp_subtree_find(r_mix2, OID_LENGTH(r_mix2),
                                                   NULL, "");
                        if (asp_mix->requests && tp1 && tp2 &&
                            netsnmp_create_subtree_cache(asp_mix) == 0) {
                            asp_mix->requests[0].subtree = tp1;
                            asp_mix->requests[0].next = &asp_mix->requests[1];
                            asp_mix->requests[1].subtree = tp2;
                            asp_mix->requests[1].next = NULL;
                            asp_mix->treecache[0].subtree = tp1;
                            asp_mix->treecache[0].requests_begin =
                                &asp_mix->requests[0];
                            asp_mix->treecache[0].requests_end =
                                &asp_mix->requests[1];
                            asp_mix->treecache_num = 0;

                            /* Simulate serialize/row_merge unlinking req0. */
                            asp_mix->requests[0].next = NULL;
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r_mix1),
                                           OID_LENGTH(r_mix1));
                            asp_mix->requests[0].next = &asp_mix->requests[1];

                            _t127_gc_calls = 0;
                            _t127_gc_requests = 0;
                            if (asp_mix->treecache[0].subtree == NULL &&
                                asp_mix->requests[1].subtree == tp2)
                                handle_var_requests(asp_mix);
                            OKF(_t127_gc_calls == 1 &&
                                _t127_gc_requests == 1 &&
                                asp_mix->requests[0].status ==
                                    SNMP_ERR_GENERR &&
                                asp_mix->requests[1].status ==
                                    SNMP_ERR_NOERROR,
                                ("handle_var_requests dispatches surviving "
                                 "request when treecache.subtree is NULL "
                                 "(calls=%d reqs=%d s0=%d s1=%d)",
                                 _t127_gc_calls, _t127_gc_requests,
                                 asp_mix->requests[0].status,
                                 asp_mix->requests[1].status));
                        } else {
                            unregister_mib(NETSNMP_REMOVE_CONST(oid *, r_mix1),
                                           OID_LENGTH(r_mix1));
                            OK(0, "setup mixed NULL-treecache.subtree test");
                        }
                        free_agent_snmp_session(asp_mix);
                    } else {
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, r_mix1),
                                       OID_LENGTH(r_mix1));
                        OK(0, "allocated mixed NULL-treecache.subtree asp");
                    }
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r_mix2),
                                   OID_LENGTH(r_mix2));
                }

#ifndef NETSNMP_NO_WRITE_SUPPORT
                /*
                 * 4i-4. netsnmp_serialize_helper_handler() skips invalidated
                 *       siblings across MODE_SET_COMMIT, MODE_SET_UNDO, and
                 *       MODE_SET_FREE without overwriting prior errors, and
                 *       marks trailing invalidated siblings on early return.
                 */
                {
                    static const oid s_v1[] = { 1, 3, 6, 1, 99, 98, 12, 1, 0 };
                    static const oid s_v2[] = { 1, 3, 6, 1, 99, 98, 12, 2, 0 };
                    static const struct {
                        int mode;
                        int req1_prior_err;
                        int req0_ret;
                        int exp_hv_rc;
                        int exp_r1_err;
                        const char *label;
                    } ser_cases[] = {
                        { MODE_SET_COMMIT, SNMP_ERR_NOERROR, SNMP_ERR_NOERROR,
                          SNMP_ERR_COMMITFAILED, SNMP_ERR_COMMITFAILED,
                          "COMMIT NOERROR" },
                        { MODE_SET_UNDO, SNMP_ERR_NOERROR, SNMP_ERR_NOERROR,
                          SNMP_ERR_UNDOFAILED, SNMP_ERR_UNDOFAILED,
                          "UNDO NOERROR" },
                        { MODE_SET_FREE, SNMP_ERR_NOERROR, SNMP_ERR_NOERROR,
                          SNMP_ERR_GENERR, SNMP_ERR_GENERR,
                          "FREE NOERROR" },
                        { MODE_SET_FREE, SNMP_ERR_WRONGTYPE, SNMP_ERR_NOERROR,
                          SNMP_ERR_WRONGTYPE, SNMP_ERR_WRONGTYPE,
                          "FREE prior error" },
                        { MODE_SET_COMMIT, SNMP_ERR_NOERROR, SNMP_ERR_GENERR,
                          SNMP_ERR_COMMITFAILED, SNMP_ERR_COMMITFAILED,
                          "COMMIT early error" }
                    };
                    size_t sci;

                    for (sci = 0; sci < sizeof(ser_cases) / sizeof(ser_cases[0]);
                         sci++) {
                        netsnmp_handler_registration *reg_s1, *reg_s2;
                        netsnmp_mib_handler *ser_h;
                        netsnmp_subtree *tp_s1, *tp_s2;
                        netsnmp_agent_session *asp_s;

                        reg_s1 = netsnmp_create_handler_registration(
                            "t127_ser1", _t127_ser_handler, _t127_ser_r1,
                            OID_LENGTH(_t127_ser_r1), HANDLER_CAN_RWRITE);
                        reg_s2 = netsnmp_create_handler_registration(
                            "t127_ser2", _t127_ser_handler, _t127_ser_r2,
                            OID_LENGTH(_t127_ser_r2), HANDLER_CAN_RWRITE);
                        ser_h = netsnmp_get_serialize_handler();
                        if (reg_s1 && ser_h) {
                            reg_s1->global_cacheid = 9991;
                            netsnmp_inject_handler(reg_s1, ser_h);
                            ser_h = NULL;
                        }
                        if (ser_h)
                            netsnmp_handler_free(ser_h);
                        if (reg_s2)
                            reg_s2->global_cacheid = 9991;
                        if (reg_s1)
                            netsnmp_register_handler(reg_s1);
                        if (reg_s2)
                            netsnmp_register_handler(reg_s2);
                        tp_s1 = netsnmp_subtree_find(
                            _t127_ser_r1, OID_LENGTH(_t127_ser_r1), NULL, "");
                        tp_s2 = netsnmp_subtree_find(
                            _t127_ser_r2, OID_LENGTH(_t127_ser_r2), NULL, "");
                        asp_s = _t127_init_delegated_batch(
                            s_v1, OID_LENGTH(s_v1), s_v2, OID_LENGTH(s_v2),
                            ser_cases[sci].mode, (long)(9240 + sci));
                        if (asp_s && tp_s1 && tp_s2) {
                            int hv_rc;

                            asp_s->treecache =
                                calloc(1, sizeof(netsnmp_tree_cache));
                            if (asp_s->treecache) {
                                asp_s->treecache_len = 1;
                                asp_s->treecache_num = 0;
                                asp_s->treecache[0].subtree = tp_s1;
                                asp_s->treecache[0].requests_begin =
                                    &asp_s->requests[0];
                                asp_s->requests[0].subtree = tp_s1;
                                asp_s->requests[1].subtree = tp_s2;
                                asp_s->requests[0].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp_s->requests[1].delegated =
                                    REQUEST_IS_NOT_DELEGATED;
                                asp_s->requests[1].status =
                                    ser_cases[sci].req1_prior_err;
                                if (ser_cases[sci].req1_prior_err !=
                                    SNMP_ERR_NOERROR) {
                                    asp_s->status =
                                        ser_cases[sci].req1_prior_err;
                                    asp_s->index = 2;
                                }
                                asp_s->mode = ser_cases[sci].mode;
                                asp_s->reqinfo->mode = ser_cases[sci].mode;
                                _t127_ser_calls = 0;
                                _t127_ser_req0_ret = ser_cases[sci].req0_ret;
                                _t127_ser_unreg_mode = ser_cases[sci].mode;
                                hv_rc = handle_var_requests(asp_s);
                                _t127_ser_unreg_mode = -1;
                                OKF(_t127_ser_calls == 1 &&
                                    asp_s->requests[1].subtree == NULL &&
                                    asp_s->requests[1].status ==
                                        ser_cases[sci].exp_r1_err &&
                                    hv_rc == ser_cases[sci].exp_hv_rc,
                                    ("serialize skips invalidated sibling "
                                     "(%s calls=%d r1=%d hv=%d)",
                                     ser_cases[sci].label, _t127_ser_calls,
                                     asp_s->requests[1].status, hv_rc));
                            } else {
                                OK(0, "allocated serialize test treecache");
                            }
                        } else {
                            OK(0, "setup serialize sibling invalidation test");
                        }
                        free_agent_snmp_session(asp_s);
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, _t127_ser_r1),
                                       OID_LENGTH(_t127_ser_r1));
                        unregister_mib(NETSNMP_REMOVE_CONST(oid *, _t127_ser_r2),
                                       OID_LENGTH(_t127_ser_r2));
                    }
                }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

#ifndef NETSNMP_NO_WRITE_SUPPORT
                /*
                 * 4j. MODE_SET_FREE handler errors, delegated completion, and
                 *     subagent session close preserve prior RESERVE1/RESERVE2
                 *     asp->status and asp->index.
                 */
                {
                    netsnmp_handler_registration *reg98fa, *reg98fb;
                    netsnmp_subtree *tp98fa, *tp98fb;
                    netsnmp_agent_session *asp_f;
                    netsnmp_session sess_f;

                    reg98fa = netsnmp_create_handler_registration(
                        "t127_98fa", _t127_fail_free_handler, r98g,
                        OID_LENGTH(r98g), HANDLER_CAN_RWRITE);
                    reg98fb = netsnmp_create_handler_registration(
                        "t127_98fb", _t127_gc_handler, r98h, OID_LENGTH(r98h),
                        HANDLER_CAN_RWRITE);
                    netsnmp_register_handler(reg98fa);
                    netsnmp_register_handler(reg98fb);
                    tp98fa = netsnmp_subtree_find(r98g, OID_LENGTH(r98g),
                                                  NULL, "");
                    tp98fb = netsnmp_subtree_find(r98h, OID_LENGTH(r98h),
                                                  NULL, "");
                    asp_f = _t127_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_SET_FREE, 9250);
                    if (asp_f && tp98fa && tp98fb) {
                        asp_f->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_f->treecache) {
                            int hv_rc;

                            asp_f->treecache_len = 2;
                            asp_f->treecache_num = 1;
                            asp_f->treecache[0].subtree = tp98fa;
                            asp_f->treecache[0].requests_begin =
                                &asp_f->requests[0];
                            asp_f->treecache[1].subtree = tp98fb;
                            asp_f->treecache[1].requests_begin =
                                &asp_f->requests[1];
                            asp_f->requests[0].next = NULL;
                            asp_f->requests[1].prev = NULL;
                            asp_f->requests[0].subtree = tp98fa;
                            asp_f->requests[1].subtree = tp98fb;
                            asp_f->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->requests[1].status = SNMP_ERR_WRONGVALUE;
                            asp_f->mode = MODE_SET_FREE;
                            asp_f->reqinfo->mode = MODE_SET_FREE;
                            asp_f->status = SNMP_ERR_WRONGVALUE;
                            asp_f->index = 2;
                            _t127_gc_calls = 0;
                            hv_rc = handle_var_requests(asp_f);
                            OK(hv_rc == SNMP_ERR_WRONGVALUE &&
                               asp_f->status == SNMP_ERR_WRONGVALUE &&
                               asp_f->index == 2 &&
                               _t127_gc_calls == 1,
                               "MODE_SET_FREE handler error preserves prior "
                               "RESERVE error and index");
                        }
                    }
                    free_agent_snmp_session(asp_f);

                    /* Delegated MODE_SET_FREE completion + session close. */
                    memset(&sess_f, 0, sizeof(sess_f));
                    if (tp98fa)
                        tp98fa->session = &sess_f;
                    asp_f = _t127_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_SET_FREE, 9251);
                    if (asp_f && tp98fa && tp98fb) {
                        asp_f->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_f->treecache) {
                            int rem_rc;

                            asp_f->treecache_len = 2;
                            asp_f->treecache_num = 1;
                            asp_f->treecache[0].subtree = tp98fa;
                            asp_f->treecache[0].requests_begin =
                                &asp_f->requests[0];
                            asp_f->treecache[1].subtree = tp98fb;
                            asp_f->treecache[1].requests_begin =
                                &asp_f->requests[1];
                            asp_f->requests[0].next = NULL;
                            asp_f->requests[1].prev = NULL;
                            asp_f->requests[0].subtree = tp98fa;
                            asp_f->requests[1].subtree = tp98fb;
                            asp_f->requests[0].delegated = REQUEST_IS_DELEGATED;
                            asp_f->requests[0].status = SNMP_ERR_NOERROR;
                            asp_f->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->requests[1].status = SNMP_ERR_WRONGVALUE;
                            asp_f->mode = MODE_SET_FREE;
                            asp_f->reqinfo->mode = MODE_SET_FREE;
                            asp_f->status = SNMP_ERR_WRONGVALUE;
                            asp_f->index = 2;

                            _t127_watch_status = -1;
                            _t127_watch_index = -1;
                            _t127_watch_asp = asp_f;
                            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                                   SNMP_CALLBACK_FREE_SESSION,
                                                   _t127_free_sess_cb, NULL);
                            rem_rc =
                                netsnmp_remove_delegated_requests_for_session(
                                    &sess_f);
                            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                                     SNMP_CALLBACK_FREE_SESSION,
                                                     _t127_free_sess_cb, NULL,
                                                     0);
                            _t127_watch_asp = NULL;
                            OK(rem_rc == 1 &&
                               _t127_watch_status == SNMP_ERR_WRONGVALUE &&
                               _t127_watch_index == 2,
                               "MODE_SET_FREE session close and delegated "
                               "completion preserve prior RESERVE error");
                            asp_f = NULL;
                        }
                    }
                    free_agent_snmp_session(asp_f);

                    /*
                     * Closing a delegated request whose own request->status
                     * is already WRONGVALUE preserves WRONGVALUE on
                     * MODE_SET_FREE, while superseding it with UNDOFAILED on
                     * MODE_SET_UNDO; MODE_SET_FREE with no prior error still
                     * reports handler failure.
                     */
                    asp_f = _t127_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_SET_FREE, 9252);
                    if (asp_f && tp98fa && tp98fb) {
                        asp_f->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_f->treecache) {
                            int rem_rc;

                            asp_f->treecache_len = 2;
                            asp_f->treecache_num = 1;
                            asp_f->treecache[0].subtree = tp98fa;
                            asp_f->treecache[0].requests_begin =
                                &asp_f->requests[0];
                            asp_f->treecache[1].subtree = tp98fb;
                            asp_f->treecache[1].requests_begin =
                                &asp_f->requests[1];
                            asp_f->requests[0].next = NULL;
                            asp_f->requests[1].prev = NULL;
                            asp_f->requests[0].subtree = tp98fa;
                            asp_f->requests[1].subtree = tp98fb;
                            asp_f->requests[0].delegated = REQUEST_IS_DELEGATED;
                            asp_f->requests[0].status = SNMP_ERR_WRONGVALUE;
                            asp_f->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->requests[1].status = SNMP_ERR_NOERROR;
                            asp_f->mode = MODE_SET_FREE;
                            asp_f->reqinfo->mode = MODE_SET_FREE;
                            asp_f->status = SNMP_ERR_WRONGVALUE;
                            asp_f->index = 1;

                            _t127_watch_status = -1;
                            _t127_watch_index = -1;
                            _t127_watch_asp = asp_f;
                            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                                   SNMP_CALLBACK_FREE_SESSION,
                                                   _t127_free_sess_cb, NULL);
                            rem_rc =
                                netsnmp_remove_delegated_requests_for_session(
                                    &sess_f);
                            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                                     SNMP_CALLBACK_FREE_SESSION,
                                                     _t127_free_sess_cb, NULL,
                                                     0);
                            _t127_watch_asp = NULL;
                            OK(rem_rc == 1 &&
                               _t127_watch_status == SNMP_ERR_WRONGVALUE &&
                               _t127_watch_index == 1,
                               "MODE_SET_FREE session close preserves closing "
                               "request's own WRONGVALUE");
                            asp_f = NULL;
                        }
                    }
                    free_agent_snmp_session(asp_f);

                    asp_f = _t127_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_SET_UNDO, 9253);
                    if (asp_f && tp98fa && tp98fb) {
                        asp_f->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_f->treecache) {
                            int rem_rc;

                            asp_f->treecache_len = 2;
                            asp_f->treecache_num = 1;
                            asp_f->treecache[0].subtree = tp98fa;
                            asp_f->treecache[0].requests_begin =
                                &asp_f->requests[0];
                            asp_f->treecache[1].subtree = tp98fb;
                            asp_f->treecache[1].requests_begin =
                                &asp_f->requests[1];
                            asp_f->requests[0].next = NULL;
                            asp_f->requests[1].prev = NULL;
                            asp_f->requests[0].subtree = tp98fa;
                            asp_f->requests[1].subtree = tp98fb;
                            asp_f->requests[0].delegated = REQUEST_IS_DELEGATED;
                            asp_f->requests[0].status = SNMP_ERR_WRONGVALUE;
                            asp_f->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->requests[1].status = SNMP_ERR_NOERROR;
                            asp_f->mode = MODE_SET_UNDO;
                            asp_f->reqinfo->mode = MODE_SET_UNDO;
                            asp_f->status = SNMP_ERR_WRONGVALUE;
                            asp_f->index = 1;

                            _t127_watch_status = -1;
                            _t127_watch_index = -1;
                            _t127_watch_asp = asp_f;
                            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                                   SNMP_CALLBACK_FREE_SESSION,
                                                   _t127_free_sess_cb, NULL);
                            rem_rc =
                                netsnmp_remove_delegated_requests_for_session(
                                    &sess_f);
                            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                                     SNMP_CALLBACK_FREE_SESSION,
                                                     _t127_free_sess_cb, NULL,
                                                     0);
                            _t127_watch_asp = NULL;
                            OK(rem_rc == 1 &&
                               _t127_watch_status == SNMP_ERR_UNDOFAILED &&
                               _t127_watch_index == 1,
                               "MODE_SET_UNDO session close supersedes "
                               "closing request's WRONGVALUE with UNDOFAILED");
                            asp_f = NULL;
                        }
                    }
                    free_agent_snmp_session(asp_f);

                    asp_f = _t127_init_delegated_batch(
                        r98g_v, OID_LENGTH(r98g_v), r98h_v, OID_LENGTH(r98h_v),
                        MODE_SET_FREE, 9254);
                    if (asp_f && tp98fa && tp98fb) {
                        netsnmp_remove_from_delegated(asp_f);
                        asp_f->next = NULL;
                        asp_f->treecache =
                            calloc(2, sizeof(netsnmp_tree_cache));
                        if (asp_f->treecache) {
                            int hv_rc;

                            asp_f->treecache_len = 2;
                            asp_f->treecache_num = 1;
                            asp_f->treecache[0].subtree = tp98fa;
                            asp_f->treecache[0].requests_begin =
                                &asp_f->requests[0];
                            asp_f->treecache[1].subtree = tp98fb;
                            asp_f->treecache[1].requests_begin =
                                &asp_f->requests[1];
                            asp_f->requests[0].next = NULL;
                            asp_f->requests[1].prev = NULL;
                            asp_f->requests[0].subtree = tp98fa;
                            asp_f->requests[1].subtree = tp98fb;
                            asp_f->requests[0].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->requests[1].delegated =
                                REQUEST_IS_NOT_DELEGATED;
                            asp_f->mode = MODE_SET_FREE;
                            asp_f->reqinfo->mode = MODE_SET_FREE;
                            asp_f->status = SNMP_ERR_NOERROR;
                            asp_f->index = 0;
                            hv_rc = handle_var_requests(asp_f);
                            OK(hv_rc == SNMP_ERR_GENERR &&
                               asp_f->status == SNMP_ERR_GENERR &&
                               asp_f->index == 1,
                               "MODE_SET_FREE without prior error still "
                               "reports handler failure");
                        }
                    }
                    free_agent_snmp_session(asp_f);
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98g),
                                   OID_LENGTH(r98g));
                    unregister_mib(NETSNMP_REMOVE_CONST(oid *, r98h),
                                   OID_LENGTH(r98h));
                }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
                /*
                 * 4k. netsnmp_callback_hook_build() frees pre-allocated empty
                 *     securityName / community buffers before populating
                 *     session defaults.
                 */
                {
                    static char cb_user[] = "cbuser";
#ifndef NETSNMP_DISABLE_SNMPV2C
                    static u_char cb_comm[] = "cbcomm";
#endif
                    netsnmp_session cb_sess;
                    netsnmp_pdu *cb_pdu;
                    u_char ptk[4];
                    size_t ptk_len;
                    int hook_rc;

                    memset(&cb_sess, 0, sizeof(cb_sess));
                    cb_sess.version = SNMP_VERSION_3;
                    cb_sess.securityName = cb_user;
                    cb_sess.securityNameLen = 6;
                    cb_sess.securityModel = SNMP_SEC_MODEL_USM;
                    cb_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    cb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (cb_pdu) {
                        cb_pdu->version = SNMP_VERSION_3;
                        cb_pdu->securityName = strdup("");
                        cb_pdu->securityNameLen = 0;
                        ptk_len = sizeof(ptk);
                        hook_rc = netsnmp_callback_hook_build(&cb_sess, cb_pdu,
                                                              ptk, &ptk_len);
                        OK(hook_rc == 1 && cb_pdu->securityName != NULL &&
                           cb_pdu->securityNameLen == 6 &&
                           memcmp(cb_pdu->securityName, "cbuser", 6) == 0,
                           "callback_hook_build replaces empty securityName "
                           "without leak");
                        snmp_free_pdu(cb_pdu);
                    } else {
                        OK(0, "allocated SNMPv3 callback_hook_build PDU");
                    }

#ifndef NETSNMP_DISABLE_SNMPV2C
                    memset(&cb_sess, 0, sizeof(cb_sess));
                    cb_sess.version = SNMP_VERSION_2c;
                    cb_sess.community = cb_comm;
                    cb_sess.community_len = 6;
                    cb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (cb_pdu) {
                        cb_pdu->version = SNMP_VERSION_2c;
                        cb_pdu->community = (u_char *)strdup("");
                        cb_pdu->community_len = 0;
                        ptk_len = sizeof(ptk);
                        hook_rc = netsnmp_callback_hook_build(&cb_sess, cb_pdu,
                                                              ptk, &ptk_len);
                        OK(hook_rc == 1 && cb_pdu->community != NULL &&
                           cb_pdu->community_len == 6 &&
                           memcmp(cb_pdu->community, "cbcomm", 6) == 0,
                           "callback_hook_build replaces empty community "
                           "without leak");
                        snmp_free_pdu(cb_pdu);
                    } else {
                        OK(0, "allocated SNMPv2c callback_hook_build PDU");
                    }

                    memset(&cb_sess, 0, sizeof(cb_sess));
                    cb_sess.version = SNMP_VERSION_2c;
                    cb_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (cb_pdu) {
                        cb_pdu->version = SNMP_VERSION_2c;
                        cb_pdu->community = (u_char *)strdup("");
                        cb_pdu->community_len = 0;
                        ptk_len = sizeof(ptk);
                        hook_rc = netsnmp_callback_hook_build(&cb_sess, cb_pdu,
                                                              ptk, &ptk_len);
                        OK(hook_rc == -1 &&
                           cb_sess.s_snmp_errno == SNMPERR_BAD_COMMUNITY &&
                           cb_pdu->community != NULL &&
                           cb_pdu->community_len == 0,
                           "callback_hook_build rejects empty session "
                           "community cleanly");
                        snmp_free_pdu(cb_pdu);
                    } else {
                        OK(0, "allocated SNMPv2c bad-community PDU");
                    }
#endif /* !NETSNMP_DISABLE_SNMPV2C */

                    /*
                     * Calling netsnmp_callback_close() twice must be
                     * idempotent and leave descriptors/sock invalidated.
                     */
                    {
                        netsnmp_transport *cb_tr =
                            netsnmp_callback_transport(0);
                        int rc1, rc2;

                        if (cb_tr) {
                            rc1 = cb_tr->f_close(cb_tr);
                            rc2 = cb_tr->f_close(cb_tr);
                            OKF(rc1 == 0 && rc2 == 0 &&
                                cb_tr->sock == NETSNMP_INVALID_SOCKET,
                                ("netsnmp_callback_close is idempotent "
                                 "(rc1=%d rc2=%d)", rc1, rc2));
                            netsnmp_transport_free(cb_tr);
                        } else {
                            OK(0, "created callback transport for close test");
                        }
                    }
                }
#endif /* NETSNMP_TRANSPORT_CALLBACK_DOMAIN */
            }
        }
    }

    /*
     * 4l. asn_build_sequence(), custom build hooks, snmpv3_packet_build(), and
     *     _build_initial_pdu_packet() truncate oversized GETBULK responses
     *     cleanly across SNMPv3 (reverse & forward, <= 1472 and > 1472), TSM,
     *     and SNMPv2c without 484-byte truncation, silent error masking, or
     *     spin.
     */
    {
        static const oid b_oid_base[] = { 1, 3, 6, 1, 4, 1, 8072, 99, 40, 1 };
        char payload[600];
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
        int orig_rev;

        orig_rev = netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                          NETSNMP_DS_LIB_REVERSE_ENCODE);
#endif
        memset(payload, 'A', sizeof(payload));

        /*
         * 4l-0. asn_build_sequence() rejects lengths > 0xFFFF, and custom
         *       hook_build (> 0 return) / hook_realloc_build (< 0 return)
         *       behave cleanly when output exceeds msgMaxSize.
         */
        {
            u_char seq_buf[16];
            size_t seq_len = sizeof(seq_buf);
            u_char *seq_rc;
            netsnmp_session h_tmpl;
            netsnmp_transport *h_tr;
            struct session_list *h_slp;
            netsnmp_session *h_live;
            netsnmp_pdu *h_pdu;
            int b_rc;

            seq_rc = asn_build_sequence(seq_buf, &seq_len,
                                        ASN_SEQUENCE | ASN_CONSTRUCTOR,
                                        0x10000);
            OK(seq_rc == NULL,
               "asn_build_sequence rejects length exceeding 0xFFFF");

            h_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
            if (h_tr) {
                h_tr->sock = NETSNMP_INVALID_SOCKET;
                h_tr->msgMaxSize = 65507;
                h_tr->f_send = _t127_cap_send;
                h_tr->f_close = _t127_cap_close;
            }
            snmp_sess_init(&h_tmpl);
            h_tmpl.version = SNMP_VERSION_3;
            h_tmpl.flags |= SNMP_FLAGS_DONT_PROBE;
            h_tmpl.sndMsgMaxSize = 65507;
            h_slp = h_tr ? snmp_sess_add_ex(&h_tmpl, h_tr, NULL, NULL, NULL,
                                            _t127_pos_hook_build, NULL, NULL,
                                            NULL) : NULL;
            h_live = h_slp ? snmp_sess_session(h_slp) : NULL;
            h_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (h_slp && h_live && h_pdu) {
                h_pdu->version = SNMP_VERSION_3;
                h_pdu->msgMaxSize = 200;
                snmp_add_null_var(h_pdu, b_oid_base, OID_LENGTH(b_oid_base));
                b_rc = _build_initial_pdu_packet(h_slp, h_pdu, 1);
                OKF(b_rc == SNMPERR_GENERR &&
                    h_live->s_snmp_errno == SNMPERR_TOO_LONG,
                    ("hook_build >0 return with len > msgMaxSize yields "
                     "SNMPERR_TOO_LONG (rc=%d err=%d)",
                     b_rc, h_live->s_snmp_errno));
                if (b_rc == SNMPERR_SUCCESS &&
                    snmp_sess_send(h_slp, h_pdu) != 0)
                    h_pdu = NULL;
            } else {
                OK(0, "setup hook_build positive return test");
            }
            if (h_pdu)
                snmp_free_pdu(h_pdu);
            if (h_slp)
                snmp_sess_close(h_slp);

            h_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
            if (h_tr) {
                h_tr->sock = NETSNMP_INVALID_SOCKET;
                h_tr->msgMaxSize = 65507;
                h_tr->f_send = _t127_cap_send;
                h_tr->f_close = _t127_cap_close;
            }
            h_slp = h_tr ? snmp_sess_add_ex(&h_tmpl, h_tr, NULL, NULL, NULL,
                                            NULL, _t127_err_hook_rbuild, NULL,
                                            NULL) : NULL;
            h_live = h_slp ? snmp_sess_session(h_slp) : NULL;
            h_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            if (h_slp && h_live && h_pdu) {
                h_pdu->version = SNMP_VERSION_3;
                h_pdu->msgMaxSize = 600;
                snmp_add_null_var(h_pdu, b_oid_base, OID_LENGTH(b_oid_base));
                b_rc = _build_initial_pdu_packet(h_slp, h_pdu, 1);
                OKF(b_rc == SNMPERR_GENERR &&
                    h_live->s_snmp_errno == SNMPERR_GENERR,
                    ("hook_realloc_build error clears out_len > msgMaxSize "
                     "(rc=%d err=%d)", b_rc, h_live->s_snmp_errno));
            } else {
                OK(0, "setup hook_realloc_build error test");
            }
            if (h_pdu)
                snmp_free_pdu(h_pdu);
            if (h_slp)
                snmp_sess_close(h_slp);

            /*
             * snmp_async_send() whose error callback calls snmp_close() must
             * not UAF slp->session->s_snmp_errno in snmp_sess_async_send_cp().
             */
            {
                netsnmp_transport *c_tr;
                netsnmp_session *c_ss;
                netsnmp_pdu *c_pdu;
                int c_fired = 0, c_rc;

                c_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                if (c_tr) {
                    c_tr->sock = NETSNMP_INVALID_SOCKET;
                    c_tr->msgMaxSize = 65507;
                    c_tr->f_send = _t127_cap_send;
                    c_tr->f_close = _t127_cap_close;
                }
                c_ss = c_tr ? snmp_add_full(&h_tmpl, c_tr, NULL, NULL, NULL,
                                            NULL, _t127_err_hook_rbuild, NULL,
                                            NULL) : NULL;
                c_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (c_ss && c_pdu) {
                    c_pdu->version = SNMP_VERSION_3;
                    c_pdu->msgMaxSize = 600;
                    snmp_add_null_var(c_pdu, b_oid_base,
                                      OID_LENGTH(b_oid_base));
                    _t127_close_cb_op = -1;
                    c_rc = snmp_async_send(c_ss, c_pdu, _t127_close_on_err_cb,
                                           &c_fired);
                    if (c_rc == 0)
                        snmp_free_pdu(c_pdu);
                    OKF(c_rc == 0 && c_fired == 1 &&
                        _t127_close_cb_op == NETSNMP_CALLBACK_OP_SEND_FAILED &&
                        snmp_sess_pointer(c_ss) == NULL,
                        ("snmp_async_send handles snmp_close() inside error "
                         "callback without UAF (rc=%d fired=%d op=%d)",
                         c_rc, c_fired, _t127_close_cb_op));
                    if (snmp_sess_pointer(c_ss) != NULL)
                        snmp_close(c_ss);
                } else {
                    if (c_pdu)
                        snmp_free_pdu(c_pdu);
                    if (c_ss)
                        snmp_close(c_ss);
                    OK(0, "setup snmp_async_send close-in-callback test");
                }
            }

            /*
             * snmp_build_var_op() writes the full encoded varbind length (not
             * the 4-byte header length) into the ASN.1 SEQUENCE header.
             */
            {
                u_char vb_buf[64];
                size_t vb_len = sizeof(vb_buf);
                long vb_val = 42;
                u_char *vb_end;
                size_t encoded_len;
                oid parsed_oid[MAX_OID_LEN];
                size_t parsed_oid_len = MAX_OID_LEN;
                u_char parsed_type = 0;
                size_t parsed_val_len = 0;
                u_char *val_p, *parsed_val = NULL;
                size_t parse_rem, vb_oid_len = OID_LENGTH(b_oid_base);
                long decoded_val = 0;

                vb_end = snmp_build_var_op(vb_buf,
                                           NETSNMP_REMOVE_CONST(oid *,
                                                                b_oid_base),
                                           &vb_oid_len,
                                           ASN_INTEGER,
                                           sizeof(vb_val), &vb_val,
                                           &vb_len);
                encoded_len = vb_end ? (size_t)(vb_end - vb_buf) : 0;
                parse_rem = encoded_len;
                val_p = vb_end ? snmp_parse_var_op(vb_buf, parsed_oid,
                                                   &parsed_oid_len,
                                                   &parsed_type,
                                                   &parsed_val_len,
                                                   &parsed_val,
                                                   &parse_rem) : NULL;
                if (val_p && parsed_val && val_p >= parsed_val &&
                    parsed_type == ASN_INTEGER) {
                    size_t vlen = (size_t)(val_p - parsed_val);

                    if (asn_parse_int(parsed_val, &vlen, &parsed_type,
                                      &decoded_val,
                                      sizeof(decoded_val)) == NULL)
                        decoded_val = -1;
                }
                OKF(vb_end != NULL && encoded_len > 4 && val_p != NULL &&
                    parse_rem == 0 && parsed_type == ASN_INTEGER &&
                    decoded_val == 42 &&
                    parsed_oid_len == OID_LENGTH(b_oid_base) &&
                    snmp_oid_compare(parsed_oid, parsed_oid_len, b_oid_base,
                                     OID_LENGTH(b_oid_base)) == 0,
                    ("snmp_build_var_op writes valid SEQUENCE length "
                     "(len=%lu rem=%lu type=%u val=%ld)",
                     (unsigned long)encoded_len, (unsigned long)parse_rem,
                     (unsigned)parsed_type, decoded_val));
            }

            /*
             * _sess_async_send() must fail with SNMPERR_BAD_SESSION and skip
             * f_send() when the session becomes close_deferred during build,
             * and snmpv3_engineID_probe() must set SNMPERR_BAD_SESSION when
             * close_deferred is already pending with s_snmp_errno == SUCCESS.
             */
            {
                netsnmp_transport *pb_tr;
                netsnmp_session *pb_ss;
                struct session_list *pb_slp;
                netsnmp_pdu *pb_pdu;
                int pb_rc;

                pb_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                if (pb_tr) {
                    pb_tr->sock = NETSNMP_INVALID_SOCKET;
                    pb_tr->msgMaxSize = 65507;
                    pb_tr->f_send = _t127_cap_send;
                    pb_tr->f_close = _t127_cap_close;
                }
                pb_ss = pb_tr ? snmp_add_full(&h_tmpl, pb_tr, NULL, NULL, NULL,
                                              _t127_post_build_close_hook, NULL,
                                              NULL, NULL) : NULL;
                pb_slp = pb_ss ? snmp_sess_pointer(pb_ss) : NULL;
                pb_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pb_slp && pb_pdu) {
                    pb_pdu->version = SNMP_VERSION_3;
                    pb_pdu->msgMaxSize = 600;
                    snmp_add_null_var(pb_pdu, b_oid_base,
                                      OID_LENGTH(b_oid_base));
                    _t127_cap_send_calls = 0;
                    _netsnmp_sess_pin_read_depth(pb_slp, NULL);
                    pb_rc = snmp_sess_async_send_cp(pb_slp, pb_pdu, NULL, NULL,
                                                    0);
                    if (pb_rc == 0)
                        snmp_free_pdu(pb_pdu);
                    OKF(pb_rc == 0 && _t127_cap_send_calls == 0 &&
                        pb_ss->s_snmp_errno == SNMPERR_BAD_SESSION,
                        ("_sess_async_send rejects post-build close_deferred "
                         "(rc=%d sends=%d err=%d)",
                         pb_rc, _t127_cap_send_calls, pb_ss->s_snmp_errno));
                    _netsnmp_sess_unpin_read_depth(pb_slp, NULL);
                    if (snmp_sess_pointer(pb_ss) != NULL)
                        snmp_close(pb_ss);
                } else {
                    if (pb_pdu)
                        snmp_free_pdu(pb_pdu);
                    if (pb_ss)
                        snmp_close(pb_ss);
                    OK(0, "setup post-build close_deferred send test");
                }
            }
#ifdef NETSNMP_SECMOD_USM
            {
                netsnmp_transport *ep_tr;
                netsnmp_session ep_tmpl, *ep_ss;
                struct session_list *ep_slp;
                int ep_rc;

                ep_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                if (ep_tr) {
                    ep_tr->sock = NETSNMP_INVALID_SOCKET;
                    ep_tr->msgMaxSize = 65507;
                    ep_tr->f_send = _t127_cap_send;
                    ep_tr->f_close = _t127_cap_close;
                }
                snmp_sess_init(&ep_tmpl);
                ep_tmpl.version = SNMP_VERSION_3;
                ep_tmpl.securityModel = SNMP_SEC_MODEL_USM;
                ep_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                ep_tmpl.flags |= SNMP_FLAGS_DONT_PROBE;
                ep_ss = ep_tr ? snmp_add(&ep_tmpl, ep_tr, NULL, NULL) : NULL;
                ep_slp = ep_ss ? snmp_sess_pointer(ep_ss) : NULL;
                if (ep_slp) {
                    _netsnmp_sess_pin_read_depth(ep_slp, NULL);
                    snmp_close(ep_ss);
                    ep_ss->s_snmp_errno = SNMPERR_SUCCESS;
                    ep_ss->flags |= SNMP_FLAGS_DONT_PROBE;
                    ep_rc = snmpv3_engineID_probe(ep_slp, ep_ss);
                    OKF(ep_rc == 0 &&
                        ep_ss->s_snmp_errno == SNMPERR_BAD_SESSION,
                        ("snmpv3_engineID_probe sets SNMPERR_BAD_SESSION on "
                         "close_deferred (rc=%d err=%d)",
                         ep_rc, ep_ss->s_snmp_errno));
                    _netsnmp_sess_unpin_read_depth(ep_slp, NULL);
                    if (snmp_sess_pointer(ep_ss) != NULL)
                        snmp_close(ep_ss);
                } else {
                    if (ep_ss)
                        snmp_close(ep_ss);
                    OK(0, "setup snmpv3_engineID_probe close_deferred test");
                }
            }
#endif /* NETSNMP_SECMOD_USM */
        }

#ifdef NETSNMP_SECMOD_USM
        /*
         * 4l-1. Direct snmpv3_packet_build() on a 484-byte heap buffer with
         *       a >484-byte scopedPDU must fail cleanly without overflowing.
         */
        {
            static u_char v3_eng[] = { 0x80, 0x00, 0x1f, 0x88, 0x80, 0x01 };
            static char v3_user[] = "t127v3user";
            netsnmp_session v3_sess;
            netsnmp_pdu *v3_pdu;
            u_char *small_buf;
            size_t out_len;
            int b_rc, i;

            snmp_sess_init(&v3_sess);
            v3_sess.version = SNMP_VERSION_3;
            v3_sess.securityModel = SNMP_SEC_MODEL_USM;
            v3_sess.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
            v3_sess.securityName = v3_user;
            v3_sess.securityNameLen = strlen(v3_user);
            v3_sess.securityEngineID = v3_eng;
            v3_sess.securityEngineIDLen = sizeof(v3_eng);

            v3_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            small_buf = malloc(SNMP_MIN_MAX_LEN);
            if (v3_pdu && small_buf) {
                v3_pdu->version = SNMP_VERSION_3;
                v3_pdu->msgid = 1001;
                v3_pdu->reqid = 1001;
                v3_pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                v3_pdu->securityModel = SNMP_SEC_MODEL_USM;
                v3_pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                v3_pdu->securityName = strdup(v3_user);
                v3_pdu->securityNameLen = strlen(v3_user);
                v3_pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                v3_pdu->securityEngineIDLen = sizeof(v3_eng);
                v3_pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                         sizeof(v3_eng));
                v3_pdu->contextEngineIDLen = sizeof(v3_eng);
                for (i = 0; i < 5; i++) {
                    oid o[10];

                    memcpy(o, b_oid_base, sizeof(b_oid_base));
                    o[9] = (oid)(i + 1);
                    snmp_pdu_add_variable(v3_pdu, o, OID_LENGTH(o),
                                          ASN_OCTET_STR, payload, 120);
                }
                out_len = SNMP_MIN_MAX_LEN;
                b_rc = snmpv3_packet_build(&v3_sess, v3_pdu, small_buf,
                                           &out_len, NULL, 0);
                OK(b_rc != 0,
                   "snmpv3_packet_build rejects >484B scopedPDU on 484B "
                   "buffer without heap overflow");
            } else {
                OK(0, "allocated snmpv3_packet_build overflow test buffers");
            }
            free(small_buf);
            if (v3_pdu)
                snmp_free_pdu(v3_pdu);

            /*
             * 4l-1b. ScopedPDU (~436B) fits inside sec_params_len (~459B) so
             *        snmp_pdu_build() succeeds, but total message (~501B)
             *        exceeds 484B: usm_generate_out_msg() must return
             *        SNMPERR_TOO_LONG without overflowing small_buf.
             */
            v3_pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
            small_buf = malloc(SNMP_MIN_MAX_LEN);
            if (v3_pdu && small_buf) {
                v3_pdu->version = SNMP_VERSION_3;
                v3_pdu->msgid = 1002;
                v3_pdu->reqid = 1002;
                v3_pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                v3_pdu->securityModel = SNMP_SEC_MODEL_USM;
                v3_pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                v3_pdu->securityName = strdup(v3_user);
                v3_pdu->securityNameLen = strlen(v3_user);
                v3_pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                v3_pdu->securityEngineIDLen = sizeof(v3_eng);
                v3_pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                         sizeof(v3_eng));
                v3_pdu->contextEngineIDLen = sizeof(v3_eng);
                snmp_pdu_add_variable(v3_pdu, b_oid_base,
                                      OID_LENGTH(b_oid_base),
                                      ASN_OCTET_STR, payload, 380);
                out_len = SNMP_MIN_MAX_LEN;
                b_rc = snmpv3_packet_build(&v3_sess, v3_pdu, small_buf,
                                           &out_len, NULL, 0);
                OKF(b_rc == SNMPERR_TOO_LONG,
                    ("snmpv3_packet_build returns SNMPERR_TOO_LONG when "
                     "USM envelope overflows 484B buffer (rc=%d)", b_rc));
            } else {
                OK(0, "allocated snmpv3_packet_build USM overflow buffers");
            }
            free(small_buf);
            if (v3_pdu)
                snmp_free_pdu(v3_pdu);
        }

        /*
         * 4l-2. _build_initial_pdu_packet() bulk truncation for SNMPv3:
         *       - msgMaxSize=600 (reverse & forward) fits <= 600B
         *       - msgMaxSize=2048 (reverse) exceeds old 1472B spdu_buf cap
         *       - msgMaxSize=484 single oversized varbind returns TOO_LONG
         *       - ASN_PRIV_STOP sentinel, bulk=0, unknown-user error,
         *         SNMP_DEFAULT_SECMODEL forward mode, and TSM retry restore
         */
        {
            static u_char v3_eng[] = { 0x80, 0x00, 0x1f, 0x88, 0x80, 0x02 };
            static char v3_user[] = "t127v3bulk";
            netsnmp_session tmpl;
            netsnmp_transport *tr;
            struct session_list *slp;
            netsnmp_session *sp_live;
            netsnmp_pdu *pdu;
            int rc, i, vb_cnt, mode_i;

            tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
            if (tr) {
                tr->sock = NETSNMP_INVALID_SOCKET;
                tr->msgMaxSize = 65507;
                tr->f_send = _t127_cap_send;
                tr->f_close = _t127_cap_close;
            }
            snmp_sess_init(&tmpl);
            tmpl.version = SNMP_VERSION_3;
            tmpl.securityModel = SNMP_SEC_MODEL_USM;
            tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
            tmpl.securityName = v3_user;
            tmpl.securityNameLen = strlen(v3_user);
            tmpl.securityEngineID = v3_eng;
            tmpl.securityEngineIDLen = sizeof(v3_eng);
            tmpl.sndMsgMaxSize = 65507;
            tmpl.rcvMsgMaxSize = 65507;
            slp = tr ? snmp_sess_add(&tmpl, tr, NULL, NULL) : NULL;
            sp_live = slp ? snmp_sess_session(slp) : NULL;

            if (slp && sp_live) {
                for (mode_i = 0; mode_i < 2; mode_i++) {
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_REVERSE_ENCODE,
                                           mode_i == 0 ? 1 : 0);
#else
                    if (mode_i == 0)
                        continue;
#endif
                    pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (pdu) {
                        pdu->version = SNMP_VERSION_3;
                        pdu->msgid = 1100 + mode_i;
                        pdu->reqid = 1100 + mode_i;
                        pdu->msgMaxSize = 600;
                        pdu->securityModel = SNMP_SEC_MODEL_USM;
                        pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                        pdu->securityName = strdup(v3_user);
                        pdu->securityNameLen = strlen(v3_user);
                        pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                               sizeof(v3_eng));
                        pdu->securityEngineIDLen = sizeof(v3_eng);
                        pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                              sizeof(v3_eng));
                        pdu->contextEngineIDLen = sizeof(v3_eng);
                        for (i = 0; i < 12; i++) {
                            oid o[10];

                            memcpy(o, b_oid_base, sizeof(b_oid_base));
                            o[9] = (oid)(i + 1);
                            snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                                  ASN_OCTET_STR, payload, 90);
                        }
                        _t127_cap_send_len = 0;
                        rc = _build_initial_pdu_packet(slp, pdu, 1);
                        vb_cnt = count_varbinds(pdu->variables);
                        if (rc == SNMPERR_SUCCESS) {
                            if (snmp_sess_send(slp, pdu) == 0)
                                snmp_free_pdu(pdu);
                        } else {
                            snmp_free_pdu(pdu);
                        }
                        OKF(rc == SNMPERR_SUCCESS &&
                            vb_cnt >= 1 && vb_cnt < 12 &&
                            _t127_cap_send_len > SNMP_MIN_MAX_LEN &&
                            _t127_cap_send_len <= 600,
                            ("_build_initial_pdu_packet SNMPv3 msgMaxSize=600 "
                             "truncates cleanly (%s, vb=%d, len=%d)",
                             mode_i == 0 ? "reverse" : "forward",
                             vb_cnt, _t127_cap_send_len));
                    } else {
                        OK(0, "allocated SNMPv3 msgMaxSize=600 bulk PDU");
                    }
                }

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_REVERSE_ENCODE, 1);
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1102;
                    pdu->reqid = 1102;
                    pdu->msgMaxSize = 2048;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 30; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                              ASN_OCTET_STR, payload, 100);
                    }
                    _t127_cap_send_len = 0;
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    vb_cnt = count_varbinds(pdu->variables);
                    if (rc == SNMPERR_SUCCESS) {
                        if (snmp_sess_send(slp, pdu) == 0)
                            snmp_free_pdu(pdu);
                    } else {
                        snmp_free_pdu(pdu);
                    }
                    OKF(rc == SNMPERR_SUCCESS &&
                        vb_cnt > 10 && vb_cnt < 30 &&
                        _t127_cap_send_len > SNMP_MAX_MSG_SIZE &&
                        _t127_cap_send_len <= 2048,
                        ("_build_initial_pdu_packet SNMPv3 msgMaxSize=2048 "
                         "exceeds 1472B cap cleanly (vb=%d, len=%d)",
                         vb_cnt, _t127_cap_send_len));
                } else {
                    OK(0, "allocated SNMPv3 msgMaxSize=2048 bulk PDU");
                }

                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1103;
                    pdu->reqid = 1103;
                    pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    snmp_pdu_add_variable(pdu, b_oid_base,
                                          OID_LENGTH(b_oid_base),
                                          ASN_OCTET_STR, payload, 500);
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    OK(rc == SNMPERR_GENERR &&
                       sp_live->s_snmp_errno == SNMPERR_TOO_LONG,
                       "_build_initial_pdu_packet SNMPv3 oversized first "
                       "varbind returns SNMPERR_TOO_LONG");
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated SNMPv3 single oversized varbind PDU");
                }

                /* ASN_PRIV_STOP sentinel truncates within active prefix. */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    netsnmp_variable_list *vp;

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1104;
                    pdu->reqid = 1104;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 6; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        vp = snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                                   ASN_OCTET_STR, payload,
                                                   150);
                        if (i == 4 && vp)
                            vp->type = ASN_PRIV_STOP;
                    }
                    _t127_cap_send_len = 0;
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    vb_cnt = count_varbinds(pdu->variables);
                    if (rc == SNMPERR_SUCCESS) {
                        if (snmp_sess_send(slp, pdu) == 0)
                            snmp_free_pdu(pdu);
                    } else {
                        snmp_free_pdu(pdu);
                    }
                    OKF(rc == SNMPERR_SUCCESS &&
                        vb_cnt >= 1 && vb_cnt < 4 &&
                        _t127_cap_send_len > 0 &&
                        _t127_cap_send_len <= 600,
                        ("_build_initial_pdu_packet trims active prefix "
                         "before ASN_PRIV_STOP (vb=%d, len=%d)",
                         vb_cnt, _t127_cap_send_len));
                } else {
                    OK(0, "allocated SNMPv3 ASN_PRIV_STOP PDU");
                }

                /* Non-bulk oversized PDU (bulk == 0) returns TOO_LONG. */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1105;
                    pdu->reqid = 1105;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 6; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                              ASN_OCTET_STR, payload, 150);
                    }
                    rc = _build_initial_pdu_packet(slp, pdu, 0);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno == SNMPERR_TOO_LONG,
                        ("_build_initial_pdu_packet non-bulk oversized PDU "
                         "returns SNMPERR_TOO_LONG (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated SNMPv3 non-bulk oversized PDU");
                }

                /*
                 * Reverse build failure after scopedPDU > msgMaxSize
                 * (unknown auth user) must not trigger TOO_LONG assert.
                 */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    static const char nouser[] = "t127_nouser";

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1106;
                    pdu->reqid = 1106;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
                    pdu->securityName = strdup(nouser);
                    pdu->securityNameLen = strlen(nouser);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 6; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                              ASN_OCTET_STR, payload, 150);
                    }
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno ==
                            SNMPERR_USM_UNKNOWNSECURITYNAME,
                        ("_build_initial_pdu_packet reverse error with "
                         "oversized scopedPDU fails cleanly (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated SNMPv3 unknown-user oversized PDU");
                }
#endif /* NETSNMP_USE_REVERSE_ASNENCODING */

                /*
                 * Forward mode with pdu->securityModel=SNMP_DEFAULT_SECMODEL
                 * must resolve session->securityModel and trim cleanly.
                 */
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_REVERSE_ENCODE, 0);
#endif
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1108;
                    pdu->reqid = 1108;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_DEFAULT_SECMODEL;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 12; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                              ASN_OCTET_STR, payload, 90);
                    }
                    _t127_cap_send_len = 0;
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    vb_cnt = count_varbinds(pdu->variables);
                    if (rc == SNMPERR_SUCCESS) {
                        if (snmp_sess_send(slp, pdu) == 0)
                            snmp_free_pdu(pdu);
                    } else {
                        snmp_free_pdu(pdu);
                    }
                    OKF(rc == SNMPERR_SUCCESS &&
                        vb_cnt >= 1 && vb_cnt < 12 &&
                        _t127_cap_send_len > SNMP_MIN_MAX_LEN &&
                        _t127_cap_send_len <= 600,
                        ("_build_initial_pdu_packet forward mode resolves "
                         "SNMP_DEFAULT_SECMODEL (vb=%d, len=%d)",
                         vb_cnt, _t127_cap_send_len));
                } else {
                    OK(0, "allocated SNMPv3 default-secmodel forward PDU");
                }

                /*
                 * Forward mode single varbind overflowing USM envelope on
                 * msgMaxSize=484 must return SNMPERR_TOO_LONG.
                 */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1109;
                    pdu->reqid = 1109;
                    pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    snmp_pdu_add_variable(pdu, b_oid_base,
                                          OID_LENGTH(b_oid_base),
                                          ASN_OCTET_STR, payload, 380);
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno == SNMPERR_TOO_LONG,
                        ("_build_initial_pdu_packet forward USM overflow "
                         "returns SNMPERR_TOO_LONG (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated SNMPv3 forward oversized varbind PDU");
                }

                /*
                 * Forward mode GETBULK with orig_count == 2 (vb0=380B fits
                 * spdu_buf but overflows USM; vb0+vb1 overflows spdu_buf) must
                 * still return SNMPERR_TOO_LONG rather than BAD_ASN1_BUILD.
                 */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    oid o2[10];

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1110;
                    pdu->reqid = 1110;
                    pdu->msgMaxSize = SNMP_MIN_MAX_LEN;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    snmp_pdu_add_variable(pdu, b_oid_base,
                                          OID_LENGTH(b_oid_base),
                                          ASN_OCTET_STR, payload, 380);
                    memcpy(o2, b_oid_base, sizeof(b_oid_base));
                    o2[9] = 2;
                    snmp_pdu_add_variable(pdu, o2, OID_LENGTH(o2),
                                          ASN_OCTET_STR, payload, 20);
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno == SNMPERR_TOO_LONG,
                        ("_build_initial_pdu_packet forward USM 2-vb overflow "
                         "returns SNMPERR_TOO_LONG (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated forward 2-vb USM overflow PDU");
                }

                /*
                 * Forward mode GETBULK with invalid varbind at k=1 must return
                 * SNMPERR_BAD_ASN1_BUILD instead of silently truncating.
                 */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    netsnmp_variable_list *vp;
                    oid o[10];

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1111;
                    pdu->reqid = 1111;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 3; i++) {
                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        vp = snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                                   ASN_OCTET_STR, payload, 20);
                        if (i == 1 && vp)
                            vp->type = 0xff;
                    }
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno == SNMPERR_BAD_ASN1_BUILD,
                        ("_build_initial_pdu_packet forward invalid vb k=1 "
                         "returns BAD_ASN1_BUILD (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                } else {
                    OK(0, "allocated forward invalid vb PDU");
                }

                /* Forward-mode ASN_PRIV_STOP, bulk=0, unknown-user, & parse. */
                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    netsnmp_variable_list *vp;

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1112;
                    pdu->reqid = 1112;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 6; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        vp = snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                                   ASN_OCTET_STR, payload, 150);
                        if (i == 4 && vp)
                            vp->type = ASN_PRIV_STOP;
                    }
                    _t127_cap_send_len = 0;
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    vb_cnt = count_varbinds(pdu->variables);
                    if (rc == SNMPERR_SUCCESS) {
                        if (snmp_sess_send(slp, pdu) == 0)
                            snmp_free_pdu(pdu);
                    } else {
                        snmp_free_pdu(pdu);
                    }
                    OKF(rc == SNMPERR_SUCCESS && vb_cnt >= 1 && vb_cnt < 4 &&
                        _t127_cap_send_len > 0 && _t127_cap_send_len <= 600,
                        ("_build_initial_pdu_packet forward ASN_PRIV_STOP "
                         "trims active prefix (vb=%d, len=%d)",
                         vb_cnt, _t127_cap_send_len));
                    if (rc == SNMPERR_SUCCESS && _t127_cap_send_len > 0 &&
                        (size_t)_t127_cap_send_len <=
                            sizeof(_t127_cap_send_buf)) {
                        netsnmp_pdu *parsed = snmp_pdu_create(0);

                        if (parsed) {
                            int p_rc = snmp_parse(NULL, sp_live, parsed,
                                                  _t127_cap_send_buf,
                                                  (size_t)_t127_cap_send_len);

                            OKF(p_rc == SNMPERR_SUCCESS &&
                                parsed->command == SNMP_MSG_RESPONSE &&
                                count_varbinds(parsed->variables) == vb_cnt,
                                ("forward-encoded SNMPv3 trimmed packet "
                                 "parses cleanly (rc=%d, vb=%d)",
                                 p_rc, count_varbinds(parsed->variables)));
                            snmp_free_pdu(parsed);
                        }
                    }
                }

                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1113;
                    pdu->reqid = 1113;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                    pdu->securityName = strdup(v3_user);
                    pdu->securityNameLen = strlen(v3_user);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    for (i = 0; i < 6; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                              ASN_OCTET_STR, payload, 150);
                    }
                    rc = _build_initial_pdu_packet(slp, pdu, 0);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno == SNMPERR_TOO_LONG,
                        ("_build_initial_pdu_packet forward non-bulk returns "
                         "SNMPERR_TOO_LONG (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                }

                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                if (pdu) {
                    static const char nouser[] = "t127_nouser_fwd";

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1114;
                    pdu->reqid = 1114;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = SNMP_SEC_MODEL_USM;
                    pdu->securityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
                    pdu->securityName = strdup(nouser);
                    pdu->securityNameLen = strlen(nouser);
                    pdu->securityEngineID = netsnmp_memdup(v3_eng,
                                                           sizeof(v3_eng));
                    pdu->securityEngineIDLen = sizeof(v3_eng);
                    pdu->contextEngineID = netsnmp_memdup(v3_eng,
                                                          sizeof(v3_eng));
                    pdu->contextEngineIDLen = sizeof(v3_eng);
                    snmp_pdu_add_variable(pdu, b_oid_base,
                                          OID_LENGTH(b_oid_base),
                                          ASN_OCTET_STR, payload, 40);
                    rc = _build_initial_pdu_packet(slp, pdu, 1);
                    OKF(rc == SNMPERR_GENERR &&
                        sp_live->s_snmp_errno ==
                            SNMPERR_USM_UNKNOWNSECURITYNAME,
                        ("_build_initial_pdu_packet forward unknown auth user "
                         "fails cleanly (rc=%d, err=%d)",
                         rc, sp_live->s_snmp_errno));
                    snmp_free_pdu(pdu);
                }

                snmp_sess_close(slp);
            } else {
                if (slp)
                    snmp_sess_close(slp);
                OK(0, "opened in-memory capture session for SNMPv3");
            }
        }
#endif /* NETSNMP_SECMOD_USM */

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
        /*
         * 4l-2b. TSM bulk trimming clones/restores securityStateRef and clears
         *        transport_data so tsm_rgenerate_out_msg() emits zero
         *        "needed to free transport data" errors.
         */
        if (find_sec_mod(NETSNMP_TSM_SECURITY_MODEL) != NULL) {
            static u_char tsm_eng[] = { 0x80, 0x00, 0x1f, 0x88, 0x80, 0x02 };
            static char tsm_user[] = "t127tsmbulk";
            netsnmp_session tsm_tmpl;
            netsnmp_transport *tsm_tr;
            struct session_list *tsm_slp;
            netsnmp_pdu *pdu;
            int rc, i, vb_cnt;

            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_REVERSE_ENCODE, 1);
            tsm_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
            if (tsm_tr) {
                tsm_tr->sock = NETSNMP_INVALID_SOCKET;
                tsm_tr->msgMaxSize = 65507;
                tsm_tr->f_send = _t127_cap_send;
                tsm_tr->f_close = _t127_cap_close;
            }
            snmp_sess_init(&tsm_tmpl);
            tsm_tmpl.version = SNMP_VERSION_3;
            tsm_tmpl.securityModel = NETSNMP_TSM_SECURITY_MODEL;
            tsm_tmpl.securityLevel = SNMP_SEC_LEVEL_AUTHPRIV;
            tsm_tmpl.securityName = tsm_user;
            tsm_tmpl.securityNameLen = strlen(tsm_user);
            tsm_tmpl.sndMsgMaxSize = 65507;
            tsm_tmpl.rcvMsgMaxSize = 65507;
            tsm_slp = tsm_tr ?
                snmp_sess_add(&tsm_tmpl, tsm_tr, NULL, NULL) : NULL;
            if (tsm_slp) {
                netsnmp_tsmSecurityReference *tsm_ref;
                netsnmp_tmStateReference *tm_ref;
                netsnmp_log_handler *logh;
                int had_tm_data = 0;

                pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                tsm_ref = SNMP_MALLOC_TYPEDEF(netsnmp_tsmSecurityReference);
                tm_ref = SNMP_MALLOC_TYPEDEF(netsnmp_tmStateReference);
                if (pdu && tsm_ref && tm_ref) {
                    strcpy(tm_ref->securityName, tsm_user);
                    tm_ref->securityNameLen = strlen(tsm_user);
                    tm_ref->transportSecurityLevel = SNMP_SEC_LEVEL_AUTHPRIV;
                    tsm_ref->tmStateRef = tm_ref;

                    pdu->version = SNMP_VERSION_3;
                    pdu->msgid = 1107;
                    pdu->reqid = 1107;
                    pdu->msgMaxSize = 600;
                    pdu->securityModel = NETSNMP_TSM_SECURITY_MODEL;
                    pdu->securityLevel = SNMP_SEC_LEVEL_AUTHPRIV;
                    pdu->securityName = strdup(tsm_user);
                    pdu->securityNameLen = strlen(tsm_user);
                    pdu->contextEngineID =
                        netsnmp_memdup(tsm_eng, sizeof(tsm_eng));
                    pdu->contextEngineIDLen = sizeof(tsm_eng);
                    pdu->securityStateRef = tsm_ref;
                    for (i = 0; i < 10; i++) {
                        oid o[10];

                        memcpy(o, b_oid_base, sizeof(b_oid_base));
                        o[9] = (oid)(i + 1);
                        snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                              ASN_OCTET_STR, payload, 100);
                    }
                    _t127_tsm_err_logs = 0;
                    logh = netsnmp_register_loghandler(
                        NETSNMP_LOGHANDLER_CALLBACK, LOG_DEBUG);
                    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                                           SNMP_CALLBACK_LOGGING,
                                           _t127_tsm_log_cb, NULL);
                    _t127_cap_send_len = 0;
                    rc = _build_initial_pdu_packet(tsm_slp, pdu, 1);
                    vb_cnt = count_varbinds(pdu->variables);
                    had_tm_data = (pdu->transport_data != NULL &&
                                   pdu->transport_data_length ==
                                       sizeof(*tm_ref));
                    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                             SNMP_CALLBACK_LOGGING,
                                             _t127_tsm_log_cb, NULL, 0);
                    netsnmp_remove_loghandler(logh);
                    if (rc == SNMPERR_SUCCESS) {
                        if (snmp_sess_send(tsm_slp, pdu) == 0)
                            snmp_free_pdu(pdu);
                    } else {
                        snmp_free_pdu(pdu);
                    }
                    OKF(rc == SNMPERR_SUCCESS && vb_cnt >= 1 && vb_cnt < 10 &&
                        _t127_cap_send_len > 0 && _t127_cap_send_len <= 600 &&
                        had_tm_data && _t127_tsm_err_logs == 0,
                        ("_build_initial_pdu_packet TSM trims cleanly "
                         "without transport_data LOG_ERR "
                         "(vb=%d, len=%d, errs=%d)",
                         vb_cnt, _t127_cap_send_len, _t127_tsm_err_logs));
                } else {
                    free(tm_ref);
                    free(tsm_ref);
                    if (pdu)
                        snmp_free_pdu(pdu);
                    OK(0, "allocated SNMPv3 TSM bulk PDU");
                }
                snmp_sess_close(tsm_slp);
            } else {
                OK(0, "opened in-memory capture session for TSM");
            }
        }
#endif /* NETSNMP_USE_REVERSE_ASNENCODING */

#ifndef NETSNMP_DISABLE_SNMPV2C
        /*
         * 4l-3. _build_initial_pdu_packet() bulk truncation for SNMPv2c:
         *       - msgMaxSize=1472 with 3 x 500B varbinds (reverse & forward)
         *         keeps 2 varbinds (>1000B, <=1472B) and parses cleanly
         *       - msgMaxSize=1472 with 3 x 600B varbinds keeps 2 varbinds
         *         (>1200B, <=1472B) instead of returning GENERR
         */
        {
            static u_char v2_comm[] = "t127comm";
            netsnmp_session tmpl;
            netsnmp_transport *tr;
            struct session_list *slp;
            netsnmp_pdu *pdu;
            int rc, i, vb_cnt, mode_i;

            tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
            if (tr) {
                tr->sock = NETSNMP_INVALID_SOCKET;
                tr->msgMaxSize = 65507;
                tr->f_send = _t127_cap_send;
                tr->f_close = _t127_cap_close;
            }
            snmp_sess_init(&tmpl);
            tmpl.version = SNMP_VERSION_2c;
            tmpl.community = v2_comm;
            tmpl.community_len = 8;
            tmpl.sndMsgMaxSize = 65507;
            tmpl.rcvMsgMaxSize = 65507;
            slp = tr ? snmp_sess_add(&tmpl, tr, NULL, NULL) : NULL;

            if (slp) {
                for (mode_i = 0; mode_i < 2; mode_i++) {
#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_REVERSE_ENCODE,
                                           mode_i == 0 ? 1 : 0);
#else
                    if (mode_i == 0)
                        continue;
#endif
                    pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (pdu) {
                        pdu->version = SNMP_VERSION_2c;
                        pdu->reqid = 1200 + mode_i;
                        pdu->msgMaxSize = SNMP_MAX_MSG_SIZE;
                        pdu->community = netsnmp_memdup(v2_comm, 8);
                        pdu->community_len = 8;
                        for (i = 0; i < 3; i++) {
                            oid o[10];

                            memcpy(o, b_oid_base, sizeof(b_oid_base));
                            o[9] = (oid)(i + 1);
                            snmp_pdu_add_variable(pdu, o, OID_LENGTH(o),
                                                  ASN_OCTET_STR, payload, 500);
                        }
                        _t127_cap_send_len = 0;
                        rc = _build_initial_pdu_packet(slp, pdu, 1);
                        vb_cnt = count_varbinds(pdu->variables);
                        if (rc == SNMPERR_SUCCESS) {
                            if (snmp_sess_send(slp, pdu) == 0)
                                snmp_free_pdu(pdu);
                        } else {
                            snmp_free_pdu(pdu);
                        }
                        OKF(rc == SNMPERR_SUCCESS && vb_cnt == 2 &&
                            _t127_cap_send_len > 1000 &&
                            _t127_cap_send_len <= SNMP_MAX_MSG_SIZE,
                            ("_build_initial_pdu_packet SNMPv2c 3x500B keeps "
                             "2 varbinds within 1472B (%s, vb=%d, len=%d)",
                             mode_i == 0 ? "reverse" : "forward",
                             vb_cnt, _t127_cap_send_len));
                        if (rc == SNMPERR_SUCCESS &&
                            _t127_cap_send_len > 0 &&
                            (size_t)_t127_cap_send_len <=
                                sizeof(_t127_cap_send_buf)) {
                            netsnmp_session p_sess;
                            netsnmp_pdu *parsed = snmp_pdu_create(0);

                            snmp_sess_init(&p_sess);
                            p_sess.version = SNMP_VERSION_2c;
                            if (parsed) {
                                int p_rc = snmp_parse(NULL, &p_sess, parsed,
                                                      _t127_cap_send_buf,
                                                      (size_t)
                                                      _t127_cap_send_len);

                                OKF(p_rc == SNMPERR_SUCCESS &&
                                    parsed->command == SNMP_MSG_RESPONSE &&
                                    parsed->errstat == SNMP_ERR_NOERROR &&
                                    count_varbinds(parsed->variables) == 2,
                                    ("_build_initial_pdu_packet SNMPv2c "
                                     "trimmed wire packet parses cleanly "
                                     "(%s, rc=%d, vb=%d)",
                                     mode_i == 0 ? "reverse" : "forward",
                                     p_rc,
                                     count_varbinds(parsed->variables)));
                                snmp_free_pdu(parsed);
                            } else {
                                OK(0, "allocated SNMPv2c wire parse PDU");
                            }
                        }
                    } else {
                        OK(0, "allocated SNMPv2c 3x500B bulk PDU");
                    }

                    pdu = snmp_pdu_create(SNMP_MSG_RESPONSE);
                    if (pdu) {
                        oid o2[10];

                        pdu->version = SNMP_VERSION_2c;
                        pdu->reqid = 1210 + mode_i;
                        pdu->msgMaxSize = SNMP_MAX_MSG_SIZE;
                        pdu->community = netsnmp_memdup(v2_comm, 8);
                        pdu->community_len = 8;
                        snmp_pdu_add_variable(pdu, b_oid_base,
                                              OID_LENGTH(b_oid_base),
                                              ASN_OCTET_STR, payload, 600);
                        memcpy(o2, b_oid_base, sizeof(b_oid_base));
                        o2[9] = 2;
                        snmp_pdu_add_variable(pdu, o2, OID_LENGTH(o2),
                                              ASN_OCTET_STR, payload, 600);
                        o2[9] = 3;
                        snmp_pdu_add_variable(pdu, o2, OID_LENGTH(o2),
                                              ASN_OCTET_STR, payload, 600);
                        _t127_cap_send_len = 0;
                        rc = _build_initial_pdu_packet(slp, pdu, 1);
                        vb_cnt = count_varbinds(pdu->variables);
                        if (rc == SNMPERR_SUCCESS) {
                            if (snmp_sess_send(slp, pdu) == 0)
                                snmp_free_pdu(pdu);
                        } else {
                            snmp_free_pdu(pdu);
                        }
                        OKF(rc == SNMPERR_SUCCESS && vb_cnt == 2 &&
                            _t127_cap_send_len > 1200 &&
                            _t127_cap_send_len <= SNMP_MAX_MSG_SIZE,
                            ("_build_initial_pdu_packet SNMPv2c >484B first "
                             "varbind succeeds (%s, vb=%d, len=%d)",
                             mode_i == 0 ? "reverse" : "forward",
                             vb_cnt, _t127_cap_send_len));
                    } else {
                        OK(0, "allocated SNMPv2c >484B first varbind PDU");
                    }
                }
                /* Forward-mode retransmit via snmp_sess_timeout() > 2048B. */
                {
                    netsnmp_session r_tmpl;
                    netsnmp_transport *r_tr;
                    struct session_list *r_slp;
                    netsnmp_pdu *r_pdu;

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
                    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_REVERSE_ENCODE, 0);
#endif
                    r_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
                    if (r_tr) {
                        r_tr->sock = NETSNMP_INVALID_SOCKET;
                        r_tr->msgMaxSize = 4096;
                        r_tr->f_send = _t127_cap_send;
                        r_tr->f_close = _t127_cap_close;
                    }
                    snmp_sess_init(&r_tmpl);
                    r_tmpl.version = SNMP_VERSION_2c;
                    r_tmpl.community = v2_comm;
                    r_tmpl.community_len = 8;
                    r_tmpl.timeout = 1000;
                    r_tmpl.retries = 1;
                    r_tmpl.sndMsgMaxSize = 4096;
                    r_slp = r_tr ? snmp_sess_add(&r_tmpl, r_tr, NULL, NULL) :
                        NULL;
                    r_pdu = snmp_pdu_create(SNMP_MSG_GET);
                    if (r_slp && r_pdu) {
                        r_pdu->version = SNMP_VERSION_2c;
                        r_pdu->reqid = 1220;
                        r_pdu->msgMaxSize = 4096;
                        r_pdu->community = netsnmp_memdup(v2_comm, 8);
                        r_pdu->community_len = 8;
                        for (i = 0; i < 5; i++) {
                            oid o[10];

                            memcpy(o, b_oid_base, sizeof(b_oid_base));
                            o[9] = (oid)(i + 1);
                            snmp_pdu_add_variable(r_pdu, o, OID_LENGTH(o),
                                                  ASN_OCTET_STR, payload, 500);
                        }
                        _t127_cap_send_calls = 0;
                        _t127_cap_send_len = 0;
                        if (snmp_sess_send(r_slp, r_pdu) == 0) {
                            snmp_free_pdu(r_pdu);
                            OK(0, "sent >2048B forward SNMPv2c GET");
                        } else {
                            int first_len = _t127_cap_send_len;
                            struct timeval r_start, r_now;

                            netsnmp_get_monotonic_clock(&r_start);
                            _t127_cap_send_len = 0;
                            while (_t127_cap_send_calls < 2) {
#ifdef WIN32
                                Sleep(2);
#else
                                struct timeval rtv;

                                rtv.tv_sec = 0;
                                rtv.tv_usec = 2000;
                                select(0, NULL, NULL, NULL, &rtv);
#endif
                                snmp_sess_timeout(r_slp);
                                netsnmp_get_monotonic_clock(&r_now);
                                if ((r_now.tv_sec - r_start.tv_sec) * 1000000L +
                                    (r_now.tv_usec - r_start.tv_usec) >= 100000)
                                    break;
                            }
                            OKF(_t127_cap_send_calls == 2 &&
                                first_len > 2048 && first_len <= 4096 &&
                                _t127_cap_send_len == first_len,
                                ("snmp_sess_timeout retransmits >2048B forward "
                                 "PDU (calls=%d first=%d resend=%d)",
                                 _t127_cap_send_calls, first_len,
                                 _t127_cap_send_len));
                        }
                    } else {
                        if (r_pdu)
                            snmp_free_pdu(r_pdu);
                        OK(0, "setup forward >2048B retransmit test");
                    }
                    if (r_slp)
                        snmp_sess_close(r_slp);
                }
                snmp_sess_close(slp);
            } else {
                OK(0, "opened in-memory capture session for SNMPv2c");
            }
        }
#endif /* !NETSNMP_DISABLE_SNMPV2C */

#ifdef NETSNMP_USE_REVERSE_ASNENCODING
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_REVERSE_ENCODE, orig_rev);
#endif
    }

#if !defined(NETSNMP_DISABLE_SNMPV2C) || defined(NETSNMP_SECMOD_USM)
    /*
     * 4m. handle_disconnect_packet() guards NULL paramName, unlinks sinks,
     *     netsnmp_send_traps() advances safely via next_sink, and
     *     notifyTable_register_notifications() populates ss->paramName early.
     */
    {
        netsnmp_transport *t1_tr, *t2_tr;
        netsnmp_session t_tmpl, *t1_ss, *t2_ss;
#ifdef NETSNMP_DISABLE_SNMPV2C
        static u_char t_eng[] = { 0x80, 0x00, 0x1f, 0x88, 0x80, 0x0b };
        static char t_user[] = "t127trap";
#else
        static u_char t_comm[] = "public";
#endif
        int t_ver =
#ifndef NETSNMP_DISABLE_SNMPV2C
            SNMP_VERSION_2c;
#else
            SNMP_VERSION_3;
#endif
        int add1 = 0, add2 = 0;

        snmpd_free_trapsinks();
        snmp_sess_init(&t_tmpl);
        t_tmpl.version = t_ver;
        t_tmpl.callback = handle_disconnect_packet;
#ifndef NETSNMP_DISABLE_SNMPV2C
        t_tmpl.community = t_comm;
        t_tmpl.community_len = sizeof(t_comm) - 1;
#else
        t_tmpl.securityModel = SNMP_SEC_MODEL_USM;
        t_tmpl.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
        t_tmpl.securityName = t_user;
        t_tmpl.securityNameLen = strlen(t_user);
        t_tmpl.securityEngineID = t_eng;
        t_tmpl.securityEngineIDLen = sizeof(t_eng);
#endif
        t2_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
        t1_tr = SNMP_MALLOC_TYPEDEF(netsnmp_transport);
        if (t2_tr) {
            t2_tr->sock = NETSNMP_INVALID_SOCKET;
            t2_tr->msgMaxSize = 65507;
            t2_tr->f_send = _t127_trap_sink2_send;
            t2_tr->f_close = _t127_cap_close;
        }
        if (t1_tr) {
            t1_tr->sock = NETSNMP_INVALID_SOCKET;
            t1_tr->msgMaxSize = 65507;
            t1_tr->f_send = _t127_trap_self_disconnect_send;
            t1_tr->f_close = _t127_cap_close;
        }
        t2_ss = t2_tr ? snmp_add(&t_tmpl, t2_tr, NULL, NULL) : NULL;
        t1_ss = t1_tr ? snmp_add(&t_tmpl, t1_tr, NULL, NULL) : NULL;
        if (t2_ss && t1_ss) {
            add2 = add_trap_session(t2_ss, SNMP_MSG_TRAP2, 0, t_ver);
            add1 = add_trap_session(t1_ss, SNMP_MSG_TRAP2, 0, t_ver);
            _t127_trap_sink1_sends = 0;
            _t127_trap_sink2_sends = 0;
            _t127_trap_self_sess = t1_ss;
            if (add1 && add2)
                send_easy_trap(SNMP_TRAP_COLDSTART, 0);
            OKF(add1 && add2 && _t127_trap_sink1_sends == 1 &&
                _t127_trap_sink2_sends == 1 && _t127_trap_self_sess == NULL &&
                remove_trap_session(t1_ss) == 0,
                ("netsnmp_send_traps survives mid-loop sink unlink with NULL "
                 "paramName (s1=%d s2=%d)",
                 _t127_trap_sink1_sends, _t127_trap_sink2_sends));
            snmpd_free_trapsinks();
            if (snmp_sess_pointer(t1_ss) != NULL)
                snmp_close(t1_ss);
        } else {
            if (t1_ss)
                snmp_close(t1_ss);
            if (t2_ss)
                snmp_close(t2_ss);
            OK(0, "setup trap sink mid-loop disconnect test");
        }
    }
#endif /* !NETSNMP_DISABLE_SNMPV2C || NETSNMP_SECMOD_USM */

#if defined(USING_NOTIFICATION_SNMPNOTIFYTABLE_DATA_MODULE) && \
    defined(USING_NOTIFICATION_SNMPNOTIFYFILTERPROFILETABLE_DATA_MODULE) && \
    defined(USING_TARGET_SNMPTARGETADDRENTRY_DATA_MODULE) && \
    defined(USING_TARGET_SNMPTARGETPARAMSENTRY_DATA_MODULE) && \
    !defined(NETSNMP_DISABLE_SNMPV2C) && \
    defined(NETSNMP_TRANSPORT_TCP_DOMAIN) && !defined(WIN32)
    {
        netsnmp_transport *t_listener;
        struct sockaddr_in t_sin;
        socklen_t t_sinlen = sizeof(t_sin);

        snmpd_free_trapsinks();
        init_snmpTargetAddrEntry_data();
        init_snmpTargetParamsEntry_data();
        init_snmpNotifyTable_data();

        memset(&t_sin, 0, sizeof(t_sin));
        t_listener = netsnmp_tdomain_transport("tcp:127.0.0.1:0", 1, "tcp");
        if (t_listener &&
            getsockname(t_listener->sock, (struct sockaddr *)&t_sin,
                        &t_sinlen) == 0) {
            char port_s[16];
            netsnmp_session *early_ss;
            int t_cfd;

            snprintf(port_s, sizeof(port_s), "%u",
                     (unsigned)ntohs(t_sin.sin_port));
            early_ss = netsnmp_create_v1v2_notification_session(
                "tcp:127.0.0.1", port_s, "public", NULL, SNMP_VERSION_2c,
                SNMP_MSG_TRAP2, "t127early", "t127tag", NULL);
            t_cfd = t_listener->f_accept(t_listener);
            if (early_ss && t_cfd >= 0) {
                int early_populated = (early_ss->paramName != NULL &&
                                       strcmp(early_ss->paramName,
                                              "t127early") == 0);
                int addr_before = (get_addrForName2("t127early", 9) != NULL &&
                                   get_notifyTable2("t127early", 9) != NULL);
                int step;

                close(t_cfd);
                t_cfd = -1;
                for (step = 0; step < 6 && snmp_sess_pointer(early_ss) != NULL;
                     step++) {
                    fd_set fdset;
                    struct timeval tv;
                    int numfds = 0, block = 1;

                    FD_ZERO(&fdset);
                    snmp_select_info(&numfds, &fdset, &tv, &block);
                    if (snmp_sess_pointer(early_ss) == NULL)
                        break;
                    tv.tv_sec = 0;
                    tv.tv_usec = 50000;
                    if (numfds > 0 &&
                        select(numfds, &fdset, NULL, NULL, &tv) > 0)
                        snmp_read(&fdset);
                }
                send_easy_trap(SNMP_TRAP_COLDSTART, 0);
                OKF(early_populated && addr_before &&
                    get_addrForName2("t127early", 9) == NULL &&
                    get_notifyTable2("t127early", 9) == NULL &&
                    snmp_sess_pointer(early_ss) == NULL,
                    ("early TCP trap disconnect cleans notify tables and "
                     "prevents UAF (pop=%d addr=%d)",
                     early_populated, addr_before));
            } else {
                OK(0, "setup early TCP trap disconnect notify test");
                if (t_cfd >= 0)
                    close(t_cfd);
                if (early_ss && snmp_sess_pointer(early_ss) != NULL)
                    snmp_close(early_ss);
            }
        } else {
            OK(0, "opened TCP listener for early trap disconnect test");
        }
        if (t_listener) {
            t_listener->f_close(t_listener);
            netsnmp_transport_free(t_listener);
        }
        shutdown_snmpNotifyTable_data();
        shutdown_snmpTargetAddrEntry_data();
        shutdown_snmpTargetParamsEntry_data();
        snmpd_free_trapsinks();
    }
#endif

    snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                             SNMPD_CALLBACK_ACM_CHECK,
                             _t127_acm_callback, NULL, 0);
    snmp_shutdown("T127check_acm");
    shutdown_agent();
    SOCK_CLEANUP;
