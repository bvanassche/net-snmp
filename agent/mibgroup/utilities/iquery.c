/*
 * Portions of this file are copyrighted by:
 * Copyright (c) 2016 VMware, Inc. All rights reserved.
 * Use is subject to license terms specified in the COPYING file
 * distributed with the Net-SNMP package.
 */
#include <net-snmp/net-snmp-config.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/library/snmpCallbackDomain.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#include "agent_global_vars.h"
#include "agentx/subagent.h"
#include "utilities/iquery.h"

netsnmp_feature_child_of(iquery_all, libnetsnmpmibs);
netsnmp_feature_child_of(iquery, iquery_all);
netsnmp_feature_child_of(iquery_community_session, iquery_all);
netsnmp_feature_child_of(iquery_pdu_session, iquery_all);

netsnmp_feature_require(query_set_default_session);

#ifndef NETSNMP_FEATURE_REMOVE_IQUERY

void
netsnmp_parse_iquerySecLevel(const char *token, char *line)
{
    int secLevel;

#ifndef NETSNMP_FEATURE_REMOVE_RUNTIME_DISABLE_VERSION
    if (netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                               NETSNMP_DS_LIB_DISABLE_V3)) {
        netsnmp_config_error("SNMPv3 disabled");
    } else
#endif
    if ((secLevel = parse_secLevel_conf( token, line )) >= 0 ) {
        netsnmp_ds_set_int(NETSNMP_DS_APPLICATION_ID,
                           NETSNMP_DS_AGENT_INTERNAL_SECLEVEL, secLevel);
    } else {
	netsnmp_config_error("Unknown security level: %s", line);
    }
}

void
netsnmp_parse_iqueryVersion(const char *token, char *line)
{
#ifndef NETSNMP_DISABLE_SNMPV1
    if (!strcmp( line, "1" )
#ifndef NETSNMP_FEATURE_REMOVE_RUNTIME_DISABLE_VERSION
        && !netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                NETSNMP_DS_LIB_DISABLE_V1)
#endif
        )
        netsnmp_ds_set_int(NETSNMP_DS_APPLICATION_ID,
                           NETSNMP_DS_AGENT_INTERNAL_VERSION, SNMP_VERSION_1);
    else 
#endif
#ifndef NETSNMP_DISABLE_SNMPV2C
        if ((!strcmp( line, "2"  ) || !strcasecmp( line, "2c" ))
#ifndef NETSNMP_FEATURE_REMOVE_RUNTIME_DISABLE_VERSION
            && !netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_DISABLE_V2c)
#endif
            )
        netsnmp_ds_set_int(NETSNMP_DS_APPLICATION_ID,
                           NETSNMP_DS_AGENT_INTERNAL_VERSION, SNMP_VERSION_2c);
    else 
#endif
         if (!strcmp( line, "3" )
#ifndef NETSNMP_FEATURE_REMOVE_RUNTIME_DISABLE_VERSION
             && !netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                        NETSNMP_DS_LIB_DISABLE_V3)
#endif
             )
        netsnmp_ds_set_int(NETSNMP_DS_APPLICATION_ID,
                           NETSNMP_DS_AGENT_INTERNAL_VERSION, SNMP_VERSION_3);
    else {
	netsnmp_config_error("Unknown/disabled version: %s", line);
    }
}

  /*
   * Set up a default session for running internal queries.
   * This needs to be done before the config files are read,
   *  so that it is available for "monitor" directives...
   */
int
_init_default_iquery_session( int majorID, int minorID,
                              void *serverargs, void *clientarg)
{
    char *secName = netsnmp_ds_get_string(NETSNMP_DS_APPLICATION_ID,
                                          NETSNMP_DS_AGENT_INTERNAL_SECNAME);
    if (secName)
        netsnmp_query_set_default_session(
             netsnmp_iquery_user_session(secName));
    return SNMPERR_SUCCESS;
}

  /*
   * ... Unfortunately, the internal engine ID is not set up
   * until later, so this default session is incomplete.
   * The resulting engineID probe runs into problems,
   * causing the very first internal query to time out.
   *   Updating the default session with the internal engineID
   * once it has been set, fixes this problem.
   */
int
_tweak_default_iquery_session( int majorID, int minorID,
                              void *serverargs, void *clientarg)
{
    u_char eID[SNMP_MAXBUF_SMALL];
    size_t elen;
    netsnmp_session *s = netsnmp_query_get_default_session_unchecked();

    if ( s && s->securityEngineIDLen == 0 ) {
        elen = snmpv3_get_engineID(eID, sizeof(eID));
        free(s->securityEngineID);
        s->securityEngineID = netsnmp_memdup(eID, elen);
        s->securityEngineIDLen = elen;
    }
    return SNMPERR_SUCCESS;
}

void init_iquery(void){
    char *type = netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID, 
                                       NETSNMP_DS_LIB_APPTYPE);
    netsnmp_ds_register_premib(ASN_OCTET_STR, type, "agentSecName",
                               NETSNMP_DS_APPLICATION_ID,
                               NETSNMP_DS_AGENT_INTERNAL_SECNAME);
    netsnmp_ds_register_premib(ASN_OCTET_STR, type, "iquerySecName",
                               NETSNMP_DS_APPLICATION_ID,
                               NETSNMP_DS_AGENT_INTERNAL_SECNAME);

    snmpd_register_config_handler("iqueryVersion",
                                   netsnmp_parse_iqueryVersion, NULL,
                                   "1 | 2c | 3");
    snmpd_register_config_handler("iquerySecLevel",
                                   netsnmp_parse_iquerySecLevel, NULL,
                                   "noAuthNoPriv | authNoPriv | authPriv");

    /*
     * Set defaults
     */
    netsnmp_ds_set_int(NETSNMP_DS_APPLICATION_ID,
                       NETSNMP_DS_AGENT_INTERNAL_VERSION, SNMP_VERSION_3);
    netsnmp_ds_set_int(NETSNMP_DS_APPLICATION_ID,
                       NETSNMP_DS_AGENT_INTERNAL_SECLEVEL, SNMP_SEC_LEVEL_AUTHNOPRIV);

    snmp_register_callback(SNMP_CALLBACK_LIBRARY, 
                           SNMP_CALLBACK_POST_PREMIB_READ_CONFIG,
                           _init_default_iquery_session, NULL);
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, 
                           SNMP_CALLBACK_POST_READ_CONFIG,
                           _tweak_default_iquery_session, NULL);
}

    /**************************
     *
     *  APIs to construct an "internal query" session
     *
     **************************/

static netsnmp_session *
_iquery_session(const char *secName, size_t secNameLen,
                const char *community, size_t communityLen,
                const char *contextName, size_t contextNameLen,
                int version, int secModel, int secLevel,
                const u_char *engineID, size_t engIDLen)
{
    /*
     * This routine creates a completely new session every time.
     * It might be worth keeping track of which 'secNames' already
     * have iquery sessions created, and re-using the appropriate one.
     */
    netsnmp_session *ss = NULL;

    NETSNMP_RUNTIME_PROTOCOL_CHECK(version, unsupported_version);

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
    ss = netsnmp_callback_open(callback_master_num, NULL, NULL, NULL);
    if (ss) {
        ss->version       = version;
        ss->securityModel = secModel;
        ss->securityLevel = secLevel;
        ss->timeout       = 5000000;
        SNMP_FREE(ss->securityEngineID);
        if (engineID && engIDLen > 0) {
            ss->securityEngineID = netsnmp_memdup(engineID, engIDLen);
            if (!ss->securityEngineID)
                goto fail;
            ss->securityEngineIDLen = engIDLen;
        } else {
            ss->securityEngineIDLen = 0;
        }
        SNMP_FREE(ss->securityName);
        if (secName) {
            ss->securityName = netsnmp_memdup_nt(secName, secNameLen,
                                                 &ss->securityNameLen);
            if (!ss->securityName)
                goto fail;
        } else {
            ss->securityNameLen = 0;
        }
        SNMP_FREE(ss->contextName);
        if (contextName) {
            ss->contextName = netsnmp_memdup_nt(contextName, contextNameLen,
                                                &ss->contextNameLen);
            if (!ss->contextName)
                goto fail;
        } else {
            ss->contextNameLen = 0;
        }
        if (version != SNMP_VERSION_3) {
            SNMP_FREE(ss->community);
            if (community && communityLen > 0) {
                ss->community = netsnmp_memdup(community, communityLen);
                if (!ss->community)
                    goto fail;
                ss->community_len = communityLen;
            } else {
                ss->community_len = 0;
            }
        }
        ss->myvoid = (void *)netsnmp_check_outstanding_agent_requests;
        ss->flags |= SNMP_FLAGS_RESP_CALLBACK | SNMP_FLAGS_DONT_PROBE;
    }
#endif

#ifndef NETSNMP_FEATURE_REMOVE_RUNTIME_DISABLE_VERSION
  unsupported_version:
#endif
    return ss;

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
fail:
    snmp_close(ss);
    return NULL;
#endif
}

#ifndef NETSNMP_FEATURE_REMOVE_IQUERY_PDU_SESSION
netsnmp_session *netsnmp_iquery_pdu_session(netsnmp_pdu* pdu) {
    size_t sec_name_len;

    if (!pdu || NETSNMP_RUNTIME_PROTOCOL_SKIP(pdu->version))
       return NULL;
    if ((!pdu->contextName && pdu->contextNameLen > 0) ||
        (!pdu->securityEngineID && pdu->securityEngineIDLen > 0))
       return NULL;
    if (pdu->version == SNMP_VERSION_3) {
        if (!pdu->securityName && pdu->securityNameLen > 0)
            return NULL;
        sec_name_len = pdu->securityNameLen;
        if (sec_name_len == 0 && pdu->securityName &&
            pdu->securityName[0] != '\0')
            sec_name_len = strlen(pdu->securityName);
        return _iquery_session(pdu->securityName,
                               sec_name_len,
                               NULL, 0,
                               pdu->contextName,
                               pdu->contextNameLen,
                               pdu->version,
                               pdu->securityModel,
                               pdu->securityLevel,
                               pdu->securityEngineID,
                               pdu->securityEngineIDLen);
    } else {
        if (!pdu->community && pdu->community_len > 0)
            return NULL;
        if (!pdu->securityName && pdu->securityNameLen > 0)
            return NULL;
        sec_name_len = pdu->securityNameLen;
        if (sec_name_len == 0 && pdu->securityName &&
            pdu->securityName[0] != '\0')
            sec_name_len = strlen(pdu->securityName);
        return _iquery_session(pdu->securityName,
                               sec_name_len,
                               (const char *) pdu->community,
                               pdu->community_len,
                               pdu->contextName,
                               pdu->contextNameLen,
                               pdu->version,
                               pdu->securityModel > 0 ? pdu->securityModel
                                                      : pdu->version + 1,
                               SNMP_SEC_LEVEL_NOAUTH,
                               pdu->securityEngineID,
                               pdu->securityEngineIDLen);
    }
}
#endif /* NETSNMP_FEATURE_REMOVE_IQUERY_PDU_SESSION */

netsnmp_session *netsnmp_iquery_user_session(char* secName){
    u_char eID[SNMP_MAXBUF_SMALL];
    size_t elen = snmpv3_get_engineID(eID, sizeof(eID));

    return netsnmp_iquery_session( secName, 
                           SNMP_VERSION_3,
                           SNMP_SEC_MODEL_USM,
                           SNMP_SEC_LEVEL_AUTHNOPRIV, eID, elen);
}

#ifndef NETSNMP_FEATURE_REMOVE_IQUERY_COMMUNITY_SESSION
netsnmp_session *netsnmp_iquery_community_session( char* community, int version ) { 
    u_char eID[SNMP_MAXBUF_SMALL];
    size_t elen = snmpv3_get_engineID(eID, sizeof(eID));

    return netsnmp_iquery_session( community, version, version+1,
                           SNMP_SEC_LEVEL_NOAUTH, eID, elen);
}
#endif /* NETSNMP_FEATURE_REMOVE_IQUERY_COMMUNITY_SESSION */

netsnmp_session *netsnmp_iquery_session(char* secName,   int   version,
                                        int   secModel,  int   secLevel,
                                       u_char* engineID, size_t engIDLen) {
    size_t len;

    if (!secName)
        return NULL;

    len = strlen(secName);
    if (version == SNMP_VERSION_3)
        return _iquery_session(secName, len, NULL, 0, NULL, 0,
                               version, secModel, secLevel, engineID, engIDLen);
    return _iquery_session(secName, len, secName, len, NULL, 0,
                           version, secModel, secLevel, engineID, engIDLen);
}

void
netsnmp_iquery_close_session(netsnmp_session **sessp)
{
    if (sessp && *sessp) {
        if (*sessp != netsnmp_query_get_default_session_unchecked())
            snmp_close(*sessp);
        *sessp = NULL;
    }
}

#ifndef NETSNMP_FEATURE_REMOVE_IQUERY_PDU_SESSION
#define IQUERY_STAGED_SESSION "iquery_staged_session"

static void
_iquery_free_staged_session(void *ptr)
{
    netsnmp_session **holder = ptr;

    if (*holder)
        snmp_close(*holder);
    free(holder);
}

/*
 * Whether an earlier request already has a session for the same row. The first
 * two indexes of all tables that use these sessions are the owner and the name.
 */
static int
_iquery_row_has_session(netsnmp_request_info *requests,
                        netsnmp_request_info *request,
                        netsnmp_table_request_info *tinfo)
{
    netsnmp_request_info *r;

    if (!tinfo)
        return 0;
    for (r = requests; r && r != request; r = r->next) {
        netsnmp_table_request_info  *ti;
        const netsnmp_variable_list *v1, *v2;
        netsnmp_session            **holder;

        holder = netsnmp_request_get_list_data(r, IQUERY_STAGED_SESSION);
        if (!holder || !*holder)
            continue;
        ti = netsnmp_extract_table_info(r);
        if (!ti)
            continue;
        v1 = ti->indexes;
        v2 = tinfo->indexes;
        while (v1 && v2) {
            if (v1->type != v2->type || v1->val_len != v2->val_len ||
                (v1->val_len > 0 &&
                 (!v1->val.string || !v2->val.string ||
                  memcmp(v1->val.string, v2->val.string, v1->val_len) != 0)))
                break;
            v1 = v1->next_variable;
            v2 = v2->next_variable;
        }
        if (!v1 && !v2)
            return 1;
    }
    return 0;
}

/*
 * Creates the sessions that netsnmp_iquery_update_pdu_session() needs. Must be
 * called from MODE_SET_ACTION such that a failure can be reported to the
 * manager. Sessions that are not used are closed when the request data is
 * freed. No session is created for rows that are being destroyed. If create_only
 * is set, sessions are only created for rows that are being created.
 * status_col is the number of the RowStatus column or 0 if there is none.
 * Only the first request for a row gets a session. The other requests for that
 * row are marked with a NULL session. Returns 0 and sets a request error upon
 * failure.
 */
int
netsnmp_iquery_stage_pdu_sessions(netsnmp_agent_request_info *reqinfo,
                                  netsnmp_request_info *requests,
                                  unsigned int status_col, int create_only)
{
    netsnmp_pdu          *pdu = reqinfo->asp ? reqinfo->asp->pdu : NULL;
    netsnmp_request_info *request;

    if (!pdu)
        return 1;
    for (request = requests; request; request = request->next) {
        netsnmp_table_request_info *tinfo;
        netsnmp_data_list          *node = NULL;
        netsnmp_session           **holder;
        long                        status = RS_NOTREADY;
        int                         shared;

        if (request->processed ||
            netsnmp_request_get_list_data(request, IQUERY_STAGED_SESSION))
            continue;
        tinfo = netsnmp_extract_table_info(request);
        if (status_col && tinfo && tinfo->colnum == status_col &&
            request->requestvb && request->requestvb->type == ASN_INTEGER &&
            request->requestvb->val.integer)
            status = *request->requestvb->val.integer;
        if (create_only ? status != RS_CREATEANDGO && status != RS_CREATEANDWAIT :
            status == RS_DESTROY)
            continue;
        shared = _iquery_row_has_session(requests, request, tinfo);
        holder = calloc(1, sizeof(*holder));
        if (holder && !shared)
            *holder = netsnmp_iquery_pdu_session(pdu);
        if (holder && (*holder || shared))
            node = netsnmp_create_data_list(IQUERY_STAGED_SESSION, holder,
                                            _iquery_free_staged_session);
        if (!node) {
            if (holder)
                _iquery_free_staged_session(holder);
            netsnmp_set_request_error(reqinfo, request,
                                      SNMP_ERR_RESOURCEUNAVAILABLE);
            return 0;
        }
        netsnmp_request_add_list_data(request, node);
    }
    return 1;
}

void
netsnmp_iquery_update_pdu_session(netsnmp_request_info *request,
                                  netsnmp_session **sessp, netsnmp_pdu *pdu,
                                  long *flags, long own_flag,
                                  long no_owner_flag)
{
    netsnmp_session **holder, *new_sess = NULL;

    if (!sessp)
        return;
    if (pdu && (pdu->flags & UCD_MSG_FLAG_ALWAYS_IN_VIEW) &&
        flags && !(*flags & (own_flag | no_owner_flag)) &&
        *sessp != NULL &&
        *sessp != netsnmp_query_get_default_session_unchecked()) {
        return;
    }
    holder = request ?
        netsnmp_request_get_list_data(request, IQUERY_STAGED_SESSION) : NULL;
    if (holder) {
        /* An earlier request of the same PDU already updated this row. */
        if (!*holder)
            return;
        new_sess = *holder;
        *holder = NULL;
    }
    if (!new_sess)
        new_sess = netsnmp_iquery_pdu_session(pdu);
    if (!flags || (*flags & own_flag))
        netsnmp_iquery_close_session(sessp);
    if (flags)
        *flags &= ~own_flag;
    *sessp = new_sess;
    if (flags) {
        if (new_sess) {
            *flags |= own_flag;
            *flags &= ~no_owner_flag;
        } else {
            *flags |= no_owner_flag;
        }
    }
}
#endif /* NETSNMP_FEATURE_REMOVE_IQUERY_PDU_SESSION */

int
netsnmp_iquery_same_caller(const netsnmp_session *a, const netsnmp_session *b)
{
    if (!a || !b)
        return 0;
    if (a->version != b->version ||
        a->securityModel != b->securityModel ||
        a->securityLevel != b->securityLevel ||
        a->securityNameLen != b->securityNameLen ||
        a->community_len != b->community_len ||
        a->contextNameLen != b->contextNameLen)
        return 0;
    if (a->securityNameLen > 0 &&
        (!a->securityName || !b->securityName ||
         memcmp(a->securityName, b->securityName, a->securityNameLen) != 0))
        return 0;
    if (a->community_len > 0 &&
        (!a->community || !b->community ||
         memcmp(a->community, b->community, a->community_len) != 0))
        return 0;
    if (a->contextNameLen > 0 &&
        (!a->contextName || !b->contextName ||
         memcmp(a->contextName, b->contextName, a->contextNameLen) != 0))
        return 0;
    if (a->version == SNMP_VERSION_3) {
        if (a->securityEngineIDLen != b->securityEngineIDLen)
            return 0;
        if (a->securityEngineIDLen > 0 &&
            (!a->securityEngineID || !b->securityEngineID ||
             memcmp(a->securityEngineID, b->securityEngineID,
                    a->securityEngineIDLen) != 0))
            return 0;
    }
    return 1;
}

int
netsnmp_iquery_pdu_matches_session(const netsnmp_pdu *pdu,
                                   const netsnmp_session *sess)
{
    size_t sec_name_len;
    int    sec_model;
    int    sec_level;

    if (!pdu || !sess || pdu->version != sess->version)
        return 0;
    if (pdu->version == SNMP_VERSION_3) {
        sec_model = pdu->securityModel;
        sec_level = pdu->securityLevel;
    } else {
        sec_model = pdu->securityModel > 0 ? pdu->securityModel
                                           : pdu->version + 1;
        sec_level = SNMP_SEC_LEVEL_NOAUTH;
    }
    if (sec_model != sess->securityModel || sec_level != sess->securityLevel)
        return 0;
    sec_name_len = pdu->securityNameLen;
    if (sec_name_len == 0 && pdu->securityName &&
        pdu->securityName[0] != '\0')
        sec_name_len = strlen(pdu->securityName);
    if (sec_name_len != sess->securityNameLen)
        return 0;
    if (sec_name_len > 0 &&
        (!pdu->securityName || !sess->securityName ||
         memcmp(pdu->securityName, sess->securityName, sec_name_len) != 0))
        return 0;
    if (pdu->version != SNMP_VERSION_3) {
        if (pdu->community_len != sess->community_len)
            return 0;
        if (pdu->community_len > 0 &&
            (!pdu->community || !sess->community ||
             memcmp(pdu->community, sess->community,
                    pdu->community_len) != 0))
            return 0;
    }
    if (pdu->contextNameLen != sess->contextNameLen)
        return 0;
    if (pdu->contextNameLen > 0 &&
        (!pdu->contextName || !sess->contextName ||
         memcmp(pdu->contextName, sess->contextName,
                pdu->contextNameLen) != 0))
        return 0;
    if (pdu->version == SNMP_VERSION_3) {
        if (pdu->securityEngineIDLen != sess->securityEngineIDLen)
            return 0;
        if (pdu->securityEngineIDLen > 0 &&
            (!pdu->securityEngineID || !sess->securityEngineID ||
             memcmp(pdu->securityEngineID, sess->securityEngineID,
                    pdu->securityEngineIDLen) != 0))
            return 0;
    }
    return 1;
}

int
netsnmp_iquery_caller_authorized(const netsnmp_pdu *pdu,
                                 const netsnmp_session *sess,
                                 long flags, long def_flag,
                                 long no_owner_flag)
{
    if (!pdu || (pdu->flags & UCD_MSG_FLAG_ALWAYS_IN_VIEW))
        return 1;
    if (flags & no_owner_flag)
        return 0;
    if (flags & def_flag)
        sess = netsnmp_query_get_default_session_unchecked();
    return netsnmp_iquery_pdu_matches_session(pdu, sess);
}

char *
netsnmp_iquery_store_session(char *cptr, const char *end,
                             const netsnmp_session *ss)
{
    const char *name;
    size_t      name_len;
    const char *eid;
    size_t      eid_len;
    const char *secname;
    size_t      secname_len;
    const char *ctxname;
    size_t      ctxname_len;

    if (!cptr || !end || !ss || cptr > end)
        return cptr;

    cptr = read_config_store_data2_long(cptr, (size_t)(end - cptr),
                                        ss->version);
    cptr = read_config_store_data2_long(cptr,
                                        (cptr && cptr <= end) ?
                                        (size_t)(end - cptr) : 0,
                                        ss->securityModel);
    cptr = read_config_store_data2_long(cptr,
                                        (cptr && cptr <= end) ?
                                        (size_t)(end - cptr) : 0,
                                        ss->securityLevel);
    if (ss->version == SNMP_VERSION_3) {
        name = ss->securityName ? ss->securityName : "";
        name_len = ss->securityName ? ss->securityNameLen : 0;
    } else {
        name = ss->community ? (const char *)ss->community : "";
        name_len = ss->community ? ss->community_len : 0;
    }
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   (cptr && cptr <= end) ?
                                   (size_t)(end - cptr) : 0, &name, &name_len);
    eid = ss->securityEngineID ? (const char *)ss->securityEngineID : "";
    eid_len = ss->securityEngineID ? ss->securityEngineIDLen : 0;
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   (cptr && cptr <= end) ?
                                   (size_t)(end - cptr) : 0, &eid, &eid_len);
    secname = (ss->version != SNMP_VERSION_3 && ss->securityName)
        ? ss->securityName : "";
    secname_len = (ss->version != SNMP_VERSION_3 && ss->securityName)
        ? ss->securityNameLen : 0;
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   (cptr && cptr <= end) ?
                                   (size_t)(end - cptr) : 0,
                                   &secname, &secname_len);
    ctxname = ss->contextName ? ss->contextName : "";
    ctxname_len = ss->contextName ? ss->contextNameLen : 0;
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   (cptr && cptr <= end) ?
                                   (size_t)(end - cptr) : 0,
                                   &ctxname, &ctxname_len);
    return cptr;
}

static int
_iquery_read_long(char **linep, long *val)
{
    char *tok, *endp = NULL;
    long  parsed;

    if (!linep || !*linep || !val)
        return 0;
    tok = skip_white(*linep);
    if (!tok ||
        !(isdigit((unsigned char)*tok) ||
          (*tok == '-' && isdigit((unsigned char)tok[1]))))
        return 0;
    errno = 0;
    parsed = strtol(tok, &endp, 10);
    if (errno != 0 || endp == tok ||
        (*endp != '\0' && !isspace((unsigned char)*endp)) ||
        parsed < INT_MIN || parsed > INT_MAX)
        return 0;
    *val = parsed;
    *linep = skip_white(endp);
    return 1;
}

char *
netsnmp_iquery_parse_session(char *line, netsnmp_session **sessp,
                             long *flags, long own_flag, long no_owner_flag)
{
    long             version = -1, secModel = -1, secLevel = -1;
    char            *name = NULL;
    size_t           name_len = 0;
    u_char          *eid = NULL;
    size_t           eid_len = 0;
    char            *secname = NULL;
    size_t           secname_len = 0;
    char            *ctxname = NULL;
    size_t           ctxname_len = 0;
    netsnmp_session *ss = NULL;

    if (!sessp)
        return NULL;
    if (!flags || (*flags & own_flag))
        netsnmp_iquery_close_session(sessp);
    else
        *sessp = NULL;
    if (flags)
        *flags &= ~own_flag;

    if (!line || !*line)
        goto no_owner;

    if (!_iquery_read_long(&line, &version))
        goto no_owner;
    if (!_iquery_read_long(&line, &secModel))
        goto no_owner;
    if (!_iquery_read_long(&line, &secLevel))
        goto no_owner;
    if (!line)
        goto no_owner;
    line = read_config_read_data(ASN_OCTET_STR, line, &name, &name_len);
    if (!line || !name)
        goto no_owner;
    line = read_config_read_data(ASN_OCTET_STR, line, &eid, &eid_len);
    if (!eid)
        goto no_owner;
    if (line)
        line = skip_white(line);
    if (line && *line) {
        line = read_config_read_data(ASN_OCTET_STR, line,
                                     &secname, &secname_len);
        if (!secname)
            goto no_owner;
        if (line)
            line = skip_white(line);
        if (line && *line) {
            line = read_config_read_data(ASN_OCTET_STR, line,
                                         &ctxname, &ctxname_len);
            if (!ctxname)
                goto no_owner;
        }
    }
    if (line)
        line = skip_white(line);
    if (line && *line)
        goto no_owner;

#ifndef NETSNMP_DISABLE_SNMPV3
    if (version == SNMP_VERSION_3) {
        if (secModel <= 0 ||
            secLevel < SNMP_SEC_LEVEL_NOAUTH ||
            secLevel > SNMP_SEC_LEVEL_AUTHPRIV ||
            (name_len == 0 && secModel != SNMP_SEC_MODEL_TSM))
            goto no_owner;
        ss = _iquery_session(name, name_len, NULL, 0,
                             ctxname, ctxname_len,
                             (int)version, (int)secModel,
                             (int)secLevel, eid, eid_len);
    } else
#endif
    if (
#ifndef NETSNMP_DISABLE_SNMPV1
               version == SNMP_VERSION_1 ||
#endif
#ifndef NETSNMP_DISABLE_SNMPV2C
               version == SNMP_VERSION_2c ||
#endif
               0) {
        if (secModel != version + 1 || secLevel != SNMP_SEC_LEVEL_NOAUTH ||
            (name_len == 0 && (!secname || secname_len == 0)))
            goto no_owner;
        ss = _iquery_session((secname && secname_len > 0) ? secname : NULL,
                             (secname && secname_len > 0) ? secname_len : 0,
                             name, name_len, ctxname, ctxname_len,
                             (int)version, (int)secModel,
                             (int)secLevel, eid, eid_len);
    } else {
        goto no_owner;
    }

    free(name);
    free(eid);
    free(secname);
    free(ctxname);
    if (!ss) {
        if (flags)
            *flags |= no_owner_flag;
        return line;
    }
    *sessp = ss;
    if (flags) {
        *flags |= own_flag;
        *flags &= ~no_owner_flag;
    }
    return line;

no_owner:
    free(name);
    free(eid);
    free(secname);
    free(ctxname);
    if (flags)
        *flags |= no_owner_flag;
    return line;
}

#else /* NETSNMP_FEATURE_REMOVE_IQUERY */
netsnmp_feature_unused(iquery);
#endif /* NETSNMP_FEATURE_REMOVE_IQUERY */

