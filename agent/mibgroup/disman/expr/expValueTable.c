/*
 * DisMan Expression MIB:
 *    Implementation of the expValueTable MIB interface
 * See 'expValue.c' for active evaluation of expressions.
 *
 *  (Based roughly on mib2c.raw-table.conf output)
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/library/snmpCallbackDomain.h>
#include "expValue.h"
#include "expValueTable.h"

static Netsnmp_Node_Handler expValueTable_handler;
static netsnmp_handler_registration *value_table_reg;

/** Initializes the expValueTable module */
void
init_expValueTable(void)
{
    static oid  expValueTable_oid[]   = { 1, 3, 6, 1, 2, 1, 90, 1, 3, 1 };
    size_t      expValueTable_oid_len = OID_LENGTH(expValueTable_oid);
    netsnmp_handler_registration    *reg;
    netsnmp_table_registration_info *table_info;
    int         rc;

    if (value_table_reg)
        return;

    reg = netsnmp_create_handler_registration("expValueTable",
                                              expValueTable_handler,
                                              expValueTable_oid,
                                              expValueTable_oid_len,
                                              HANDLER_CAN_RONLY);
    if (!reg)
        return;

    table_info = SNMP_MALLOC_TYPEDEF(netsnmp_table_registration_info);
    if (!table_info) {
        netsnmp_handler_registration_free(reg);
        return;
    }
    netsnmp_table_helper_add_indexes(table_info,
                                     ASN_OCTET_STR, /* expExpressionOwner */
                                     ASN_OCTET_STR, /* expExpressionName  */
                                                    /* expValueInstance   */
                                     ASN_PRIV_IMPLIED_OBJECT_ID,
                                     0);

    table_info->min_column = COLUMN_EXPVALUECOUNTER32VAL;
    table_info->max_column = COLUMN_EXPVALUECOUNTER64VAL;

    rc = netsnmp_register_table(reg, table_info);
    if (rc != SNMPERR_SUCCESS) {
        snmp_log(LOG_ERR,
                 "init_expValueTable: netsnmp_register_table() returned %d\n",
                 rc);
        netsnmp_table_registration_info_free(table_info);
        return;
    }
    netsnmp_handler_owns_table_info(
        netsnmp_find_handler_by_name(reg, TABLE_HANDLER_NAME));
    value_table_reg = reg;
    DEBUGMSGTL(("disman:expr:init", "Expression Value Table\n"));
}

void
shutdown_expValueTable(void)
{
    if (value_table_reg) {
        netsnmp_unregister_table(value_table_reg);
        value_table_reg = NULL;
    }
}

static int
_expValueTable_cmpStrIdx(const char *a, size_t alen,
                         const u_char *b, size_t blen)
{
    if (alen != blen)
        return alen < blen ? -1 : 1;
    if (alen == 0)
        return 0;
    return memcmp(a, b, alen);
}

static int
_expValueTable_cmpExprIdx(const struct expExpression *exp,
                          const u_char *owner, size_t olen,
                          const u_char *name, size_t nlen)
{
    int cmp;

    cmp = _expValueTable_cmpStrIdx(exp->expOwner, strlen(exp->expOwner),
                                   owner, olen);
    if (cmp != 0)
        return cmp;
    return _expValueTable_cmpStrIdx(exp->expName, strlen(exp->expName),
                                    name, nlen);
}

static struct expExpression *
_expValueTable_advanceExpr(struct expExpression *exp, const char *cur_owner,
                           const char *cur_name)
{
    expExpression_release(exp);
    return expExpression_getNextEntry(cur_owner, cur_name);
}

static int
_expValueTable_cmpStrRawOid(const char *s, size_t slen,
                            const oid *raw, size_t raw_len, int *truncated)
{
    size_t i;
    oid rlen;

    *truncated = 0;
    if (raw_len == 0) {
        *truncated = 1;
        return 1;
    }
    rlen = raw[0];
    if (slen < rlen)
        return -1;
    if (slen > rlen)
        return 1;
    for (i = 0; i < slen; i++) {
        if (1 + i >= raw_len) {
            *truncated = 1;
            return 1;
        }
        if ((oid)(unsigned char)s[i] != raw[1 + i])
            return ((oid)(unsigned char)s[i] < raw[1 + i]) ? -1 : 1;
    }
    return 0;
}

static int
_expValueTable_cmpExprRaw(const struct expExpression *exp,
                          const oid *raw, size_t raw_len, size_t *inst_off)
{
    size_t olen = strlen(exp->expOwner);
    size_t nlen = strlen(exp->expName);
    size_t off;
    int cmp, trunc;

    if (raw_len == 0)
        return 1;
    cmp = _expValueTable_cmpStrRawOid(exp->expOwner, olen, raw, raw_len, &trunc);
    if (cmp != 0 || trunc)
        return cmp ? cmp : 1;
    off = 1 + olen;
    cmp = _expValueTable_cmpStrRawOid(exp->expName, nlen,
                                     raw + off, raw_len - off, &trunc);
    if (cmp != 0 || trunc)
        return cmp ? cmp : 1;
    *inst_off = off + 1 + nlen;
    return 0;
}

static netsnmp_variable_list *
_expValueTable_getEntry_impl(netsnmp_variable_list *indexes,
                             const oid *raw, size_t raw_len,
                             int mode, unsigned int colnum)
{
    struct expExpression  *exp;
    netsnmp_variable_list *res = NULL, *vp, *vp2;
    oid    nullInstance[] = { 0, 0, 0 };
    oid    cur_sfx[MAX_OID_LEN];
    oid    inst_buf[MAX_OID_LEN];
    char   owner_buf[EXP_STR1_LEN + 1];
    char   name_buf[EXP_STR1_LEN + 1];
    char   cur_owner[EXP_STR1_LEN + 1];
    char   cur_name[EXP_STR1_LEN + 1];
    size_t olen, nlen, len, cur_sfx_len = 0;
    int    plen, at_start = 0;
    unsigned int type = colnum - 1; /* column object subIDs and type
                                       enumerations are off by one. */

    if (!indexes || !indexes->next_variable ||
        !indexes->next_variable->next_variable) {
        return NULL;
    }

    olen = indexes->val_len;
    nlen = indexes->next_variable->val_len;
    if ((olen > 0 && !indexes->val.string) ||
        (nlen > 0 && !indexes->next_variable->val.string))
        return NULL;

    DEBUGMSGTL(("disman:expr:val", "get (%d) entry (%.*s, %.*s, ", mode,
                (int)olen,
                indexes->val.string ? (const char *)indexes->val.string : "",
                (int)nlen,
                indexes->next_variable->val.string ?
                (const char *)indexes->next_variable->val.string : ""));
    DEBUGMSGOID(("disman:expr:val",
                 indexes->next_variable->next_variable->val.objid,
                 indexes->next_variable->next_variable->val_len / sizeof(oid)));
    DEBUGMSG(("disman:expr:val", ")\n"));

    vp = indexes->next_variable->next_variable;

    if (mode != MODE_GETNEXT && mode != MODE_GETBULK) {
        if (olen > EXP_STR1_LEN || nlen == 0 || nlen > EXP_STR1_LEN ||
            (olen > 0 && memchr(indexes->val.string, '\0', olen)) ||
            memchr(indexes->next_variable->val.string, '\0', nlen)) {
            DEBUGMSGTL(("disman:expr:val", "incomplete or invalid index\n"));
            return NULL;
        }
        if (olen > 0)
            memcpy(owner_buf, indexes->val.string, olen);
        owner_buf[olen] = '\0';
        memcpy(name_buf, indexes->next_variable->val.string, nlen);
        name_buf[nlen] = '\0';

        exp = expExpression_getEntry(owner_buf, name_buf);
        DEBUGMSGTL(("disman:expr:val", "using entry (%p)\n", exp));
        if (!exp || exp->expExpression[0] == '\0' ||
            (exp->flags & EXP_FLAG_NO_OWNER) ||
            (exp->flags & (EXP_FLAG_ACTIVE | EXP_FLAG_VALID)) !=
            (EXP_FLAG_ACTIVE | EXP_FLAG_VALID) ||
            exp->expValueType != type) {
            DEBUGMSGTL(("disman:expr:val", "inactive or wrong type (%d != %ld)\n",
                        type, exp ? exp->expValueType : 0));
            return NULL;
        }

        if (!vp || vp->val_len < sizeof(oid) || !vp->val.objid) {
            DEBUGMSGTL(("disman:expr:val", "no instance index\n"));
            return NULL;
        }
        if (vp->val.objid[0] != 0) {
            DEBUGMSGTL(("disman:expr:val",
                        "non-zero instance (%" NETSNMP_PRIo "d)\n",
                        vp->val.objid[0]));
            return NULL;
        }

        if (exp->expPrefix_len == 0) {
            if (vp->val_len != 3 * sizeof(oid) ||
                vp->val.objid[1] != 0 || vp->val.objid[2] != 0) {
                DEBUGMSGTL(("disman:expr:val", "invalid scalar instance\n"));
                return NULL;
            }
            res = expValue_evaluateExpression(exp, NULL, 0);
            DEBUGMSGTL(("disman:expr:val", "scalar get returned (%p)\n", res));
        } else {
            len = vp->val_len / sizeof(oid) - 1;
            if (len == 0)
                return NULL;
            res = expValue_evaluateExpression(exp, vp->val.objid + 1, len);
            DEBUGMSGTL(("disman:expr:val", "w/card get returned (%p)\n", res));
        }
        return res;
    }

    if (!vp && !raw)
        return NULL;

    {
        const oid *req_inst = vp ? vp->val.objid : NULL;
        size_t req_inst_len = (vp && vp->val.objid) ? (vp->val_len / sizeof(oid)) : 0;

    for (exp = expExpression_getFirstEntry(); exp;
         exp = expExpression_getNextEntry(exp->expOwner, exp->expName)) {
        int cmp;

        if (raw) {
            size_t inst_off = 0;

            cmp = _expValueTable_cmpExprRaw(exp, raw, raw_len, &inst_off);
            if (cmp == 0) {
                req_inst = raw + inst_off;
                req_inst_len = raw_len - inst_off;
            }
        } else {
            cmp = _expValueTable_cmpExprIdx(exp, indexes->val.string, olen,
                                            indexes->next_variable->val.string,
                                            nlen);
        }
        if (cmp == 0) {
            at_start = 0;
            break;
        }
        if (cmp > 0) {
            at_start = 1;
            break;
        }
    }

    while (exp) {
        if (exp->expExpression[0] == '\0' ||
            (exp->flags & EXP_FLAG_NO_OWNER) ||
            (exp->flags & (EXP_FLAG_ACTIVE | EXP_FLAG_VALID)) !=
            (EXP_FLAG_ACTIVE | EXP_FLAG_VALID) ||
            exp->expValueType != type) {
            exp = expExpression_getNextEntry(exp->expOwner, exp->expName);
            at_start = 1;
            continue;
        }

        exp->in_use++;
        strlcpy(cur_owner, exp->expOwner, sizeof(cur_owner));
        strlcpy(cur_name, exp->expName, sizeof(cur_name));
        plen = exp->expPrefix_len;

        if (plen == 0) {
            size_t req_len = (!at_start && req_inst) ? req_inst_len : 0;

            if (!at_start && req_len > 0 &&
                snmp_oid_compare(nullInstance, 3, req_inst, req_len) <= 0) {
                exp = _expValueTable_advanceExpr(exp, cur_owner, cur_name);
                at_start = 1;
                continue;
            }

            res = expValue_evaluateExpression(exp, NULL, 0);
            DEBUGMSGTL(("disman:expr:val", "scalar next returned (%p)\n", res));
            if (!res) {
                exp = _expValueTable_advanceExpr(exp, cur_owner, cur_name);
                at_start = 1;
                continue;
            }
            snmp_set_var_typed_value(indexes, ASN_OCTET_STR,
                                     (const u_char *)cur_owner,
                                     strlen(cur_owner));
            snmp_set_var_typed_value(indexes->next_variable, ASN_OCTET_STR,
                                     (const u_char *)cur_name,
                                     strlen(cur_name));
            snmp_set_var_typed_value(vp, ASN_PRIV_IMPLIED_OBJECT_ID,
                                     (const u_char *)nullInstance,
                                     sizeof(nullInstance));
            expExpression_release(exp);
            return res;
        } else {
            int has_cur = 0;
            int concurrent = expExpression_concurrent(exp);

            if (concurrent && !exp->alarm) {
                /* There is no previous sample that can be reported. */
                exp = _expValueTable_advanceExpr(exp, cur_owner, cur_name);
                at_start = 1;
                continue;
            }
            if (!concurrent && (exp->flags & EXP_FLAG_EVALUATING)) {
                if (!(exp->flags & EXP_FLAG_REC_HIT)) {
                    exp->flags |= EXP_FLAG_REC_HIT;
                    _expValue_setError(exp, EXPERRCODE_RECURSION, NULL, 0, NULL);
                }
                exp = _expValueTable_advanceExpr(exp, cur_owner, cur_name);
                at_start = 1;
                continue;
            }
            if (!concurrent && (!exp->alarm || exp->oneshot_reg) &&
                !exp->deleted) {
                u_int pre_config_gen = exp->config_gen;
                int pre_aborted = expExpression_aborted(exp, pre_config_gen);

                expExpression_startEval(exp);
                expExpression_getData(0, exp);
                exp->flags &= ~EXP_FLAG_EVALUATING;
                if (exp->deleted || exp->config_gen != pre_config_gen ||
                    (!pre_aborted &&
                     expExpression_aborted(exp, pre_config_gen))) {
                    exp->flags &= ~EXP_FLAG_REC_HIT;
                    exp = _expValueTable_advanceExpr(exp, cur_owner, cur_name);
                    at_start = 1;
                    continue;
                }
            }
            if (exp->deleted ||
                (exp->flags & EXP_FLAG_NO_OWNER) ||
                (!concurrent && (exp->flags & EXP_FLAG_REC_HIT)) ||
                exp->expExpression[0] == '\0' ||
                (exp->flags & (EXP_FLAG_ACTIVE | EXP_FLAG_VALID)) !=
                (EXP_FLAG_ACTIVE | EXP_FLAG_VALID) ||
                exp->expValueType != type) {
                exp->flags &= ~EXP_FLAG_REC_HIT;
                exp = _expValueTable_advanceExpr(exp, cur_owner, cur_name);
                at_start = 1;
                continue;
            }
            plen = exp->expPrefix_len;
            if (plen == 0) {
                exp = _expValueTable_advanceExpr(exp, cur_owner, cur_name);
                at_start = 1;
                continue;
            }

            if (!at_start && req_inst_len > 0 && req_inst) {
                size_t req_len = req_inst_len;

                if (req_inst[0] > 0) {
                    exp = _expValueTable_advanceExpr(exp, cur_owner, cur_name);
                    at_start = 1;
                    continue;
                }
                if (req_len > 1) {
                    cur_sfx_len = req_len - 1;
                    if (cur_sfx_len > MAX_OID_LEN)
                        cur_sfx_len = MAX_OID_LEN;
                    memcpy(cur_sfx, req_inst + 1,
                           cur_sfx_len * sizeof(oid));
                    has_cur = 1;
                }
            }

            for (;;) {
                netsnmp_variable_list *best = NULL;
                const oid *best_sfx = NULL;
                size_t best_slen = 0;

                for (vp2 = exp->pvars; vp2; vp2 = vp2->next_variable) {
                    const oid *sfx;
                    size_t slen;

                    if (vp2->name_length <= (size_t)plen)
                        continue;
                    slen = vp2->name_length - (size_t)plen;
                    if (slen >= MAX_OID_LEN)
                        continue;
                    sfx = vp2->name + plen;
                    if (has_cur &&
                        snmp_oid_compare(sfx, slen, cur_sfx, cur_sfx_len) <= 0)
                        continue;
                    if (!best ||
                        snmp_oid_compare(sfx, slen, best_sfx, best_slen) < 0) {
                        best = vp2;
                        best_sfx = sfx;
                        best_slen = slen;
                    }
                }
                if (!best)
                    break;

                cur_sfx_len = best_slen;
                memcpy(cur_sfx, best_sfx, cur_sfx_len * sizeof(oid));
                has_cur = 1;

                res = expValue_evaluateExpressionCached(exp, cur_sfx,
                                                        cur_sfx_len);
                DEBUGMSGTL(("disman:expr:val", "w/card next returned (%p)\n",
                            res));
                if (res) {
                    inst_buf[0] = 0;
                    memcpy(inst_buf + 1, cur_sfx, cur_sfx_len * sizeof(oid));
                    snmp_set_var_typed_value(indexes, ASN_OCTET_STR,
                                             (const u_char *)cur_owner,
                                             strlen(cur_owner));
                    snmp_set_var_typed_value(indexes->next_variable,
                                             ASN_OCTET_STR,
                                             (const u_char *)cur_name,
                                             strlen(cur_name));
                    snmp_set_var_typed_value(vp, ASN_PRIV_IMPLIED_OBJECT_ID,
                                             (const u_char *)inst_buf,
                                             (1 + cur_sfx_len) * sizeof(oid));
                    expExpression_release(exp);
                    return res;
                }
                if (exp->deleted)
                    break;
            }

            exp = _expValueTable_advanceExpr(exp, cur_owner, cur_name);
            at_start = 1;
        }
    }

    DEBUGMSGTL(("disman:expr:val", "no more entries\n"));
    return NULL;
    }
}

netsnmp_variable_list *
expValueTable_getEntry(netsnmp_variable_list *indexes,
                       int mode, unsigned int colnum)
{
    return _expValueTable_getEntry_impl(indexes, NULL, 0, mode, colnum);
}

/*
 * Whether a request has been received from another process instead of having
 * been sent by the agent to itself.
 */
static int
_expValueTable_isExternal(const netsnmp_agent_request_info *reqinfo)
{
    if (!reqinfo->asp || !reqinfo->asp->pdu)
        return 0;
#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
    if (reqinfo->asp->pdu->tDomain == netsnmp_CallbackDomain)
        return 0;
#endif
    return 1;
}

/** handles requests for the expValueTable table */
int
expValueTable_handler(netsnmp_mib_handler *handler,
                      netsnmp_handler_registration *reginfo,
                      netsnmp_agent_request_info *reqinfo,
                      netsnmp_request_info *requests)
{

    netsnmp_request_info       *request;
    netsnmp_table_request_info *tinfo;
    netsnmp_variable_list      *value;
    oid    expValueOID[] = { 1, 3, 6, 1, 2, 1, 90, 1, 3, 1, 1, 99 };
    size_t expValueOID_len = OID_LENGTH(expValueOID);
    oid    name_buf[ MAX_OID_LEN ];
    size_t name_buf_len;
    u_int  saved_epoch = 0;
    int    external = _expValueTable_isExternal(reqinfo);

    DEBUGMSGTL(("disman:expr:mib", "Expression Value Table handler (%d)\n",
                                    reqinfo->mode));
    if (external)
        saved_epoch = expExpression_enterEpoch();
    switch (reqinfo->mode) {
    case MODE_GET:
    case MODE_GETNEXT:
        for (request = requests; request; request = request->next) {
            if (request->processed)
                continue;
            tinfo = netsnmp_extract_table_info(request);
            if (!tinfo || !tinfo->indexes) {
                netsnmp_set_request_error(reqinfo, request, SNMP_ERR_GENERR);
                continue;
            }
            value = _expValueTable_getEntry_impl(tinfo->indexes,
                                                 (reqinfo->mode == MODE_GETNEXT ||
                                                  reqinfo->mode == MODE_GETBULK) ?
                                                     tinfo->index_oid : NULL,
                                                 (reqinfo->mode == MODE_GETNEXT ||
                                                  reqinfo->mode == MODE_GETBULK) ?
                                                     tinfo->index_oid_len : 0,
                                                 reqinfo->mode,
                                                 tinfo->colnum);
            if (!value || !value->type || value->type >= SNMP_NOSUCHOBJECT) {
                snmp_free_varbind(value);
                netsnmp_set_request_error(reqinfo, request,
                                         (reqinfo->mode == MODE_GET) ?
                                                 SNMP_NOSUCHINSTANCE :
                                                 SNMP_ENDOFMIBVIEW);
                continue;
            }
            if (reqinfo->mode == MODE_GETNEXT) {
                name_buf_len = MAX_OID_LEN;
                if (build_oid_noalloc(name_buf, MAX_OID_LEN, &name_buf_len,
                                      expValueOID, expValueOID_len,
                                      tinfo->indexes) != SNMPERR_SUCCESS) {
                    snmp_free_varbind(value);
                    netsnmp_set_request_error(reqinfo, request, SNMP_ERR_GENERR);
                    continue;
                }
                name_buf[expValueOID_len - 1] = tinfo->colnum;
                snmp_set_var_objid(request->requestvb, name_buf, name_buf_len);
            }

            switch (tinfo->colnum) {
            case COLUMN_EXPVALUECOUNTER32VAL:
                if ((value->type != ASN_INTEGER &&
                     value->type != ASN_UNSIGNED &&
                     value->type != ASN_COUNTER &&
                     value->type != ASN_TIMETICKS) ||
                    !value->val.integer) {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_ERR_GENERR);
                    break;
                }
                snmp_set_var_typed_integer(request->requestvb, ASN_COUNTER,
                                           (u_long)(uint32_t)*value->val.integer);
                break;
            case COLUMN_EXPVALUEUNSIGNED32VAL:
                if ((value->type != ASN_INTEGER &&
                     value->type != ASN_UNSIGNED &&
                     value->type != ASN_COUNTER &&
                     value->type != ASN_TIMETICKS) ||
                    !value->val.integer) {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_ERR_GENERR);
                    break;
                }
                snmp_set_var_typed_integer(request->requestvb, ASN_UNSIGNED,
                                           (u_long)(uint32_t)*value->val.integer);
                break;
            case COLUMN_EXPVALUETIMETICKSVAL:
                if ((value->type != ASN_INTEGER &&
                     value->type != ASN_UNSIGNED &&
                     value->type != ASN_COUNTER &&
                     value->type != ASN_TIMETICKS) ||
                    !value->val.integer) {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_ERR_GENERR);
                    break;
                }
                snmp_set_var_typed_integer(request->requestvb, ASN_TIMETICKS,
                                           (u_long)(uint32_t)*value->val.integer);
                break;
            case COLUMN_EXPVALUEINTEGER32VAL:
                if ((value->type != ASN_INTEGER &&
                     value->type != ASN_UNSIGNED &&
                     value->type != ASN_COUNTER &&
                     value->type != ASN_TIMETICKS) ||
                    !value->val.integer) {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_ERR_GENERR);
                    break;
                }
                snmp_set_var_typed_integer(request->requestvb, ASN_INTEGER,
                                           (long)(int32_t)(uint32_t)*value->val.integer);
                break;
            case COLUMN_EXPVALUEIPADDRESSVAL:
                if (value->type == ASN_IPADDRESS &&
                    value->val.string && value->val_len == 4) {
                    snmp_set_var_typed_value(request->requestvb, ASN_IPADDRESS,
                                             value->val.string, 4);
                } else if (value->type != ASN_IPADDRESS &&
                           (value->type == ASN_INTEGER ||
                            value->type == ASN_UNSIGNED ||
                            value->type == ASN_COUNTER ||
                            value->type == ASN_TIMETICKS) &&
                           value->val.integer) {
                    uint32_t u = (uint32_t)*value->val.integer;
                    uint8_t ip4[4];

                    ip4[0] = (uint8_t)((u >> 24) & 0xff);
                    ip4[1] = (uint8_t)((u >> 16) & 0xff);
                    ip4[2] = (uint8_t)((u >> 8) & 0xff);
                    ip4[3] = (uint8_t)(u & 0xff);
                    snmp_set_var_typed_value(request->requestvb, ASN_IPADDRESS,
                                             ip4, sizeof(ip4));
                } else {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_ERR_GENERR);
                }
                break;
            case COLUMN_EXPVALUEOCTETSTRINGVAL:
                if (value->type == ASN_OCTET_STR)
                    snmp_set_var_typed_value(request->requestvb, ASN_OCTET_STR,
                                             value->val.string ?
                                             value->val.string :
                                             (const u_char *)"",
                                             value->val_len);
                else
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_ERR_GENERR);
                break;
            case COLUMN_EXPVALUEOIDVAL:
                if (value->type == ASN_OBJECT_ID && value->val.objid &&
                    value->val_len % sizeof(oid) == 0)
                    snmp_set_var_typed_value(request->requestvb, ASN_OBJECT_ID,
                                             (const u_char *)value->val.objid,
                                             value->val_len);
                else
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_ERR_GENERR);
                break;
            case COLUMN_EXPVALUECOUNTER64VAL:
                if (value->type == ASN_COUNTER64 && value->val.counter64 &&
                    value->val_len == sizeof(struct counter64)) {
                    snmp_set_var_typed_value(request->requestvb, ASN_COUNTER64,
                                             (const u_char *)value->val.counter64,
                                             value->val_len);
                } else if (value->type != ASN_COUNTER64 &&
                           (value->type == ASN_INTEGER ||
                            value->type == ASN_UNSIGNED ||
                            value->type == ASN_COUNTER ||
                            value->type == ASN_TIMETICKS) &&
                           value->val.integer) {
                    struct counter64 c64;
                    uint64_t v64;

                    v64 = (value->type == ASN_INTEGER) ?
                          (uint64_t)(int64_t)*value->val.integer :
                          (uint64_t)(uint32_t)(u_long)*value->val.integer;
                    c64.high = (u_long)(v64 >> 32);
                    c64.low  = (u_long)(v64 & 0xffffffffUL);
                    snmp_set_var_typed_value(request->requestvb, ASN_COUNTER64,
                                             (const u_char *)&c64, sizeof(c64));
                } else {
                    netsnmp_set_request_error(reqinfo, request,
                                              SNMP_ERR_GENERR);
                }
                break;
            }
            /* remember to free the variable list, or we will leak here.. */
            snmp_free_varbind(value);
        }
        break;

    }
    if (external)
        expExpression_leaveEpoch(saved_epoch);
    DEBUGMSGTL(("disman:expr:mib", "Expression Value handler - done \n"));
    return SNMP_ERR_NOERROR;
}
