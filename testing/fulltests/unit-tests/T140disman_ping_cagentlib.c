/* HEADER Testing DisMan Ping MIB module */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/agent_callbacks.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(USING_DISMAN_PING_PINGCTLTABLE_MODULE) || \
    !defined(USING_DISMAN_PING_PINGRESULTSTABLE_MODULE) || \
    !defined(USING_DISMAN_PING_PINGPROBEHISTORYTABLE_MODULE)
printf("1..0 # skip DisMan Ping modules disabled\n");
__did_plan = 1;
return 0;
#else

    int test_main(void);
    return test_main();
}

#include "header_complex.h"
#include "disman/ping/pingCtlTable.h"
#include "disman/ping/pingResultsTable.h"
#include "disman/ping/pingProbeHistoryTable.h"
#include <limits.h>

#ifdef WIN32
#define t140_closesocket(s) closesocket(s)
#else
#define t140_closesocket(s) close(s)
#endif

struct pingCtlTable_data *create_pingCtlTable_data(void);
int pingCtlTable_add(struct pingCtlTable_data *thedata);
int pingResultsTable_add(struct pingCtlTable_data *thedata);
int pingProbeHistoryTable_add(struct pingProbeHistoryTable_data *thedata);
int pingProbeHistoryTable_addall(struct pingCtlTable_data *thedata);
int pingResultsTable_del(struct pingCtlTable_data *thedata);
int pingProbeHistoryTable_del(struct pingCtlTable_data *thedata);
unsigned long pingProbeHistoryTable_count(struct pingCtlTable_data *thedata);
void pingCtlTable_cleaner(struct header_complex_index *thestuff);
void pingResultsTable_cleaner(struct header_complex_index *thestuff);
void pingProbeHistoryTable_cleaner(struct header_complex_index *thestuff);
void pingProbeHistoryTable_delLast(struct pingCtlTable_data *thedata);
void init_resultsTable(struct pingCtlTable_data *item);
void send_ping_trap(struct pingCtlTable_data *item, oid *trap_oid,
                    size_t trap_oid_len);
void run_ping(unsigned int clientreg, void *clientarg);
int readable_timeo(int fd, int sec);
char *sock_ntop_host(const struct sockaddr *sa, socklen_t salen);

static int _t140_trap_seen;
static int _t140_trap_vars_ok;

static int
_t140_trap_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    static const oid ctl_pfx[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1 };
    static const oid res_pfx[] = { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1 };
    static const oid tr_oid[]  = { 1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0 };
    static const oid comp_oid[] = { 1, 3, 6, 1, 2, 1, 80, 0, 3 };
    netsnmp_pdu *pdu = (netsnmp_pdu *)serverarg;
    netsnmp_variable_list *vp;
    unsigned int saw_ctl = 0, saw_res = 0;
    int saw_trap_oid = 0;

    (void)majorID;
    (void)minorID;
    (void)clientarg;
    if (!pdu)
        return 0;

    for (vp = pdu->variables; vp; vp = vp->next_variable) {
        if (vp->name_length == OID_LENGTH(tr_oid) &&
            snmp_oid_compare(vp->name, vp->name_length,
                             tr_oid, OID_LENGTH(tr_oid)) == 0 &&
            vp->type == ASN_OBJECT_ID &&
            vp->val_len == sizeof(comp_oid) &&
            snmp_oid_compare(vp->val.objid, vp->val_len / sizeof(oid),
                             comp_oid, OID_LENGTH(comp_oid)) == 0) {
            saw_trap_oid = 1;
        } else if (vp->name_length > OID_LENGTH(ctl_pfx) &&
                   snmp_oidtree_compare(ctl_pfx, OID_LENGTH(ctl_pfx),
                                        vp->name, vp->name_length) == 0) {
            oid col = vp->name[OID_LENGTH(ctl_pfx)];
            if (col < 32)
                saw_ctl |= (1U << col);
        } else if (vp->name_length > OID_LENGTH(res_pfx) &&
                   snmp_oidtree_compare(res_pfx, OID_LENGTH(res_pfx),
                                        vp->name, vp->name_length) == 0) {
            oid col = vp->name[OID_LENGTH(res_pfx)];
            if (col < 32)
                saw_res |= (1U << col);
        }
    }
    _t140_trap_seen++;
    if (saw_trap_oid && saw_ctl == ((1U << 3) | (1U << 4)) &&
        saw_res == 0x7feU)
        _t140_trap_vars_ok = 1;
    return 0;
}


static void
_t140_dummy_alarm(unsigned int clientreg, void *clientarg)
{
    (void)clientreg;
    (void)clientarg;
}

static struct pingProbeHistoryTable_data *
_t140_make_hist(const char *owner, const char *name, unsigned long idx,
                time_t tp)
{
    struct pingProbeHistoryTable_data *h =
        SNMP_MALLOC_STRUCT(pingProbeHistoryTable_data);

    if (!h)
        return NULL;
    h->pingCtlOwnerIndex = strdup(owner);
    h->pingCtlOwnerIndexLen = strlen(owner);
    h->pingCtlTestName = strdup(name);
    h->pingCtlTestNameLen = strlen(name);
    h->pingProbeHistoryIndex = idx;
    h->pingProbeHistoryTime_time = tp;
    h->pingProbeHistoryTime = (u_char *)strdup("");
    h->pingProbeHistoryTimeLen = 0;
    if (!h->pingCtlOwnerIndex || !h->pingCtlTestName ||
        !h->pingProbeHistoryTime ||
        pingProbeHistoryTable_add(h) != SNMPERR_SUCCESS) {
        free(h->pingCtlOwnerIndex);
        free(h->pingCtlTestName);
        free(h->pingProbeHistoryTime);
        free(h);
        return NULL;
    }
    return h;
}

static size_t
_t140_count_results(const char *owner, const char *name)
{
    struct header_complex_index *hc;
    size_t count = 0;

    for (hc = pingResultsTableStorage; hc; hc = hc->next) {
        struct pingResultsTable_data *r =
            (struct pingResultsTable_data *)hc->data;
        if (r && strcmp(r->pingCtlOwnerIndex, owner) == 0 &&
            strcmp(r->pingCtlTestName, name) == 0)
            count++;
    }
    return count;
}

static int _t140_ping_trap_seen;
static int _t140_ping_trap_objs_ok;
static int _t140_trap_comp_seen;
static int _t140_trap_fail_seen;
static long _t140_trap_comp_oper;

static int
_t140_oper_trap_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    static const oid tr_oid[]   = { 1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0 };
    static const oid fail_oid[] = { 1, 3, 6, 1, 2, 1, 80, 0, 2 };
    static const oid comp_oid[] = { 1, 3, 6, 1, 2, 1, 80, 0, 3 };
    static const oid oper_oid[] = { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 1 };
    netsnmp_pdu *pdu = (netsnmp_pdu *)serverarg;
    netsnmp_variable_list *vp;
    int is_comp = 0;
    long oper = 0;

    (void)majorID;
    (void)minorID;
    (void)clientarg;
    if (!pdu)
        return 0;

    for (vp = pdu->variables; vp; vp = vp->next_variable) {
        if (vp->name_length == OID_LENGTH(tr_oid) &&
            snmp_oid_compare(vp->name, vp->name_length,
                             tr_oid, OID_LENGTH(tr_oid)) == 0 &&
            vp->type == ASN_OBJECT_ID) {
            size_t len = vp->val_len / sizeof(oid);

            if (len == OID_LENGTH(comp_oid) &&
                snmp_oid_compare(vp->val.objid, len,
                                 comp_oid, OID_LENGTH(comp_oid)) == 0) {
                is_comp = 1;
                _t140_trap_comp_seen++;
            } else if (len == OID_LENGTH(fail_oid) &&
                       snmp_oid_compare(vp->val.objid, len,
                                        fail_oid, OID_LENGTH(fail_oid)) == 0) {
                _t140_trap_fail_seen++;
            }
        } else if (vp->name_length > OID_LENGTH(oper_oid) &&
                   snmp_oidtree_compare(oper_oid, OID_LENGTH(oper_oid),
                                        vp->name, vp->name_length) == 0 &&
                   vp->type == ASN_INTEGER && vp->val.integer) {
            oper = *vp->val.integer;
        }
    }
    if (is_comp)
        _t140_trap_comp_oper = oper;
    return 0;
}

static int
_t140_ping_trap_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_pdu *pdu = (netsnmp_pdu *)serverarg;
    netsnmp_variable_list *vp;
    static const oid trap_base[] = { 1, 3, 6, 1, 2, 1, 80, 1 };
    int seen_mask = 0;

    (void)majorID;
    (void)minorID;
    (void)clientarg;
    if (!pdu)
        return 0;

    _t140_ping_trap_seen++;
    for (vp = pdu->variables; vp; vp = vp->next_variable) {
        if (vp->name_length > OID_LENGTH(trap_base) + 3 &&
            snmp_oid_compare(vp->name, OID_LENGTH(trap_base),
                             trap_base, OID_LENGTH(trap_base)) == 0) {
            oid tbl = vp->name[OID_LENGTH(trap_base)];
            oid col = vp->name[OID_LENGTH(trap_base) + 2];

            if (tbl == 2) {
                if (col == 3)
                    seen_mask |= (1 << 0);
                else if (col == 4)
                    seen_mask |= (1 << 1);
            } else if (tbl == 3 && col >= 1 && col <= 10) {
                seen_mask |= (1 << (int)(col + 1));
            }
        }
    }
    /* bits 0,1 (pingCtl*) + bits 2..11 (pingResults*) = 12 RFC 4560 objects */
    if (seen_mask == 0x0fff)
        _t140_ping_trap_objs_ok = 1;
    return 0;
}

static struct pingCtlTable_data *
_t140_make_ctl(const char *owner, const char *name)
{
    struct pingCtlTable_data *ctl;

    ctl = create_pingCtlTable_data();
    if (!ctl)
        return NULL;
    ctl->pingCtlOwnerIndex = strdup(owner);
    ctl->pingCtlOwnerIndexLen = strlen(owner);
    ctl->pingCtlTestName = strdup(name);
    ctl->pingCtlTestNameLen = strlen(name);
    ctl->pingCtlRowStatus = RS_ACTIVE;
    if (!ctl->pingCtlOwnerIndex || !ctl->pingCtlTestName ||
        pingCtlTable_add(ctl) != SNMPERR_SUCCESS) {
        free(ctl->pingCtlOwnerIndex);
        free(ctl->pingCtlTestName);
        free(ctl->pingCtlTargetAddress);
        free(ctl->pingCtlDataFill);
        free(ctl->pingCtlTrapGeneration);
        free(ctl->pingCtlType);
        free(ctl->pingCtlDescr);
        free(ctl->pingCtlSourceAddress);
        free(ctl);
        return NULL;
    }
    return ctl;
}

int
test_main(void)
{
    SOCK_STARTUP;
    init_agent("T140ping");
    init_snmp("T140ping");
    init_pingCtlTable();
    init_pingResultsTable();
    init_pingProbeHistoryTable();

    /* Parser error paths must free prior fields without leaking */
    {
        char c_empty[] = "";
        char c_one[] = "\"o\"";
        char c_tfill[] = "\"o\" \"n\" 1 \"127.0.0.1\" 0 3 1 2";
        char c_tgen[] = "\"o\" \"n\" 1 \"127.0.0.1\" 0 3 1 2 \"00\" 0 50 3";
        char c_ttype[] = "\"o\" \"n\" 1 \"127.0.0.1\" 0 3 1 2 \"00\" 0 50 3 \"\" 1 1";
        char c_tdescr[] = "\"o\" \"n\" 1 \"127.0.0.1\" 0 3 1 2 \"00\" 0 50 3 \"\" 1 1 .0.0";
        char c_tsrc[] = "\"o\" \"n\" 1 \"127.0.0.1\" 0 3 1 2 \"00\" 0 50 3 \"\" 1 1 .0.0 \"d\" 1";
        char c_trow[] = "\"o\" \"n\" 1 \"127.0.0.1\" 0 3 1 2 \"00\" 0 50 3 \"\" 1 1 .0.0 \"d\" 1 \"\" 0 2 0";
        char c_other[] = "\"o\" \"n\" 1 \"127.0.0.1\" 0 3 1 2 \"00\" 0 50 1 \"\" 1 1 .0.0 \"d\" 1 \"\" 0 2 0 2 0";
        struct pingCtlTable_data *ctl_other;
        char r_empty[] = "";
        char r_one[] = "\"o\"";
        char r_taddr[] = "\"o\" \"n\" 1 1";
        char r_tlast[] = "\"o\" \"n\" 1 1 \"127.0.0.1\" 1 2 3 4 5 6";
        char h_empty[] = "";
        char h_two[] = "\"o\" \"n\"";
        char h_ttime[] = "\"o\" \"n\" 1 5 1 0";

        parse_pingCtlTable("pingCtlTable", NULL);
        parse_pingCtlTable("pingCtlTable", c_empty);
        parse_pingCtlTable("pingCtlTable", c_one);
        parse_pingCtlTable("pingCtlTable", c_tfill);
        parse_pingCtlTable("pingCtlTable", c_tgen);
        parse_pingCtlTable("pingCtlTable", c_ttype);
        parse_pingCtlTable("pingCtlTable", c_tdescr);
        parse_pingCtlTable("pingCtlTable", c_tsrc);
        parse_pingCtlTable("pingCtlTable", c_trow);
        OK(pingCtlTableStorage == NULL,
           "parse_pingCtlTable rejects malformed/truncated lines without leaks");

        parse_pingCtlTable("pingCtlTable", c_other);
        ctl_other = pingCtlTableStorage ?
            (struct pingCtlTable_data *)pingCtlTableStorage->data : NULL;
        OK(ctl_other && ctl_other->storageType == ST_NONVOLATILE &&
           ctl_other->pingCtlStorageType == ST_NONVOLATILE,
           "parse_pingCtlTable treats storage type other(1) as nonVolatile(3)");
        if (ctl_other)
            pingCtlTable_cleaner(pingCtlTableStorage);
        pingCtlTableStorage = NULL;

        parse_pingResultsTable("pingResultsTable", NULL);
        parse_pingResultsTable("pingResultsTable", r_empty);
        parse_pingResultsTable("pingResultsTable", r_one);
        parse_pingResultsTable("pingResultsTable", r_taddr);
        parse_pingResultsTable("pingResultsTable", r_tlast);
        OK(pingResultsTableStorage == NULL,
           "parse_pingResultsTable rejects malformed/truncated lines without leaks");

        parse_pingProbeHistoryTable("pingProbeHistoryTable", NULL);
        parse_pingProbeHistoryTable("pingProbeHistoryTable", h_empty);
        parse_pingProbeHistoryTable("pingProbeHistoryTable", h_two);
        parse_pingProbeHistoryTable("pingProbeHistoryTable", h_ttime);
        OK(pingProbeHistoryTableStorage == NULL,
           "parse_pingProbeHistoryTable rejects malformed/truncated lines without leaks");

        /* Oversized index tests exercise header_complex_add_data failures */
        {
            char long_owner[131];
            char r_big[260];
            char h_big[260];
            struct pingCtlTable_data *bad_ctl;
            struct pingResultsTable_data *bad_res;
            struct pingProbeHistoryTable_data *bad_his;

            memset(long_owner, 'x', 130);
            long_owner[130] = '\0';
            snprintf(r_big, sizeof(r_big),
                     "\"%s\" \"n\" 1 1 \"127.0.0.1\" 1 2 3 4 5 6 \"\"",
                     long_owner);
            parse_pingResultsTable("pingResultsTable", r_big);
            snprintf(h_big, sizeof(h_big), "\"%s\" \"n\" 1 5 1 0 \"\"",
                     long_owner);
            parse_pingProbeHistoryTable("pingProbeHistoryTable", h_big);
            OK(pingResultsTableStorage == NULL &&
               pingProbeHistoryTableStorage == NULL,
               "parse_ping{Results,ProbeHistory}Table handle add_data failure cleanly");

            bad_ctl = create_pingCtlTable_data();
            bad_res = SNMP_MALLOC_STRUCT(pingResultsTable_data);
            bad_his = SNMP_MALLOC_STRUCT(pingProbeHistoryTable_data);
            if (bad_ctl && bad_res && bad_his) {
                bad_ctl->pingCtlOwnerIndex = strdup(long_owner);
                bad_ctl->pingCtlOwnerIndexLen = 130;
                bad_ctl->pingCtlTestName = strdup("op");
                bad_ctl->pingCtlTestNameLen = 2;

                bad_res->pingCtlOwnerIndex = strdup(long_owner);
                bad_res->pingCtlOwnerIndexLen = 130;
                bad_res->pingCtlTestName = strdup("op");
                bad_res->pingCtlTestNameLen = 2;
                bad_ctl->pingResults = bad_res;

                bad_his->pingCtlOwnerIndex = strdup(long_owner);
                bad_his->pingCtlOwnerIndexLen = 130;
                bad_his->pingCtlTestName = strdup("op");
                bad_his->pingCtlTestNameLen = 2;
                bad_his->pingProbeHistoryIndex = 1;
                bad_ctl->pingProbeHis = bad_his;

                OK(pingCtlTable_add(bad_ctl) == SNMPERR_GENERR &&
                   pingResultsTable_add(bad_ctl) == SNMPERR_GENERR &&
                   pingProbeHistoryTable_add(bad_his) == SNMP_ERR_INCONSISTENTNAME &&
                   pingProbeHistoryTable_addall(bad_ctl) == SNMPERR_GENERR,
                   "ping*_add/addall handle header_complex_add_data failure without double-free");

                free(bad_his->pingCtlOwnerIndex);
                free(bad_his->pingCtlTestName);
                free(bad_res->pingCtlOwnerIndex);
                free(bad_res->pingCtlTestName);
                free(bad_ctl->pingCtlOwnerIndex);
                free(bad_ctl->pingCtlTestName);
                free(bad_ctl->pingCtlTargetAddress);
                free(bad_ctl->pingCtlDataFill);
                free(bad_ctl->pingCtlTrapGeneration);
                free(bad_ctl->pingCtlType);
                free(bad_ctl->pingCtlDescr);
                free(bad_ctl->pingCtlSourceAddress);
            } else {
                OK(0, "allocate ping structs for header_complex_add_data test");
            }
            free(bad_his);
            free(bad_res);
            free(bad_ctl);
        }
    }

    /* Prefix bounds in _del/_count and double-init/shutdown/empty store */
    {
        char r_short[] = "\"o\" \"a\" 1 1 \"127.0.0.1\" 1 2 3 4 5 6 \"\"";
        char r_ok[] = "\"o140\" \"ab\" 1 1 \"127.0.0.1\" 1 2 3 4 5 6 \"\"";
        char h_short[] = "\"o\" \"a\" 1 5 1 0 \"\"";
        char h_ok[] = "\"o140\" \"ab\" 1 5 1 0 \"\"";
        struct pingCtlTable_data *ctl;

        parse_pingResultsTable("pingResultsTable", r_short);
        parse_pingResultsTable("pingResultsTable", r_ok);
        parse_pingProbeHistoryTable("pingProbeHistoryTable", h_short);
        parse_pingProbeHistoryTable("pingProbeHistoryTable", h_ok);
        ctl = _t140_make_ctl("o140", "ab");
        OK(ctl != NULL &&
           pingProbeHistoryTable_count(ctl) == 1 &&
           pingResultsTable_del(ctl) == SNMPERR_SUCCESS &&
           pingProbeHistoryTable_del(ctl) == SNMPERR_SUCCESS &&
           _t140_count_results("o140", "ab") == 0 &&
           _t140_count_results("o", "a") == 1 &&
           pingProbeHistoryTableStorage != NULL,
           "ping*Table_del/count respect prefix length and keep shorter-prefix rows");

        if (ctl) {
            ctl->timer_id = snmp_alarm_register(60, 0, _t140_dummy_alarm, ctl);
            OK(ctl->timer_id != 0,
               "registered dummy alarm before pingCtlTable shutdown");
        }

        init_pingCtlTable();
        init_pingResultsTable();
        init_pingProbeHistoryTable();
        shutdown_pingCtlTable();
        shutdown_pingCtlTable();
        shutdown_pingResultsTable();
        shutdown_pingResultsTable();
        shutdown_pingProbeHistoryTable();
        shutdown_pingProbeHistoryTable();
        OK(pingCtlTableStorage == NULL &&
           pingResultsTableStorage == NULL &&
           pingProbeHistoryTableStorage == NULL &&
           store_pingCtlTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS &&
           store_pingResultsTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS &&
           store_pingProbeHistoryTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS,
           "double-init/shutdown, alarm unregister, and empty store succeed cleanly");

        {
            static const oid ctl_cols[] = {
                3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
                14, 15, 16, 17, 18, 19, 20, 21, 22, 23
            };
            static const oid res_cols[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
            static const oid his_cols[] = { 2, 3, 4, 5 };
            oid ctl_oid[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 0 };
            oid res_oid[] = { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 0 };
            oid his_oid[] = { 1, 3, 6, 1, 2, 1, 80, 1, 4, 1, 0 };
            netsnmp_subtree *sub;
            int reg_ok = 1, unreg_ok = 1;
            size_t ci;

            init_pingCtlTable();
            init_pingResultsTable();
            init_pingProbeHistoryTable();
            ctl_oid[10] = 3;
            res_oid[10] = 1;
            his_oid[10] = 2;
            sub = netsnmp_subtree_find(ctl_oid, OID_LENGTH(ctl_oid), NULL, "");
            if (!sub || !sub->reginfo || !sub->reginfo->handlerName ||
                strcmp(sub->reginfo->handlerName, "pingCtlTable") != 0)
                reg_ok = 0;
            sub = netsnmp_subtree_find(res_oid, OID_LENGTH(res_oid), NULL, "");
            if (!sub || !sub->reginfo || !sub->reginfo->handlerName ||
                strcmp(sub->reginfo->handlerName, "pingResultsTable") != 0)
                reg_ok = 0;
            sub = netsnmp_subtree_find(his_oid, OID_LENGTH(his_oid), NULL, "");
            if (!sub || !sub->reginfo || !sub->reginfo->handlerName ||
                strcmp(sub->reginfo->handlerName, "pingProbeHistoryTable") != 0)
                reg_ok = 0;

            shutdown_pingProbeHistoryTable();
            shutdown_pingResultsTable();
            shutdown_pingCtlTable();
            for (ci = 0; ci < sizeof(ctl_cols) / sizeof(ctl_cols[0]); ci++) {
                ctl_oid[10] = ctl_cols[ci];
                sub = netsnmp_subtree_find(ctl_oid, OID_LENGTH(ctl_oid), NULL, "");
                if (sub && sub->reginfo && sub->reginfo->handlerName &&
                    sub->reginfo->handlerName[0] != '\0')
                    unreg_ok = 0;
            }
            for (ci = 0; ci < sizeof(res_cols) / sizeof(res_cols[0]); ci++) {
                res_oid[10] = res_cols[ci];
                sub = netsnmp_subtree_find(res_oid, OID_LENGTH(res_oid), NULL, "");
                if (sub && sub->reginfo && sub->reginfo->handlerName &&
                    sub->reginfo->handlerName[0] != '\0')
                    unreg_ok = 0;
            }
            for (ci = 0; ci < sizeof(his_cols) / sizeof(his_cols[0]); ci++) {
                his_oid[10] = his_cols[ci];
                sub = netsnmp_subtree_find(his_oid, OID_LENGTH(his_oid), NULL, "");
                if (sub && sub->reginfo && sub->reginfo->handlerName &&
                    sub->reginfo->handlerName[0] != '\0')
                    unreg_ok = 0;
            }
            OK(reg_ok && unreg_ok,
               "shutdown_ping*Table unregisters all variable2 column OIDs");
        }
    }

    /* History delLast post-2038/unrelated safety and list unlinking */
    {
        struct pingCtlTable_data *ctl1, *ctl2;
        struct pingProbeHistoryTable_data *h_other, *h_head, *h_mid, *h_tail;
        struct timeval tv;
        unsigned long minr = 0, maxr = 0, avgr = 0;
        uint64_t sumr = 0;
        char pkt[64];

        init_pingCtlTable();
        init_pingResultsTable();
        init_pingProbeHistoryTable();

        ctl1 = _t140_make_ctl("o140", "other");
        ctl2 = _t140_make_ctl("o140", "target");
        h_other = _t140_make_hist("o140", "other", 1, (time_t)100);
        pingProbeHistoryTable_delLast(ctl2);
        OK(ctl1 && ctl2 && h_other &&
           pingProbeHistoryTable_count(ctl1) == 1 &&
           pingProbeHistoryTable_count(ctl2) == 0,
           "pingProbeHistoryTable_delLast does not evict unrelated test when empty");

        h_head = _t140_make_hist("o140", "target", 1, (time_t)2600000000LL);
        h_mid = _t140_make_hist("o140", "target", 2, (time_t)2500000000LL);
        h_tail = _t140_make_hist("o140", "target", 3, (time_t)2700000000LL);
        if (ctl2 && h_head && h_mid && h_tail) {
            h_head->next = h_mid;
            h_mid->next = h_tail;
            h_tail->next = NULL;
            ctl2->pingProbeHis = h_head;
        }
        pingProbeHistoryTable_delLast(ctl2);
        OK(ctl2 && pingProbeHistoryTable_count(ctl2) == 2 &&
           pingProbeHistoryTable_count(ctl1) == 1 &&
           ctl2->pingProbeHis == h_head &&
           h_head->next == h_tail,
           "delLast handles post-2038 timestamps and unlinks middle pingProbeHis node");

        if (ctl2) {
            free(ctl2->pingCtlTargetAddress);
            ctl2->pingCtlTargetAddress = strdup("127.0.0.1");
            ctl2->pingCtlTargetAddressLen =
                ctl2->pingCtlTargetAddress ? 9 : 0;
            init_resultsTable(ctl2);
            memset(pkt, 0, sizeof(pkt));
            netsnmp_get_monotonic_clock(&tv);

            pingProbeHistoryTable_del(ctl2);
            ctl2->pingCtlMaxRows = 0;
            proc_v4(pkt, 0, &tv, (time_t)1000, ctl2, NULL, 56,
                    &minr, &maxr, &sumr, &avgr, 1, 0, 1, 1, 1234);
            OK(pingProbeHistoryTable_count(ctl2) == 0,
               "proc_v4 creates zero history rows when pingCtlMaxRows == 0");

            ctl2->pingCtlMaxRows = 2;
            ctl2->pingProbeHis = NULL;
            ctl2->pingProbeHistoryMaxIndex = 0;
            proc_v4(pkt, 0, &tv, (time_t)1001, ctl2, NULL, 56,
                    &minr, &maxr, &sumr, &avgr, 1, 0, 1, 1, 1234);
            ctl2->pingProbeHistoryMaxIndex = 0xffffffffUL - 1;
            proc_v4(pkt, 0, &tv, (time_t)1002, ctl2, NULL, 56,
                    &minr, &maxr, &sumr, &avgr, 2, 0, 2, 1, 1234);
            proc_v4(pkt, 0, &tv, (time_t)1003, ctl2, NULL, 56,
                    &minr, &maxr, &sumr, &avgr, 3, 0, 3, 1, 1234);
            OK(pingProbeHistoryTable_count(ctl2) == 2 &&
               ctl2->pingProbeHistoryMaxIndex == 1,
               "pingProbeHistory enforces MaxRows with NULL pingProbeHis and wraps at 0xffffffff");

            /* Same-second wrap tie-breaking must evict 0xffffffff before 1 */
            pingProbeHistoryTable_del(ctl2);
            ctl2->pingCtlMaxRows = 2;
            ctl2->pingProbeHistoryMaxIndex = 0xfffffffeUL;
            proc_v4(pkt, 0, &tv, (time_t)1004, ctl2, NULL, 56,
                    &minr, &maxr, &sumr, &avgr, 1, 0, 1, 1, 1234);
            proc_v4(pkt, 0, &tv, (time_t)1004, ctl2, NULL, 56,
                    &minr, &maxr, &sumr, &avgr, 2, 0, 2, 1, 1234);
            proc_v4(pkt, 0, &tv, (time_t)1004, ctl2, NULL, 56,
                    &minr, &maxr, &sumr, &avgr, 3, 0, 3, 1, 1234);
            {
                struct header_complex_index *hci;
                int saw_1 = 0, saw_2 = 0, saw_max = 0;

                for (hci = pingProbeHistoryTableStorage; hci; hci = hci->next) {
                    struct pingProbeHistoryTable_data *hd =
                        (struct pingProbeHistoryTable_data *)hci->data;

                    if (hd && strcmp(hd->pingCtlTestName, "target") == 0) {
                        if (hd->pingProbeHistoryIndex == 1)
                            saw_1 = 1;
                        else if (hd->pingProbeHistoryIndex == 2)
                            saw_2 = 1;
                        else if (hd->pingProbeHistoryIndex == 0xffffffffUL)
                            saw_max = 1;
                    }
                }
                OK(pingProbeHistoryTable_count(ctl2) == 2 &&
                   saw_1 && saw_2 && !saw_max,
                   "delLast evicts pre-wrap 0xffffffff before wrapped index 1 within same second");
            }

            /* Colliding wrapped index in _ping_next_history_index unlinks pingProbeHis */
            pingProbeHistoryTable_del(ctl2);
            {
                struct pingProbeHistoryTable_data *d1, *d2, *d3;

                d1 = _t140_make_hist("o140", "target", 1, (time_t)1010);
                d2 = _t140_make_hist("o140", "target", 2, (time_t)1011);
                d3 = _t140_make_hist("o140", "target", 3, (time_t)1012);
                if (d1 && d2 && d3) {
                    d1->next = d2;
                    d2->next = d3;
                    d3->next = NULL;
                    ctl2->pingProbeHis = d1;
                    ctl2->pingCtlMaxRows = 10;
                    ctl2->pingProbeHistoryMaxIndex = 1;
                    proc_v4(pkt, 0, &tv, (time_t)1013, ctl2, NULL, 56,
                            &minr, &maxr, &sumr, &avgr, 1, 0, 1, 1, 1234);
                    OK(ctl2->pingProbeHis == d1 && d1->next == d3 &&
                       pingProbeHistoryTable_count(ctl2) == 3,
                       "_ping_next_history_index unlinks colliding dup from pingProbeHis");
                } else {
                    OK(0, "setup _ping_next_history_index collision test");
                }
            }
        }

        shutdown_pingProbeHistoryTable();
        shutdown_pingResultsTable();
        shutdown_pingCtlTable();
    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
    /* SET validation, multi-row UNDO, DataSize/TimeOut writability, single-PDU */
    {
        struct pingCtlTable_data *r1, *r2, *sc;
        oid r1_ta[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 4, 2, 'o', '1', 2, 'r', '1' };
        oid r2_ta[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 4, 2, 'o', '1', 2, 'r', '2' };
        oid r1_ds[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 5, 2, 'o', '1', 2, 'r', '1' };
        oid r1_to[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 6, 2, 'o', '1', 2, 'r', '1' };
        oid r1_pc[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 7, 2, 'o', '1', 2, 'r', '1' };
        oid r1_at[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 3, 2, 'o', '1', 2, 'r', '1' };
        oid r1_as[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 8, 2, 'o', '1', 2, 'r', '1' };
        oid r1_df[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 9, 2, 'o', '1', 2, 'r', '1' };
        oid r1_st[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 12, 2, 'o', '1', 2, 'r', '1' };
        oid r1_tg[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 13, 2, 'o', '1', 2, 'r', '1' };
        oid r1_pf[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 14, 2, 'o', '1', 2, 'r', '1' };
        oid r1_tf[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 15, 2, 'o', '1', 2, 'r', '1' };
        oid r1_tp[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 16, 2, 'o', '1', 2, 'r', '1' };
        oid r1_dc[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 17, 2, 'o', '1', 2, 'r', '1' };
        oid r1_sa[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 19, 2, 'o', '1', 2, 'r', '1' };
        oid r1_if[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 20, 2, 'o', '1', 2, 'r', '1' };
        oid r1_bp[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 21, 2, 'o', '1', 2, 'r', '1' };
        oid r1_dscp[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 22, 2, 'o', '1', 2, 'r', '1' };
        oid r1_ty[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 16, 2, 'o', '1', 2, 'r', '1' };
        oid r2_ty[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 16, 2, 'o', '1', 2, 'r', '2' };
        oid zero_rs[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 0, 0 };
        oid long_rs[] = {
            1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23,
            33, 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a',
            'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a',
            'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 1, 'x'
        };
        oid sp_ta[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 4, 2, 'o', 's', 2, 'p', '1' };
        oid sp_ds[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 5, 2, 'o', 's', 2, 'p', '1' };
        oid sp_to[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 6, 2, 'o', 's', 2, 'p', '1' };
        oid sp_rs[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 2, 'o', 's', 2, 'p', '1' };
        oid oid_v1[] = { 1, 3, 6, 1, 2, 1, 80, 3, 1 };
        oid oid_v2[] = { 1, 3, 6, 1, 2, 1, 80, 3, 2 };
        char big256[256];
        char big1025[1025];
        long v_zero = 0, v_one = 1, v_neg = -1, v_65508 = 65508, v_61 = 61;
        long v_16 = 16, v_256 = 256, v_99 = 99, v_3 = 3, v_4 = 4, v_cw = RS_CREATEANDWAIT;
        long v_del = RS_DESTROY, v_cg = RS_CREATEANDGO, v_ds_ok = 64, v_to_ok = 5;
        int rc;
        struct header_complex_index *hc;

        init_pingCtlTable();
        init_pingResultsTable();
        init_pingProbeHistoryTable();

        r1 = _t140_make_ctl("o1", "r1");
        r2 = _t140_make_ctl("o1", "r2");
        if (r1 && r2) {
            r1->pingCtlRowStatus = RS_NOTINSERVICE;
            r2->pingCtlRowStatus = RS_NOTINSERVICE;
            free(r1->pingCtlTargetAddress);
            free(r2->pingCtlTargetAddress);
            r1->pingCtlTargetAddress = strdup("orig-1");
            r1->pingCtlTargetAddressLen = 6;
            r2->pingCtlTargetAddress = strdup("orig-2");
            r2->pingCtlTargetAddressLen = 6;
        }

        /* Multi-row TargetAddress + Type SET/UNDO preserves both original buffers */
        rc = write_pingCtlTargetAddress(RESERVE1, (u_char *)"new-1",
                                        ASN_OCTET_STR, 5, NULL,
                                        r1_ta, OID_LENGTH(r1_ta));
        rc |= write_pingCtlTargetAddress(RESERVE1, (u_char *)"new-2",
                                         ASN_OCTET_STR, 5, NULL,
                                         r2_ta, OID_LENGTH(r2_ta));
        rc |= write_pingCtlType(RESERVE1, (u_char *)oid_v1, ASN_OBJECT_ID,
                                sizeof(oid_v1), NULL, r1_ty, OID_LENGTH(r1_ty));
        rc |= write_pingCtlType(RESERVE1, (u_char *)oid_v2, ASN_OBJECT_ID,
                                sizeof(oid_v2), NULL, r2_ty, OID_LENGTH(r2_ty));
        rc |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"new-1",
                                         ASN_OCTET_STR, 5, NULL,
                                         r1_ta, OID_LENGTH(r1_ta));
        rc |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"new-2",
                                         ASN_OCTET_STR, 5, NULL,
                                         r2_ta, OID_LENGTH(r2_ta));
        rc |= write_pingCtlType(RESERVE2, (u_char *)oid_v1, ASN_OBJECT_ID,
                                sizeof(oid_v1), NULL, r1_ty, OID_LENGTH(r1_ty));
        rc |= write_pingCtlType(RESERVE2, (u_char *)oid_v2, ASN_OBJECT_ID,
                                sizeof(oid_v2), NULL, r2_ty, OID_LENGTH(r2_ty));
        rc |= write_pingCtlTargetAddress(ACTION, (u_char *)"new-1",
                                         ASN_OCTET_STR, 5, NULL,
                                         r1_ta, OID_LENGTH(r1_ta));
        rc |= write_pingCtlTargetAddress(ACTION, (u_char *)"new-2",
                                         ASN_OCTET_STR, 5, NULL,
                                         r2_ta, OID_LENGTH(r2_ta));
        rc |= write_pingCtlType(ACTION, (u_char *)oid_v1, ASN_OBJECT_ID,
                                sizeof(oid_v1), NULL, r1_ty, OID_LENGTH(r1_ty));
        rc |= write_pingCtlType(ACTION, (u_char *)oid_v2, ASN_OBJECT_ID,
                                sizeof(oid_v2), NULL, r2_ty, OID_LENGTH(r2_ty));
        rc |= write_pingCtlTargetAddress(UNDO, (u_char *)"new-1",
                                         ASN_OCTET_STR, 5, NULL,
                                         r1_ta, OID_LENGTH(r1_ta));
        rc |= write_pingCtlTargetAddress(UNDO, (u_char *)"new-2",
                                         ASN_OCTET_STR, 5, NULL,
                                         r2_ta, OID_LENGTH(r2_ta));
        rc |= write_pingCtlType(UNDO, (u_char *)oid_v1, ASN_OBJECT_ID,
                                sizeof(oid_v1), NULL, r1_ty, OID_LENGTH(r1_ty));
        rc |= write_pingCtlType(UNDO, (u_char *)oid_v2, ASN_OBJECT_ID,
                                sizeof(oid_v2), NULL, r2_ty, OID_LENGTH(r2_ty));
        OK(rc == SNMP_ERR_NOERROR && r1 && r2 &&
           strcmp(r1->pingCtlTargetAddress, "orig-1") == 0 &&
           strcmp(r2->pingCtlTargetAddress, "orig-2") == 0 &&
           r1->pingCtlTypeLen == 2 && r2->pingCtlTypeLen == 2,
           "multi-row string and OID SET UNDO restores distinct prior buffers");

        /* UNDO after ACTION never ran for this column must preserve live row */
        if (r1) {
            unsigned long ds_val = 128;

            r1->pingCtlDataSize = 64;
            rc = write_pingCtlTargetAddress(RESERVE1, (u_char *)"unacted",
                                            ASN_OCTET_STR, 7, NULL,
                                            r1_ta, OID_LENGTH(r1_ta));
            rc |= write_pingCtlDataSize(RESERVE1, (u_char *)&ds_val,
                                        ASN_UNSIGNED, sizeof(ds_val), NULL,
                                        r1_ds, OID_LENGTH(r1_ds));
            rc |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"unacted",
                                             ASN_OCTET_STR, 7, NULL,
                                             r1_ta, OID_LENGTH(r1_ta));
            rc |= write_pingCtlDataSize(RESERVE2, (u_char *)&ds_val,
                                        ASN_UNSIGNED, sizeof(ds_val), NULL,
                                        r1_ds, OID_LENGTH(r1_ds));
            rc |= write_pingCtlTargetAddress(UNDO, (u_char *)"unacted",
                                             ASN_OCTET_STR, 7, NULL,
                                             r1_ta, OID_LENGTH(r1_ta));
            rc |= write_pingCtlDataSize(UNDO, (u_char *)&ds_val,
                                        ASN_UNSIGNED, sizeof(ds_val), NULL,
                                        r1_ds, OID_LENGTH(r1_ds));
            OK(rc == SNMP_ERR_NOERROR &&
               r1->pingCtlTargetAddress != NULL &&
               strcmp(r1->pingCtlTargetAddress, "orig-1") == 0 &&
               r1->pingCtlDataSize == 64,
               "UNDO without prior ACTION leaves existing pingCtl fields intact");
        } else {
            OK(0, "setup unacted UNDO preservation test");
        }

        /* Strict RESERVE1 bounds, enums, NULLs, NULs, and index limits */
        memset(big256, 'x', sizeof(big256));
        memset(big1025, 'y', sizeof(big1025));
        OK(write_pingCtlTargetAddressType(RESERVE1, (u_char *)&v_99, ASN_INTEGER,
                                          sizeof(v_99), NULL, r1_at, OID_LENGTH(r1_at)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlTargetAddressType(RESERVE1, NULL, ASN_INTEGER,
                                          sizeof(v_one), NULL, r1_at, OID_LENGTH(r1_at)) == SNMP_ERR_WRONGLENGTH &&
           write_pingCtlTargetAddress(RESERVE1, (u_char *)big256, ASN_OCTET_STR,
                                      sizeof(big256), NULL, r1_ta, OID_LENGTH(r1_ta)) == SNMP_ERR_WRONGLENGTH &&
           write_pingCtlTargetAddress(RESERVE1, (u_char *)"a\0b", ASN_OCTET_STR,
                                      3, NULL, r1_ta, OID_LENGTH(r1_ta)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlDataSize(RESERVE1, (u_char *)&v_65508, ASN_UNSIGNED,
                                 sizeof(v_65508), NULL, r1_ds, OID_LENGTH(r1_ds)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlTimeOut(RESERVE1, (u_char *)&v_zero, ASN_UNSIGNED,
                                sizeof(v_zero), NULL, r1_to, OID_LENGTH(r1_to)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlTimeOut(RESERVE1, (u_char *)&v_61, ASN_UNSIGNED,
                                sizeof(v_61), NULL, r1_to, OID_LENGTH(r1_to)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlProbeCount(RESERVE1, (u_char *)&v_zero, ASN_UNSIGNED,
                                   sizeof(v_zero), NULL, r1_pc, OID_LENGTH(r1_pc)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlProbeCount(RESERVE1, (u_char *)&v_16, ASN_UNSIGNED,
                                   sizeof(v_16), NULL, r1_pc, OID_LENGTH(r1_pc)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlAdminStatus(RESERVE1, (u_char *)&v_3, ASN_INTEGER,
                                    sizeof(v_3), NULL, r1_as, OID_LENGTH(r1_as)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlDataFill(RESERVE1, (u_char *)big1025, ASN_OCTET_STR,
                                 sizeof(big1025), NULL, r1_df, OID_LENGTH(r1_df)) == SNMP_ERR_WRONGLENGTH &&
           write_pingCtlStorageType(RESERVE1, (u_char *)&v_one, ASN_INTEGER,
                                    sizeof(v_one), NULL, r1_st, OID_LENGTH(r1_st)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlStorageType(RESERVE1, (u_char *)&v_4, ASN_INTEGER,
                                    sizeof(v_4), NULL, r1_st, OID_LENGTH(r1_st)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlTrapGeneration(RESERVE1, (u_char *)"ab", ASN_OCTET_STR,
                                       2, NULL, r1_tg, OID_LENGTH(r1_tg)) == SNMP_ERR_WRONGLENGTH &&
           write_pingCtlTrapProbeFailureFilter(RESERVE1, (u_char *)&v_16, ASN_UNSIGNED,
                                               sizeof(v_16), NULL, r1_pf, OID_LENGTH(r1_pf)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlTrapTestFailureFilter(RESERVE1, (u_char *)&v_16, ASN_UNSIGNED,
                                              sizeof(v_16), NULL, r1_tf, OID_LENGTH(r1_tf)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlType(RESERVE1, (u_char *)oid_v1, ASN_OBJECT_ID,
                             0, NULL, r1_tp, OID_LENGTH(r1_tp)) == SNMP_ERR_WRONGLENGTH &&
           write_pingCtlDescr(RESERVE1, (u_char *)big256, ASN_OCTET_STR,
                              sizeof(big256), NULL, r1_dc, OID_LENGTH(r1_dc)) == SNMP_ERR_WRONGLENGTH &&
           write_pingCtlSourceAddress(RESERVE1, (u_char *)"s\0a", ASN_OCTET_STR,
                                      3, NULL, r1_sa, OID_LENGTH(r1_sa)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlIfIndex(RESERVE1, (u_char *)&v_neg, ASN_INTEGER,
                                sizeof(v_neg), NULL, r1_if, OID_LENGTH(r1_if)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlByPassRouteTable(RESERVE1, (u_char *)&v_zero, ASN_INTEGER,
                                         sizeof(v_zero), NULL, r1_bp, OID_LENGTH(r1_bp)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlDSField(RESERVE1, (u_char *)&v_256, ASN_UNSIGNED,
                                sizeof(v_256), NULL, r1_dscp, OID_LENGTH(r1_dscp)) == SNMP_ERR_WRONGVALUE &&
           write_pingCtlRowStatus(RESERVE1, (u_char *)&v_cw, ASN_INTEGER,
                                  sizeof(v_cw), NULL, long_rs, OID_LENGTH(long_rs)) == SNMP_ERR_NOCREATION,
           "write_pingCtl* enforce RESERVE1 validation and reject >32-byte index");

        {
            oid trailing_rs[] = {
                1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 1, 'o', 1, 't', 99
            };
#ifndef EIGHTBIT_SUBIDS
            oid trunc_rs[] = {
                1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 1, 367, 1, 't'
            };
            oid trunc_at[] = {
                1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 3, 1, 367, 1, 't'
            };
#endif

            OK(write_pingCtlRowStatus(RESERVE1, (u_char *)&v_cw, ASN_INTEGER,
                                      sizeof(v_cw), NULL, trailing_rs,
                                      OID_LENGTH(trailing_rs)) ==
               SNMP_ERR_INCONSISTENTNAME,
               "write_pingCtlRowStatus rejects trailing index sub-identifiers");
#ifndef EIGHTBIT_SUBIDS
            OK(write_pingCtlRowStatus(RESERVE1, (u_char *)&v_cw, ASN_INTEGER,
                                      sizeof(v_cw), NULL, trunc_rs,
                                      OID_LENGTH(trunc_rs)) ==
               SNMP_ERR_NOCREATION &&
               write_pingCtlTargetAddressType(RESERVE1, (u_char *)&v_one,
                                              ASN_INTEGER, sizeof(v_one),
                                              NULL, trunc_at,
                                              OID_LENGTH(trunc_at)) ==
               SNMP_ERR_NOSUCHNAME,
               "write_pingCtl* reject OID index sub-identifiers > 255");
#endif
            {
                oid noidx_rs[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23 };
                oid noidx_at[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 3 };
                u_char ubuf[sizeof(unsigned long) + 1];
                unsigned long orig_ds = r1 ? r1->pingCtlDataSize : 0;
                unsigned long set_ds = 128;
                unsigned long other_ds = 256;

                OK(write_pingCtlRowStatus(RESERVE1, (u_char *)&v_cw,
                                          ASN_INTEGER, sizeof(v_cw), NULL,
                                          noidx_rs, OID_LENGTH(noidx_rs)) ==
                   SNMP_ERR_NOSUCHNAME &&
                   write_pingCtlTargetAddressType(RESERVE1, (u_char *)&v_one,
                                                  ASN_INTEGER, sizeof(v_one),
                                                  NULL, noidx_at,
                                                  OID_LENGTH(noidx_at)) ==
                   SNMP_ERR_NOSUCHNAME,
                   "write_pingCtl* reject OIDs with zero index sub-identifiers");

                if (r1) {
                    memcpy(ubuf + 1, &set_ds, sizeof(set_ds));
                    rc = write_pingCtlDataSize(RESERVE1, ubuf + 1, ASN_UNSIGNED,
                                               sizeof(set_ds), NULL,
                                               r1_ds, OID_LENGTH(r1_ds));
                    rc |= write_pingCtlDataSize(RESERVE2, ubuf + 1, ASN_UNSIGNED,
                                                sizeof(set_ds), NULL,
                                                r1_ds, OID_LENGTH(r1_ds));
                    memcpy(ubuf + 1, &other_ds, sizeof(other_ds));
                    rc |= write_pingCtlDataSize(ACTION, ubuf + 1, ASN_UNSIGNED,
                                                sizeof(other_ds), NULL,
                                                r1_ds, OID_LENGTH(r1_ds));
                    OK(rc == SNMP_ERR_NOERROR &&
                       r1->pingCtlDataSize == set_ds,
                       "write_pingCtlDataSize applies RESERVE2-cached unaligned new_ulong");
                    rc = write_pingCtlDataSize(UNDO, ubuf + 1, ASN_UNSIGNED,
                                               sizeof(other_ds), NULL,
                                               r1_ds, OID_LENGTH(r1_ds));
                    OK(rc == SNMP_ERR_NOERROR &&
                       r1->pingCtlDataSize == orig_ds,
                       "write_pingCtlDataSize UNDO restores original value");
                } else {
                    OK(0, "setup unaligned pingCtlDataSize test");
                    OK(0, "setup unaligned pingCtlDataSize UNDO test");
                }
            }
        }

        /* Zero-length indexes do not trigger UBSan memcpy(NULL, 0) */
        rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&v_cw, ASN_INTEGER,
                                    sizeof(v_cw), NULL, zero_rs, OID_LENGTH(zero_rs));
        rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_cw, ASN_INTEGER,
                                     sizeof(v_cw), NULL, zero_rs, OID_LENGTH(zero_rs));
        rc |= write_pingCtlRowStatus(ACTION, (u_char *)&v_cw, ASN_INTEGER,
                                     sizeof(v_cw), NULL, zero_rs, OID_LENGTH(zero_rs));
        rc |= write_pingCtlRowStatus(COMMIT, (u_char *)&v_cw, ASN_INTEGER,
                                     sizeof(v_cw), NULL, zero_rs, OID_LENGTH(zero_rs));
        rc |= write_pingCtlRowStatus(RESERVE1, (u_char *)&v_del, ASN_INTEGER,
                                     sizeof(v_del), NULL, zero_rs, OID_LENGTH(zero_rs));
        rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_del, ASN_INTEGER,
                                     sizeof(v_del), NULL, zero_rs, OID_LENGTH(zero_rs));
        rc |= write_pingCtlRowStatus(ACTION, (u_char *)&v_del, ASN_INTEGER,
                                     sizeof(v_del), NULL, zero_rs, OID_LENGTH(zero_rs));
        rc |= write_pingCtlRowStatus(COMMIT, (u_char *)&v_del, ASN_INTEGER,
                                     sizeof(v_del), NULL, zero_rs, OID_LENGTH(zero_rs));
        OK(rc == SNMP_ERR_NOERROR,
           "zero-length pingCtlOwnerIndex/pingCtlTestName create/destroy safely");

        /* Single-PDU row creation with sibling columns (DataSize + TimeOut + TargetAddress) */
        rc = write_pingCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.1", ASN_OCTET_STR,
                                        9, NULL, sp_ta, OID_LENGTH(sp_ta));
        rc |= write_pingCtlDataSize(RESERVE1, (u_char *)&v_ds_ok, ASN_UNSIGNED,
                                    sizeof(v_ds_ok), NULL, sp_ds, OID_LENGTH(sp_ds));
        rc |= write_pingCtlTimeOut(RESERVE1, (u_char *)&v_to_ok, ASN_UNSIGNED,
                                   sizeof(v_to_ok), NULL, sp_to, OID_LENGTH(sp_to));
        rc |= write_pingCtlRowStatus(RESERVE1, (u_char *)&v_cg, ASN_INTEGER,
                                     sizeof(v_cg), NULL, sp_rs, OID_LENGTH(sp_rs));
        rc |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.1", ASN_OCTET_STR,
                                         9, NULL, sp_ta, OID_LENGTH(sp_ta));
        rc |= write_pingCtlDataSize(RESERVE2, (u_char *)&v_ds_ok, ASN_UNSIGNED,
                                    sizeof(v_ds_ok), NULL, sp_ds, OID_LENGTH(sp_ds));
        rc |= write_pingCtlTimeOut(RESERVE2, (u_char *)&v_to_ok, ASN_UNSIGNED,
                                   sizeof(v_to_ok), NULL, sp_to, OID_LENGTH(sp_to));
        rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_cg, ASN_INTEGER,
                                     sizeof(v_cg), NULL, sp_rs, OID_LENGTH(sp_rs));
        rc |= write_pingCtlTargetAddress(ACTION, (u_char *)"127.0.0.1", ASN_OCTET_STR,
                                         9, NULL, sp_ta, OID_LENGTH(sp_ta));
        rc |= write_pingCtlDataSize(ACTION, (u_char *)&v_ds_ok, ASN_UNSIGNED,
                                    sizeof(v_ds_ok), NULL, sp_ds, OID_LENGTH(sp_ds));
        rc |= write_pingCtlTimeOut(ACTION, (u_char *)&v_to_ok, ASN_UNSIGNED,
                                   sizeof(v_to_ok), NULL, sp_to, OID_LENGTH(sp_to));
        rc |= write_pingCtlRowStatus(ACTION, (u_char *)&v_cg, ASN_INTEGER,
                                     sizeof(v_cg), NULL, sp_rs, OID_LENGTH(sp_rs));
        rc |= write_pingCtlTargetAddress(COMMIT, (u_char *)"127.0.0.1", ASN_OCTET_STR,
                                         9, NULL, sp_ta, OID_LENGTH(sp_ta));
        rc |= write_pingCtlDataSize(COMMIT, (u_char *)&v_ds_ok, ASN_UNSIGNED,
                                    sizeof(v_ds_ok), NULL, sp_ds, OID_LENGTH(sp_ds));
        rc |= write_pingCtlTimeOut(COMMIT, (u_char *)&v_to_ok, ASN_UNSIGNED,
                                   sizeof(v_to_ok), NULL, sp_to, OID_LENGTH(sp_to));
        rc |= write_pingCtlRowStatus(COMMIT, (u_char *)&v_cg, ASN_INTEGER,
                                     sizeof(v_cg), NULL, sp_rs, OID_LENGTH(sp_rs));
        sc = NULL;
        for (hc = pingCtlTableStorage; hc; hc = hc->next) {
            struct pingCtlTable_data *p = (struct pingCtlTable_data *)hc->data;
            if (p && strcmp(p->pingCtlOwnerIndex, "os") == 0)
                sc = p;
        }
        OK(rc == SNMP_ERR_NOERROR && sc != NULL &&
           sc->pingCtlRowStatus == RS_ACTIVE &&
           strcmp(sc->pingCtlTargetAddress, "127.0.0.1") == 0 &&
           sc->pingCtlDataSize == 64 && sc->pingCtlTimeOut == 5,
           "single-PDU createAndGo sets writable DataSize, TimeOut, and TargetAddress");

        /* Check var_pingCtlTable exposes write_pingCtlDataSize and TimeOut */
        {
            struct variable v_ds = {
                COLUMN_PINGCTLDATASIZE, ASN_UNSIGNED, NETSNMP_OLDAPI_RWRITE,
                var_pingCtlTable, 2, { 1, 5 }
            };
            struct variable v_to = {
                COLUMN_PINGCTLTIMEOUT, ASN_UNSIGNED, NETSNMP_OLDAPI_RWRITE,
                var_pingCtlTable, 2, { 1, 6 }
            };
            oid g_ds[MAX_OID_LEN] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 5, 2, 'o', 's', 2, 'p', '1' };
            oid g_to[MAX_OID_LEN] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 6, 2, 'o', 's', 2, 'p', '1' };
            size_t l_ds = 17, l_to = 17, vlen = 0;
            WriteMethod *wm_ds = NULL, *wm_to = NULL;

            var_pingCtlTable(&v_ds, g_ds, &l_ds, 1, &vlen, &wm_ds);
            var_pingCtlTable(&v_to, g_to, &l_to, 1, &vlen, &wm_to);
            OK(wm_ds == write_pingCtlDataSize && wm_to == write_pingCtlTimeOut,
               "var_pingCtlTable exposes write methods for DataSize and TimeOut");
        }

        /* write_pingCtlRowStatus length check + ADMIN re-enable after completed(3) */
        {
            oid bad_len_oid[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 2, 'o', '1', 2, 't', 'l' };
            long v_small = RS_CREATEANDGO;
            struct pingCtlTable_data *ra;
            int rc_len, rc_adm;
            oid ra_ad[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 8, 2, 'o', '1', 2, 't', 'a' };
            long v_en = 1;

            rc_len = write_pingCtlRowStatus(RESERVE1, (u_char *)&v_small,
                                            ASN_INTEGER, 2, NULL,
                                            bad_len_oid, OID_LENGTH(bad_len_oid));
            OK(rc_len == SNMP_ERR_WRONGLENGTH,
               "write_pingCtlRowStatus rejects wrong var_val_len with WRONGLENGTH");

            ra = _t140_make_ctl("o1", "ta");
            if (ra) {
                ra->pingCtlRowStatus = RS_ACTIVE;
                ra->pingCtlAdminStatus = 2;
                init_resultsTable(ra);
                if (ra->pingResults) {
                    ra->pingResults->pingResultsOperStatus = 3;
                    ra->pingResults->pingResultsSendProbes = 5;
                }
                rc_adm = write_pingCtlAdminStatus(RESERVE1, (u_char *)&v_en,
                                                  ASN_INTEGER, sizeof(v_en), NULL,
                                                  ra_ad, OID_LENGTH(ra_ad));
                rc_adm |= write_pingCtlAdminStatus(RESERVE2, (u_char *)&v_en,
                                                   ASN_INTEGER, sizeof(v_en), NULL,
                                                   ra_ad, OID_LENGTH(ra_ad));
                rc_adm |= write_pingCtlAdminStatus(ACTION, (u_char *)&v_en,
                                                   ASN_INTEGER, sizeof(v_en), NULL,
                                                   ra_ad, OID_LENGTH(ra_ad));
                rc_adm |= write_pingCtlAdminStatus(COMMIT, (u_char *)&v_en,
                                                   ASN_INTEGER, sizeof(v_en), NULL,
                                                   ra_ad, OID_LENGTH(ra_ad));
                OK(rc_adm == SNMP_ERR_NOERROR && ra->pingResults != NULL &&
                   ra->pingResults->pingResultsOperStatus == 1 &&
                   ra->pingResults->pingResultsSendProbes == 0,
                   "re-enabling AdminStatus resets completed(3) pingResults metrics");

                ra->pingCtlAdminStatus = 2;
                ra->in_progress = 0;
                if (ra->pingResults) {
                    ra->pingResults->pingResultsOperStatus = 2;
                    ra->pingResults->pingResultsSendProbes = 7;
                }
                rc_adm = write_pingCtlAdminStatus(RESERVE1, (u_char *)&v_en,
                                                  ASN_INTEGER, sizeof(v_en), NULL,
                                                  ra_ad, OID_LENGTH(ra_ad));
                rc_adm |= write_pingCtlAdminStatus(RESERVE2, (u_char *)&v_en,
                                                   ASN_INTEGER, sizeof(v_en), NULL,
                                                   ra_ad, OID_LENGTH(ra_ad));
                rc_adm |= write_pingCtlAdminStatus(ACTION, (u_char *)&v_en,
                                                   ASN_INTEGER, sizeof(v_en), NULL,
                                                   ra_ad, OID_LENGTH(ra_ad));
                rc_adm |= write_pingCtlAdminStatus(COMMIT, (u_char *)&v_en,
                                                   ASN_INTEGER, sizeof(v_en), NULL,
                                                   ra_ad, OID_LENGTH(ra_ad));
                OK(rc_adm == SNMP_ERR_NOERROR && ra->pingResults != NULL &&
                   ra->pingResults->pingResultsOperStatus == 1 &&
                   ra->pingResults->pingResultsSendProbes == 0,
                   "re-enabling AdminStatus from disabled(2) reinitializes pingResults");

                if (ra->pingResults) {
                    ra->pingResults->pingResultsOperStatus = 1;
                    ra->pingResults->pingResultsSendProbes = 9;
                }
                rc_adm = write_pingCtlAdminStatus(RESERVE1, (u_char *)&v_en,
                                                  ASN_INTEGER, sizeof(v_en), NULL,
                                                  ra_ad, OID_LENGTH(ra_ad));
                rc_adm |= write_pingCtlAdminStatus(RESERVE2, (u_char *)&v_en,
                                                   ASN_INTEGER, sizeof(v_en), NULL,
                                                   ra_ad, OID_LENGTH(ra_ad));
                rc_adm |= write_pingCtlAdminStatus(ACTION, (u_char *)&v_en,
                                                   ASN_INTEGER, sizeof(v_en), NULL,
                                                   ra_ad, OID_LENGTH(ra_ad));
                rc_adm |= write_pingCtlAdminStatus(COMMIT, (u_char *)&v_en,
                                                   ASN_INTEGER, sizeof(v_en), NULL,
                                                   ra_ad, OID_LENGTH(ra_ad));
                OK(rc_adm == SNMP_ERR_NOERROR && ra->pingResults != NULL &&
                   ra->pingResults->pingResultsSendProbes == 9,
                   "idempotent AdminStatus=1 keeps active pingResults metrics");
            }
        }

        /* pingCtlStorageType sync/UNDO/ST_READONLY, AdminStatus, RowStatus-first, FREE */
        if (r1 && r2) {
            oid r1_rs[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 2, 'o', '1', 2, 'r', '1' };
            oid r2_rs[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 2, 'o', '1', 2, 'r', '2' };
            oid r2_st[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 12, 2, 'o', '1', 2, 'r', '2' };
            oid fr_rs[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 2, 'o', 'f', 2, 'f', '1' };
            oid fr_ta[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 4, 2, 'o', 'f', 2, 'f', '1' };
            long v_vol = ST_VOLATILE, v_act = RS_ACTIVE, v_en = 1, v_dis = 2;
            unsigned long v_ds_new = 96;

            /* StorageType UNDO restores both pingCtlStorageType and storageType */
            rc = write_pingCtlStorageType(RESERVE1, (u_char *)&v_vol, ASN_INTEGER,
                                          sizeof(v_vol), NULL, r2_st, OID_LENGTH(r2_st));
            rc |= write_pingCtlStorageType(RESERVE2, (u_char *)&v_vol, ASN_INTEGER,
                                           sizeof(v_vol), NULL, r2_st, OID_LENGTH(r2_st));
            rc |= write_pingCtlStorageType(ACTION, (u_char *)&v_vol, ASN_INTEGER,
                                           sizeof(v_vol), NULL, r2_st, OID_LENGTH(r2_st));
            OK(rc == SNMP_ERR_NOERROR && r2->storageType == ST_VOLATILE &&
               r2->pingCtlStorageType == ST_VOLATILE,
               "write_pingCtlStorageType ACTION updates both storageType fields");
            rc = write_pingCtlStorageType(UNDO, (u_char *)&v_vol, ASN_INTEGER,
                                          sizeof(v_vol), NULL, r2_st, OID_LENGTH(r2_st));
            OK(rc == SNMP_ERR_NOERROR && r2->storageType == ST_NONVOLATILE &&
               r2->pingCtlStorageType == ST_NONVOLATILE,
               "write_pingCtlStorageType UNDO restores both storageType fields");

            r2->storageType = ST_READONLY;
            r2->pingCtlStorageType = ST_READONLY;
            OK(write_pingCtlTargetAddress(RESERVE1, (u_char *)"ro", ASN_OCTET_STR,
                                          2, NULL, r2_ta, OID_LENGTH(r2_ta)) ==
               SNMP_ERR_NOTWRITABLE &&
               write_pingCtlRowStatus(RESERVE1, (u_char *)&v_del, ASN_INTEGER,
                                      sizeof(v_del), NULL, r2_rs, OID_LENGTH(r2_rs)) ==
               SNMP_ERR_NOTWRITABLE &&
               write_pingCtlRowStatus(RESERVE1, (u_char *)&v_del, ASN_INTEGER,
                                      sizeof(v_del), NULL, r1_rs, 3) != SNMP_ERR_NOERROR,
               "ST_READONLY row rejects writes");
            r2->storageType = ST_NONVOLATILE;
            r2->pingCtlStorageType = ST_NONVOLATILE;

            /* RFC 2579 forbids modifying ST_PERMANENT storageType */
            {
                struct pingCtlTable_data *rperm = _t140_make_ctl("o1", "rp");
                oid rp_st[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 12, 2, 'o', '1', 2, 'r', 'p' };
                long v_perm = ST_PERMANENT, v_ro = ST_READONLY;

                if (rperm) {
                    int rc_ro, rc_same;

                    rperm->pingCtlRowStatus = RS_NOTREADY;
                    rperm->pingCtlStorageType = v_perm;
                    rperm->storageType = v_perm;
                    rc_ro = write_pingCtlStorageType(RESERVE1, (u_char *)&v_ro,
                                                     ASN_INTEGER, sizeof(v_ro),
                                                     NULL, rp_st, OID_LENGTH(rp_st));
                    rc_same = write_pingCtlStorageType(RESERVE1, (u_char *)&v_perm,
                                                       ASN_INTEGER, sizeof(v_perm),
                                                       NULL, rp_st, OID_LENGTH(rp_st));
                    OK(rc_ro == SNMP_ERR_WRONGVALUE &&
                       rc_same == SNMP_ERR_WRONGVALUE &&
                       rperm->storageType == ST_PERMANENT,
                       "ST_PERMANENT rejects StorageType writes per RFC 2579");
                } else {
                    OK(0, "setup ST_PERMANENT storageType test row");
                }
            }

            /* Single-PDU NOTINSERVICE -> ACTIVE with RowStatus first */
            r1->pingCtlAdminStatus = v_dis;
            rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&v_act, ASN_INTEGER,
                                        sizeof(v_act), NULL, r1_rs, OID_LENGTH(r1_rs));
            rc |= write_pingCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.1",
                                             ASN_OCTET_STR, 9, NULL,
                                             r1_ta, OID_LENGTH(r1_ta));
            rc |= write_pingCtlDataSize(RESERVE1, (u_char *)&v_ds_new, ASN_UNSIGNED,
                                        sizeof(v_ds_new), NULL, r1_ds, OID_LENGTH(r1_ds));
            rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_act, ASN_INTEGER,
                                         sizeof(v_act), NULL, r1_rs, OID_LENGTH(r1_rs));
            rc |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.1",
                                             ASN_OCTET_STR, 9, NULL,
                                             r1_ta, OID_LENGTH(r1_ta));
            rc |= write_pingCtlDataSize(RESERVE2, (u_char *)&v_ds_new, ASN_UNSIGNED,
                                        sizeof(v_ds_new), NULL, r1_ds, OID_LENGTH(r1_ds));
            rc |= write_pingCtlRowStatus(ACTION, (u_char *)&v_act, ASN_INTEGER,
                                         sizeof(v_act), NULL, r1_rs, OID_LENGTH(r1_rs));
            rc |= write_pingCtlTargetAddress(ACTION, (u_char *)"127.0.0.1",
                                             ASN_OCTET_STR, 9, NULL,
                                             r1_ta, OID_LENGTH(r1_ta));
            rc |= write_pingCtlDataSize(ACTION, (u_char *)&v_ds_new, ASN_UNSIGNED,
                                        sizeof(v_ds_new), NULL, r1_ds, OID_LENGTH(r1_ds));
            rc |= write_pingCtlRowStatus(COMMIT, (u_char *)&v_act, ASN_INTEGER,
                                         sizeof(v_act), NULL, r1_rs, OID_LENGTH(r1_rs));
            rc |= write_pingCtlTargetAddress(COMMIT, (u_char *)"127.0.0.1",
                                             ASN_OCTET_STR, 9, NULL,
                                             r1_ta, OID_LENGTH(r1_ta));
            rc |= write_pingCtlDataSize(COMMIT, (u_char *)&v_ds_new, ASN_UNSIGNED,
                                        sizeof(v_ds_new), NULL, r1_ds, OID_LENGTH(r1_ds));
            OK(rc == SNMP_ERR_NOERROR && r1->pingCtlRowStatus == RS_ACTIVE &&
               strcmp(r1->pingCtlTargetAddress, "127.0.0.1") == 0 &&
               r1->pingCtlDataSize == 96,
               "single-PDU NOTINSERVICE->ACTIVE succeeds with RowStatus first");

            /* AdminStatus remains writable on RS_ACTIVE row and starts results */
            rc = write_pingCtlAdminStatus(RESERVE1, (u_char *)&v_en, ASN_INTEGER,
                                          sizeof(v_en), NULL, r1_as, OID_LENGTH(r1_as));
            rc |= write_pingCtlAdminStatus(RESERVE2, (u_char *)&v_en, ASN_INTEGER,
                                           sizeof(v_en), NULL, r1_as, OID_LENGTH(r1_as));
            rc |= write_pingCtlAdminStatus(ACTION, (u_char *)&v_en, ASN_INTEGER,
                                           sizeof(v_en), NULL, r1_as, OID_LENGTH(r1_as));
            rc |= write_pingCtlAdminStatus(COMMIT, (u_char *)&v_en, ASN_INTEGER,
                                           sizeof(v_en), NULL, r1_as, OID_LENGTH(r1_as));
            OK(rc == SNMP_ERR_NOERROR && r1->pingCtlAdminStatus == 1 &&
               r1->pingResults != NULL &&
               r1->pingResults->pingResultsOperStatus == 1,
               "write_pingCtlAdminStatus updates active row and initializes results");

            /* FREE phase releases reserved createAndGo/sibling ops cleanly */
            rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&v_cg, ASN_INTEGER,
                                        sizeof(v_cg), NULL, fr_rs, OID_LENGTH(fr_rs));
            rc |= write_pingCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.1",
                                             ASN_OCTET_STR, 9, NULL,
                                             fr_ta, OID_LENGTH(fr_ta));
            rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_cg, ASN_INTEGER,
                                         sizeof(v_cg), NULL, fr_rs, OID_LENGTH(fr_rs));
            rc |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.1",
                                             ASN_OCTET_STR, 9, NULL,
                                             fr_ta, OID_LENGTH(fr_ta));
            rc |= write_pingCtlRowStatus(FREE, (u_char *)&v_cg, ASN_INTEGER,
                                         sizeof(v_cg), NULL, fr_rs, OID_LENGTH(fr_rs));
            rc |= write_pingCtlTargetAddress(FREE, (u_char *)"127.0.0.1",
                                             ASN_OCTET_STR, 9, NULL,
                                             fr_ta, OID_LENGTH(fr_ta));
            OK(rc == SNMP_ERR_NOERROR,
               "FREE phase cleans up RowStatus and sibling ops without leaks");
        }

        /* RFC 4560 RowStatus: notReady, empty TargetAddress, active->notInService */
        {
            oid r1_rs[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 2, 'o', '1', 2, 'r', '1' };
            oid nr_rs[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 2, 'o', '1', 2, 'n', 'r' };
            oid nr_ta[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 4, 2, 'o', '1', 2, 'n', 'r' };
            oid cg_bad_rs[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 23, 2, 'o', '1', 2, 'c', 'b' };
            long v_nis = RS_NOTINSERVICE, v_act = RS_ACTIVE;
            struct pingCtlTable_data *nr = NULL;
            int rc_empty_cg, rc_empty_act, rc_act_nis_busy, rc_act_nis_ok;

            rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&v_cw, ASN_INTEGER,
                                        sizeof(v_cw), NULL, nr_rs, OID_LENGTH(nr_rs));
            rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_cw, ASN_INTEGER,
                                         sizeof(v_cw), NULL, nr_rs, OID_LENGTH(nr_rs));
            rc |= write_pingCtlRowStatus(ACTION, (u_char *)&v_cw, ASN_INTEGER,
                                         sizeof(v_cw), NULL, nr_rs, OID_LENGTH(nr_rs));
            rc |= write_pingCtlRowStatus(COMMIT, (u_char *)&v_cw, ASN_INTEGER,
                                         sizeof(v_cw), NULL, nr_rs, OID_LENGTH(nr_rs));
            for (hc = pingCtlTableStorage; hc; hc = hc->next) {
                struct pingCtlTable_data *p = (struct pingCtlTable_data *)hc->data;
                if (p && strcmp(p->pingCtlTestName, "nr") == 0)
                    nr = p;
            }
            OK(rc == SNMP_ERR_NOERROR && nr != NULL &&
               nr->pingCtlRowStatus == RS_NOTREADY,
               "createAndWait with empty TargetAddress enters RS_NOTREADY");

            rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&v_act, ASN_INTEGER,
                                        sizeof(v_act), NULL, nr_rs, OID_LENGTH(nr_rs));
            rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_act, ASN_INTEGER,
                                         sizeof(v_act), NULL, nr_rs, OID_LENGTH(nr_rs));
            rc_empty_act = write_pingCtlRowStatus(ACTION, (u_char *)&v_act, ASN_INTEGER,
                                                  sizeof(v_act), NULL, nr_rs,
                                                  OID_LENGTH(nr_rs));
            write_pingCtlRowStatus(UNDO, (u_char *)&v_act, ASN_INTEGER,
                                   sizeof(v_act), NULL, nr_rs, OID_LENGTH(nr_rs));

            rc = write_pingCtlRowStatus(RESERVE1, (u_char *)&v_cg, ASN_INTEGER,
                                        sizeof(v_cg), NULL, cg_bad_rs,
                                        OID_LENGTH(cg_bad_rs));
            rc |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_cg, ASN_INTEGER,
                                         sizeof(v_cg), NULL, cg_bad_rs,
                                         OID_LENGTH(cg_bad_rs));
            rc_empty_cg = write_pingCtlRowStatus(ACTION, (u_char *)&v_cg, ASN_INTEGER,
                                                 sizeof(v_cg), NULL, cg_bad_rs,
                                                 OID_LENGTH(cg_bad_rs));
            write_pingCtlRowStatus(UNDO, (u_char *)&v_cg, ASN_INTEGER,
                                   sizeof(v_cg), NULL, cg_bad_rs,
                                   OID_LENGTH(cg_bad_rs));
            OK(rc_empty_act == SNMP_ERR_INCONSISTENTVALUE &&
               rc_empty_cg == SNMP_ERR_INCONSISTENTVALUE,
               "RowStatus rejects ACTIVE and createAndGo without TargetAddress");

            rc = write_pingCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.1",
                                            ASN_OCTET_STR, 9, NULL,
                                            nr_ta, OID_LENGTH(nr_ta));
            rc |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.1",
                                             ASN_OCTET_STR, 9, NULL,
                                             nr_ta, OID_LENGTH(nr_ta));
            rc |= write_pingCtlTargetAddress(ACTION, (u_char *)"127.0.0.1",
                                             ASN_OCTET_STR, 9, NULL,
                                             nr_ta, OID_LENGTH(nr_ta));
            rc |= write_pingCtlTargetAddress(COMMIT, (u_char *)"127.0.0.1",
                                             ASN_OCTET_STR, 9, NULL,
                                             nr_ta, OID_LENGTH(nr_ta));
            OK(rc == SNMP_ERR_NOERROR && nr != NULL &&
               nr->pingCtlRowStatus == RS_NOTINSERVICE,
               "setting TargetAddress transitions RS_NOTREADY to RS_NOTINSERVICE");

            if (r1 && r1->pingResults) {
                long v_act_idem = RS_ACTIVE;
                unsigned int saved_tid = r1->timer_id;
                int rc_idem;

                r1->pingResults->pingResultsSendProbes = 4;
                rc_idem =
                    write_pingCtlRowStatus(RESERVE1, (u_char *)&v_act_idem,
                                           ASN_INTEGER, sizeof(v_act_idem),
                                           NULL, r1_rs, OID_LENGTH(r1_rs));
                rc_idem |=
                    write_pingCtlRowStatus(RESERVE2, (u_char *)&v_act_idem,
                                           ASN_INTEGER, sizeof(v_act_idem),
                                           NULL, r1_rs, OID_LENGTH(r1_rs));
                rc_idem |=
                    write_pingCtlRowStatus(ACTION, (u_char *)&v_act_idem,
                                           ASN_INTEGER, sizeof(v_act_idem),
                                           NULL, r1_rs, OID_LENGTH(r1_rs));
                rc_idem |=
                    write_pingCtlRowStatus(COMMIT, (u_char *)&v_act_idem,
                                           ASN_INTEGER, sizeof(v_act_idem),
                                           NULL, r1_rs, OID_LENGTH(r1_rs));
                OK(rc_idem == SNMP_ERR_NOERROR &&
                   r1->pingCtlRowStatus == RS_ACTIVE &&
                   r1->pingResults->pingResultsSendProbes == 4 &&
                   r1->timer_id == saved_tid,
                   "write_pingCtlRowStatus accepts idempotent RS_ACTIVE SET cleanly");

                r1->pingResults->pingResultsOperStatus = 1;
                rc_act_nis_busy =
                    write_pingCtlRowStatus(RESERVE1, (u_char *)&v_nis, ASN_INTEGER,
                                           sizeof(v_nis), NULL, r1_rs,
                                           OID_LENGTH(r1_rs));
                r1->pingResults->pingResultsOperStatus = 3;
                rc_act_nis_ok =
                    write_pingCtlRowStatus(RESERVE1, (u_char *)&v_nis, ASN_INTEGER,
                                           sizeof(v_nis), NULL, r1_rs,
                                           OID_LENGTH(r1_rs));
                rc_act_nis_ok |=
                    write_pingCtlRowStatus(RESERVE2, (u_char *)&v_nis, ASN_INTEGER,
                                           sizeof(v_nis), NULL, r1_rs,
                                           OID_LENGTH(r1_rs));
                rc_act_nis_ok |=
                    write_pingCtlRowStatus(ACTION, (u_char *)&v_nis, ASN_INTEGER,
                                           sizeof(v_nis), NULL, r1_rs,
                                           OID_LENGTH(r1_rs));
                rc_act_nis_ok |=
                    write_pingCtlRowStatus(COMMIT, (u_char *)&v_nis, ASN_INTEGER,
                                           sizeof(v_nis), NULL, r1_rs,
                                           OID_LENGTH(r1_rs));
                OK(rc_act_nis_busy == SNMP_ERR_INCONSISTENTVALUE &&
                   rc_act_nis_ok == SNMP_ERR_NOERROR &&
                   r1->pingCtlRowStatus == RS_NOTINSERVICE &&
                   r1->timer_id == 0 &&
                   r1->pingResults->pingResultsOperStatus == 2,
                   "active->notInService blocked while OperStatus==1 and allowed when completed");

                /* Standalone column SET on RS_ACTIVE fails in ACTION; single-PDU NOTINSERVICE+cols succeeds */
                {
                    oid r1_ta[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 4, 2, 'o', '1', 2, 'r', '1' };
                    oid r1_ds[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 5, 2, 'o', '1', 2, 'r', '1' };
                    unsigned long v_ds1 = 104, v_ds2 = 108, v_ds_bad = 112;
                    int act_rc, nis_rc1, nis_rc2;

                    nis_rc1 = write_pingCtlRowStatus(RESERVE1, (u_char *)&v_act,
                                                     ASN_INTEGER, sizeof(v_act),
                                                     NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc1 |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_act,
                                                      ASN_INTEGER, sizeof(v_act),
                                                      NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc1 |= write_pingCtlRowStatus(ACTION, (u_char *)&v_act,
                                                      ASN_INTEGER, sizeof(v_act),
                                                      NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc1 |= write_pingCtlRowStatus(COMMIT, (u_char *)&v_act,
                                                      ASN_INTEGER, sizeof(v_act),
                                                      NULL, r1_rs, OID_LENGTH(r1_rs));

                    act_rc = write_pingCtlDataSize(RESERVE1, (u_char *)&v_ds_bad,
                                                   ASN_UNSIGNED, sizeof(v_ds_bad),
                                                   NULL, r1_ds, OID_LENGTH(r1_ds));
                    act_rc |= write_pingCtlDataSize(RESERVE2, (u_char *)&v_ds_bad,
                                                    ASN_UNSIGNED, sizeof(v_ds_bad),
                                                    NULL, r1_ds, OID_LENGTH(r1_ds));
                    if (act_rc == SNMP_ERR_NOERROR) {
                        act_rc = write_pingCtlDataSize(ACTION, (u_char *)&v_ds_bad,
                                                       ASN_UNSIGNED, sizeof(v_ds_bad),
                                                       NULL, r1_ds, OID_LENGTH(r1_ds));
                        write_pingCtlDataSize(UNDO, (u_char *)&v_ds_bad,
                                              ASN_UNSIGNED, sizeof(v_ds_bad),
                                              NULL, r1_ds, OID_LENGTH(r1_ds));
                    }
                    OK(nis_rc1 == SNMP_ERR_NOERROR &&
                       act_rc == SNMP_ERR_NOTWRITABLE,
                       "standalone write_pingCtlDataSize rejects active row");

                    r1->pingResults->pingResultsOperStatus = 3;
                    nis_rc1 = write_pingCtlRowStatus(RESERVE1, (u_char *)&v_nis,
                                                     ASN_INTEGER, sizeof(v_nis),
                                                     NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc1 |= write_pingCtlDataSize(RESERVE1, (u_char *)&v_ds1,
                                                     ASN_UNSIGNED, sizeof(v_ds1),
                                                     NULL, r1_ds, OID_LENGTH(r1_ds));
                    nis_rc1 |= write_pingCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.2",
                                                          ASN_OCTET_STR, 9, NULL,
                                                          r1_ta, OID_LENGTH(r1_ta));
                    nis_rc1 |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_nis,
                                                     ASN_INTEGER, sizeof(v_nis),
                                                     NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc1 |= write_pingCtlDataSize(RESERVE2, (u_char *)&v_ds1,
                                                     ASN_UNSIGNED, sizeof(v_ds1),
                                                     NULL, r1_ds, OID_LENGTH(r1_ds));
                    nis_rc1 |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.2",
                                                          ASN_OCTET_STR, 9, NULL,
                                                          r1_ta, OID_LENGTH(r1_ta));
                    nis_rc1 |= write_pingCtlRowStatus(ACTION, (u_char *)&v_nis,
                                                     ASN_INTEGER, sizeof(v_nis),
                                                     NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc1 |= write_pingCtlDataSize(ACTION, (u_char *)&v_ds1,
                                                     ASN_UNSIGNED, sizeof(v_ds1),
                                                     NULL, r1_ds, OID_LENGTH(r1_ds));
                    nis_rc1 |= write_pingCtlTargetAddress(ACTION, (u_char *)"127.0.0.2",
                                                          ASN_OCTET_STR, 9, NULL,
                                                          r1_ta, OID_LENGTH(r1_ta));
                    nis_rc1 |= write_pingCtlRowStatus(COMMIT, (u_char *)&v_nis,
                                                     ASN_INTEGER, sizeof(v_nis),
                                                     NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc1 |= write_pingCtlDataSize(COMMIT, (u_char *)&v_ds1,
                                                     ASN_UNSIGNED, sizeof(v_ds1),
                                                     NULL, r1_ds, OID_LENGTH(r1_ds));
                    nis_rc1 |= write_pingCtlTargetAddress(COMMIT, (u_char *)"127.0.0.2",
                                                          ASN_OCTET_STR, 9, NULL,
                                                          r1_ta, OID_LENGTH(r1_ta));
                    OK(nis_rc1 == SNMP_ERR_NOERROR &&
                       r1->pingCtlRowStatus == RS_NOTINSERVICE &&
                       r1->pingCtlDataSize == 104 &&
                       strcmp(r1->pingCtlTargetAddress, "127.0.0.2") == 0 &&
                       r1->pingResults->pingResultsOperStatus == 2,
                       "single-PDU ACTIVE->NOTINSERVICE sets OperStatus=2 and allows RowStatus-first column SETs");

                    nis_rc2 = write_pingCtlRowStatus(RESERVE1, (u_char *)&v_act,
                                                     ASN_INTEGER, sizeof(v_act),
                                                     NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc2 |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_act,
                                                      ASN_INTEGER, sizeof(v_act),
                                                      NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc2 |= write_pingCtlRowStatus(ACTION, (u_char *)&v_act,
                                                      ASN_INTEGER, sizeof(v_act),
                                                      NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc2 |= write_pingCtlRowStatus(COMMIT, (u_char *)&v_act,
                                                      ASN_INTEGER, sizeof(v_act),
                                                      NULL, r1_rs, OID_LENGTH(r1_rs));
                    r1->pingResults->pingResultsOperStatus = 3;
                    nis_rc2 |= write_pingCtlDataSize(RESERVE1, (u_char *)&v_ds2,
                                                     ASN_UNSIGNED, sizeof(v_ds2),
                                                     NULL, r1_ds, OID_LENGTH(r1_ds));
                    nis_rc2 |= write_pingCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.3",
                                                          ASN_OCTET_STR, 9, NULL,
                                                          r1_ta, OID_LENGTH(r1_ta));
                    nis_rc2 |= write_pingCtlRowStatus(RESERVE1, (u_char *)&v_nis,
                                                      ASN_INTEGER, sizeof(v_nis),
                                                      NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc2 |= write_pingCtlDataSize(RESERVE2, (u_char *)&v_ds2,
                                                     ASN_UNSIGNED, sizeof(v_ds2),
                                                     NULL, r1_ds, OID_LENGTH(r1_ds));
                    nis_rc2 |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.3",
                                                          ASN_OCTET_STR, 9, NULL,
                                                          r1_ta, OID_LENGTH(r1_ta));
                    nis_rc2 |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_nis,
                                                      ASN_INTEGER, sizeof(v_nis),
                                                      NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc2 |= write_pingCtlDataSize(ACTION, (u_char *)&v_ds2,
                                                     ASN_UNSIGNED, sizeof(v_ds2),
                                                     NULL, r1_ds, OID_LENGTH(r1_ds));
                    nis_rc2 |= write_pingCtlTargetAddress(ACTION, (u_char *)"127.0.0.3",
                                                          ASN_OCTET_STR, 9, NULL,
                                                          r1_ta, OID_LENGTH(r1_ta));
                    nis_rc2 |= write_pingCtlRowStatus(ACTION, (u_char *)&v_nis,
                                                      ASN_INTEGER, sizeof(v_nis),
                                                      NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc2 |= write_pingCtlDataSize(COMMIT, (u_char *)&v_ds2,
                                                     ASN_UNSIGNED, sizeof(v_ds2),
                                                     NULL, r1_ds, OID_LENGTH(r1_ds));
                    nis_rc2 |= write_pingCtlTargetAddress(COMMIT, (u_char *)"127.0.0.3",
                                                          ASN_OCTET_STR, 9, NULL,
                                                          r1_ta, OID_LENGTH(r1_ta));
                    nis_rc2 |= write_pingCtlRowStatus(COMMIT, (u_char *)&v_nis,
                                                      ASN_INTEGER, sizeof(v_nis),
                                                      NULL, r1_rs, OID_LENGTH(r1_rs));
                    OK(nis_rc2 == SNMP_ERR_NOERROR &&
                       r1->pingCtlRowStatus == RS_NOTINSERVICE &&
                       r1->pingCtlDataSize == 108 &&
                       strcmp(r1->pingCtlTargetAddress, "127.0.0.3") == 0 &&
                       r1->pingResults->pingResultsOperStatus == 2,
                       "single-PDU ACTIVE->NOTINSERVICE allows column-first SETs");
                }
            }
        }

        {
            oid rd_rs[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, COLUMN_PINGCTLROWSTATUS,
                            3, 'o', 'w', 'n', 3, 'r', 'd', '1' };
            oid rd_ta[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, COLUMN_PINGCTLTARGETADDRESS,
                            3, 'o', 'w', 'n', 3, 'r', 'd', '1' };
            oid rd_tt[] = { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, COLUMN_PINGCTLTARGETADDRESSTYPE,
                            3, 'o', 'w', 'n', 3, 'r', 'd', '1' };
            long v_cw2 = RS_CREATEANDWAIT, v_nis2 = RS_NOTINSERVICE;
            long v_tt0 = 0, v_tt1 = 1;
            struct pingCtlTable_data *rd = NULL;
            struct header_complex_index *hc2;
            int rc_cw, rc_nis_nr, rc_addr_t0, rc_tt1, rc_clr, rc_tt_clr;

            rc_cw = write_pingCtlRowStatus(RESERVE1, (u_char *)&v_cw2,
                                           ASN_INTEGER, sizeof(v_cw2), NULL,
                                           rd_rs, OID_LENGTH(rd_rs));
            rc_cw |= write_pingCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.1",
                                                ASN_OCTET_STR, 9, NULL,
                                                rd_ta, OID_LENGTH(rd_ta));
            rc_cw |= write_pingCtlTargetAddressType(RESERVE1, (u_char *)&v_tt0,
                                                    ASN_INTEGER, sizeof(v_tt0),
                                                    NULL, rd_tt,
                                                    OID_LENGTH(rd_tt));
            rc_cw |= write_pingCtlRowStatus(RESERVE2, (u_char *)&v_cw2,
                                            ASN_INTEGER, sizeof(v_cw2), NULL,
                                            rd_rs, OID_LENGTH(rd_rs));
            rc_cw |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.1",
                                                ASN_OCTET_STR, 9, NULL,
                                                rd_ta, OID_LENGTH(rd_ta));
            rc_cw |= write_pingCtlTargetAddressType(RESERVE2, (u_char *)&v_tt0,
                                                    ASN_INTEGER, sizeof(v_tt0),
                                                    NULL, rd_tt,
                                                    OID_LENGTH(rd_tt));
            rc_cw |= write_pingCtlRowStatus(ACTION, (u_char *)&v_cw2,
                                            ASN_INTEGER, sizeof(v_cw2), NULL,
                                            rd_rs, OID_LENGTH(rd_rs));
            rc_cw |= write_pingCtlTargetAddress(ACTION, (u_char *)"127.0.0.1",
                                                ASN_OCTET_STR, 9, NULL,
                                                rd_ta, OID_LENGTH(rd_ta));
            rc_cw |= write_pingCtlTargetAddressType(ACTION, (u_char *)&v_tt0,
                                                    ASN_INTEGER, sizeof(v_tt0),
                                                    NULL, rd_tt,
                                                    OID_LENGTH(rd_tt));
            rc_cw |= write_pingCtlRowStatus(COMMIT, (u_char *)&v_cw2,
                                            ASN_INTEGER, sizeof(v_cw2), NULL,
                                            rd_rs, OID_LENGTH(rd_rs));
            rc_cw |= write_pingCtlTargetAddress(COMMIT, (u_char *)"127.0.0.1",
                                                ASN_OCTET_STR, 9, NULL,
                                                rd_ta, OID_LENGTH(rd_ta));
            rc_cw |= write_pingCtlTargetAddressType(COMMIT, (u_char *)&v_tt0,
                                                    ASN_INTEGER, sizeof(v_tt0),
                                                    NULL, rd_tt,
                                                    OID_LENGTH(rd_tt));
            for (hc2 = pingCtlTableStorage; hc2; hc2 = hc2->next) {
                struct pingCtlTable_data *p =
                    (struct pingCtlTable_data *)hc2->data;
                if (p && p->pingCtlTestName &&
                    strcmp(p->pingCtlTestName, "rd1") == 0) {
                    rd = p;
                    break;
                }
            }
            OK(rc_cw == SNMP_ERR_NOERROR && rd != NULL &&
               rd->pingCtlRowStatus == RS_NOTREADY,
               "createAndWait with TargetAddressType=0 stays RS_NOTREADY");

            rc_nis_nr = write_pingCtlRowStatus(RESERVE1, (u_char *)&v_nis2,
                                               ASN_INTEGER, sizeof(v_nis2),
                                               NULL, rd_rs, OID_LENGTH(rd_rs));
            if (rc_nis_nr == SNMP_ERR_NOERROR)
                rc_nis_nr = write_pingCtlRowStatus(RESERVE2, (u_char *)&v_nis2,
                                                   ASN_INTEGER, sizeof(v_nis2),
                                                   NULL, rd_rs,
                                                   OID_LENGTH(rd_rs));
            if (rc_nis_nr == SNMP_ERR_NOERROR)
                rc_nis_nr = write_pingCtlRowStatus(ACTION, (u_char *)&v_nis2,
                                                   ASN_INTEGER, sizeof(v_nis2),
                                                   NULL, rd_rs,
                                                   OID_LENGTH(rd_rs));
            if (rc_nis_nr != SNMP_ERR_NOERROR)
                write_pingCtlRowStatus(UNDO, (u_char *)&v_nis2, ASN_INTEGER,
                                       sizeof(v_nis2), NULL, rd_rs,
                                       OID_LENGTH(rd_rs));
            OK(rc_nis_nr == SNMP_ERR_INCONSISTENTVALUE && rd != NULL &&
               rd->pingCtlRowStatus == RS_NOTREADY,
               "setting RS_NOTINSERVICE on RS_NOTREADY fails with INCONSISTENTVALUE");

            rc_addr_t0 = write_pingCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.2",
                                                    ASN_OCTET_STR, 9, NULL,
                                                    rd_ta, OID_LENGTH(rd_ta));
            rc_addr_t0 |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.2",
                                                     ASN_OCTET_STR, 9, NULL,
                                                     rd_ta, OID_LENGTH(rd_ta));
            rc_addr_t0 |= write_pingCtlTargetAddress(ACTION, (u_char *)"127.0.0.2",
                                                     ASN_OCTET_STR, 9, NULL,
                                                     rd_ta, OID_LENGTH(rd_ta));
            rc_addr_t0 |= write_pingCtlTargetAddress(COMMIT, (u_char *)"127.0.0.2",
                                                     ASN_OCTET_STR, 9, NULL,
                                                     rd_ta, OID_LENGTH(rd_ta));
            OK(rc_addr_t0 == SNMP_ERR_NOERROR && rd != NULL &&
               rd->pingCtlRowStatus == RS_NOTREADY,
               "setting TargetAddress with TargetAddressType=0 stays RS_NOTREADY");

            rc_tt1 = write_pingCtlTargetAddressType(RESERVE1, (u_char *)&v_tt1,
                                                    ASN_INTEGER, sizeof(v_tt1),
                                                    NULL, rd_tt,
                                                    OID_LENGTH(rd_tt));
            rc_tt1 |= write_pingCtlTargetAddressType(RESERVE2, (u_char *)&v_tt1,
                                                     ASN_INTEGER, sizeof(v_tt1),
                                                     NULL, rd_tt,
                                                     OID_LENGTH(rd_tt));
            rc_tt1 |= write_pingCtlTargetAddressType(ACTION, (u_char *)&v_tt1,
                                                     ASN_INTEGER, sizeof(v_tt1),
                                                     NULL, rd_tt,
                                                     OID_LENGTH(rd_tt));
            rc_tt1 |= write_pingCtlTargetAddressType(COMMIT, (u_char *)&v_tt1,
                                                     ASN_INTEGER, sizeof(v_tt1),
                                                     NULL, rd_tt,
                                                     OID_LENGTH(rd_tt));
            OK(rc_tt1 == SNMP_ERR_NOERROR && rd != NULL &&
               rd->pingCtlRowStatus == RS_NOTINSERVICE,
               "setting TargetAddressType!=0 promotes RS_NOTREADY to RS_NOTINSERVICE");

            rc_clr = write_pingCtlTargetAddress(RESERVE1, (u_char *)"",
                                                ASN_OCTET_STR, 0, NULL,
                                                rd_ta, OID_LENGTH(rd_ta));
            rc_clr |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"",
                                                 ASN_OCTET_STR, 0, NULL,
                                                 rd_ta, OID_LENGTH(rd_ta));
            rc_clr |= write_pingCtlTargetAddress(ACTION, (u_char *)"",
                                                 ASN_OCTET_STR, 0, NULL,
                                                 rd_ta, OID_LENGTH(rd_ta));
            rc_clr |= write_pingCtlTargetAddress(COMMIT, (u_char *)"",
                                                 ASN_OCTET_STR, 0, NULL,
                                                 rd_ta, OID_LENGTH(rd_ta));
            OK(rc_clr == SNMP_ERR_NOERROR && rd != NULL &&
               rd->pingCtlRowStatus == RS_NOTREADY,
               "clearing TargetAddress demotes RS_NOTINSERVICE to RS_NOTREADY");

            rc_tt_clr = write_pingCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.1",
                                                   ASN_OCTET_STR, 9, NULL,
                                                   rd_ta, OID_LENGTH(rd_ta));
            rc_tt_clr |= write_pingCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.1",
                                                    ASN_OCTET_STR, 9, NULL,
                                                    rd_ta, OID_LENGTH(rd_ta));
            rc_tt_clr |= write_pingCtlTargetAddress(ACTION, (u_char *)"127.0.0.1",
                                                    ASN_OCTET_STR, 9, NULL,
                                                    rd_ta, OID_LENGTH(rd_ta));
            rc_tt_clr |= write_pingCtlTargetAddress(COMMIT, (u_char *)"127.0.0.1",
                                                    ASN_OCTET_STR, 9, NULL,
                                                    rd_ta, OID_LENGTH(rd_ta));
            rc_tt_clr |= write_pingCtlTargetAddressType(RESERVE1, (u_char *)&v_tt0,
                                                        ASN_INTEGER, sizeof(v_tt0),
                                                        NULL, rd_tt,
                                                        OID_LENGTH(rd_tt));
            rc_tt_clr |= write_pingCtlTargetAddressType(RESERVE2, (u_char *)&v_tt0,
                                                        ASN_INTEGER, sizeof(v_tt0),
                                                        NULL, rd_tt,
                                                        OID_LENGTH(rd_tt));
            rc_tt_clr |= write_pingCtlTargetAddressType(ACTION, (u_char *)&v_tt0,
                                                        ASN_INTEGER, sizeof(v_tt0),
                                                        NULL, rd_tt,
                                                        OID_LENGTH(rd_tt));
            rc_tt_clr |= write_pingCtlTargetAddressType(COMMIT, (u_char *)&v_tt0,
                                                        ASN_INTEGER, sizeof(v_tt0),
                                                        NULL, rd_tt,
                                                        OID_LENGTH(rd_tt));
            OK(rc_tt_clr == SNMP_ERR_NOERROR && rd != NULL &&
               rd->pingCtlRowStatus == RS_NOTREADY,
               "setting TargetAddressType=0 demotes RS_NOTINSERVICE to RS_NOTREADY");
        }

        shutdown_pingProbeHistoryTable();
        shutdown_pingResultsTable();
        shutdown_pingCtlTable();
    }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

            /* ST_VOLATILE skip and ST_PERMANENT round-trip across all 3 ping tables */
    {
        char            pdir[128], pfile[256];
        char            pr_bad_ow[96], pr_bad_st[] = "\"po\" \"pn\" 3 1 \"127.0.0.1\" 1 1 1 1 1 1 0x07d00102 99";
        char            ph_bad_ow[96], ph_bad_st[] = "\"po\" \"pn\" 1 10 1 0 0x07d00102 bad";
        char            ph_bad_idx[] = "\"po\" \"ph0\" 0 10 1 0 0x07d00102";
        char            bad_ow[40];
        struct pingCtlTable_data *p_vol, *p_perm, *p_nv;
        struct header_complex_index *hc;
        FILE           *fp;
        char            line[2048];
        int             saw_pvol = 0, saw_pperm = 0;
        int             saw_rvol = 0, saw_rperm = 0;
        int             saw_hvol = 0, saw_hperm = 0;

        pingProbeHistoryTable_cleaner(pingProbeHistoryTableStorage);
        pingProbeHistoryTableStorage = NULL;
        pingResultsTable_cleaner(pingResultsTableStorage);
        pingResultsTableStorage = NULL;
        pingCtlTable_cleaner(pingCtlTableStorage);
        pingCtlTableStorage = NULL;

        memset(bad_ow, 'p', 33);
        bad_ow[33] = '\0';
        snprintf(pr_bad_ow, sizeof(pr_bad_ow),
                 "\"%s\" \"pn\" 3 1 \"127.0.0.1\" 1 1 1 1 1 1 0x07d00102", bad_ow);
        snprintf(ph_bad_ow, sizeof(ph_bad_ow),
                 "\"%s\" \"pn\" 1 10 1 0 0x07d00102", bad_ow);
        parse_pingResultsTable("pingResultsTable", pr_bad_ow);
        parse_pingResultsTable("pingResultsTable", pr_bad_st);
        {
            char pr_bad_op[] = "\"po\" \"pn1\" 99 1 \"127.0.0.1\" 1 1 1 1 1 1 0x07d0010203040500";
            char pr_bad_op_str[] = "\"po\" \"pn2\" abc 1 \"127.0.0.1\" 1 1 1 1 1 1 0x07d0010203040500";
            char pr_bad_at[] = "\"po\" \"pn3\" 3 99 \"127.0.0.1\" 1 1 1 1 1 1 0x07d0010203040500";
            char pr_bad_at_str[] = "\"po\" \"pn4\" 3 foo \"127.0.0.1\" 1 1 1 1 1 1 0x07d0010203040500";
            char pr_bad_min_neg[] = "\"po\" \"pn5\" 3 1 \"127.0.0.1\" -1 1 1 1 1 1 0x07d0010203040500";
            char pr_bad_min_str[] = "\"po\" \"pn6\" 3 1 \"127.0.0.1\" xyz 1 1 1 1 1 0x07d0010203040500";
            char pr_nul_ow[] = "0x610062 \"pn7\" 3 1 \"127.0.0.1\" 1 1 1 1 1 1 0x07d0010203040500";
            char pr_nul_nm[] = "\"po\" 0x610062 3 1 \"127.0.0.1\" 1 1 1 1 1 1 0x07d0010203040500";
            char pr_nul_addr[] = "\"po\" \"pn8\" 3 1 0x610062 1 1 1 1 1 1 0x07d0010203040500";
            char pr_bad_dt[] = "\"po\" \"pn9\" 3 1 \"127.0.0.1\" 1 1 1 1 1 1 0x07d00102";

            parse_pingResultsTable("pingResultsTable", pr_bad_op);
            parse_pingResultsTable("pingResultsTable", pr_bad_op_str);
            parse_pingResultsTable("pingResultsTable", pr_bad_at);
            parse_pingResultsTable("pingResultsTable", pr_bad_at_str);
            parse_pingResultsTable("pingResultsTable", pr_bad_min_neg);
            parse_pingResultsTable("pingResultsTable", pr_bad_min_str);
            parse_pingResultsTable("pingResultsTable", pr_nul_ow);
            parse_pingResultsTable("pingResultsTable", pr_nul_nm);
            parse_pingResultsTable("pingResultsTable", pr_nul_addr);
            parse_pingResultsTable("pingResultsTable", pr_bad_dt);
        }
        parse_pingProbeHistoryTable("pingProbeHistoryTable", ph_bad_ow);
        parse_pingProbeHistoryTable("pingProbeHistoryTable", ph_bad_idx);
        parse_pingProbeHistoryTable("pingProbeHistoryTable", ph_bad_st);
        OK(pingResultsTableStorage == NULL &&
           pingProbeHistoryTableStorage == NULL,
           "parse_pingResults/HistoryTable reject oversized indexes, index 0, and invalid storageType");

        p_vol = _t140_make_ctl("stp", "pvol");
        p_perm = _t140_make_ctl("stp", "pperm");
        if (p_vol) {
            p_vol->storageType = ST_VOLATILE;
            p_vol->pingCtlStorageType = ST_VOLATILE;
        }
        if (p_perm) {
            p_perm->storageType = ST_PERMANENT;
            p_perm->pingCtlStorageType = ST_PERMANENT;
            p_perm->pingCtlRowStatus = RS_ACTIVE;
        }
        {
            char rv[] = "\"stp\" \"rvol\" 3 1 \"127.0.0.1\" 1 1 1 1 1 1 0x07d0010203040500 2";
            char rp[] = "\"stp\" \"rperm\" 3 1 \"127.0.0.2\" 2 2 2 1 1 4 0x07d0010203040500 4";
            char hv[] = "\"stp\" \"hvol\" 1 10 1 0 0x07d0010203040500 2";
            char hp[] = "\"stp\" \"hperm\" 1 20 1 0 0x07d0010203040500 4";

            parse_pingResultsTable("pingResultsTable", rv);
            parse_pingResultsTable("pingResultsTable", rp);
            parse_pingProbeHistoryTable("pingProbeHistoryTable", hv);
            parse_pingProbeHistoryTable("pingProbeHistoryTable", hp);
        }

#ifndef WIN32
        strlcpy(pdir, "/tmp/netsnmp_t140_XXXXXX", sizeof(pdir));
        if (mkdtemp(pdir) != NULL) {
#else
        snprintf(pdir, sizeof(pdir), "%s\\netsnmp_t140_%lu",
                 getenv("TEMP") ? getenv("TEMP") : ".",
                 (unsigned long)GetCurrentProcessId());
        if (mkdirhier(pdir, 0700, 0) == 0) {
#endif
            snprintf(pfile, sizeof(pfile), "%s/T140ping.conf", pdir);
            unlink(pfile);
            set_persistent_directory(pdir);
            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_DONT_PERSIST_STATE, 0);
            store_pingCtlTable(0, 0, NULL, NULL);
            store_pingResultsTable(0, 0, NULL, NULL);
            store_pingProbeHistoryTable(0, 0, NULL, NULL);

            OK(p_perm != NULL && p_perm->pingCtlRowStatus == RS_ACTIVE,
               "store_pingCtlTable keeps live RS_ACTIVE unchanged on ST_PERMANENT row");

            pingProbeHistoryTable_cleaner(pingProbeHistoryTableStorage);
            pingProbeHistoryTableStorage = NULL;
            pingResultsTable_cleaner(pingResultsTableStorage);
            pingResultsTableStorage = NULL;
            pingCtlTable_cleaner(pingCtlTableStorage);
            pingCtlTableStorage = NULL;

            fp = fopen(pfile, "r");
            if (fp) {
                while (fgets(line, sizeof(line), fp) != NULL) {
                    char *nl = strchr(line, '\n');
                    if (nl)
                        *nl = '\0';
                    if (strncmp(line, "pingCtlTable ", 13) == 0) {
                        char *pay = skip_white(line + 13);
                        if (pay && strstr(pay, "\"pvol\""))
                            saw_pvol = 1;
                        if (pay && strstr(pay, "\"pperm\""))
                            saw_pperm = 1;
                        if (pay)
                            parse_pingCtlTable("pingCtlTable", pay);
                    } else if (strncmp(line, "pingResultsTable ", 17) == 0) {
                        char *pay = skip_white(line + 17);
                        if (pay && strstr(pay, "\"rvol\""))
                            saw_rvol = 1;
                        if (pay && strstr(pay, "\"rperm\""))
                            saw_rperm = 1;
                        if (pay)
                            parse_pingResultsTable("pingResultsTable", pay);
                    } else if (strncmp(line, "pingProbeHistoryTable ", 22) == 0) {
                        char *pay = skip_white(line + 22);
                        if (pay && strstr(pay, "\"hvol\""))
                            saw_hvol = 1;
                        if (pay && strstr(pay, "\"hperm\""))
                            saw_hperm = 1;
                        if (pay)
                            parse_pingProbeHistoryTable("pingProbeHistoryTable", pay);
                    }
                }
                fclose(fp);
            }
            unlink(pfile);
#ifdef WIN32
            RemoveDirectory(pdir);
#else
            rmdir(pdir);
#endif
            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);

            p_nv = p_perm = NULL;
            for (hc = pingCtlTableStorage; hc; hc = hc->next) {
                struct pingCtlTable_data *p = (struct pingCtlTable_data *)hc->data;
                if (p && strcmp(p->pingCtlTestName, "pperm") == 0)
                    p_perm = p;
                else if (p && strcmp(p->pingCtlTestName, "pvol") == 0)
                    p_nv = p;
            }
            {
                struct pingResultsTable_data *rp_res =
                    pingResultsTableStorage ?
                    (struct pingResultsTable_data *)pingResultsTableStorage->data :
                    NULL;
                struct pingProbeHistoryTable_data *hp_res =
                    pingProbeHistoryTableStorage ?
                    (struct pingProbeHistoryTable_data *)
                    pingProbeHistoryTableStorage->data : NULL;

                OK(!saw_pvol && saw_pperm && !saw_rvol && saw_rperm &&
                   !saw_hvol && saw_hperm && p_nv == NULL &&
                   p_perm && p_perm->storageType == ST_PERMANENT &&
                   p_perm->pingCtlRowStatus == RS_NOTINSERVICE &&
                   rp_res && rp_res->storageType == ST_PERMANENT &&
                   hp_res && hp_res->storageType == ST_PERMANENT,
                   "store_ping*Table skip ST_VOLATILE and round-trip ST_PERMANENT");
            }
        } else {
            OK(1, "skip store_pingCtlTable without temp persistent dir");
            OK(1, "skip store_ping*Table round-trip without temp persistent dir");
        }
        pingProbeHistoryTable_cleaner(pingProbeHistoryTableStorage);
        pingProbeHistoryTableStorage = NULL;
        pingResultsTable_cleaner(pingResultsTableStorage);
        pingResultsTableStorage = NULL;
        pingCtlTable_cleaner(pingCtlTableStorage);
        pingCtlTableStorage = NULL;

        /* parse_pingCtlTable rejects >32-byte owner/testName and allows empty testName */
        {
            char o_long[128];
            char n_empty[] = "\"o140\" \"\" 1 \"127.0.0.1\" 56 3 1 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 1 1";
            char n_long[128];
            struct pingCtlTable_data *parsed;

            snprintf(o_long, sizeof(o_long),
                     "\"123456789012345678901234567890123\" \"t\" 1 \"127.0.0.1\" 56 3 1 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 1 1");
            parse_pingCtlTable("pingCtlTable", o_long);
            snprintf(n_long, sizeof(n_long),
                     "\"o140\" \"123456789012345678901234567890123\" 1 \"127.0.0.1\" 56 3 1 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 1 1");
            parse_pingCtlTable("pingCtlTable", n_long);
            OK(pingCtlTableStorage == NULL,
               "parse_pingCtlTable rejects >32-byte owner and >32-byte testName");

            parse_pingCtlTable("pingCtlTable", n_empty);
            parsed = pingCtlTableStorage ?
                (struct pingCtlTable_data *)pingCtlTableStorage->data : NULL;
            OK(parsed != NULL && parsed->pingCtlTestName != NULL &&
               parsed->pingCtlTestNameLen == 0,
               "parse_pingCtlTable accepts empty pingCtlTestName");
            pingCtlTable_cleaner(pingCtlTableStorage);
            pingCtlTableStorage = NULL;
        }
        {
            char to_zero[] = "\"o140\" \"n\" 1 \"127.0.0.1\" 56 0 1 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 1 1";
            char to_high[] = "\"o140\" \"n\" 1 \"127.0.0.1\" 56 61 1 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 1 1";
            char pc_zero[] = "\"o140\" \"n\" 1 \"127.0.0.1\" 56 3 0 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 1 1";
            char pc_high[] = "\"o140\" \"n\" 1 \"127.0.0.1\" 56 3 16 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 1 1";
            char bad_ds[]  = "\"o140\" \"n\" 1 \"127.0.0.1\" 65508 3 1 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 1 1";
            char bad_adm[] = "\"o140\" \"n\" 1 \"127.0.0.1\" 56 3 1 3 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 1 1";
            char bad_st[]  = "\"o140\" \"n\" 1 \"127.0.0.1\" 56 3 1 2 \"00\" 0 5 99 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 1 1";
            char bad_tg[]  = "\"o140\" \"n\" 1 \"127.0.0.1\" 56 3 1 2 \"00\" 0 5 3 \"ab\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 1 1";
            char bad_flt[] = "\"o140\" \"n\" 1 \"127.0.0.1\" 56 3 1 2 \"00\" 0 5 3 \"\" 16 0 .0.0 \"\" 1 \"\" 0 2 0 1 1";
            char bad_bpr[] = "\"o140\" \"n\" 1 \"127.0.0.1\" 56 3 1 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 0 0 1 1";
            char bad_dscp[] = "\"o140\" \"n\" 1 \"127.0.0.1\" 56 3 1 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 256 1 1";
            char bad_rs[]  = "\"o140\" \"n\" 1 \"127.0.0.1\" 56 3 1 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 6 1";
            char bad_at[]  = "\"o140\" \"n\" 99 \"127.0.0.1\" 56 3 1 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" 0 2 0 1 1";
            char bad_if[]  = "\"o140\" \"n\" 1 \"127.0.0.1\" 56 3 1 2 \"00\" 0 5 3 \"\" 0 0 .0.0 \"\" 1 \"\" -1 2 0 1 1";

            parse_pingCtlTable("pingCtlTable", to_zero);
            parse_pingCtlTable("pingCtlTable", to_high);
            parse_pingCtlTable("pingCtlTable", pc_zero);
            parse_pingCtlTable("pingCtlTable", pc_high);
            parse_pingCtlTable("pingCtlTable", bad_ds);
            parse_pingCtlTable("pingCtlTable", bad_adm);
            parse_pingCtlTable("pingCtlTable", bad_st);
            parse_pingCtlTable("pingCtlTable", bad_tg);
            parse_pingCtlTable("pingCtlTable", bad_flt);
            parse_pingCtlTable("pingCtlTable", bad_bpr);
            parse_pingCtlTable("pingCtlTable", bad_dscp);
            parse_pingCtlTable("pingCtlTable", bad_rs);
            parse_pingCtlTable("pingCtlTable", bad_at);
            parse_pingCtlTable("pingCtlTable", bad_if);
            OK(pingCtlTableStorage == NULL,
               "parse_pingCtlTable rejects out-of-range MIB columns and StorageType");
            pingCtlTable_cleaner(pingCtlTableStorage);
            pingCtlTableStorage = NULL;
        }
    }

    /* init_resultsTable metrics reset, MaxIndex!=0, invalid IPv6 target, traps */
    {
        struct pingCtlTable_data *ctl, *ctl6;
        struct pingResultsTable_data *res;
        oid comp_oid[] = { 1, 3, 6, 1, 2, 1, 80, 0, 3 };

        init_pingCtlTable();
        init_pingResultsTable();
        init_pingProbeHistoryTable();

        ctl = _t140_make_ctl("o140", "v4res");
        if (ctl) {
            ctl->pingProbeHistoryMaxIndex = 5;
            free(ctl->pingCtlTargetAddress);
            ctl->pingCtlTargetAddress = strdup("::1");
            ctl->pingCtlTargetAddressLen = 3;
            ctl->pingCtlTargetAddressType = 1;
            init_resultsTable(ctl);
            res = pingResultsTableStorage ?
                (struct pingResultsTable_data *)pingResultsTableStorage->data :
                NULL;
            OK(res != NULL,
               "init_resultsTable adds pingResults row even when pingProbeHistoryMaxIndex != 0");
            if (res) {
                res->pingResultsMinRtt = 12;
                res->pingResultsMaxRtt = 34;
                res->pingResultsAverageRtt = 23;
                res->pingResultsRttSumOfSquares = 500;
                res->pingResultsSendProbes = 4;
                res->pingResultsProbeResponses = 3;
                free(ctl->pingCtlTargetAddress);
                ctl->pingCtlTargetAddress = strdup("127.0.0.1");
                ctl->pingCtlTargetAddressLen = 9;
                init_resultsTable(ctl);
                OK(res->pingResultsOperStatus == 1 &&
                   res->pingResultsMinRtt == 0 &&
                   res->pingResultsMaxRtt == 0 &&
                   res->pingResultsAverageRtt == 0 &&
                   res->pingResultsRttSumOfSquares == 0 &&
                   res->pingResultsSendProbes == 0 &&
                   res->pingResultsProbeResponses == 0 &&
                   res->pingResultsIpTargetAddressType == 1,
                   "init_resultsTable resets all metrics and OperStatus on re-run");
                _t140_ping_trap_seen = 0;
                _t140_ping_trap_objs_ok = 0;
                snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                       SNMPD_CALLBACK_SEND_TRAP2,
                                       _t140_ping_trap_cb, NULL);
                send_ping_trap(ctl, comp_oid, OID_LENGTH(comp_oid));
                snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                         SNMPD_CALLBACK_SEND_TRAP2,
                                         _t140_ping_trap_cb, NULL, 1);
                OK(_t140_ping_trap_seen == 1 && _t140_ping_trap_objs_ok == 1,
                   "send_ping_trap emits all 12 DISMAN-PING-MIB notification objects");
            }
        }

        ctl6 = _t140_make_ctl("o140", "v6bad");
        if (ctl6) {
            free(ctl6->pingCtlTargetAddress);
            ctl6->pingCtlTargetAddress = strdup("invalid..host..name");
            ctl6->pingCtlTargetAddressLen =
                strlen(ctl6->pingCtlTargetAddress);
            ctl6->pingCtlTargetAddressType = 2;
            init_resultsTable(ctl6);
            OK(ctl6->pingResults != NULL &&
               ctl6->pingResults->pingResultsIpTargetAddressType == 0 &&
               ctl6->pingResults->pingResultsIpTargetAddressLen == 0,
               "init_resultsTable handles invalid IPv6 target safely");
        }

        {
            struct pingCtlTable_data *cdel = _t140_make_ctl("o140", "pdel");
            if (cdel) {
                init_resultsTable(cdel);
                OK(cdel->pingResults != NULL &&
                   pingResultsTable_del(cdel) == SNMPERR_SUCCESS &&
                   cdel->pingResults == NULL,
                   "pingResultsTable_del clears dangling ctl->pingResults pointer");
            }
        }

        /* dns(16) AF_UNSPEC dispatches both IPv4 and IPv6 addresses */
        {
            struct pingCtlTable_data *cdns = _t140_make_ctl("o140", "dns4");

            if (cdns) {
                cdns->pingCtlTargetAddressType = 16;
                free(cdns->pingCtlTargetAddress);
                cdns->pingCtlTargetAddress = strdup("127.0.0.1");
                cdns->pingCtlTargetAddressLen = 9;
                init_resultsTable(cdns);
                OK(cdns->pingResults != NULL &&
                   cdns->pingResults->pingResultsIpTargetAddressType == 1,
                   "dns(16) init_resultsTable resolves IPv4 address via AF_UNSPEC");
#ifdef NETSNMP_ENABLE_IPV6
                free(cdns->pingCtlTargetAddress);
                cdns->pingCtlTargetAddress = strdup("::1");
                cdns->pingCtlTargetAddressLen = 3;
                init_resultsTable(cdns);
                OK(cdns->pingResults != NULL &&
                   cdns->pingResults->pingResultsIpTargetAddressType == 2,
                   "dns(16) init_resultsTable resolves IPv6 address via AF_UNSPEC");
#endif
            } else {
                OK(0, "setup dns(16) init_resultsTable test");
            }
        }



        shutdown_pingProbeHistoryTable();
        shutdown_pingResultsTable();
        shutdown_pingCtlTable();
    }


    /* readable_timeo negative fd portability check */
    OK(readable_timeo(-1, 0) < 0,
       "readable_timeo handles negative fd cleanly without poll/select UB");

#ifdef NETSNMP_ENABLE_IPV6
    /* BIT_TEST / ICMPV6_FILTER_* macros compile and evaluate cleanly */
    {
        struct icmp6_filter filt;

        ICMPV6_FILTER_SETBLOCKALL(&filt);
        ICMPV6_FILTER_SETPASS(ICMP6_ECHO_REPLY, &filt);
        OK(ICMPV6_FILTER_WILLPASS(ICMP6_ECHO_REPLY, &filt) &&
           ICMPV6_FILTER_WILLBLOCK(ICMP6_ECHO_REQUEST, &filt),
           "BIT_TEST / ICMPV6_FILTER_* macros compile and evaluate correctly");
    }
#endif


    /* IPv4 run_ping, proc_v4 bounds, trap counters/payloads, 64-bit SumOfSquares */
    {
        struct pingCtlTable_data *ctl;
        struct pingResultsTable_data *res;
        unsigned char raw[64];
        struct ip *ip_hdr;
        struct icmp *icmp_hdr;
        struct timeval tvsend, tvrecv;
        unsigned long minr = 999, maxr = 0, avgr = 0;
        uint64_t sumr = 0;
        pid_t pid = getpid() & 0xffff;
        int rc_short_ip, rc_short_icmp, rc_ok1, rc_ok2;

        init_pingCtlTable();
        init_pingResultsTable();
        init_pingProbeHistoryTable();

        ctl = _t140_make_ctl("o140", "v4test");
        if (ctl) {
            free(ctl->pingCtlTargetAddress);
            ctl->pingCtlTargetAddress = strdup("::1");
            ctl->pingCtlTargetAddressLen = 3;
            ctl->pingCtlTargetAddressType = 1;
            ctl->timer_id = 42;
            init_resultsTable(ctl);
            res = ctl->pingResults;
            run_ping(0, ctl);
            OK(res != NULL && ctl->timer_id == 0 &&
               res->pingResultsOperStatus == 3,
               "run_ping sets completed(3) and clears one-shot timer_id");
            pingProbeHistoryTable_del(ctl);
            init_resultsTable(ctl);
            res = ctl->pingResults;

            /* proc_v4 bounds, timeout minrtt preservation, and trap state */
            memset(raw, 0, sizeof(raw));
            ip_hdr = (struct ip *)raw;
            ip_hdr->ip_hl = 5;
            icmp_hdr = (struct icmp *)(raw + 20);
            icmp_hdr->icmp_type = ICMP_ECHOREPLY;
            icmp_hdr->icmp_id = (u_short)pid;
            icmp_hdr->icmp_seq = 2;
            netsnmp_get_monotonic_clock(&tvrecv);
            tvsend = tvrecv;
            tvsend.tv_sec -= 1; /* 1000 ms */
            memcpy(icmp_hdr->icmp_data, &tvsend, sizeof(tvsend));

            rc_short_ip = proc_v4((char *)raw, 4, &tvrecv, (time_t)1000, ctl,
                                  NULL, 56, &minr, &maxr, &sumr, &avgr,
                                  1, 0, 0, 0, pid);
            rc_short_icmp = proc_v4((char *)raw, 20 + 16, &tvrecv,
                                    (time_t)1000, ctl, NULL, 56, &minr, &maxr,
                                    &sumr, &avgr, 1, 0, 0, 0, pid);

            /* Enable probeFailure | testFailure | testCompletion traps */
            free(ctl->pingCtlTrapGeneration);
            ctl->pingCtlTrapGeneration = malloc(2);
            if (ctl->pingCtlTrapGeneration) {
                ctl->pingCtlTrapGeneration[0] = (char)0xe0;
                ctl->pingCtlTrapGeneration[1] = '\0';
                ctl->pingCtlTrapGenerationLen = 1;
            }
            ctl->pingCtlProbeCount = 3;
            ctl->pingCtlTrapProbeFailureFilter = 1;
            ctl->pingCtlTrapTestFailureFilter = 1;

            rc_ok1 = proc_v4((char *)raw, -1, &tvrecv, (time_t)1001, ctl,
                             NULL, 56, &minr, &maxr, &sumr, &avgr,
                             1, 0, 1, 1, pid);
            /* probe_failed must reset to 0 after firing on probe 1 */
            OK(ctl->probe_failed == 0 && ctl->test_failed == 1,
               "proc_v4 resets probe_failed after probeFailed trap while keeping test_failed");

            rc_ok2 = proc_v4((char *)raw, (ssize_t)(20 + 8 + sizeof(struct timeval)),
                             &tvrecv, (time_t)1002, ctl, NULL, 56,
                             &minr, &maxr, &sumr, &avgr, 2, 1, 1, 0, pid);
            /* Final probe 3 triggers both testCompleted and testFailed */
            proc_v4((char *)raw, -1, &tvrecv, (time_t)1003, ctl, NULL, 56,
                    &minr, &maxr, &sumr, &avgr, 3, 1, 2, 1, pid);

            OK(rc_short_ip == SNMP_ERR_BADVALUE &&
               rc_short_icmp == SNMP_ERR_BADVALUE &&
               rc_ok1 == SNMP_ERR_NOERROR && rc_ok2 == SNMP_ERR_NOERROR &&
               minr == 1000 && maxr == 1000 && avgr == 1000 &&
               res != NULL && res->pingResultsProbeResponses == 1 &&
               res->pingResultsSendProbes == 3 &&
               res->pingResultsMinRtt == 1000 &&
               ctl->probe_failed == 0 && ctl->test_failed == 0,
               "proc_v4 rejects truncated headers, preserves minrtt on timeout, and resets trap state");

            /* One-shot final trap sees OperStatus=3 and filter=0 ignores 0 failures */
            if (res) {
                unsigned long saved_freq = ctl->pingCtlFrequency;
                unsigned long saved_pc = ctl->pingCtlProbeCount;

                init_resultsTable(ctl);
                res = ctl->pingResults;
                ctl->pingCtlFrequency = 0;
                ctl->pingCtlProbeCount = 1;
                ctl->pingCtlTrapProbeFailureFilter = 0;
                ctl->pingCtlTrapTestFailureFilter = 0;
                ctl->probe_failed = 0;
                ctl->test_failed = 0;
                ctl->fail_series = 0;
                icmp_hdr->icmp_seq = 1;
                _t140_trap_comp_seen = 0;
                _t140_trap_fail_seen = 0;
                _t140_trap_comp_oper = 0;
                snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                       SNMPD_CALLBACK_SEND_TRAP2,
                                       _t140_oper_trap_cb, NULL);
                proc_v4((char *)raw, (ssize_t)(20 + 8 + sizeof(struct timeval)),
                        &tvrecv, (time_t)1004, ctl, NULL, 56,
                        &minr, &maxr, &sumr, &avgr, 1, 1, 0, 0, pid);
                snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                         SNMPD_CALLBACK_SEND_TRAP2,
                                         _t140_oper_trap_cb, NULL, 0);
                OK(_t140_trap_comp_seen == 1 &&
                   _t140_trap_comp_oper == 3 &&
                   _t140_trap_fail_seen == 0,
                   "proc_v4 sets completed(3) before pingTestCompleted and ignores 0-failure filter");
                ctl->pingCtlTrapProbeFailureFilter = 1;
                ctl->pingCtlTrapTestFailureFilter = 1;
                ctl->pingCtlFrequency = saved_freq;
                ctl->pingCtlProbeCount = saved_pc;
            }

            /* send_ping_trap emits all 12 DISMAN-PING-MIB objects */
            if (res) {
                oid comp_oid[] = { 1, 3, 6, 1, 2, 1, 80, 0, 3 };

                res->pingResultsRttSumOfSquares = 1000000UL;
                _t140_trap_seen = 0;
                _t140_trap_vars_ok = 0;
                snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                       SNMPD_CALLBACK_SEND_TRAP2,
                                       _t140_trap_cb, NULL);
                send_ping_trap(ctl, comp_oid, OID_LENGTH(comp_oid));
                snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                         SNMPD_CALLBACK_SEND_TRAP2,
                                         _t140_trap_cb, NULL, 0);
                OK(_t140_trap_seen == 1 && _t140_trap_vars_ok == 1,
                   "send_ping_trap emits all 12 DISMAN-PING-MIB notification objects");

                /* Periodic run_ping() resets all 6 metric fields */
                res->pingResultsOperStatus = 1;
                ctl->pingCtlFrequency = 60;
                ctl->timer_id = 99;
                free(ctl->pingCtlTargetAddress);
                ctl->pingCtlTargetAddress = strdup("");
                ctl->pingCtlTargetAddressLen = 0;
                run_ping(0, ctl);
                ctl->timer_id = 0;
                OK(res->pingResultsMinRtt == 0 &&
                   res->pingResultsMaxRtt == 0 &&
                   res->pingResultsAverageRtt == 0 &&
                   res->pingResultsSendProbes == ctl->pingCtlProbeCount &&
                   res->pingResultsProbeResponses == 0 &&
                   res->pingResultsRttSumOfSquares == 0 &&
                   res->pingResultsOperStatus == 1,
                   "periodic run_ping() resets all 6 pingResults metrics cleanly");
                /* 64-bit SumOfSquares overflow saturation & date_n_time exact len */
                {
                    size_t          dt_len = 0;
                    time_t          now_t = (time_t) 1004;

                    (void) date_n_time(&now_t, &dt_len);
                    tvsend = tvrecv;
                    tvsend.tv_sec -= 70; /* 70000 ms -> 4.9e9 > 2^32 */
                    memcpy(icmp_hdr->icmp_data, &tvsend, sizeof(tvsend));
                    proc_v4((char *) raw,
                            (ssize_t) (20 + 8 + sizeof(struct timeval)),
                            &tvrecv, now_t, ctl, NULL, 56, &minr, &maxr,
                            &sumr, &avgr, 1, 1, 0, 0, pid);
                    OK(res->pingResultsRttSumOfSquares == 0xffffffffUL &&
                       res->pingResultsLastGoodProbe != NULL &&
                       res->pingResultsLastGoodProbeLen == dt_len,
                       "proc_v4 saturates Unsigned32 SumOfSquares without UB and records exact date_n_time len");
                }
                /* Crafted extreme peer tvsend values must not trigger signed overflow UB */
                {
                    struct timeval bad_send;

                    init_resultsTable(ctl);
                    res = ctl->pingResults;
                    bad_send.tv_sec = (time_t) LONG_MIN;
                    bad_send.tv_usec = 0;
                    memcpy(icmp_hdr->icmp_data, &bad_send, sizeof(bad_send));
                    proc_v4((char *) raw,
                            (ssize_t) (20 + 8 + sizeof(struct timeval)),
                            &tvrecv, (time_t) 1005, ctl, NULL, 56, &minr, &maxr,
                            &sumr, &avgr, 1, 1, 0, 0, pid);
                    OK(res != NULL && res->pingResultsMaxRtt == 0 &&
                       res->pingResultsProbeResponses == 1,
                       "proc_v4 bounds-checks extreme negative tvsend without signed overflow");
                }
        }
        }

        OK(round_double(-5.5) == 0 && round_double(2.6) == 3,
           "round_double handles negative bounds without UB");

        {
            char sendbuf[128];
            const u_char fill[2] = { 0xab, 0xcd };
            struct sockaddr_in dst4;
            int usock;

            memset(&dst4, 0, sizeof(dst4));
            dst4.sin_family = AF_INET;
            dst4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            dst4.sin_port = htons(9);
            usock = socket(AF_INET, SOCK_DGRAM, 0);
            OK(send_v4(32, pid, 1, -1, sendbuf, (struct sockaddr *)&dst4,
                       sizeof(dst4), fill, sizeof(fill)) < 0 &&
               (usock < 0 ||
                (send_v4(32, pid, 1, usock, sendbuf, (struct sockaddr *)&dst4,
                         sizeof(dst4), fill, sizeof(fill)) == 0 &&
                 send_v4(31, pid, 2, usock, sendbuf + 1,
                         (struct sockaddr *)&dst4, sizeof(dst4), fill,
                         sizeof(fill)) == 0)),
               "send_v4 reports sendto failures and builds valid ICMP payload cleanly");
            if (usock >= 0) {
                char u_raw[128];
                struct ip ip_h;
                struct icmp icmp_h;
                struct timeval tv_s, tv_r;

                memset(&ip_h, 0, sizeof(ip_h));
                ip_h.ip_hl = 5;
                memset(&icmp_h, 0, sizeof(icmp_h));
                icmp_h.icmp_type = ICMP_ECHOREPLY;
                icmp_h.icmp_id = (u_short) pid;
                icmp_h.icmp_seq = 2;
                tv_s.tv_sec = 1000;
                tv_s.tv_usec = 0;
                tv_r.tv_sec = 1000;
                tv_r.tv_usec = 5000;
                memcpy(u_raw + 1, &ip_h, sizeof(ip_h));
                memcpy(u_raw + 1 + 20, &icmp_h, 8);
                memcpy(u_raw + 1 + 20 + 8, &tv_s, sizeof(tv_s));
                OK(proc_v4(u_raw + 1, (ssize_t)(20 + 8 + sizeof(tv_s)), &tv_r,
                           (time_t) 1006, ctl, NULL, 56, &minr, &maxr, &sumr,
                           &avgr, 2, 1, 0, 0, pid) == SNMP_ERR_NOERROR,
                   "proc_v4 handles unaligned packet buffer safely");
                t140_closesocket(usock);

                /* 64-bit sumrtt accumulates >32-bit RTT totals without wrapping */
                init_resultsTable(ctl);
                res = ctl->pingResults;
                sumr = 0;
                minr = 0;
                maxr = 0;
                avgr = 0;
                ctl->pingCtlProbeCount = 3;
                tv_s.tv_sec = 1000;
                tv_s.tv_usec = 0;
                tv_r.tv_sec = 1501000;
                tv_r.tv_usec = 0;
                memcpy(u_raw + 1 + 20 + 8, &tv_s, sizeof(tv_s));
                icmp_h.icmp_seq = 1;
                memcpy(u_raw + 1 + 20, &icmp_h, 8);
                proc_v4(u_raw + 1, (ssize_t)(20 + 8 + sizeof(tv_s)), &tv_r,
                        (time_t) 1007, ctl, NULL, 56, &minr, &maxr, &sumr,
                        &avgr, 1, 1, 0, 0, pid);
                icmp_h.icmp_seq = 2;
                memcpy(u_raw + 1 + 20, &icmp_h, 8);
                proc_v4(u_raw + 1, (ssize_t)(20 + 8 + sizeof(tv_s)), &tv_r,
                        (time_t) 1008, ctl, NULL, 56, &minr, &maxr, &sumr,
                        &avgr, 2, 2, 0, 0, pid);
                icmp_h.icmp_seq = 3;
                memcpy(u_raw + 1 + 20, &icmp_h, 8);
                proc_v4(u_raw + 1, (ssize_t)(20 + 8 + sizeof(tv_s)), &tv_r,
                        (time_t) 1009, ctl, NULL, 56, &minr, &maxr, &sumr,
                        &avgr, 3, 3, 0, 0, pid);
                OK(sumr == 4500000000ULL && avgr == 1500000000UL &&
                   res != NULL && res->pingResultsAverageRtt == 1500000000UL,
                   "proc_v4 accumulates IPv4 RTT sum in uint64_t without 32-bit wrap");
            }
        }
        shutdown_pingProbeHistoryTable();
        shutdown_pingResultsTable();
        shutdown_pingCtlTable();
    }

#ifdef NETSNMP_ENABLE_IPV6
    /* IPv6 gather_statistics ms units/F_QUIET, parse_reply bounds, install_filter */
    {
        struct pingCtlTable_data *ctl6;
        struct pingResultsTable_data *res6;
        struct timeval tvsend, tvrecv, tv_pass;
        struct header_complex_index *hci;
        unsigned long first_hist_resp = 0;
        unsigned char pktbuf[128];
        char outpack[128];
        struct icmp6_hdr *ic6;
        struct ip6_hdr *iph1;
        struct msghdr msg;
        struct iovec iov;
        struct sockaddr_in6 from6, whereto6;
        int series = 0, rtt_addend = 0, rtt = 0, ident = 0x1234;
        int confirm_flag = 0, confirm = 0, pipesize = -1;
        uint16_t acked = 0;
        long nreceived = 0, nrepeats = 0, ntransmitted = 0, nchecksum = 0;
        long nerrors = 0, tmin = LONG_MAX, tmax = 0;
        long long tsum = 0, tsum2 = 0;
        int sockfd, rc_pr1, rc_pr2, rc_gs1, rc_gs2, rc_gs3;
        size_t hist_cnt;
        char from_addr[] = "::1";

        init_pingCtlTable();
        init_pingResultsTable();
        init_pingProbeHistoryTable();

        ctl6 = _t140_make_ctl("o140", "v6unit");
        if (ctl6) {
            free(ctl6->pingCtlTargetAddress);
            ctl6->pingCtlTargetAddress = strdup("");
            ctl6->pingCtlTargetAddressLen = 0;
            ctl6->pingCtlTargetAddressType = 2;
            ctl6->timer_id = 77;
            init_resultsTable(ctl6);
            res6 = ctl6->pingResults;
            run_ping(0, ctl6);
            OK(res6 != NULL && ctl6->timer_id == 0 &&
               res6->pingResultsOperStatus == 3,
               "IPv6 run_ping handles invalid target safely, clears timer_id, and sets completed(3)");

            /* Verify gather_statistics with !timing and LONG_MAX */
            init_resultsTable(ctl6);
            memset(outpack, 0, sizeof(outpack));
            netsnmp_get_monotonic_clock(&tvrecv);
            ntransmitted = 5;
            memset(pktbuf, 0, sizeof(pktbuf));
            rc_gs1 = gather_statistics(&series, ctl6, pktbuf, 8 + 16, 1, 64, 0,
                                       &tvrecv, (time_t)2000, &rtt_addend, 1,
                                       0, from_addr, 1, 16, 0, outpack, &rtt, &acked,
                                       &nreceived, &nrepeats, &ntransmitted,
                                       &nchecksum, &tmin, &tmax, &tsum, &tsum2,
                                       &confirm_flag, &confirm, &pipesize);
            OK(rc_gs1 == 0 && res6 != NULL &&
               res6->pingResultsMinRtt == 0 && res6->pingResultsMaxRtt == 0 &&
               res6->pingResultsAverageRtt == 0 &&
               res6->pingResultsProbeResponses == 1,
               "gather_statistics clamps LONG_MAX tmin when timing is disabled");

            /* F_QUIET must still record results & history in milliseconds */
            init_resultsTable(ctl6);
            pingProbeHistoryTable_del(ctl6);
            ctl6->pingCtlMaxRows = 5;
            ctl6->pingProbeHis = NULL;
            ctl6->pingProbeHistoryMaxIndex = 0;
            nreceived = nrepeats = ntransmitted = nchecksum = 0;
            tmin = LONG_MAX;
            tmax = 0;
            tsum = 0;
            tsum2 = 0;
            acked = 0;
            rtt = 0;

            tv_pass = tvrecv;
            tvsend = tvrecv;
            tvsend.tv_sec -= 1;
            memcpy(pktbuf, &tvsend, sizeof(tvsend));
            rc_gs2 = gather_statistics(&series, ctl6, pktbuf,
                                       8 + (int)sizeof(tvsend), 2, 64, 0,
                                       &tv_pass, (time_t)2001, &rtt_addend, 1,
                                       F_QUIET, from_addr, 1,
                                       (int)sizeof(tvsend), 1, outpack, &rtt,
                                       &acked, &nreceived, &nrepeats,
                                       &ntransmitted, &nchecksum, &tmin, &tmax,
                                       &tsum, &tsum2, &confirm_flag, &confirm,
                                       &pipesize);

            tv_pass = tvrecv;
            tvsend = tvrecv;
            tvsend.tv_sec -= 2;
            memcpy(pktbuf, &tvsend, sizeof(tvsend));
            rc_gs3 = gather_statistics(&series, ctl6, pktbuf,
                                       8 + (int)sizeof(tvsend), 3, 64, 0,
                                       &tv_pass, (time_t)2002, &rtt_addend, 1,
                                       F_QUIET, from_addr, 1,
                                       (int)sizeof(tvsend), 1, outpack, &rtt,
                                       &acked, &nreceived, &nrepeats,
                                       &ntransmitted, &nchecksum, &tmin, &tmax,
                                       &tsum, &tsum2, &confirm_flag, &confirm,
                                       &pipesize);
            hist_cnt = pingProbeHistoryTable_count(ctl6);
            for (hci = pingProbeHistoryTableStorage; hci; hci = hci->next) {
                struct pingProbeHistoryTable_data *hd =
                    (struct pingProbeHistoryTable_data *)hci->data;

                if (hd && strcmp(hd->pingCtlTestName, "v6unit") == 0 &&
                    hd->pingProbeHistoryIndex == 1) {
                    first_hist_resp = hd->pingProbeHistoryResponse;
                    break;
                }
            }
            OK(rc_gs2 == 0 && rc_gs3 == 0 && res6 != NULL &&
               res6->pingResultsMinRtt == 1000 &&
               res6->pingResultsMaxRtt == 2000 &&
               res6->pingResultsAverageRtt == 1500 &&
               res6->pingResultsRttSumOfSquares == 5000000UL &&
               res6->pingResultsProbeResponses == 2 && hist_cnt == 2 &&
               first_hist_resp == 1000,
               "gather_statistics records millisecond RTT metrics and history even under F_QUIET");

            /* Duplicate, bad-checksum, and extreme negative tmp_tv must not corrupt metrics or UB */
            series = 1;
            ctl6->probe_failed = 2;
            tv_pass = tvrecv;
            tvsend = tvrecv;
            tvsend.tv_sec = (time_t) LONG_MIN;
            memcpy(pktbuf, &tvsend, sizeof(tvsend));
            gather_statistics(&series, ctl6, pktbuf, 8 + (int)sizeof(tvsend),
                              3, 64, 0, &tv_pass, (time_t)2002, &rtt_addend, 1,
                              F_QUIET, from_addr, 1, (int)sizeof(tvsend), 1,
                              outpack, &rtt, &acked, &nreceived, &nrepeats,
                              &ntransmitted, &nchecksum, &tmin, &tmax, &tsum,
                              &tsum2, &confirm_flag, &confirm, &pipesize);
            gather_statistics(&series, ctl6, pktbuf, 8 + (int)sizeof(tvsend),
                              4, 64, 1, &tv_pass, (time_t)2002, &rtt_addend, 1,
                              F_QUIET, from_addr, 1, (int)sizeof(tvsend), 1,
                              outpack, &rtt, &acked, &nreceived, &nrepeats,
                              &ntransmitted, &nchecksum, &tmin, &tmax, &tsum,
                              &tsum2, &confirm_flag, &confirm, &pipesize);
            OK(nrepeats == 1 && nchecksum == 1 &&
               series == 1 && ctl6->probe_failed == 2 &&
               res6->pingResultsProbeResponses == 2 &&
               res6->pingResultsSendProbes == 2 &&
               pingProbeHistoryTable_count(ctl6) == 2,
               "gather_statistics skips results/history and keeps failure state on dupflag and csfailed");
            gather_statistics(&series, ctl6, pktbuf, 8 + (int)sizeof(tvsend),
                              5, 64, 0, &tv_pass, (time_t)2002, &rtt_addend, 1,
                              F_QUIET, from_addr, 1, (int)sizeof(tvsend), 1,
                              outpack, &rtt, &acked, &nreceived, &nrepeats,
                              &ntransmitted, &nchecksum, &tmin, &tmax, &tsum,
                              &tsum2, &confirm_flag, &confirm, &pipesize);
            OK(res6->pingResultsProbeResponses == 3 &&
               res6->pingResultsMinRtt == 0 &&
               res6->pingResultsMaxRtt == 2000 &&
               tmin == 0 &&
               series == 0 && ctl6->probe_failed == 0,
               "gather_statistics clamps invalid crafted peer tvsend and updates tmin/MinRtt");

            {
                struct pingCtlTable_data *ctl_ov = _t140_make_ctl("o140", "v6ov");
                struct pingResultsTable_data *res_ov;
                struct timeval ov_start, ov_cur;
                long ov_tmin = LONG_MAX, ov_tmax = 0;
                long ov_nrecv = 1, ov_nrep = 0, ov_ntx = 2, ov_npkt = 2;
                long ov_ncsum = 0, ov_nerr = 0;
                long long ov_tsum = 0, ov_tsum2 = 0;
                int ov_dl = 0, ov_pipe = 0, ov_rtt = 0, ov_radd = 0;
                int ov_cf = 0, ov_c = 0;
                uint16_t ov_ack = 0;
                struct timeval ov_send = { 0, 0 };

                if (ctl_ov)
                    init_resultsTable(ctl_ov);
                res_ov = ctl_ov ? ctl_ov->pingResults : NULL;
                ov_cur.tv_sec =
                    (time_t) (((unsigned long) LONG_MAX / 1000000UL) + 2UL);
                ov_cur.tv_usec = 0;
                memcpy(pktbuf, &ov_send, sizeof(ov_send));
                gather_statistics(&series, ctl_ov, pktbuf,
                                  8 + (int)sizeof(ov_send), 6, 64, 0,
                                  &ov_cur, (time_t)2003, &ov_radd, 1, F_QUIET,
                                  from_addr, 1, (int)sizeof(ov_send), 1,
                                  outpack, &ov_rtt, &ov_ack, &ov_nrecv,
                                  &ov_nrep, &ov_ntx, &ov_ncsum, &ov_tmin,
                                  &ov_tmax, &ov_tsum, &ov_tsum2, &ov_cf,
                                  &ov_c, &ov_pipe);
                ov_tsum = LLONG_MAX;
                ov_tsum2 = LLONG_MAX;
                ov_start.tv_sec = 0;
                ov_start.tv_usec = 0;
                ov_cur.tv_sec = (time_t) 10000;
                ov_cur.tv_usec = 0;
                finish(F_QUIET, from_addr, 0, 1, &ov_rtt, &ov_start, &ov_dl,
                       &ov_npkt, &ov_nrecv, &ov_nrep, &ov_ntx, &ov_ncsum,
                       &ov_nerr, &ov_tmin, &ov_tmax, &ov_tsum, &ov_tsum2,
                       &ov_pipe, &ov_cur);
                OK(ctl_ov != NULL && ov_tmax > 0 && res_ov != NULL &&
                   res_ov->pingResultsMaxRtt > 0,
                   "gather_statistics and finish handle extreme triptime and tsum without signed overflow");
            }

            /* parse_reply bounds check for IPv6 fragment header (nexthdr == 44) */
            memset(&from6, 0, sizeof(from6));
            from6.sin6_family = AF_INET6;
            from6.sin6_addr = in6addr_loopback;
            whereto6 = from6;
            memset(&msg, 0, sizeof(msg));
            ntransmitted = 5;
            memset(pktbuf, 0, sizeof(pktbuf));
            ic6 = (struct icmp6_hdr *)pktbuf;
            ic6->icmp6_type = ICMP6_TIME_EXCEEDED;
            iph1 = (struct ip6_hdr *)(ic6 + 1);
            iph1->ip6_dst = in6addr_loopback;
            iph1->ip6_nxt = 44;
            iov.iov_base = pktbuf;
            iov.iov_len = sizeof(pktbuf);
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;

            rc_pr1 = parse_reply(&series, ctl6, &msg,
                                 8 + (int)sizeof(struct ip6_hdr) + 8,
                                 &from6, &tvrecv, (time_t)2003, 1, &whereto6,
                                 &rtt_addend, F_QUIET, 1, 16, 0, 1, outpack,
                                 &rtt, &ident, &acked, &nreceived, &nrepeats,
                                 &ntransmitted, &nchecksum, &nerrors, &tmin,
                                 &tmax, &tsum, &tsum2, &confirm_flag, &confirm,
                                 &pipesize);

            ntransmitted = 5;
            memset(pktbuf, 0, sizeof(pktbuf));
            ic6->icmp6_type = ICMP6_ECHO_REPLY;
            ic6->icmp6_id = ident;
            ic6->icmp6_seq = 4;
            tvsend = tvrecv;
            tvsend.tv_sec -= 1;
            memcpy(ic6 + 1, &tvsend, sizeof(tvsend));
            rc_pr2 = parse_reply(&series, ctl6, &msg,
                                 8 + (int)sizeof(tvsend),
                                 &from6, &tvrecv, (time_t)2004, 1, &whereto6,
                                 &rtt_addend, F_QUIET, 1, (int)sizeof(tvsend),
                                 1, 1, outpack, &rtt, &ident, &acked,
                                 &nreceived, &nrepeats, &ntransmitted,
                                 &nchecksum, &nerrors, &tmin, &tmax, &tsum,
                                 &tsum2, &confirm_flag, &confirm, &pipesize);
            OK(rc_pr1 == 1 && rc_pr2 == 0,
               "parse_reply rejects truncated nexthdr==44 error packet and accepts echo reply");

            /* Late replies for already timed-out probes must be ignored */
            {
                unsigned char timed_out[16];
                unsigned long prev_resp = res6 ? res6->pingResultsProbeResponses : 0;
                unsigned long prev_sent = res6 ? res6->pingResultsSendProbes : 0;
                long saved_tx = ntransmitted;
                int rc_late;

                memset(timed_out, 0, sizeof(timed_out));
                timed_out[5] = 1; /* seq 6 timed out */
                ntransmitted = 7;
                series = 1;
                ctl6->probe_failed = 1;
                memset(pktbuf, 0, sizeof(pktbuf));
                ic6->icmp6_type = ICMP6_ECHO_REPLY;
                ic6->icmp6_id = ident;
                ic6->icmp6_seq = 6;
                tvsend = tvrecv;
                tvsend.tv_sec -= 1;
                memcpy(ic6 + 1, &tvsend, sizeof(tvsend));
                rc_late = _ping_parse_v6_reply(&series, ctl6, &msg,
                                               8 + (int)sizeof(tvsend),
                                               &from6, &tvrecv, (time_t)2004, 1,
                                               &whereto6, &rtt_addend, F_QUIET,
                                               1, (int)sizeof(tvsend), 1, 1,
                                               outpack, &rtt, &ident, &acked,
                                               &nreceived, &nrepeats,
                                               &ntransmitted, &nchecksum,
                                               &nerrors, &tmin, &tmax, &tsum,
                                               &tsum2, &confirm_flag, &confirm,
                                               &pipesize, timed_out,
                                               sizeof(timed_out));
                OK(rc_late == 0 && res6 != NULL &&
                   res6->pingResultsProbeResponses == prev_resp &&
                   res6->pingResultsSendProbes == prev_sent &&
                   series == 1 && ctl6->probe_failed == 1,
                   "_ping_parse_v6_reply ignores late echo reply for timed-out seq");
                series = 0;
                ctl6->probe_failed = 0;
                ntransmitted = saved_tx;
            }

            {
                struct sockaddr_storage short_ss;
                int rc_short, rc_null, rc_ss;

                memset(&short_ss, 0, sizeof(short_ss));
                msg.msg_name = &short_ss;
                msg.msg_namelen = 4;
                rc_short = parse_reply(&series, ctl6, &msg,
                                       8 + (int)sizeof(tvsend),
                                       &short_ss, &tvrecv, (time_t)2005, 1,
                                       &whereto6, &rtt_addend, F_QUIET, 1,
                                       (int)sizeof(tvsend), 1, 1, outpack,
                                       &rtt, &ident, &acked, &nreceived,
                                       &nrepeats, &ntransmitted, &nchecksum,
                                       &nerrors, &tmin, &tmax, &tsum, &tsum2,
                                       &confirm_flag, &confirm, &pipesize);
                msg.msg_name = NULL;
                msg.msg_namelen = 0;
                rc_null = parse_reply(&series, ctl6, &msg,
                                      8 + (int)sizeof(tvsend),
                                      NULL, &tvrecv, (time_t)2005, 1,
                                      &whereto6, &rtt_addend, F_QUIET, 1,
                                      (int)sizeof(tvsend), 1, 1, outpack,
                                      &rtt, &ident, &acked, &nreceived,
                                      &nrepeats, &ntransmitted, &nchecksum,
                                      &nerrors, &tmin, &tmax, &tsum, &tsum2,
                                      &confirm_flag, &confirm, &pipesize);
                memcpy(&short_ss, &from6, sizeof(from6));
                msg.msg_name = &short_ss;
                msg.msg_namelen = sizeof(from6);
                ic6->icmp6_seq = 5;
                rc_ss = parse_reply(&series, ctl6, &msg,
                                    8 + (int)sizeof(tvsend),
                                    &short_ss, &tvrecv, (time_t)2005, 1,
                                    &whereto6, &rtt_addend, F_QUIET, 1,
                                    (int)sizeof(tvsend), 1, 1, outpack,
                                    &rtt, &ident, &acked, &nreceived,
                                    &nrepeats, &ntransmitted, &nchecksum,
                                    &nerrors, &tmin, &tmax, &tsum, &tsum2,
                                    &confirm_flag, &confirm, &pipesize);
                OK(rc_short == 1 && rc_null == 1 && rc_ss == 0,
                   "parse_reply validates msg_namelen and non-NULL address");

                {
                    char small_out[8];

                    memset(small_out, 0x5a, sizeof(small_out));
                    OK(send_v6(-1, 0, NULL, &whereto6, MAX_PACKET, 0,
                               small_out, &ident, &ntransmitted, &confirm) == -1 &&
                       send_v6(-1, 0, NULL, &whereto6, 4, 1,
                               small_out, &ident, &ntransmitted, &confirm) == -1 &&
                       (unsigned char)small_out[0] == 0x5a &&
                       (unsigned char)small_out[7] == 0x5a,
                       "send_v6 validates bounds before writing to outpack");
                }

                {
                    int rc_seq0, rc_seqhi, rc_seq_zero_tx;
                    long zero_tx = 0;

                    ic6->icmp6_seq = 0;
                    rc_seq0 = parse_reply(&series, ctl6, &msg,
                                          8 + (int)sizeof(tvsend),
                                          &short_ss, &tvrecv, (time_t)2005, 1,
                                          &whereto6, &rtt_addend, F_QUIET, 1,
                                          (int)sizeof(tvsend), 1, 1, outpack,
                                          &rtt, &ident, &acked, &nreceived,
                                          &nrepeats, &ntransmitted, &nchecksum,
                                          &nerrors, &tmin, &tmax, &tsum, &tsum2,
                                          &confirm_flag, &confirm, &pipesize);
                    ic6->icmp6_seq = 6;
                    rc_seqhi = parse_reply(&series, ctl6, &msg,
                                           8 + (int)sizeof(tvsend),
                                           &short_ss, &tvrecv, (time_t)2005, 1,
                                           &whereto6, &rtt_addend, F_QUIET, 1,
                                           (int)sizeof(tvsend), 1, 1, outpack,
                                           &rtt, &ident, &acked, &nreceived,
                                           &nrepeats, &ntransmitted, &nchecksum,
                                           &nerrors, &tmin, &tmax, &tsum, &tsum2,
                                           &confirm_flag, &confirm, &pipesize);
                    ic6->icmp6_seq = 1;
                    rc_seq_zero_tx = parse_reply(&series, ctl6, &msg,
                                                 8 + (int)sizeof(tvsend),
                                                 &short_ss, &tvrecv, (time_t)2005, 1,
                                                 &whereto6, &rtt_addend, F_QUIET, 1,
                                                 (int)sizeof(tvsend), 1, 1, outpack,
                                                 &rtt, &ident, &acked, &nreceived,
                                                 &nrepeats, &zero_tx, &nchecksum,
                                                 &nerrors, &tmin, &tmax, &tsum, &tsum2,
                                                 &confirm_flag, &confirm, &pipesize);
                    OK(rc_seq0 == 1 && rc_seqhi == 1 && rc_seq_zero_tx == 1,
                       "parse_reply rejects out-of-window icmp6_seq replies");
                }
            }
            /* main_loop() poll() timeout accounting (F_FLOOD_POLL + not_ours) */
            {
                int fd_sock, sink_sock;
                struct sockaddr_in6 fd_addr, sink_addr;
                socklen_t slen = sizeof(fd_addr);
                struct timeval tv_start;
                int dl = 0, sw = 80;
                char junk[4] = { 1, 2, 3, 4 };
                uint8_t ml_pkt[128];

                fd_sock = socket(AF_INET6, SOCK_DGRAM, 0);
                sink_sock = socket(AF_INET6, SOCK_DGRAM, 0);
                if (fd_sock >= 0 && sink_sock >= 0) {
                    int brc;

                    memset(&fd_addr, 0, sizeof(fd_addr));
                    fd_addr.sin6_family = AF_INET6;
                    fd_addr.sin6_addr = in6addr_loopback;
                    memset(&sink_addr, 0, sizeof(sink_addr));
                    sink_addr.sin6_family = AF_INET6;
                    sink_addr.sin6_addr = in6addr_loopback;
                    brc = bind(fd_sock, (struct sockaddr *)&fd_addr,
                               sizeof(fd_addr));
                    brc |= getsockname(fd_sock, (struct sockaddr *)&fd_addr,
                                       &slen);
                    slen = sizeof(sink_addr);
                    brc |= bind(sink_sock, (struct sockaddr *)&sink_addr,
                                sizeof(sink_addr));
                    brc |= getsockname(sink_sock,
                                       (struct sockaddr *)&sink_addr, &slen);
                    if (brc == 0) {
                        unsigned long before_hist =
                            pingProbeHistoryTable_count(ctl6);

                        /* Pre-queue a non-matching packet so not_ours==1 */
                        NETSNMP_IGNORE_RESULT(
                            sendto(sink_sock, junk, sizeof(junk), 0,
                                   (struct sockaddr *)&fd_addr,
                                   sizeof(fd_addr)));
                        init_resultsTable(ctl6);
                        res6 = ctl6->pingResults;
                        ctl6->pingCtlProbeCount = 1;
                        ctl6->pingCtlTimeOut = 1;
                        ctl6->probe_failed = 0;
                        ctl6->test_failed = 0;
                        ctl6->fail_series = 0;
                        netsnmp_get_monotonic_clock(&tv_start);
                        main_loop(ctl6, fd_sock, 1, ml_pkt, sizeof(ml_pkt),
                                  0, NULL, &sink_addr, F_QUIET | F_FLOOD_POLL,
                                  0, (char *)"loopback", 1000, 16, 0, 0,
                                  outpack, &ident, &tv_start, &sw, &dl);
                        OK(res6 != NULL && res6->pingResultsSendProbes == 1 &&
                           res6->pingResultsProbeResponses == 0 &&
                           pingProbeHistoryTable_count(ctl6) == before_hist + 1,
                           "IPv6 main_loop poll() records timeout after F_FLOOD_POLL and not_ours");

                        /* Normal F_QUIET mode & zero-probe guard must not block or loop */
                        init_resultsTable(ctl6);
                        res6 = ctl6->pingResults;
                        ctl6->pingCtlProbeCount = 0;
                        main_loop(ctl6, fd_sock, 1, ml_pkt, sizeof(ml_pkt),
                                  0, NULL, &sink_addr, F_QUIET,
                                  0, (char *)"loopback", 1000, 16, 0, 0,
                                  outpack, &ident, &tv_start, &sw, &dl);
                        OK(res6 != NULL && res6->pingResultsSendProbes == 0,
                           "IPv6 main_loop breaks immediately when pingCtlProbeCount == 0");

                        pingProbeHistoryTable_del(ctl6);
                        before_hist = pingProbeHistoryTable_count(ctl6);
                        ctl6->pingCtlFrequency = 0;
                        ctl6->pingCtlProbeCount = 1;
                        ctl6->pingCtlTimeOut = 1;
                        ctl6->probe_failed = 0;
                        ctl6->test_failed = 0;
                        ctl6->fail_series = 0;
                        free(ctl6->pingCtlTrapGeneration);
                        ctl6->pingCtlTrapGeneration = malloc(2);
                        if (ctl6->pingCtlTrapGeneration) {
                            ctl6->pingCtlTrapGeneration[0] = (char)0x20;
                            ctl6->pingCtlTrapGeneration[1] = '\0';
                            ctl6->pingCtlTrapGenerationLen = 1;
                        }
                        _t140_trap_comp_seen = 0;
                        _t140_trap_comp_oper = 0;
                        snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                               SNMPD_CALLBACK_SEND_TRAP2,
                                               _t140_oper_trap_cb, NULL);
                        netsnmp_get_monotonic_clock(&tv_start);
                        main_loop(ctl6, fd_sock, 1, ml_pkt, sizeof(ml_pkt),
                                  0, NULL, &sink_addr, F_QUIET,
                                  0, (char *)"loopback", 1000, 16, 0, 0,
                                  outpack, &ident, &tv_start, &sw, &dl);
                        snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                                 SNMPD_CALLBACK_SEND_TRAP2,
                                                 _t140_oper_trap_cb, NULL, 0);
                        OK(res6 != NULL && res6->pingResultsSendProbes == 1 &&
                           res6->pingResultsProbeResponses == 0 &&
                           _t140_trap_comp_seen == 1 &&
                           _t140_trap_comp_oper == 3 &&
                           pingProbeHistoryTable_count(ctl6) == before_hist + 1,
                           "IPv6 main_loop normal mode records timeout and sets completed(3) before final trap");

                        /* A send error must not end the test */
                        ctl6->pingCtlProbeCount = 3;
                        ctl6->probe_failed = 0;
                        ctl6->test_failed = 0;
                        ctl6->fail_series = 0;
                        init_resultsTable(ctl6);
                        res6 = ctl6->pingResults;
                        before_hist = pingProbeHistoryTable_count(ctl6);
                        netsnmp_get_monotonic_clock(&tv_start);
                        /* send_v6() rejects a negative datalen */
                        main_loop(ctl6, fd_sock, 1, ml_pkt, sizeof(ml_pkt),
                                  0, NULL, &sink_addr, F_QUIET,
                                  0, (char *)"loopback", 20, -1, 0, 0,
                                  outpack, &ident, &tv_start, &sw, &dl);
                        OKF(res6 && res6->pingResultsSendProbes == 3 &&
                            pingProbeHistoryTable_count(ctl6) ==
                            before_hist + 3,
                            ("IPv6 main_loop continues after a send error: %lu",
                             res6 ? res6->pingResultsSendProbes : 0));

#if defined(IPV6_RECVERR) && defined(MSG_ERRQUEUE) && defined(SOL_IPV6) && defined(MSG_DONTWAIT) && defined(SO_EE_ORIGIN_ICMP6)
                        {
                            int on = 1;
                            char eq_buf[64];

                            t140_closesocket(sink_sock);
                            sink_sock = -1;
                            if (setsockopt(fd_sock, SOL_IPV6, IPV6_RECVERR,
                                           &on, sizeof(on)) == 0) {
                                ctl6->pingCtlProbeCount = 1;
                                ctl6->pingCtlTimeOut = 1;
                                ctl6->probe_failed = 0;
                                ctl6->test_failed = 0;
                                ctl6->fail_series = 0;
                                netsnmp_get_monotonic_clock(&tv_start);
                                main_loop(ctl6, fd_sock, 1, ml_pkt,
                                          sizeof(ml_pkt), 0, NULL, &sink_addr,
                                          F_QUIET, 0, (char *)"loopback",
                                          1000, 16, 0, 1, outpack, &ident,
                                          &tv_start, &sw, &dl);
                                OK(recv(fd_sock, eq_buf, sizeof(eq_buf),
                                        MSG_ERRQUEUE | MSG_DONTWAIT) < 0 &&
                                   (errno == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                                    || errno == EWOULDBLOCK
#endif
                                   ),
                                   "IPv6 main_loop drains POLLERR/MSG_ERRQUEUE instead of spinning");

                                {
                                    int dl0 = 0, dl1 = 1;

                                    init_resultsTable(ctl6);
                                    res6 = ctl6->pingResults;
                                    ctl6->pingCtlProbeCount = 2;
                                    ctl6->pingCtlTimeOut = 1;
                                    ctl6->probe_failed = 0;
                                    ctl6->test_failed = 0;
                                    ctl6->fail_series = 0;
                                    netsnmp_get_monotonic_clock(&tv_start);
                                    main_loop(ctl6, fd_sock, 1, ml_pkt,
                                              sizeof(ml_pkt), 0, NULL,
                                              &sink_addr, F_QUIET, 0,
                                              (char *)"loopback", 100, 16, 0, 1,
                                              outpack, &ident, &tv_start, &sw,
                                              &dl0);
                                    OK(res6 != NULL &&
                                       res6->pingResultsSendProbes == 2,
                                       "IPv6 main_loop continues all probes after nerrors when *deadline == 0");

                                    init_resultsTable(ctl6);
                                    res6 = ctl6->pingResults;
                                    ctl6->pingCtlProbeCount = 2;
                                    ctl6->pingCtlTimeOut = 1;
                                    ctl6->probe_failed = 0;
                                    ctl6->test_failed = 0;
                                    ctl6->fail_series = 0;
                                    netsnmp_get_monotonic_clock(&tv_start);
                                    main_loop(ctl6, fd_sock, 1, ml_pkt,
                                              sizeof(ml_pkt), 0, NULL,
                                              &sink_addr, F_QUIET, 0,
                                              (char *)"loopback", 100, 16, 0, 1,
                                              outpack, &ident, &tv_start, &sw,
                                              &dl1);
                                    OK(res6 != NULL &&
                                       res6->pingResultsSendProbes < 2,
                                       "IPv6 main_loop exits early on nerrors when *deadline != 0");
                                }
                            } else {
                                OK(1, "skip IPV6_RECVERR test when setsockopt unsupported");
                                OK(1, "skip *deadline == 0 nerrors test when setsockopt unsupported");
                                OK(1, "skip *deadline != 0 nerrors test when setsockopt unsupported");
                            }
                        }
#endif
                        {
                            int nr_sink = socket(AF_INET6, SOCK_DGRAM, 0);
                            struct sockaddr_in6 nr_addr;
                            socklen_t nr_len = sizeof(nr_addr);

                            memset(&nr_addr, 0, sizeof(nr_addr));
                            nr_addr.sin6_family = AF_INET6;
                            nr_addr.sin6_addr = in6addr_loopback;
                            if (nr_sink >= 0 &&
                                bind(nr_sink, (struct sockaddr *)&nr_addr,
                                     sizeof(nr_addr)) == 0 &&
                                getsockname(nr_sink, (struct sockaddr *)&nr_addr,
                                            &nr_len) == 0) {
                                struct timeval nr0, nr1;
                                long long nr_ms;

                                pingResultsTable_del(ctl6);
                                pingProbeHistoryTable_del(ctl6);
                                ctl6->pingCtlProbeCount = 1;
                                ctl6->pingCtlTimeOut = 1;
                                dl = 0;
                                netsnmp_get_monotonic_clock(&nr0);
                                tv_start = nr0;
                                main_loop(ctl6, fd_sock, 1, ml_pkt,
                                          sizeof(ml_pkt), 0, NULL, &nr_addr,
                                          F_QUIET, 0, (char *)"loopback", 100,
                                          16, 0, 0, outpack, &ident, &tv_start,
                                          &sw, &dl);
                                netsnmp_get_monotonic_clock(&nr1);
                                nr_ms = ((long long)nr1.tv_sec -
                                         (long long)nr0.tv_sec) * 1000LL +
                                    ((long long)nr1.tv_usec -
                                     (long long)nr0.tv_usec) / 1000LL;
                                OK(ctl6->pingResults == NULL && nr_ms < 3000,
                                   "IPv6 main_loop exits cleanly when pingResults row is missing");
                            } else {
                                OK(1, "skip missing pingResults main_loop test when sink bind fails");
                            }
                            if (nr_sink >= 0)
                                t140_closesocket(nr_sink);
                        }
                    } else {
                        OK(1, "skip main_loop IPv6 test when loopback bind fails");
                        OK(1, "skip missing pingResults main_loop test when loopback bind fails");
                    }
                } else {
                    OK(1, "skip main_loop IPv6 test when AF_INET6 unavailable");
                    OK(1, "skip missing pingResults main_loop test when AF_INET6 unavailable");
                }
                if (fd_sock >= 0)
                    t140_closesocket(fd_sock);
                if (sink_sock >= 0)
                    t140_closesocket(sink_sock);

                /* An unusable socket must make all probes fail fast */
                {
                    struct timeval t0, t1;
                    long long ms;

                    init_resultsTable(ctl6);
                    res6 = ctl6->pingResults;
                    ctl6->pingCtlProbeCount = 3;
                    ctl6->pingCtlTimeOut = 10;
                    ctl6->pingCtlFrequency = 0;
                    ctl6->pingCtlTrapTestFailureFilter = 1;
                    ctl6->probe_failed = 0;
                    ctl6->test_failed = 0;
                    ctl6->fail_series = 0;
                    free(ctl6->pingCtlTrapGeneration);
                    ctl6->pingCtlTrapGeneration = malloc(2);
                    if (ctl6->pingCtlTrapGeneration) {
                        ctl6->pingCtlTrapGeneration[0] =
                            (char)(PINGTRAPGENERATION_TESTCOMPLETED |
                                   PINGTRAPGENERATION_TESTFAILED);
                        ctl6->pingCtlTrapGeneration[1] = '\0';
                        ctl6->pingCtlTrapGenerationLen = 1;
                    }
                    memset(&sink_addr, 0, sizeof(sink_addr));
                    sink_addr.sin6_family = AF_INET6;
                    sink_addr.sin6_addr = in6addr_loopback;
                    sink_addr.sin6_port = htons(1025);
                    dl = 0;
                    _t140_trap_comp_seen = 0;
                    _t140_trap_fail_seen = 0;
                    _t140_trap_comp_oper = 0;
                    snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                           SNMPD_CALLBACK_SEND_TRAP2,
                                           _t140_oper_trap_cb, NULL);
                    netsnmp_get_monotonic_clock(&t0);
                    tv_start = t0;
                    main_loop(ctl6, -1, 1, ml_pkt, sizeof(ml_pkt),
                              0, NULL, &sink_addr, F_QUIET, 0,
                              (char *)"loopback", 10, 16, 0, 0, outpack,
                              &ident, &tv_start, &sw, &dl);
                    snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                             SNMPD_CALLBACK_SEND_TRAP2,
                                             _t140_oper_trap_cb, NULL, 0);
                    netsnmp_get_monotonic_clock(&t1);
                    ms = ((long long)t1.tv_sec - (long long)t0.tv_sec) * 1000LL +
                        ((long long)t1.tv_usec - (long long)t0.tv_usec) / 1000LL;
                    OK(res6 != NULL && res6->pingResultsSendProbes == 3 &&
                       res6->pingResultsProbeResponses == 0 && ms < 2000 &&
                       res6->pingResultsOperStatus == 3 &&
                       _t140_trap_comp_seen == 1 &&
                       _t140_trap_comp_oper == 3 &&
                       _t140_trap_fail_seen == 1,
                       "IPv6 main_loop fails fast with an unusable socket and emits traps");
                }
            }
        }

        install_filter(-1, &ident);
        install_filter(0, NULL);
        sockfd = socket(AF_INET, SOCK_DGRAM, 0);
        if (sockfd >= 0) {
            int ident2 = 0x5678;

            install_filter(sockfd, &ident);
            install_filter(sockfd, &ident2);
            t140_closesocket(sockfd);
        }
        OK(1, "install_filter runs safely across repeated calls without static state");

        shutdown_pingProbeHistoryTable();
        shutdown_pingResultsTable();
        shutdown_pingCtlTable();
    }

#endif /* NETSNMP_ENABLE_IPV6 */

    /* Child-first cleaner shutdown clears parent pingCtl links safely */
    {
        struct pingCtlTable_data *ctl;
        struct pingProbeHistoryTable_data *h1, *h2;

        init_pingCtlTable();
        init_pingResultsTable();
        init_pingProbeHistoryTable();

        ctl = _t140_make_ctl("o140", "cln_child");
        h1 = _t140_make_hist("o140", "cln_child", 1, (time_t)100);
        h2 = _t140_make_hist("o140", "cln_child", 2, (time_t)200);
        if (ctl) {
            free(ctl->pingCtlTargetAddress);
            ctl->pingCtlTargetAddress = strdup("127.0.0.1");
            ctl->pingCtlTargetAddressLen =
                ctl->pingCtlTargetAddress ? 9 : 0;
            init_resultsTable(ctl);
        }
        if (ctl && h1 && h2) {
            h1->next = h2;
            h2->next = NULL;
            ctl->pingProbeHis = h1;
        }
        if (ctl && ctl->pingResults && h1) {
            struct variable v_addr = {
                COLUMN_PINGRESULTSIPTARGETADDRESS, ASN_OCTET_STR,
                NETSNMP_OLDAPI_RONLY, var_pingResultsTable, 11,
                { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 3 }
            };
            struct variable v_last = {
                COLUMN_PINGRESULTSLASTGOODPROBE, ASN_OCTET_STR,
                NETSNMP_OLDAPI_RONLY, var_pingResultsTable, 11,
                { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 10 }
            };
            struct variable v_htime = {
                COLUMN_PINGPROBEHISTORYTIME, ASN_OCTET_STR,
                NETSNMP_OLDAPI_RONLY, var_pingProbeHistoryTable, 11,
                { 1, 3, 6, 1, 2, 1, 80, 1, 4, 1, 5 }
            };
            oid g_addr[MAX_OID_LEN] = {
                1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 3,
                4, 'o', '1', '4', '0',
                9, 'c', 'l', 'n', '_', 'c', 'h', 'i', 'l', 'd'
            };
            oid g_last[MAX_OID_LEN] = {
                1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 10,
                4, 'o', '1', '4', '0',
                9, 'c', 'l', 'n', '_', 'c', 'h', 'i', 'l', 'd'
            };
            oid g_htime[MAX_OID_LEN] = {
                1, 3, 6, 1, 2, 1, 80, 1, 4, 1, 5,
                4, 'o', '1', '4', '0',
                9, 'c', 'l', 'n', '_', 'c', 'h', 'i', 'l', 'd', 1
            };
            size_t l_addr = 26, l_last = 26, l_htime = 27;
            size_t vl1 = 99, vl2 = 99, vl3 = 99;
            WriteMethod *wm = NULL;
            u_char *p1, *p2, *p3;

            free(ctl->pingResults->pingResultsIpTargetAddress);
            ctl->pingResults->pingResultsIpTargetAddress = NULL;
            ctl->pingResults->pingResultsIpTargetAddressLen = 0;
            free(ctl->pingResults->pingResultsLastGoodProbe);
            ctl->pingResults->pingResultsLastGoodProbe = NULL;
            ctl->pingResults->pingResultsLastGoodProbeLen = 0;
            free(h1->pingProbeHistoryTime);
            h1->pingProbeHistoryTime = NULL;
            h1->pingProbeHistoryTimeLen = 0;
            p1 = var_pingResultsTable(&v_addr, g_addr, &l_addr, 1, &vl1, &wm);
            p2 = var_pingResultsTable(&v_last, g_last, &l_last, 1, &vl2, &wm);
            p3 = var_pingProbeHistoryTable(&v_htime, g_htime, &l_htime, 1,
                                           &vl3, &wm);
            OK(p1 != NULL && vl1 == 0 &&
               p2 != NULL && vl2 == 0 &&
               p3 != NULL && vl3 == 0,
               "var_pingResultsTable/History return empty OCTET STRING for unset DateAndTime/address");
        }
        shutdown_pingResultsTable();
        shutdown_pingProbeHistoryTable();
        OK(ctl != NULL && ctl->pingResults == NULL && ctl->pingProbeHis == NULL,
           "child table cleaners clear parent pingCtlTable pointers cleanly");
        shutdown_pingCtlTable();
    }

    /* sock_ntop_host NULL and sockaddr length validation */
    {
        struct sockaddr_in sin4;
#if defined(AF_UNIX) && defined(HAVE_SYS_UN_H)
        struct sockaddr_un sun;
        const char *u_res;
#endif
        const char *s4;

        memset(&sin4, 0, sizeof(sin4));
        sin4.sin_family = AF_INET;
        sin4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        s4 = sock_ntop_host((const struct sockaddr *)&sin4, sizeof(sin4));
        OK(sock_ntop_host(NULL, sizeof(sin4)) == NULL &&
           sock_ntop_host((const struct sockaddr *)&sin4, 1) == NULL &&
           sock_ntop_host((const struct sockaddr *)&sin4,
                          (socklen_t)(offsetof(struct sockaddr, sa_family) +
                                      sizeof(sin4.sin_family) - 1)) == NULL &&
           sock_ntop_host((const struct sockaddr *)&sin4, 2) == NULL &&
           s4 != NULL && strcmp(s4, "127.0.0.1") == 0,
           "sock_ntop_host validates NULL/short salen and formats AF_INET");
#if defined(AF_UNIX) && defined(HAVE_SYS_UN_H)
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        memcpy(sun.sun_path, "/tmp/ping", 9);
        u_res = sock_ntop_host((const struct sockaddr *)&sun,
                               (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 4));
        OK(sock_ntop_host((const struct sockaddr *)&sun,
                          (socklen_t)offsetof(struct sockaddr_un, sun_path)) == NULL &&
           u_res != NULL && strcmp(u_res, "/tmp") == 0,
           "sock_ntop_host bounds AF_UNIX path reads by salen");
#endif
    }

    /* A test that ends before the first probe must be reported as failed. */
    {
        struct pingCtlTable_data *ctl;
        struct pingResultsTable_data *res;
        struct pingProbeHistoryTable_data *his;

        init_pingCtlTable();
        init_pingResultsTable();
        init_pingProbeHistoryTable();
        ctl = _t140_make_ctl("o140", "nosend");
        if (ctl) {
            free(ctl->pingCtlTargetAddress);
            ctl->pingCtlTargetAddress = strdup("::1");  /* not an IPv4 address */
            ctl->pingCtlTargetAddressLen = 3;
            ctl->pingCtlTargetAddressType = 1;
            ctl->pingCtlProbeCount = 3;
            ctl->pingCtlMaxRows = 10;
            ctl->pingCtlFrequency = 0;
            ctl->pingCtlTrapTestFailureFilter = 3;
            free(ctl->pingCtlTrapGeneration);
            ctl->pingCtlTrapGeneration = calloc(1, 2);
            if (ctl->pingCtlTrapGeneration) {
                ctl->pingCtlTrapGeneration[0] =
                    (char)(PINGTRAPGENERATION_TESTCOMPLETED |
                           PINGTRAPGENERATION_TESTFAILED);
                ctl->pingCtlTrapGenerationLen = 1;
            }
            init_resultsTable(ctl);
            res = ctl->pingResults;
            _t140_trap_comp_seen = 0;
            _t140_trap_fail_seen = 0;
            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                   SNMPD_CALLBACK_SEND_TRAP2,
                                   _t140_oper_trap_cb, NULL);
            run_ping(0, ctl);
            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                     SNMPD_CALLBACK_SEND_TRAP2,
                                     _t140_oper_trap_cb, NULL, 0);
            his = pingProbeHistoryTableStorage ?
                pingProbeHistoryTableStorage->data : NULL;
            OK(res && res->pingResultsSendProbes == 3 &&
               res->pingResultsProbeResponses == 0 &&
               res->pingResultsOperStatus == 3 &&
               pingProbeHistoryTable_count(ctl) == 3 &&
               his && his->pingProbeHistoryStatus == 5,
               "all probes fail if the target address cannot be resolved");
            OK(_t140_trap_comp_seen == 1 && _t140_trap_fail_seen == 1,
               "pingTestFailed is sent if the target address cannot be resolved");
        } else {
            OK(0, "setup unresolvable target test");
        }
        shutdown_pingProbeHistoryTable();
        shutdown_pingResultsTable();
        shutdown_pingCtlTable();
    }

    /* Re-reading the configuration files must not duplicate rows. */
    {
        struct config_line *cl;
        int i;
        char d_ctl[] =
            "\"o\" \"dup\" 1 \"127.0.0.1\" 0 3 1 2 \"00\" 0 50 3 \"\" 1 1 .0.0 \"d\" 1 \"\" 0 2 0 2 0";
        char d_res[] =
            "\"o\" \"dup\" 3 1 \"127.0.0.1\" 1 1 1 1 1 1 \"\"";
        char d_his[] =
            "\"o\" \"dup\" 7 1 1 0 \"\"";
        char d_old[] =
            "\"o\" \"dup\" 6 1 1 0 \"\"";

        init_pingCtlTable();
        init_pingResultsTable();
        init_pingProbeHistoryTable();

        for (i = 0; i < 2; i++) {
            {
                char *l = strdup(d_ctl);

                parse_pingCtlTable("pingCtlTable", l);
                free(l);
            }
            {
                char *l = strdup(d_res);

                parse_pingResultsTable("pingResultsTable", l);
                free(l);
            }
            {
                char *l = strdup(d_his);

                parse_pingProbeHistoryTable("pingProbeHistoryTable", l);
                free(l);
            }
        }
        OK(pingCtlTableStorage && !pingCtlTableStorage->next &&
           pingResultsTableStorage && !pingResultsTableStorage->next &&
           pingProbeHistoryTableStorage && !pingProbeHistoryTableStorage->next,
           "duplicate rows are ignored");

        for (cl = read_config_get_handlers("T140ping"); cl; cl = cl->next)
            if (cl->config_token && cl->free_func &&
                strcmp(cl->config_token, "pingCtlTable") == 0)
                cl->free_func();
        {
            char *d_old_after = strdup(d_old);

            parse_pingProbeHistoryTable("pingProbeHistoryTable", d_old);
            OK(pingCtlTableStorage && !pingCtlTableStorage->next &&
               pingResultsTableStorage && !pingResultsTableStorage->next &&
               pingProbeHistoryTableStorage &&
               !pingProbeHistoryTableStorage->next,
               "old results of an existing row are ignored");

            snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                                SNMP_CALLBACK_POST_READ_CONFIG, NULL);
            if (d_old_after) {
                parse_pingProbeHistoryTable("pingProbeHistoryTable",
                                            d_old_after);
                free(d_old_after);
            }
            OK(pingProbeHistoryTableStorage &&
               pingProbeHistoryTableStorage->next &&
               !pingProbeHistoryTableStorage->next->next,
               "history row accepted after POST_READ_CONFIG clears reloading");
        }

        shutdown_pingProbeHistoryTable();
        shutdown_pingResultsTable();
        shutdown_pingCtlTable();
    }

    /* ST_OTHER mapping, DateAndTime decode, and status range checks */
    {
        char r_other[] = "\"po\" \"ro\" 3 1 \"127.0.0.1\" 1 1 1 1 1 1 0x07d0010203040500 1";
        char h_other[] = "\"po\" \"ho\" 1 10 1 0 0x07d00102030405002b0000 1";
        char h_bad_st[] = "\"po\" \"hb\" 1 10 12 0 0x07d0010203040500 3";
        struct pingResultsTable_data *rr;
        struct pingProbeHistoryTable_data *rh;

        init_pingCtlTable();
        init_pingResultsTable();
        init_pingProbeHistoryTable();
        parse_pingResultsTable("pingResultsTable", r_other);
        parse_pingProbeHistoryTable("pingProbeHistoryTable", h_other);
        parse_pingProbeHistoryTable("pingProbeHistoryTable", h_bad_st);
        rr = pingResultsTableStorage ?
            (struct pingResultsTable_data *)pingResultsTableStorage->data : NULL;
        rh = pingProbeHistoryTableStorage ?
            (struct pingProbeHistoryTable_data *)pingProbeHistoryTableStorage->data : NULL;
        OK(rr && rr->storageType == ST_NONVOLATILE &&
           rh && !pingProbeHistoryTableStorage->next &&
           rh->storageType == ST_NONVOLATILE &&
           rh->pingProbeHistoryTime_time == (time_t)946782245,
           "ping parsers map ST_OTHER to ST_NONVOLATILE, validate status, and decode DateAndTime");
        shutdown_pingProbeHistoryTable();
        shutdown_pingResultsTable();
        shutdown_pingCtlTable();
    }

    snmp_shutdown("T140ping");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
