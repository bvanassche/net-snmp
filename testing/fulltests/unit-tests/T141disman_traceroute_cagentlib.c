/* HEADER Testing DisMan Traceroute MIB module */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE) || \
    !defined(USING_DISMAN_TRACEROUTE_TRACEROUTERESULTSTABLE_MODULE) || \
    !defined(USING_DISMAN_TRACEROUTE_TRACEROUTEPROBEHISTORYTABLE_MODULE) || \
    !defined(USING_DISMAN_TRACEROUTE_TRACEROUTEHOPSTABLE_MODULE)
printf("1..0 # skip DisMan Traceroute modules disabled\n");
__did_plan = 1;
return 0;
#else

    int test_main(void);
    return test_main();
}

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef WIN32
#define t141_closesocket(s) closesocket(s)
#else
#define t141_closesocket(s) close(s)
#endif
#ifdef HAVE_SYS_SELECT_H
#include <sys/select.h>
#endif

static int
_t141_recv_timeout(int fd, void *buf, size_t len, int flags)
{
    fd_set          rfds;
    struct timeval  tv;
    int             rc;

    if (fd < 0
#ifndef WIN32
        || fd >= FD_SETSIZE
#endif
        )
        return -1;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    rc = select(fd + 1, &rfds, NULL, NULL, &tv);
    if (rc <= 0)
        return -1;
    return (int) recv(fd, buf, len, flags);
}
#include <net-snmp/agent/agent_callbacks.h>
#include "header_complex.h"
#include "disman/traceroute/traceRouteCtlTable.h"
#include "disman/traceroute/traceRouteResultsTable.h"
#include "disman/traceroute/traceRouteProbeHistoryTable.h"
#include "disman/traceroute/traceRouteHopsTable.h"

int             traceRouteCtlTable_add(struct traceRouteCtlTable_data *);
int             traceRouteProbeHistoryTable_add(
                    struct traceRouteProbeHistoryTable_data *);
int             traceRouteHopsTable_add(struct traceRouteHopsTable_data *);
unsigned long   traceRouteProbeHistoryTable_count(
                    struct traceRouteCtlTable_data *);
unsigned long   traceRouteHopsTable_count(struct traceRouteCtlTable_data *);
void            traceRouteProbeHistoryTable_delLast(
                    struct traceRouteCtlTable_data *);
int             traceRouteResultsTable_del(struct traceRouteCtlTable_data *);
int             traceRouteProbeHistoryTable_del(
                    struct traceRouteCtlTable_data *);
int             traceRouteHopsTable_del(struct traceRouteCtlTable_data *);
int             _traceRoute_extract_old_hops(struct traceRouteCtlTable_data *,
                                             char **, size_t);
void            send_traceRoute_trap(struct traceRouteCtlTable_data *,
                                     oid *, size_t);
int             modify_trResultsOper(struct traceRouteCtlTable_data *, long);
void            init_trResultsTable(struct traceRouteCtlTable_data *);
void            traceRouteCtlTable_cleaner(struct header_complex_index *);
void            traceRouteResultsTable_cleaner(struct header_complex_index *);
void            traceRouteProbeHistoryTable_cleaner(
                    struct header_complex_index *);
void            traceRouteHopsTable_cleaner(struct header_complex_index *);
struct traceRouteCtlTable_data *create_traceRouteCtlTable_data(void);
char           *sock_ntop_host_tr(const struct sockaddr *, socklen_t);
int             findsaddr(const struct sockaddr_in *, struct sockaddr_in *,
                          int, char **);

static int _t141_trap_seen;
static int _t141_trap_objs_ok;

static int
_t141_trap_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_pdu *pdu = (netsnmp_pdu *)serverarg;
    netsnmp_variable_list *vp;
    static const oid tr_base[] = { 1, 3, 6, 1, 2, 1, 81, 1 };
    int seen_mask = 0;

    (void)majorID;
    (void)minorID;
    (void)clientarg;
    if (!pdu)
        return 0;

    _t141_trap_seen++;
    for (vp = pdu->variables; vp; vp = vp->next_variable) {
        if (vp->name_length > OID_LENGTH(tr_base) + 3 &&
            snmp_oid_compare(vp->name, OID_LENGTH(tr_base),
                             tr_base, OID_LENGTH(tr_base)) == 0) {
            oid tbl = vp->name[OID_LENGTH(tr_base)];
            oid col = vp->name[OID_LENGTH(tr_base) + 2];

            if (tbl == 2 && col == 3)
                seen_mask |= (1 << 0);
            else if (tbl == 2 && col == 4)
                seen_mask |= (1 << 1);
            else if (tbl == 3 && col == 4)
                seen_mask |= (1 << 2);
            else if (tbl == 3 && col == 5)
                seen_mask |= (1 << 3);
        }
    }
    if (seen_mask == 0x0f)
        _t141_trap_objs_ok = 1;
    return 0;
}

static struct traceRouteCtlTable_data *
_t141_make_ctl(const char *owner, const char *name)
{
    struct traceRouteCtlTable_data *ctl = create_traceRouteCtlTable_data();

    if (!ctl)
        return NULL;
    ctl->traceRouteCtlOwnerIndex = strdup(owner);
    ctl->traceRouteCtlOwnerIndexLen = strlen(owner);
    ctl->traceRouteCtlTestName = strdup(name);
    ctl->traceRouteCtlTestNameLen = strlen(name);
    free(ctl->traceRouteCtlTargetAddress);
    ctl->traceRouteCtlTargetAddress = strdup("127.0.0.1");
    ctl->traceRouteCtlTargetAddressLen =
        ctl->traceRouteCtlTargetAddress ? 9 : 0;
    ctl->traceRouteCtlRowStatus = RS_ACTIVE;
    if (!ctl->traceRouteCtlOwnerIndex || !ctl->traceRouteCtlTestName ||
        !ctl->traceRouteCtlTargetAddress ||
        traceRouteCtlTable_add(ctl) != SNMPERR_SUCCESS) {
        free(ctl->traceRouteCtlOwnerIndex);
        free(ctl->traceRouteCtlTestName);
        free(ctl->traceRouteCtlTargetAddress);
        free(ctl->traceRouteCtlSourceAddress);
        free(ctl->traceRouteCtlMiscOptions);
        free(ctl->traceRouteCtlDescr);
        free(ctl->traceRouteCtlTrapGeneration);
        free(ctl->traceRouteCtlType);
        free(ctl);
        return NULL;
    }
    return ctl;
}

static struct traceRouteProbeHistoryTable_data *
_t141_make_hist(const char *owner, const char *name, unsigned long idx,
                time_t tp)
{
    struct traceRouteProbeHistoryTable_data *h =
        SNMP_MALLOC_STRUCT(traceRouteProbeHistoryTable_data);

    if (!h)
        return NULL;
    h->traceRouteCtlOwnerIndex = strdup(owner);
    h->traceRouteCtlOwnerIndexLen = strlen(owner);
    h->traceRouteCtlTestName = strdup(name);
    h->traceRouteCtlTestNameLen = strlen(name);
    h->traceRouteProbeHistoryIndex = idx;
    h->traceRouteProbeHistoryHopIndex = 1;
    h->traceRouteProbeHistoryProbeIndex = 1;
    h->traceRouteProbeHistoryHAddrType = 1;
    h->traceRouteProbeHistoryHAddr = strdup("127.0.0.1");
    h->traceRouteProbeHistoryHAddrLen = 9;
    h->traceRouteProbeHistoryStatus = 1;
    h->traceRouteProbeHistoryTime_time = tp;
    h->traceRouteProbeHistoryTime = (u_char *)strdup("");
    h->traceRouteProbeHistoryTimeLen = 0;
    if (!h->traceRouteCtlOwnerIndex || !h->traceRouteCtlTestName ||
        !h->traceRouteProbeHistoryHAddr || !h->traceRouteProbeHistoryTime ||
        traceRouteProbeHistoryTable_add(h) != SNMPERR_SUCCESS) {
        free(h->traceRouteCtlOwnerIndex);
        free(h->traceRouteCtlTestName);
        free(h->traceRouteProbeHistoryHAddr);
        free(h->traceRouteProbeHistoryTime);
        free(h);
        return NULL;
    }
    return h;
}

static struct traceRouteHopsTable_data *
_t141_make_hop(const char *owner, const char *name, unsigned long idx)
{
    struct traceRouteHopsTable_data *hop =
        SNMP_MALLOC_STRUCT(traceRouteHopsTable_data);

    if (!hop)
        return NULL;
    hop->traceRouteCtlOwnerIndex = strdup(owner);
    hop->traceRouteCtlOwnerIndexLen = strlen(owner);
    hop->traceRouteCtlTestName = strdup(name);
    hop->traceRouteCtlTestNameLen = strlen(name);
    hop->traceRouteHopsHopIndex = idx;
    hop->traceRouteHopsIpTgtAddressType = 1;
    hop->traceRouteHopsIpTgtAddress = strdup("127.0.0.1");
    hop->traceRouteHopsIpTgtAddressLen = 9;
    hop->traceRouteHopsLastGoodProbe = (u_char *)strdup("");
    hop->traceRouteHopsLastGoodProbeLen = 0;
    if (!hop->traceRouteCtlOwnerIndex || !hop->traceRouteCtlTestName ||
        !hop->traceRouteHopsIpTgtAddress || !hop->traceRouteHopsLastGoodProbe ||
        traceRouteHopsTable_add(hop) != SNMPERR_SUCCESS) {
        free(hop->traceRouteCtlOwnerIndex);
        free(hop->traceRouteCtlTestName);
        free(hop->traceRouteHopsIpTgtAddress);
        free(hop->traceRouteHopsLastGoodProbe);
        free(hop);
        return NULL;
    }
    return hop;
}

int
test_main(void)
{
    SOCK_STARTUP;
    init_agent("T141tr");
    init_snmp("T141tr");
    init_traceRouteCtlTable();
    init_traceRouteResultsTable();
    init_traceRouteProbeHistoryTable();
    init_traceRouteHopsTable();

    /* Only addresses of this host may be used as source address */
    {
        struct in_addr addr;

        OK(traceRoute_check_source("127.0.0.1", &addr) == 0 &&
           addr.s_addr == htonl(INADDR_LOOPBACK),
           "traceRoute_check_source accepts a local address");
        OK(traceRoute_check_source("192.0.2.1", &addr) < 0,
           "traceRoute_check_source rejects a foreign address");
        OK(traceRoute_check_source("255.255.255.255", &addr) < 0 &&
           traceRoute_check_source("224.0.0.1", &addr) < 0,
           "traceRoute_check_source rejects broadcast and multicast");
        OK(traceRoute_check_source("localhost", &addr) < 0,
           "traceRoute_check_source rejects a hostname");
    }

    /* Parser error paths must free prior fields without leaking */
    {
        char c_empty[] = "";
        char c_one[] = "\"o\"";
        char c_trunc_src[] = "\"o\" \"n\" 1 \"127.0.0.1\" 2 0 3 3 33434 30 0 1";
        char c_trunc_type[] =
            "\"o\" \"n\" 1 \"127.0.0.1\" 2 0 3 3 33434 30 0 1 \"\" 0 \"\" 5 2 1 0 3 2 \"d\" 50 \"\" 2";
        char c_bad_timeout[] =
            "\"o\" \"n\" 1 \"127.0.0.1\" 2 0 0 3 33434 30 0 1 \"\" 0 \"\" 5 2 1 0 3 2 \"d\" 50 \"\" 2 .0.0 2 1";
        char c_bad_addrtype[] =
            "\"o\" \"n\" 99 \"127.0.0.1\" 2 0 3 3 33434 30 0 1 \"\" 0 \"\" 5 2 1 0 3 2 \"d\" 50 \"\" 2 .0.0 2 1";
        char c_bad_ttl[] =
            "\"o\" \"n\" 1 \"127.0.0.1\" 2 0 3 3 33434 256 0 1 \"\" 0 \"\" 5 2 1 0 3 2 \"d\" 50 \"\" 2 .0.0 2 1";
        char c_bad_rs[] =
            "\"o\" \"n\" 1 \"127.0.0.1\" 2 0 3 3 33434 30 0 1 \"\" 0 \"\" 5 2 1 0 3 2 \"d\" 50 \"\" 2 .0.0 6 1";
        char c_legacy_no_maxidx[] =
            "\"o141\" \"leg1\" 1 \"127.0.0.1\" 2 0 3 3 33434 30 0 1 \"\" 0 \"\" 5 2 1 0 3 2 \"d\" 50 \"\" 2 .0.0 2";
        char r_empty[] = "";
        char r_trunc[] = "\"o\" \"n\" 1 0 0 1";
        char r_ok[] = "\"o141\" \"t1\" 1 0 0 1 \"127.0.0.1\" 0 0 \"\"";
        char h_empty[] = "";
        char h_trunc[] = "\"o\" \"n\" 1 1 1 1 \"127.0.0.1\" 10 1 0";
        char h_ok[] = "\"o141\" \"t1\" 1 1 1 1 \"127.0.0.1\" 10 1 0 \"\"";
        char hp_empty[] = "";
        char hp_trunc[] = "\"o\" \"n\" 1 1 \"127.0.0.1\" 1 2 1 5 1 1";
        char hp_ok[] = "\"o141\" \"t1\" 1 1 \"127.0.0.1\" 1 2 1 5 1 1 \"\"";

        parse_traceRouteCtlTable("traceRouteCtlTable", NULL);
        parse_traceRouteCtlTable("traceRouteCtlTable", c_empty);
        parse_traceRouteCtlTable("traceRouteCtlTable", c_one);
        parse_traceRouteCtlTable("traceRouteCtlTable", c_trunc_src);
        parse_traceRouteCtlTable("traceRouteCtlTable", c_trunc_type);
        parse_traceRouteCtlTable("traceRouteCtlTable", c_bad_timeout);
        parse_traceRouteCtlTable("traceRouteCtlTable", c_bad_addrtype);
        parse_traceRouteCtlTable("traceRouteCtlTable", c_bad_ttl);
        parse_traceRouteCtlTable("traceRouteCtlTable", c_bad_rs);

        parse_traceRouteResultsTable("traceRouteResultsTable", NULL);
        parse_traceRouteResultsTable("traceRouteResultsTable", r_empty);
        parse_traceRouteResultsTable("traceRouteResultsTable", r_trunc);
        parse_traceRouteResultsTable("traceRouteResultsTable", r_ok);

        parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable", NULL);
        parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable", h_empty);
        parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable", h_trunc);
        parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable", h_ok);

        parse_traceRouteHopsTable("traceRouteHopsTable", NULL);
        parse_traceRouteHopsTable("traceRouteHopsTable", hp_empty);
        parse_traceRouteHopsTable("traceRouteHopsTable", hp_trunc);
        parse_traceRouteHopsTable("traceRouteHopsTable", hp_ok);

        OK(traceRouteCtlTableStorage == NULL &&
           traceRouteResultsTableStorage != NULL &&
           traceRouteProbeHistoryTableStorage != NULL &&
           traceRouteHopsTableStorage != NULL,
           "parsers reject truncated and out-of-range lines without leaks and accept valid rows");

        parse_traceRouteCtlTable("traceRouteCtlTable", c_legacy_no_maxidx);
        OK(traceRouteCtlTableStorage != NULL &&
           ((struct traceRouteCtlTable_data *)
            traceRouteCtlTableStorage->data)->traceRouteProbeHistoryMaxIndex == 0,
           "parse_traceRouteCtlTable accepts legacy lines without traceRouteProbeHistoryMaxIndex");

        shutdown_traceRouteCtlTable();
        shutdown_traceRouteCtlTable();
        shutdown_traceRouteResultsTable();
        shutdown_traceRouteResultsTable();
        shutdown_traceRouteProbeHistoryTable();
        shutdown_traceRouteProbeHistoryTable();
        shutdown_traceRouteHopsTable();
        shutdown_traceRouteHopsTable();

        OK(traceRouteCtlTableStorage == NULL &&
           traceRouteResultsTableStorage == NULL &&
           traceRouteProbeHistoryTableStorage == NULL &&
           traceRouteHopsTableStorage == NULL &&
           store_traceRouteCtlTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS &&
           store_traceRouteResultsTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS &&
           store_traceRouteProbeHistoryTable(0, 0, NULL, NULL) ==
           SNMPERR_SUCCESS &&
           store_traceRouteHopsTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS,
           "double-shutdown clears storage and empty stores succeed cleanly");

        {
            static const oid c1[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 3 };
            static const oid r1[] = { 1, 3, 6, 1, 2, 1, 81, 1, 3, 1, 1 };
            static const oid p1[] = { 1, 3, 6, 1, 2, 1, 81, 1, 4, 1, 4 };
            static const oid h1[] = { 1, 3, 6, 1, 2, 1, 81, 1, 5, 1, 2 };
            netsnmp_subtree *sc, *sr, *sp, *sh;

            init_traceRouteCtlTable();
            init_traceRouteResultsTable();
            init_traceRouteProbeHistoryTable();
            init_traceRouteHopsTable();
            shutdown_traceRouteHopsTable();
            shutdown_traceRouteProbeHistoryTable();
            shutdown_traceRouteResultsTable();
            shutdown_traceRouteCtlTable();

            sc = netsnmp_subtree_find(c1, OID_LENGTH(c1), NULL, "");
            sr = netsnmp_subtree_find(r1, OID_LENGTH(r1), NULL, "");
            sp = netsnmp_subtree_find(p1, OID_LENGTH(p1), NULL, "");
            sh = netsnmp_subtree_find(h1, OID_LENGTH(h1), NULL, "");
            OK((sc == NULL ||
                snmp_oid_compare(sc->name_a, sc->namelen, c1,
                                 OID_LENGTH(c1)) != 0) &&
               (sr == NULL ||
                snmp_oid_compare(sr->name_a, sr->namelen, r1,
                                 OID_LENGTH(r1)) != 0) &&
               (sp == NULL ||
                snmp_oid_compare(sp->name_a, sp->namelen, p1,
                                 OID_LENGTH(p1)) != 0) &&
               (sh == NULL ||
                snmp_oid_compare(sh->name_a, sh->namelen, h1,
                                 OID_LENGTH(h1)) != 0),
               "shutdown_traceRoute*Table unregisters variable2 column subtrees");

            init_traceRouteCtlTable();
            init_traceRouteResultsTable();
            init_traceRouteProbeHistoryTable();
            init_traceRouteHopsTable();
            sc = netsnmp_subtree_find(c1, OID_LENGTH(c1), NULL, "");
            OK(sc != NULL &&
               snmp_oid_compare(sc->name_a, sc->namelen, c1,
                                OID_LENGTH(c1)) == 0,
               "traceRoute*Table re-registers cleanly after shutdown");
            shutdown_traceRouteHopsTable();
            shutdown_traceRouteProbeHistoryTable();
            shutdown_traceRouteResultsTable();
            shutdown_traceRouteCtlTable();

            /* Calling shutdown when uninitialized must still clean up populated storage */
            {
                char cu[] =
                    "\"o141\" \"uninit\" 1 \"127.0.0.1\" 2 0 3 3 33434 30 0 1 \"\" 0 \"\" 5 2 1 0 3 2 \"d\" 50 \"\" 2 .0.0 2 1";
                char ru[] = "\"o141\" \"uninit\" 1 0 0 1 \"127.0.0.1\" 0 0 \"\"";
                char hu[] = "\"o141\" \"uninit\" 1 1 1 1 \"127.0.0.1\" 10 1 0 \"\"";
                char hpu[] = "\"o141\" \"uninit\" 1 1 \"127.0.0.1\" 1 2 1 5 1 1 \"\"";

                parse_traceRouteCtlTable("traceRouteCtlTable", cu);
                parse_traceRouteResultsTable("traceRouteResultsTable", ru);
                parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable", hu);
                parse_traceRouteHopsTable("traceRouteHopsTable", hpu);
                OK(traceRouteCtlTableStorage != NULL &&
                   traceRouteResultsTableStorage != NULL &&
                   traceRouteProbeHistoryTableStorage != NULL &&
                   traceRouteHopsTableStorage != NULL,
                   "populated traceroute tables before uninitialized shutdown test");
                shutdown_traceRouteHopsTable();
                shutdown_traceRouteProbeHistoryTable();
                shutdown_traceRouteResultsTable();
                shutdown_traceRouteCtlTable();
                OK(traceRouteCtlTableStorage == NULL &&
                   traceRouteResultsTableStorage == NULL &&
                   traceRouteProbeHistoryTableStorage == NULL &&
                   traceRouteHopsTableStorage == NULL,
                   "shutdown_traceRoute*Table cleans storage even when not initialized");
            }
        }
    }

    /* Short-prefix OID safety, *_del pointer clearing, and ifaddrlist */
    {
        struct traceRouteCtlTable_data *ctl_short, *ctl_long;
        struct traceRouteProbeHistoryTable_data *h_short, *h_head, *h_mid,
                                                *h_tail;
        struct traceRouteHopsTable_data *hop_short, *hop_long;
        struct ifaddrlist *al = NULL;
        char errbuf[132];

        init_traceRouteCtlTable();
        init_traceRouteResultsTable();
        init_traceRouteProbeHistoryTable();
        init_traceRouteHopsTable();

        ctl_short = _t141_make_ctl("o", "t");
        ctl_long = _t141_make_ctl("o141_long", "long_traceroute_name");
        h_short = _t141_make_hist("o", "t", 1, (time_t)100);
        hop_short = _t141_make_hop("o", "t", 1);
        hop_long = _t141_make_hop("o141_long", "long_traceroute_name", 1);
        if (ctl_long && hop_long)
            ctl_long->traceRouteHops = hop_long;

        OK(ctl_short && ctl_long && h_short && hop_short && hop_long &&
           traceRouteProbeHistoryTable_count(ctl_long) == 0 &&
           traceRouteHopsTable_count(ctl_long) == 1,
           "prefix helpers skip shorter-index entries without OOB read");

        traceRouteProbeHistoryTable_delLast(ctl_long);
        OK(traceRouteProbeHistoryTable_count(ctl_short) == 1 &&
           traceRouteProbeHistoryTable_count(ctl_long) == 0,
           "delLast does not evict unrelated row when target has zero history");

        h_head = _t141_make_hist("o141_long", "long_traceroute_name", 1,
                                 (time_t)2600000000LL);
        h_mid = _t141_make_hist("o141_long", "long_traceroute_name", 2,
                                (time_t)2500000000LL);
        h_tail = _t141_make_hist("o141_long", "long_traceroute_name", 3,
                                 (time_t)2700000000LL);
        if (ctl_long && h_head && h_mid && h_tail) {
            h_head->next = h_mid;
            h_mid->next = h_tail;
            h_tail->next = NULL;
            ctl_long->traceRouteProbeHis = h_head;
        }
        traceRouteProbeHistoryTable_delLast(ctl_long);
        OK(ctl_long && traceRouteProbeHistoryTable_count(ctl_long) == 2 &&
           traceRouteProbeHistoryTable_count(ctl_short) == 1 &&
           ctl_long->traceRouteProbeHis == h_head &&
           h_head->next == h_tail,
           "delLast handles post-2038 timestamps and unlinks middle node cleanly");

        traceRouteProbeHistoryTable_del(ctl_long);
        traceRouteHopsTable_del(ctl_long);
        OK(ctl_long && ctl_long->traceRouteProbeHis == NULL &&
           ctl_long->traceRouteHops == NULL &&
           traceRouteHopsTable_count(ctl_short) == 1,
           "del helpers clear parent list pointers and preserve unrelated rows");

        /* delLast tie-breaks equal timestamps by lowest ProbeHistoryIndex */
        if (ctl_long) {
            struct traceRouteProbeHistoryTable_data *t10, *t5, *t20;

            t10 = _t141_make_hist("o141_long", "long_traceroute_name", 10,
                                  (time_t) 2800000000LL);
            t5 = _t141_make_hist("o141_long", "long_traceroute_name", 5,
                                 (time_t) 2800000000LL);
            t20 = _t141_make_hist("o141_long", "long_traceroute_name", 20,
                                  (time_t) 2800000000LL);
            if (t10 && t5 && t20) {
                t10->next = t5;
                t5->next = t20;
                t20->next = NULL;
                ctl_long->traceRouteProbeHis = t10;
                traceRouteProbeHistoryTable_delLast(ctl_long);
                OK(traceRouteProbeHistoryTable_count(ctl_long) == 2 &&
                   ctl_long->traceRouteProbeHis == t10 &&
                   t10->next == t20,
                   "delLast tie-breaks equal timestamps by lowest history index");
            }

            {
                struct traceRouteProbeHistoryTable_data *w_hi, *w_wrap, *w_cur;

                traceRouteProbeHistoryTable_del(ctl_long);
                w_cur = _t141_make_hist("o141_long", "long_traceroute_name",
                                        0xfffffffeUL, (time_t) 2800000001LL);
                w_hi = _t141_make_hist("o141_long", "long_traceroute_name",
                                       0xffffffffUL, (time_t) 2800000001LL);
                w_wrap = _t141_make_hist("o141_long", "long_traceroute_name",
                                         1UL, (time_t) 2800000001LL);
                if (w_cur && w_hi && w_wrap) {
                    w_wrap->next = w_hi;
                    w_hi->next = w_cur;
                    w_cur->next = NULL;
                    ctl_long->traceRouteProbeHis = w_wrap;
                    traceRouteProbeHistoryTable_delLast(ctl_long);
                    OK(traceRouteProbeHistoryTable_count(ctl_long) == 2 &&
                       ctl_long->traceRouteProbeHis == w_wrap &&
                       w_wrap->next == w_hi && w_hi->next == NULL,
                       "delLast evicts pre-wrap 0xfffffffe before 0xffffffff and post-wrap 1");
                }
            }
        }


        /* init_trResultsTable AF_UNSPEC dns(16) and ST_VOLATILE/ST_PERMANENT store */
        if (ctl_short) {
            struct traceRouteCtlTable_data *dns4, *st_vol, *st_perm;
            struct traceRouteProbeHistoryTable_data *h_vol, *h_perm;
            struct traceRouteHopsTable_data *hp_vol, *hp_perm;
            char pdir[256];
            char *res_dir = NULL;
            const char *saved_pdir;
            int saved_dont_persist;

            dns4 = _t141_make_ctl("o141_dns", "dns4");
            if (dns4) {
                free(dns4->traceRouteCtlTargetAddress);
                dns4->traceRouteCtlTargetAddressType = 16;
                dns4->traceRouteCtlTargetAddress = strdup("127.0.0.1");
                dns4->traceRouteCtlTargetAddressLen = 9;
                init_trResultsTable(dns4);
#ifdef HAVE_GETADDRINFO
                OK(dns4->traceRouteResults != NULL &&
                   dns4->traceRouteResults->traceRouteResultsIpTgtAddrType == 1 &&
                   dns4->traceRouteResults->traceRouteResultsIpTgtAddr != NULL &&
                   strcmp(dns4->traceRouteResults->traceRouteResultsIpTgtAddr,
                          "127.0.0.1") == 0,
                   "init_trResultsTable dns(16) dispatches IPv4 literal");
#else
                OK(dns4->traceRouteResults != NULL &&
                   dns4->traceRouteResults->traceRouteResultsIpTgtAddrType == 0 &&
                   dns4->traceRouteResults->traceRouteResultsIpTgtAddrLen == 0,
                   "init_trResultsTable dns(16) returns unknown(0) without getaddrinfo");
#endif
            }
#ifdef NETSNMP_ENABLE_IPV6
            {
                struct traceRouteCtlTable_data *dns6 =
                    _t141_make_ctl("o141_dns", "dns6");
                if (dns6) {
                    free(dns6->traceRouteCtlTargetAddress);
                    dns6->traceRouteCtlTargetAddressType = 16;
                    dns6->traceRouteCtlTargetAddress = strdup("::1");
                    dns6->traceRouteCtlTargetAddressLen = 3;
                    init_trResultsTable(dns6);
#ifdef HAVE_GETADDRINFO
                    OK(dns6->traceRouteResults != NULL &&
                       dns6->traceRouteResults->traceRouteResultsIpTgtAddrType == 2 &&
                       dns6->traceRouteResults->traceRouteResultsIpTgtAddr != NULL &&
                       strcmp(dns6->traceRouteResults->traceRouteResultsIpTgtAddr,
                              "::1") == 0,
                       "init_trResultsTable dns(16) dispatches IPv6 literal");
#else
                    OK(dns6->traceRouteResults != NULL &&
                       dns6->traceRouteResults->traceRouteResultsIpTgtAddrType == 0 &&
                       dns6->traceRouteResults->traceRouteResultsIpTgtAddrLen == 0,
                       "init_trResultsTable dns(16) IPv6 returns unknown(0) without getaddrinfo");
#endif
                }
            }
#else /* !NETSNMP_ENABLE_IPV6 */
            {
                struct traceRouteCtlTable_data *dns6 =
                    _t141_make_ctl("o141_dns", "dns6");
                if (dns6) {
                    free(dns6->traceRouteCtlTargetAddress);
                    dns6->traceRouteCtlTargetAddressType = 16;
                    dns6->traceRouteCtlTargetAddress = strdup("::1");
                    dns6->traceRouteCtlTargetAddressLen = 3;
                    init_trResultsTable(dns6);
                    OK(dns6->traceRouteResults != NULL &&
                       dns6->traceRouteResults->traceRouteResultsIpTgtAddrType == 0 &&
                       dns6->traceRouteResults->traceRouteResultsIpTgtAddrLen == 0,
                       "init_trResultsTable dns(16) returns unknown(0) when IPv6 is disabled");
                }
            }
#endif /* NETSNMP_ENABLE_IPV6 */
            st_vol = _t141_make_ctl("o141vol", "v1");
            st_perm = _t141_make_ctl("o141perm", "p1");
            h_vol = _t141_make_hist("o141vol", "v1", 1, (time_t) 100);
            h_perm = _t141_make_hist("o141perm", "p1", 1, (time_t) 100);
            hp_vol = _t141_make_hop("o141vol", "v1", 1);
            hp_perm = _t141_make_hop("o141perm", "p1", 1);
#ifndef WIN32
            strlcpy(pdir, "/tmp/netsnmp_t141_XXXXXX", sizeof(pdir));
            if (st_vol && st_perm && h_vol && h_perm && hp_vol && hp_perm &&
                mkdtemp(pdir) != NULL) {
#else
            snprintf(pdir, sizeof(pdir), "%s\\netsnmp_t141_%lu",
                     getenv("TEMP") ? getenv("TEMP") : ".",
                     (unsigned long)GetCurrentProcessId());
            if (st_vol && st_perm && h_vol && h_perm && hp_vol && hp_perm &&
                mkdirhier(pdir, 0700, 0) == 0) {
#endif
                char pfile[512];
                FILE *fp;

                res_dir = pdir;
                st_vol->storageType = ST_VOLATILE;
                st_vol->traceRouteCtlStorageType = ST_VOLATILE;
                st_vol->traceRouteCtlAdminStatus = 2;
                init_trResultsTable(st_vol);
                h_vol->storageType = ST_VOLATILE;
                hp_vol->storageType = ST_VOLATILE;
                h_vol->next = NULL;
                st_vol->traceRouteProbeHis = h_vol;
                hp_vol->next = NULL;
                st_vol->traceRouteHops = hp_vol;

                st_perm->storageType = ST_PERMANENT;
                st_perm->traceRouteCtlStorageType = ST_PERMANENT;
                st_perm->traceRouteCtlAdminStatus = 1;
                init_trResultsTable(st_perm);
                h_perm->storageType = ST_PERMANENT;
                hp_perm->storageType = ST_PERMANENT;
                h_perm->next = NULL;
                st_perm->traceRouteProbeHis = h_perm;
                hp_perm->next = NULL;
                st_perm->traceRouteHops = hp_perm;

                saved_pdir = get_persistent_directory();
                saved_pdir = saved_pdir ? strdup(saved_pdir) : NULL;
                saved_dont_persist =
                    netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                           NETSNMP_DS_LIB_DONT_PERSIST_STATE);
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_DONT_PERSIST_STATE, 0);
                set_persistent_directory(pdir);

                snprintf(pfile, sizeof(pfile), "%s/T141tr.conf", pdir);
                unlink(pfile);
                store_traceRouteCtlTable(0, 0, NULL, NULL);
                store_traceRouteResultsTable(0, 0, NULL, NULL);
                store_traceRouteProbeHistoryTable(0, 0, NULL, NULL);
                store_traceRouteHopsTable(0, 0, NULL, NULL);

                OK(st_perm->traceRouteCtlRowStatus == RS_ACTIVE &&
                   st_perm->traceRouteResults != NULL &&
                   st_perm->traceRouteResults->traceRouteResultsOperStatus == 1,
                   "store_traceRouteCtlTable keeps live RS_ACTIVE and OperStatus unchanged");

                traceRouteHopsTable_cleaner(traceRouteHopsTableStorage);
                traceRouteHopsTableStorage = NULL;
                traceRouteProbeHistoryTable_cleaner(
                    traceRouteProbeHistoryTableStorage);
                traceRouteProbeHistoryTableStorage = NULL;
                traceRouteResultsTable_cleaner(traceRouteResultsTableStorage);
                traceRouteResultsTableStorage = NULL;
                traceRouteCtlTable_cleaner(traceRouteCtlTableStorage);
                traceRouteCtlTableStorage = NULL;

                fp = fopen(pfile, "r");
                OK(fp != NULL, "opened temporary T141 persistent file");
                if (fp) {
                    char buf[8192];
                    int saw_vol = 0, saw_perm = 0;
                    int saw_res_vol = 0, saw_res_perm = 0;
                    int saw_his_vol = 0, saw_his_perm = 0;
                    int saw_hop_vol = 0, saw_hop_perm = 0;

                    while (fgets(buf, sizeof(buf), fp)) {
                        size_t len = strlen(buf);

                        while (len > 0 && (buf[len - 1] == '\n' ||
                                           buf[len - 1] == '\r'))
                            buf[--len] = '\0';
                        if (strncmp(buf, "traceRouteCtlTable ", 19) == 0) {
                            if (strstr(buf, "\"o141vol\"") != NULL)
                                saw_vol = 1;
                            if (strstr(buf, "\"o141perm\"") != NULL) {
                                saw_perm = 1;
                                parse_traceRouteCtlTable("traceRouteCtlTable",
                                                         skip_white(buf + 19));
                            }
                        } else if (strncmp(buf, "traceRouteResultsTable ",
                                           23) == 0) {
                            if (strstr(buf, "\"o141vol\"") != NULL)
                                saw_res_vol = 1;
                            if (strstr(buf, "\"o141perm\"") != NULL) {
                                saw_res_perm = 1;
                                parse_traceRouteResultsTable(
                                    "traceRouteResultsTable",
                                    skip_white(buf + 23));
                            }
                        } else if (strncmp(buf, "traceRouteProbeHistoryTable ",
                                           28) == 0) {
                            if (strstr(buf, "\"o141vol\"") != NULL)
                                saw_his_vol = 1;
                            if (strstr(buf, "\"o141perm\"") != NULL) {
                                saw_his_perm = 1;
                                parse_traceRouteProbeHistoryTable(
                                    "traceRouteProbeHistoryTable",
                                    skip_white(buf + 28));
                            }
                        } else if (strncmp(buf, "traceRouteHopsTable ",
                                           20) == 0) {
                            if (strstr(buf, "\"o141vol\"") != NULL)
                                saw_hop_vol = 1;
                            if (strstr(buf, "\"o141perm\"") != NULL) {
                                saw_hop_perm = 1;
                                parse_traceRouteHopsTable(
                                    "traceRouteHopsTable",
                                    skip_white(buf + 20));
                            }
                        }
                    }
                    fclose(fp);
                    unlink(pfile);

                    {
                        struct traceRouteCtlTable_data *rc_p =
                            traceRouteCtlTableStorage ?
                            (struct traceRouteCtlTable_data *)
                            traceRouteCtlTableStorage->data : NULL;
                        struct traceRouteResultsTable_data *rr_p =
                            traceRouteResultsTableStorage ?
                            (struct traceRouteResultsTable_data *)
                            traceRouteResultsTableStorage->data : NULL;
                        struct traceRouteProbeHistoryTable_data *rh_p =
                            traceRouteProbeHistoryTableStorage ?
                            (struct traceRouteProbeHistoryTable_data *)
                            traceRouteProbeHistoryTableStorage->data : NULL;
                        struct traceRouteHopsTable_data *rhp_p =
                            traceRouteHopsTableStorage ?
                            (struct traceRouteHopsTable_data *)
                            traceRouteHopsTableStorage->data : NULL;

                        OK(!saw_vol && saw_perm,
                           "traceRouteCtlTable store skips ST_VOLATILE and persists ST_PERMANENT");
                        OK(!saw_res_vol && saw_res_perm,
                           "traceRouteResultsTable store skips ST_VOLATILE and persists ST_PERMANENT");
                        OK(!saw_his_vol && saw_his_perm,
                           "traceRouteProbeHistoryTable store skips ST_VOLATILE and persists ST_PERMANENT");
                        OK(!saw_hop_vol && saw_hop_perm,
                           "traceRouteHopsTable store skips ST_VOLATILE and persists ST_PERMANENT");
                        OK(rc_p && rc_p->storageType == ST_PERMANENT &&
                           rc_p->traceRouteCtlRowStatus == RS_NOTINSERVICE,
                           "traceRouteCtlTable reloads ST_PERMANENT and resets RS_ACTIVE to RS_NOTINSERVICE");
                        OK(rr_p && rr_p->storageType == ST_PERMANENT &&
                           rr_p->traceRouteResultsOperStatus == 2,
                           "traceRouteResultsTable reloads ST_PERMANENT and resets enabled(1) to disabled(2)");
                        OK(rh_p && rh_p->storageType == ST_PERMANENT,
                           "traceRouteProbeHistoryTable reloads ST_PERMANENT");
                        OK(rhp_p && rhp_p->storageType == ST_PERMANENT,
                           "traceRouteHopsTable reloads ST_PERMANENT");
                    }
                }
                if (saved_pdir) {
                    set_persistent_directory(saved_pdir);
                    free((void *)saved_pdir);
                }
                netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                       NETSNMP_DS_LIB_DONT_PERSIST_STATE,
                                       saved_dont_persist);
                if (res_dir)
#ifndef WIN32
                    rmdir(res_dir);
#else
                    RemoveDirectory(res_dir);
#endif

                /* Re-seed child rows for cleaner test below */
                ctl_short = _t141_make_ctl("o", "t");
                if (ctl_short) {
                    _t141_make_hist("o", "t", 1, (time_t) 100);
                    _t141_make_hop("o", "t", 1);
                    init_trResultsTable(ctl_short);
                }
            }
        }

        /* Secondary table parsers reject out-of-range MIB values */
        {
            char bad_res_op[] = "\"o141bad\" \"r1\" 9 1 1 1 \"127.0.0.1\" 0 0 \"\"";
            char bad_res_at[] = "\"o141bad\" \"r2\" 2 1 1 99 \"127.0.0.1\" 0 0 \"\"";
            char bad_his_idx[] = "\"o141bad\" \"h1\" 0 1 1 1 \"127.0.0.1\" 10 1 0 \"\"";
            char bad_his_hop[] = "\"o141bad\" \"h2\" 1 256 1 1 \"127.0.0.1\" 10 1 0 \"\"";
            char bad_his_at[] = "\"o141bad\" \"h3\" 1 1 1 7 \"127.0.0.1\" 10 1 0 \"\"";
            char bad_hop_idx[] = "\"o141bad\" \"p1\" 0 1 \"127.0.0.1\" 1 1 1 1 1 1 \"\"";
            char bad_hop_at[] = "\"o141bad\" \"p2\" 1 5 \"127.0.0.1\" 1 1 1 1 1 1 \"\"";
            struct header_complex_index *hci;
            int found_bad = 0;

            parse_traceRouteResultsTable("traceRouteResultsTable", bad_res_op);
            parse_traceRouteResultsTable("traceRouteResultsTable", bad_res_at);
            parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable",
                                              bad_his_idx);
            parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable",
                                              bad_his_hop);
            parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable",
                                              bad_his_at);
            parse_traceRouteHopsTable("traceRouteHopsTable", bad_hop_idx);
            parse_traceRouteHopsTable("traceRouteHopsTable", bad_hop_at);
            for (hci = traceRouteResultsTableStorage; hci; hci = hci->next) {
                struct traceRouteResultsTable_data *r =
                    (struct traceRouteResultsTable_data *)hci->data;
                if (r && strcmp(r->traceRouteCtlOwnerIndex, "o141bad") == 0)
                    found_bad = 1;
            }
            for (hci = traceRouteProbeHistoryTableStorage; hci; hci = hci->next) {
                struct traceRouteProbeHistoryTable_data *h =
                    (struct traceRouteProbeHistoryTable_data *)hci->data;
                if (h && strcmp(h->traceRouteCtlOwnerIndex, "o141bad") == 0)
                    found_bad = 1;
            }
            for (hci = traceRouteHopsTableStorage; hci; hci = hci->next) {
                struct traceRouteHopsTable_data *hp =
                    (struct traceRouteHopsTable_data *)hci->data;
                if (hp && strcmp(hp->traceRouteCtlOwnerIndex, "o141bad") == 0)
                    found_bad = 1;
            }
            OK(!found_bad,
               "secondary table config parsers reject out-of-range MIB fields");
        }

        /* parse_traceRouteResultsTable resets enabled(1) from stale config to disabled(2) */
        {
            char rst_row[] = "\"o141rst\" \"r1\" 1 1 1 1 \"127.0.0.1\" 0 0 \"\"";
            struct header_complex_index *hci;
            struct traceRouteResultsTable_data *rr_rst = NULL;

            parse_traceRouteResultsTable("traceRouteResultsTable", rst_row);
            for (hci = traceRouteResultsTableStorage; hci; hci = hci->next) {
                struct traceRouteResultsTable_data *r =
                    (struct traceRouteResultsTable_data *)hci->data;
                if (r && strcmp(r->traceRouteCtlOwnerIndex, "o141rst") == 0) {
                    rr_rst = r;
                    break;
                }
            }
            OK(rr_rst != NULL && rr_rst->traceRouteResultsOperStatus == 2,
               "parse_traceRouteResultsTable normalizes enabled(1) to disabled(2)");
            if (rr_rst) {
                hci = header_complex_find_entry(traceRouteResultsTableStorage,
                                                rr_rst);
                if (hci) {
                    header_complex_extract_entry(&traceRouteResultsTableStorage,
                                                 hci);
                    free_traceRouteResultsTable_data(rr_rst);
                }
            }
        }


        {
            int n1 = ifaddrlist(&al, errbuf, sizeof(errbuf));
            int n2 = (n1 >= 0) ? ifaddrlist(&al, errbuf, sizeof(errbuf)) : n1;

            OK(n1 == n2 && (n1 < 0 || n1 == 0 || (al != NULL && al[0].device != NULL)),
               "ifaddrlist repeated calls return consistent interfaces without leaks");
        }

        /* shutdown_traceRouteCtlTable() -> cleaner must free all child rows */
        shutdown_traceRouteCtlTable();
        OK(traceRouteCtlTableStorage == NULL &&
           traceRouteResultsTableStorage == NULL &&
           traceRouteProbeHistoryTableStorage == NULL &&
           traceRouteHopsTableStorage == NULL,
           "traceRouteCtlTable_cleaner removes child Results/ProbeHistory/Hops rows");

        shutdown_traceRouteHopsTable();
        shutdown_traceRouteProbeHistoryTable();
        shutdown_traceRouteResultsTable();
    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
    /* SET validation, multi-row UNDO, OOB read fixes, index limits, single-PDU */
    {
        struct traceRouteCtlTable_data *r1, *r2, *sc;
        oid r1_at[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 3, 2, 'o', '1', 2, 't', '1' };
        oid r1_ta[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4, 2, 'o', '1', 2, 't', '1' };
        oid r2_ta[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4, 2, 'o', '1', 2, 't', '2' };
        oid r1_bp[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 5, 2, 'o', '1', 2, 't', '1' };
        oid r1_ds[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 6, 2, 'o', '1', 2, 't', '1' };
        oid r1_to[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 7, 2, 'o', '1', 2, 't', '1' };
        oid r1_ph[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 8, 2, 'o', '1', 2, 't', '1' };
        oid r1_pt[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 9, 2, 'o', '1', 2, 't', '1' };
        oid r1_mt[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 10, 2, 'o', '1', 2, 't', '1' };
        oid r1_df[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 11, 2, 'o', '1', 2, 't', '1' };
        oid r1_sa[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 13, 2, 'o', '1', 2, 't', '1' };
        oid r1_if[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 14, 2, 'o', '1', 2, 't', '1' };
        oid r1_mo[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 15, 2, 'o', '1', 2, 't', '1' };
        oid r1_mf[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 16, 2, 'o', '1', 2, 't', '1' };
        oid r1_dfr[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 17, 2, 'o', '1', 2, 't', '1' };
        oid r1_it[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 18, 2, 'o', '1', 2, 't', '1' };
        oid r1_st[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 20, 2, 'o', '1', 2, 't', '1' };
        oid r1_as[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 21, 2, 'o', '1', 2, 't', '1' };
        oid r1_dc[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 22, 2, 'o', '1', 2, 't', '1' };
        oid r1_tg[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 24, 2, 'o', '1', 2, 't', '1' };
        oid r1_ch[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 25, 2, 'o', '1', 2, 't', '1' };
        oid r1_ty[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 26, 2, 'o', '1', 2, 't', '1' };
        oid r2_ty[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 26, 2, 'o', '1', 2, 't', '2' };
        oid r1_rs[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'o', '1', 2, 't', '1' };
        oid zero_rs[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 0, 0 };
        oid long_rs[] = {
            1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27,
            33, 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a',
            'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a',
            'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 1, 'x'
        };
        oid sp_ta[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4, 2, 'o', 's', 2, 't', '1' };
        oid sp_pt[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 9, 2, 'o', 's', 2, 't', '1' };
        oid sp_rs[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'o', 's', 2, 't', '1' };
        oid oid_v1[] = { 1, 3, 6, 1, 2, 1, 81, 3, 1 };
        oid oid_v2[] = { 1, 3, 6, 1, 2, 1, 81, 3, 2 };
        char big256[256];
        char *exact_sa, *exact_mo, *exact_dc, *exact_tg;
        long v_zero = 0, v_one = 1, v_two = 2, v_three = 3, v_four = 4;
        long v_neg = -1, v_11 = 11, v_61 = 61, v_99 = 99, v_256 = 256;
        long v_65508 = 65508, v_65536 = 65536, v_port = 40000;
        long v_cw = RS_CREATEANDWAIT, v_cg = RS_CREATEANDGO, v_del = RS_DESTROY;
        struct header_complex_index *hc;
        int rc;

        init_traceRouteCtlTable();
        init_traceRouteResultsTable();
        init_traceRouteProbeHistoryTable();
        init_traceRouteHopsTable();

        r1 = _t141_make_ctl("o1", "t1");
        r2 = _t141_make_ctl("o1", "t2");
        if (r1 && r2) {
            r1->traceRouteCtlRowStatus = RS_NOTINSERVICE;
            r2->traceRouteCtlRowStatus = RS_NOTINSERVICE;
            free(r1->traceRouteCtlTargetAddress);
            free(r2->traceRouteCtlTargetAddress);
            r1->traceRouteCtlTargetAddress = strdup("orig-1");
            r1->traceRouteCtlTargetAddressLen = 6;
            r2->traceRouteCtlTargetAddress = strdup("orig-2");
            r2->traceRouteCtlTargetAddressLen = 6;
        }

        /* Multi-row TargetAddress + Type SET/UNDO */
        rc = write_traceRouteCtlTargetAddress(
            RESERVE1, (u_char *)"new-1", ASN_OCTET_STR, 5, NULL,
            r1_ta, OID_LENGTH(r1_ta));
        rc |= write_traceRouteCtlTargetAddress(
            RESERVE1, (u_char *)"new-2", ASN_OCTET_STR, 5, NULL,
            r2_ta, OID_LENGTH(r2_ta));
        rc |= write_traceRouteCtlType(
            RESERVE1, (u_char *)oid_v1, ASN_OBJECT_ID, sizeof(oid_v1), NULL,
            r1_ty, OID_LENGTH(r1_ty));
        rc |= write_traceRouteCtlType(
            RESERVE1, (u_char *)oid_v2, ASN_OBJECT_ID, sizeof(oid_v2), NULL,
            r2_ty, OID_LENGTH(r2_ty));
        rc |= write_traceRouteCtlTargetAddress(
            RESERVE2, (u_char *)"new-1", ASN_OCTET_STR, 5, NULL,
            r1_ta, OID_LENGTH(r1_ta));
        rc |= write_traceRouteCtlTargetAddress(
            RESERVE2, (u_char *)"new-2", ASN_OCTET_STR, 5, NULL,
            r2_ta, OID_LENGTH(r2_ta));
        rc |= write_traceRouteCtlType(
            RESERVE2, (u_char *)oid_v1, ASN_OBJECT_ID, sizeof(oid_v1), NULL,
            r1_ty, OID_LENGTH(r1_ty));
        rc |= write_traceRouteCtlType(
            RESERVE2, (u_char *)oid_v2, ASN_OBJECT_ID, sizeof(oid_v2), NULL,
            r2_ty, OID_LENGTH(r2_ty));
        rc |= write_traceRouteCtlTargetAddress(
            ACTION, (u_char *)"new-1", ASN_OCTET_STR, 5, NULL,
            r1_ta, OID_LENGTH(r1_ta));
        rc |= write_traceRouteCtlTargetAddress(
            ACTION, (u_char *)"new-2", ASN_OCTET_STR, 5, NULL,
            r2_ta, OID_LENGTH(r2_ta));
        rc |= write_traceRouteCtlType(
            ACTION, (u_char *)oid_v1, ASN_OBJECT_ID, sizeof(oid_v1), NULL,
            r1_ty, OID_LENGTH(r1_ty));
        rc |= write_traceRouteCtlType(
            ACTION, (u_char *)oid_v2, ASN_OBJECT_ID, sizeof(oid_v2), NULL,
            r2_ty, OID_LENGTH(r2_ty));
        rc |= write_traceRouteCtlTargetAddress(
            UNDO, (u_char *)"new-1", ASN_OCTET_STR, 5, NULL,
            r1_ta, OID_LENGTH(r1_ta));
        rc |= write_traceRouteCtlTargetAddress(
            UNDO, (u_char *)"new-2", ASN_OCTET_STR, 5, NULL,
            r2_ta, OID_LENGTH(r2_ta));
        rc |= write_traceRouteCtlType(
            UNDO, (u_char *)oid_v1, ASN_OBJECT_ID, sizeof(oid_v1), NULL,
            r1_ty, OID_LENGTH(r1_ty));
        rc |= write_traceRouteCtlType(
            UNDO, (u_char *)oid_v2, ASN_OBJECT_ID, sizeof(oid_v2), NULL,
            r2_ty, OID_LENGTH(r2_ty));
        OK(rc == SNMP_ERR_NOERROR && r1 && r2 &&
           strcmp(r1->traceRouteCtlTargetAddress, "orig-1") == 0 &&
           strcmp(r2->traceRouteCtlTargetAddress, "orig-2") == 0 &&
           r1->traceRouteCtlTypeLen == 2 && r2->traceRouteCtlTypeLen == 2,
           "multi-row string and OID SET UNDO restores distinct prior buffers");

        /* Exact-sized buffers for SourceAddress/MiscOptions/Descr/TrapGeneration (no +1 OOB read) */
        exact_sa = malloc(4);
        exact_mo = malloc(4);
        exact_dc = malloc(4);
        exact_tg = malloc(1);
        if (exact_sa && exact_mo && exact_dc && exact_tg) {
            memcpy(exact_sa, "1::1", 4);
            memcpy(exact_mo, "mopt", 4);
            memcpy(exact_dc, "desc", 4);
            exact_tg[0] = (char)0xe0;

            rc = write_traceRouteCtlSourceAddress(
                RESERVE1, (u_char *)exact_sa, ASN_OCTET_STR, 4, NULL,
                r1_sa, OID_LENGTH(r1_sa));
            rc |= write_traceRouteCtlMiscOptions(
                RESERVE1, (u_char *)exact_mo, ASN_OCTET_STR, 4, NULL,
                r1_mo, OID_LENGTH(r1_mo));
            rc |= write_traceRouteCtlDescr(
                RESERVE1, (u_char *)exact_dc, ASN_OCTET_STR, 4, NULL,
                r1_dc, OID_LENGTH(r1_dc));
            rc |= write_traceRouteCtlTrapGeneration(
                RESERVE1, (u_char *)exact_tg, ASN_OCTET_STR, 1, NULL,
                r1_tg, OID_LENGTH(r1_tg));
            rc |= write_traceRouteCtlSourceAddress(
                RESERVE2, (u_char *)exact_sa, ASN_OCTET_STR, 4, NULL,
                r1_sa, OID_LENGTH(r1_sa));
            rc |= write_traceRouteCtlMiscOptions(
                RESERVE2, (u_char *)exact_mo, ASN_OCTET_STR, 4, NULL,
                r1_mo, OID_LENGTH(r1_mo));
            rc |= write_traceRouteCtlDescr(
                RESERVE2, (u_char *)exact_dc, ASN_OCTET_STR, 4, NULL,
                r1_dc, OID_LENGTH(r1_dc));
            rc |= write_traceRouteCtlTrapGeneration(
                RESERVE2, (u_char *)exact_tg, ASN_OCTET_STR, 1, NULL,
                r1_tg, OID_LENGTH(r1_tg));
            rc |= write_traceRouteCtlSourceAddress(
                ACTION, (u_char *)exact_sa, ASN_OCTET_STR, 4, NULL,
                r1_sa, OID_LENGTH(r1_sa));
            rc |= write_traceRouteCtlMiscOptions(
                ACTION, (u_char *)exact_mo, ASN_OCTET_STR, 4, NULL,
                r1_mo, OID_LENGTH(r1_mo));
            rc |= write_traceRouteCtlDescr(
                ACTION, (u_char *)exact_dc, ASN_OCTET_STR, 4, NULL,
                r1_dc, OID_LENGTH(r1_dc));
            rc |= write_traceRouteCtlTrapGeneration(
                ACTION, (u_char *)exact_tg, ASN_OCTET_STR, 1, NULL,
                r1_tg, OID_LENGTH(r1_tg));
            rc |= write_traceRouteCtlSourceAddress(
                COMMIT, (u_char *)exact_sa, ASN_OCTET_STR, 4, NULL,
                r1_sa, OID_LENGTH(r1_sa));
            rc |= write_traceRouteCtlMiscOptions(
                COMMIT, (u_char *)exact_mo, ASN_OCTET_STR, 4, NULL,
                r1_mo, OID_LENGTH(r1_mo));
            rc |= write_traceRouteCtlDescr(
                COMMIT, (u_char *)exact_dc, ASN_OCTET_STR, 4, NULL,
                r1_dc, OID_LENGTH(r1_dc));
            rc |= write_traceRouteCtlTrapGeneration(
                COMMIT, (u_char *)exact_tg, ASN_OCTET_STR, 1, NULL,
                r1_tg, OID_LENGTH(r1_tg));
            OK(rc == SNMP_ERR_NOERROR && r1 &&
               strcmp(r1->traceRouteCtlSourceAddress, "1::1") == 0 &&
               strcmp(r1->traceRouteCtlMiscOptions, "mopt") == 0 &&
               strcmp(r1->traceRouteCtlDescr, "desc") == 0 &&
               r1->traceRouteCtlTrapGenerationLen == 1 &&
               (unsigned char)r1->traceRouteCtlTrapGeneration[0] == 0xe0,
               "exact-sized string/BITS SETs avoid var_val_len+1 heap OOB read");
        }
        if (r1) {
            oid r1_ds[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 6, 2, 'o', '1', 2, 't', '1' };
            unsigned long ds_val = 128;

            r1->traceRouteCtlDataSize = 40;
            rc = write_traceRouteCtlTargetAddress(
                RESERVE1, (u_char *)"unacted", ASN_OCTET_STR, 7, NULL,
                r1_ta, OID_LENGTH(r1_ta));
            rc |= write_traceRouteCtlDataSize(
                RESERVE1, (u_char *)&ds_val, ASN_UNSIGNED, sizeof(ds_val),
                NULL, r1_ds, OID_LENGTH(r1_ds));
            rc |= write_traceRouteCtlTargetAddress(
                RESERVE2, (u_char *)"unacted", ASN_OCTET_STR, 7, NULL,
                r1_ta, OID_LENGTH(r1_ta));
            rc |= write_traceRouteCtlDataSize(
                RESERVE2, (u_char *)&ds_val, ASN_UNSIGNED, sizeof(ds_val),
                NULL, r1_ds, OID_LENGTH(r1_ds));
            rc |= write_traceRouteCtlTargetAddress(
                UNDO, (u_char *)"unacted", ASN_OCTET_STR, 7, NULL,
                r1_ta, OID_LENGTH(r1_ta));
            rc |= write_traceRouteCtlDataSize(
                UNDO, (u_char *)&ds_val, ASN_UNSIGNED, sizeof(ds_val),
                NULL, r1_ds, OID_LENGTH(r1_ds));
            OK(rc == SNMP_ERR_NOERROR &&
               r1->traceRouteCtlTargetAddress != NULL &&
               strcmp(r1->traceRouteCtlTargetAddress, "orig-1") == 0 &&
               r1->traceRouteCtlDataSize == 40,
               "UNDO without prior ACTION frees op and preserves existing fields");
        }
        free(exact_sa);
        free(exact_mo);
        free(exact_dc);
        free(exact_tg);

        /* Strict RESERVE1 bounds, NULL StorageType safety, enums, and index limits */
        memset(big256, 'x', sizeof(big256));
        OK(write_traceRouteCtlTargetAddressType(
               RESERVE1, (u_char *)&v_99, ASN_INTEGER, sizeof(v_99), NULL,
               r1_at, OID_LENGTH(r1_at)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlStorageType(
               RESERVE1, NULL, ASN_OCTET_STR, 0, NULL,
               r1_st, OID_LENGTH(r1_st)) == SNMP_ERR_WRONGTYPE &&
           write_traceRouteCtlStorageType(
               RESERVE1, (u_char *)&v_one, ASN_INTEGER, 1, NULL,
               r1_st, OID_LENGTH(r1_st)) == SNMP_ERR_WRONGLENGTH &&
           write_traceRouteCtlStorageType(
               RESERVE1, (u_char *)&v_one, ASN_INTEGER, sizeof(v_one), NULL,
               r1_st, OID_LENGTH(r1_st)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlStorageType(
               RESERVE1, (u_char *)&v_four, ASN_INTEGER, sizeof(v_four), NULL,
               r1_st, OID_LENGTH(r1_st)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlStorageType(
               RESERVE1, (u_char *)&v_two, ASN_INTEGER, sizeof(v_two), NULL,
               r1_st, OID_LENGTH(r1_st)) == SNMP_ERR_NOERROR &&
           write_traceRouteCtlTargetAddress(
               RESERVE1, (u_char *)big256, ASN_OCTET_STR, sizeof(big256), NULL,
               r1_ta, OID_LENGTH(r1_ta)) == SNMP_ERR_WRONGLENGTH &&
           write_traceRouteCtlTargetAddress(
               RESERVE1, (u_char *)"a\0b", ASN_OCTET_STR, 3, NULL,
               r1_ta, OID_LENGTH(r1_ta)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlByPassRouteTable(
               RESERVE1, (u_char *)&v_zero, ASN_INTEGER, sizeof(v_zero), NULL,
               r1_bp, OID_LENGTH(r1_bp)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlDataSize(
               RESERVE1, (u_char *)&v_65508, ASN_UNSIGNED, sizeof(v_65508), NULL,
               r1_ds, OID_LENGTH(r1_ds)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlTimeOut(
               RESERVE1, (u_char *)&v_zero, ASN_UNSIGNED, sizeof(v_zero), NULL,
               r1_to, OID_LENGTH(r1_to)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlTimeOut(
               RESERVE1, (u_char *)&v_61, ASN_UNSIGNED, sizeof(v_61), NULL,
               r1_to, OID_LENGTH(r1_to)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlProbesPerHop(
               RESERVE1, (u_char *)&v_zero, ASN_UNSIGNED, sizeof(v_zero), NULL,
               r1_ph, OID_LENGTH(r1_ph)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlProbesPerHop(
               RESERVE1, (u_char *)&v_11, ASN_UNSIGNED, sizeof(v_11), NULL,
               r1_ph, OID_LENGTH(r1_ph)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlPort(
               RESERVE1, (u_char *)&v_zero, ASN_UNSIGNED, sizeof(v_zero), NULL,
               r1_pt, OID_LENGTH(r1_pt)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlPort(
               RESERVE1, (u_char *)&v_65536, ASN_UNSIGNED, sizeof(v_65536), NULL,
               r1_pt, OID_LENGTH(r1_pt)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlMaxTtl(
               RESERVE1, (u_char *)&v_zero, ASN_UNSIGNED, sizeof(v_zero), NULL,
               r1_mt, OID_LENGTH(r1_mt)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlMaxTtl(
               RESERVE1, (u_char *)&v_256, ASN_UNSIGNED, sizeof(v_256), NULL,
               r1_mt, OID_LENGTH(r1_mt)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlDSField(
               RESERVE1, (u_char *)&v_256, ASN_UNSIGNED, sizeof(v_256), NULL,
               r1_df, OID_LENGTH(r1_df)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlIfIndex(
               RESERVE1, (u_char *)&v_neg, ASN_INTEGER, sizeof(v_neg), NULL,
               r1_if, OID_LENGTH(r1_if)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlMaxFailures(
               RESERVE1, (u_char *)&v_256, ASN_UNSIGNED, sizeof(v_256), NULL,
               r1_mf, OID_LENGTH(r1_mf)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlDontFragment(
               RESERVE1, (u_char *)&v_zero, ASN_INTEGER, sizeof(v_zero), NULL,
               r1_dfr, OID_LENGTH(r1_dfr)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlInitialTtl(
               RESERVE1, (u_char *)&v_zero, ASN_UNSIGNED, sizeof(v_zero), NULL,
               r1_it, OID_LENGTH(r1_it)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlAdminStatus(
               RESERVE1, (u_char *)&v_three, ASN_INTEGER, sizeof(v_three), NULL,
               r1_as, OID_LENGTH(r1_as)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlTrapGeneration(
               RESERVE1, (u_char *)"ab", ASN_OCTET_STR, 2, NULL,
               r1_tg, OID_LENGTH(r1_tg)) == SNMP_ERR_WRONGLENGTH &&
           write_traceRouteCtlTrapGeneration(
               RESERVE1, (u_char *)&v_one, ASN_OCTET_STR, 1, NULL,
               r1_tg, OID_LENGTH(r1_tg)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlCreateHopsEntries(
               RESERVE1, (u_char *)&v_zero, ASN_INTEGER, sizeof(v_zero), NULL,
               r1_ch, OID_LENGTH(r1_ch)) == SNMP_ERR_WRONGVALUE &&
           write_traceRouteCtlType(
               RESERVE1, (u_char *)oid_v1, ASN_OBJECT_ID, 0, NULL,
               r1_ty, OID_LENGTH(r1_ty)) == SNMP_ERR_WRONGLENGTH &&
           write_traceRouteCtlRowStatus(
               RESERVE1, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw), NULL,
               long_rs, OID_LENGTH(long_rs)) == SNMP_ERR_NOCREATION &&
           write_traceRouteCtlRowStatus(
               RESERVE1, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw), NULL,
               r1_rs, 10) == SNMP_ERR_NOSUCHNAME,
           "write_traceRouteCtl* enforce RESERVE1 validation and OID bounds");

        /* Port must not be writable while row is RS_ACTIVE without notInService */
        if (r1) {
            int act_rc;

            r1->traceRouteCtlRowStatus = RS_ACTIVE;
            act_rc = write_traceRouteCtlPort(
                RESERVE1, (u_char *)&v_port, ASN_UNSIGNED, sizeof(v_port), NULL,
                r1_pt, OID_LENGTH(r1_pt));
            act_rc |= write_traceRouteCtlPort(
                RESERVE2, (u_char *)&v_port, ASN_UNSIGNED, sizeof(v_port), NULL,
                r1_pt, OID_LENGTH(r1_pt));
            if (act_rc == SNMP_ERR_NOERROR) {
                act_rc = write_traceRouteCtlPort(
                    ACTION, (u_char *)&v_port, ASN_UNSIGNED, sizeof(v_port),
                    NULL, r1_pt, OID_LENGTH(r1_pt));
                write_traceRouteCtlPort(
                    UNDO, (u_char *)&v_port, ASN_UNSIGNED, sizeof(v_port), NULL,
                    r1_pt, OID_LENGTH(r1_pt));
            }
            OK(act_rc == SNMP_ERR_NOTWRITABLE,
               "write_traceRouteCtlPort rejects active row");
        }

        /* Zero-length indexes do not trigger UBSan memcpy(NULL, 0) */
        rc = write_traceRouteCtlRowStatus(
            RESERVE1, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw), NULL,
            zero_rs, OID_LENGTH(zero_rs));
        rc |= write_traceRouteCtlRowStatus(
            RESERVE2, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw), NULL,
            zero_rs, OID_LENGTH(zero_rs));
        rc |= write_traceRouteCtlRowStatus(
            ACTION, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw), NULL,
            zero_rs, OID_LENGTH(zero_rs));
        rc |= write_traceRouteCtlRowStatus(
            COMMIT, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw), NULL,
            zero_rs, OID_LENGTH(zero_rs));
        rc |= write_traceRouteCtlRowStatus(
            RESERVE1, (u_char *)&v_del, ASN_INTEGER, sizeof(v_del), NULL,
            zero_rs, OID_LENGTH(zero_rs));
        rc |= write_traceRouteCtlRowStatus(
            RESERVE2, (u_char *)&v_del, ASN_INTEGER, sizeof(v_del), NULL,
            zero_rs, OID_LENGTH(zero_rs));
        rc |= write_traceRouteCtlRowStatus(
            ACTION, (u_char *)&v_del, ASN_INTEGER, sizeof(v_del), NULL,
            zero_rs, OID_LENGTH(zero_rs));
        rc |= write_traceRouteCtlRowStatus(
            COMMIT, (u_char *)&v_del, ASN_INTEGER, sizeof(v_del), NULL,
            zero_rs, OID_LENGTH(zero_rs));
        OK(rc == SNMP_ERR_NOERROR,
           "zero-length traceRouteCtlOwnerIndex/TestName create/destroy safely");

        /* Single-PDU createAndGo + Port + TargetAddress */
        rc = write_traceRouteCtlTargetAddress(
            RESERVE1, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
            sp_ta, OID_LENGTH(sp_ta));
        rc |= write_traceRouteCtlPort(
            RESERVE1, (u_char *)&v_port, ASN_UNSIGNED, sizeof(v_port), NULL,
            sp_pt, OID_LENGTH(sp_pt));
        rc |= write_traceRouteCtlRowStatus(
            RESERVE1, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg), NULL,
            sp_rs, OID_LENGTH(sp_rs));
        rc |= write_traceRouteCtlTargetAddress(
            RESERVE2, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
            sp_ta, OID_LENGTH(sp_ta));
        rc |= write_traceRouteCtlPort(
            RESERVE2, (u_char *)&v_port, ASN_UNSIGNED, sizeof(v_port), NULL,
            sp_pt, OID_LENGTH(sp_pt));
        rc |= write_traceRouteCtlRowStatus(
            RESERVE2, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg), NULL,
            sp_rs, OID_LENGTH(sp_rs));
        rc |= write_traceRouteCtlTargetAddress(
            ACTION, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
            sp_ta, OID_LENGTH(sp_ta));
        rc |= write_traceRouteCtlPort(
            ACTION, (u_char *)&v_port, ASN_UNSIGNED, sizeof(v_port), NULL,
            sp_pt, OID_LENGTH(sp_pt));
        rc |= write_traceRouteCtlRowStatus(
            ACTION, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg), NULL,
            sp_rs, OID_LENGTH(sp_rs));
        rc |= write_traceRouteCtlTargetAddress(
            COMMIT, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
            sp_ta, OID_LENGTH(sp_ta));
        rc |= write_traceRouteCtlPort(
            COMMIT, (u_char *)&v_port, ASN_UNSIGNED, sizeof(v_port), NULL,
            sp_pt, OID_LENGTH(sp_pt));
        rc |= write_traceRouteCtlRowStatus(
            COMMIT, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg), NULL,
            sp_rs, OID_LENGTH(sp_rs));
        sc = NULL;
        for (hc = traceRouteCtlTableStorage; hc; hc = hc->next) {
            struct traceRouteCtlTable_data *p =
                (struct traceRouteCtlTable_data *)hc->data;

            if (p && strcmp(p->traceRouteCtlOwnerIndex, "os") == 0)
                sc = p;
        }
        OK(rc == SNMP_ERR_NOERROR && sc != NULL &&
           sc->traceRouteCtlRowStatus == RS_ACTIVE &&
           strcmp(sc->traceRouteCtlTargetAddress, "127.0.0.1") == 0 &&
           sc->traceRouteCtlPort == 40000,
           "single-PDU createAndGo sets Port and TargetAddress");

        /* var_traceRouteCtlTable exposes write methods for non-existent row */
        {
            struct variable v_pt = {
                COLUMN_TRACEROUTECTLPORT, ASN_UNSIGNED, NETSNMP_OLDAPI_RWRITE,
                var_traceRouteCtlTable, 2, { 1, 9 }
            };
            oid g_pt[MAX_OID_LEN] = {
                1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 9, 2, 'n', 'w', 2, 't', '1'
            };
            size_t l_pt = 17, vlen = 0;
            WriteMethod *wm_pt = NULL;

            var_traceRouteCtlTable(&v_pt, g_pt, &l_pt, 1, &vlen, &wm_pt);
            OK(wm_pt == write_traceRouteCtlPort,
               "var_traceRouteCtlTable exposes write_method for single-PDU row creation");
        }

        /* StorageType row==NULL check, RESERVE1 index checks, and RowStatus-first */
        {
            oid bad_ta[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4, 3, 'a', 0, 'b', 1, 'x' };
            oid nul_rs[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 3, 'a', 0, 'b', 1, 'x' };
            oid trail_rs[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'n', 'e', 2, 's', 't', 99 };
            oid trunc_rs[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'n', 'e', 5, 's', 't' };
            oid miss2_rs[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'n', 'e' };
#ifndef EIGHTBIT_SUBIDS
            oid hi_rs[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'n', 367, 2, 's', 't' };
            oid hi_tat[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 3, 2, 'n', 'e', 2, 's', 367 };
            long v_ipv4 = 1;
#endif
            oid ne_st[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 20, 2, 'n', 'e', 2, 's', 't' };
            long v_perm = ST_PERMANENT, v_ro = ST_READONLY;
            long v_act = RS_ACTIVE, v_pt_new = 40001;

            OK(write_traceRouteCtlStorageType(
                   RESERVE1, (u_char *)&v_perm, ASN_INTEGER, sizeof(v_perm),
                   NULL, ne_st, OID_LENGTH(ne_st)) == SNMP_ERR_WRONGVALUE &&
               write_traceRouteCtlStorageType(
                   RESERVE1, (u_char *)&v_ro, ASN_INTEGER, sizeof(v_ro),
                   NULL, ne_st, OID_LENGTH(ne_st)) == SNMP_ERR_WRONGVALUE &&
               write_traceRouteCtlTargetAddress(
                   RESERVE1, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9,
                   NULL, bad_ta, OID_LENGTH(bad_ta)) == SNMP_ERR_NOSUCHNAME &&
               write_traceRouteCtlRowStatus(
                   RESERVE1, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw),
                   NULL, nul_rs, OID_LENGTH(nul_rs)) == SNMP_ERR_NOCREATION,
               "traceRouteCtlStorageType(NULL) rejects permanent/readOnly and RESERVE1 rejects NUL indexes");

            OK(write_traceRouteCtlRowStatus(
                   RESERVE1, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw),
                   NULL, trail_rs, OID_LENGTH(trail_rs)) == SNMP_ERR_NOCREATION &&
               write_traceRouteCtlRowStatus(
                   RESERVE1, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw),
                   NULL, trunc_rs, OID_LENGTH(trunc_rs)) == SNMP_ERR_NOCREATION &&
               write_traceRouteCtlRowStatus(
                   RESERVE1, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw),
                   NULL, miss2_rs, OID_LENGTH(miss2_rs)) == SNMP_ERR_NOCREATION,
               "RESERVE1 rejects trailing, truncated, and missing OID index components");
#ifndef EIGHTBIT_SUBIDS
            OK(write_traceRouteCtlRowStatus(
                   RESERVE1, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw),
                   NULL, hi_rs, OID_LENGTH(hi_rs)) == SNMP_ERR_NOCREATION &&
               write_traceRouteCtlTargetAddressType(
                   RESERVE1, (u_char *)&v_ipv4, ASN_INTEGER, sizeof(v_ipv4),
                   NULL, hi_tat, OID_LENGTH(hi_tat)) == SNMP_ERR_NOSUCHNAME,
               "RESERVE1 rejects index sub-identifiers above 255");
#endif

            if (r1) {
                r1->traceRouteCtlRowStatus = RS_NOTINSERVICE;
                r1->traceRouteCtlAdminStatus = 2;
                rc = write_traceRouteCtlRowStatus(
                    RESERVE1, (u_char *)&v_act, ASN_INTEGER, sizeof(v_act),
                    NULL, r1_rs, OID_LENGTH(r1_rs));
                rc |= write_traceRouteCtlTargetAddress(
                    RESERVE1, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    r1_ta, OID_LENGTH(r1_ta));
                rc |= write_traceRouteCtlPort(
                    RESERVE1, (u_char *)&v_pt_new, ASN_UNSIGNED,
                    sizeof(v_pt_new), NULL, r1_pt, OID_LENGTH(r1_pt));
                rc |= write_traceRouteCtlRowStatus(
                    RESERVE2, (u_char *)&v_act, ASN_INTEGER, sizeof(v_act),
                    NULL, r1_rs, OID_LENGTH(r1_rs));
                rc |= write_traceRouteCtlTargetAddress(
                    RESERVE2, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    r1_ta, OID_LENGTH(r1_ta));
                rc |= write_traceRouteCtlPort(
                    RESERVE2, (u_char *)&v_pt_new, ASN_UNSIGNED,
                    sizeof(v_pt_new), NULL, r1_pt, OID_LENGTH(r1_pt));
                rc |= write_traceRouteCtlRowStatus(
                    ACTION, (u_char *)&v_act, ASN_INTEGER, sizeof(v_act),
                    NULL, r1_rs, OID_LENGTH(r1_rs));
                rc |= write_traceRouteCtlTargetAddress(
                    ACTION, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    r1_ta, OID_LENGTH(r1_ta));
                rc |= write_traceRouteCtlPort(
                    ACTION, (u_char *)&v_pt_new, ASN_UNSIGNED,
                    sizeof(v_pt_new), NULL, r1_pt, OID_LENGTH(r1_pt));
                rc |= write_traceRouteCtlRowStatus(
                    COMMIT, (u_char *)&v_act, ASN_INTEGER, sizeof(v_act),
                    NULL, r1_rs, OID_LENGTH(r1_rs));
                rc |= write_traceRouteCtlTargetAddress(
                    COMMIT, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                    r1_ta, OID_LENGTH(r1_ta));
                rc |= write_traceRouteCtlPort(
                    COMMIT, (u_char *)&v_pt_new, ASN_UNSIGNED,
                    sizeof(v_pt_new), NULL, r1_pt, OID_LENGTH(r1_pt));
                OK(rc == SNMP_ERR_NOERROR &&
                   r1->traceRouteCtlRowStatus == RS_ACTIVE &&
                   strcmp(r1->traceRouteCtlTargetAddress, "127.0.0.1") == 0 &&
                   r1->traceRouteCtlPort == 40001,
                   "single-PDU NOTINSERVICE->ACTIVE succeeds with RowStatus first");

                /* AdminStatus=2 sets OperStatus=2 and active->notInService requires OperStatus != 1 */
                rc = write_traceRouteCtlAdminStatus(
                    RESERVE1, (u_char *)&v_two, ASN_INTEGER, sizeof(v_two),
                    NULL, r1_as, OID_LENGTH(r1_as));
                rc |= write_traceRouteCtlAdminStatus(
                    RESERVE2, (u_char *)&v_two, ASN_INTEGER, sizeof(v_two),
                    NULL, r1_as, OID_LENGTH(r1_as));
                rc |= write_traceRouteCtlAdminStatus(
                    ACTION, (u_char *)&v_two, ASN_INTEGER, sizeof(v_two),
                    NULL, r1_as, OID_LENGTH(r1_as));
                rc |= write_traceRouteCtlAdminStatus(
                    COMMIT, (u_char *)&v_two, ASN_INTEGER, sizeof(v_two),
                    NULL, r1_as, OID_LENGTH(r1_as));
                {
                    long v_nis = RS_NOTINSERVICE;
                    int nis_busy_rc, nis_ok_rc;

                    r1->in_progress = 1;
                    nis_busy_rc = write_traceRouteCtlRowStatus(
                        RESERVE1, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    r1->in_progress = 0;
                    nis_ok_rc = write_traceRouteCtlRowStatus(
                        RESERVE1, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    OK(rc == SNMP_ERR_NOERROR && r1->traceRouteResults != NULL &&
                       r1->traceRouteResults->traceRouteResultsOperStatus == 2 &&
                       nis_busy_rc == SNMP_ERR_INCONSISTENTVALUE &&
                       nis_ok_rc == SNMP_ERR_NOERROR,
                       "AdminStatus=2 disables OperStatus and active->notInService checks in_progress");
                }

                /* Reactivating or re-enabling refreshes traceRouteResults when idle */
                {
                    long v_enable = 1, v_disable = 2, v_nis = RS_NOTINSERVICE;
                    int ip_rc, react_rc, idem_rc, reenable_rc;

                    r1->traceRouteResults->traceRouteResultsTestAttempts = 7;
                    r1->traceRouteResults->traceRouteResultsCurHopCount = 3;
                    react_rc = write_traceRouteCtlRowStatus(
                        RESERVE1, (u_char *)&v_nis, ASN_INTEGER,
                        sizeof(v_nis), NULL, r1_rs, OID_LENGTH(r1_rs));
                    react_rc |= write_traceRouteCtlRowStatus(
                        RESERVE2, (u_char *)&v_nis, ASN_INTEGER,
                        sizeof(v_nis), NULL, r1_rs, OID_LENGTH(r1_rs));
                    react_rc |= write_traceRouteCtlRowStatus(
                        ACTION, (u_char *)&v_nis, ASN_INTEGER,
                        sizeof(v_nis), NULL, r1_rs, OID_LENGTH(r1_rs));
                    react_rc |= write_traceRouteCtlRowStatus(
                        COMMIT, (u_char *)&v_nis, ASN_INTEGER,
                        sizeof(v_nis), NULL, r1_rs, OID_LENGTH(r1_rs));
                    react_rc |= write_traceRouteCtlTargetAddress(
                        RESERVE1, (u_char *)"127.0.0.2", ASN_OCTET_STR,
                        9, NULL, r1_ta, OID_LENGTH(r1_ta));
                    react_rc |= write_traceRouteCtlTargetAddress(
                        RESERVE2, (u_char *)"127.0.0.2", ASN_OCTET_STR,
                        9, NULL, r1_ta, OID_LENGTH(r1_ta));
                    react_rc |= write_traceRouteCtlTargetAddress(
                        ACTION, (u_char *)"127.0.0.2", ASN_OCTET_STR,
                        9, NULL, r1_ta, OID_LENGTH(r1_ta));
                    react_rc |= write_traceRouteCtlTargetAddress(
                        COMMIT, (u_char *)"127.0.0.2", ASN_OCTET_STR,
                        9, NULL, r1_ta, OID_LENGTH(r1_ta));
                    react_rc |= write_traceRouteCtlAdminStatus(
                        RESERVE1, (u_char *)&v_enable, ASN_INTEGER,
                        sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                    react_rc |= write_traceRouteCtlAdminStatus(
                        RESERVE2, (u_char *)&v_enable, ASN_INTEGER,
                        sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                    react_rc |= write_traceRouteCtlAdminStatus(
                        ACTION, (u_char *)&v_enable, ASN_INTEGER,
                        sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                    react_rc |= write_traceRouteCtlAdminStatus(
                        COMMIT, (u_char *)&v_enable, ASN_INTEGER,
                        sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                    react_rc |= write_traceRouteCtlRowStatus(
                        RESERVE1, (u_char *)&v_act, ASN_INTEGER,
                        sizeof(v_act), NULL, r1_rs, OID_LENGTH(r1_rs));
                    react_rc |= write_traceRouteCtlRowStatus(
                        RESERVE2, (u_char *)&v_act, ASN_INTEGER,
                        sizeof(v_act), NULL, r1_rs, OID_LENGTH(r1_rs));
                    react_rc |= write_traceRouteCtlRowStatus(
                        ACTION, (u_char *)&v_act, ASN_INTEGER,
                        sizeof(v_act), NULL, r1_rs, OID_LENGTH(r1_rs));
                    react_rc |= write_traceRouteCtlRowStatus(
                        COMMIT, (u_char *)&v_act, ASN_INTEGER,
                        sizeof(v_act), NULL, r1_rs, OID_LENGTH(r1_rs));
                    OK(react_rc == SNMP_ERR_NOERROR &&
                       r1->traceRouteResults != NULL &&
                       strcmp(r1->traceRouteResults->traceRouteResultsIpTgtAddr,
                              "127.0.0.2") == 0 &&
                       r1->traceRouteResults->traceRouteResultsTestAttempts == 0 &&
                       r1->traceRouteResults->traceRouteResultsCurHopCount == 0,
                       "reactivating row with AdminStatus=1 reinitializes traceRouteResults");

                    r1->traceRouteResults->traceRouteResultsTestAttempts = 7;
                    r1->in_progress = 1;
                    ip_rc = write_traceRouteCtlAdminStatus(
                        RESERVE1, (u_char *)&v_enable, ASN_INTEGER,
                        sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                    ip_rc |= write_traceRouteCtlAdminStatus(
                        RESERVE2, (u_char *)&v_enable, ASN_INTEGER,
                        sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                    ip_rc |= write_traceRouteCtlAdminStatus(
                        ACTION, (u_char *)&v_enable, ASN_INTEGER,
                        sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                    ip_rc |= write_traceRouteCtlAdminStatus(
                        COMMIT, (u_char *)&v_enable, ASN_INTEGER,
                        sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                    OK(ip_rc == SNMP_ERR_NOERROR &&
                       r1->traceRouteResults->traceRouteResultsTestAttempts == 7,
                       "AdminStatus=1 preserves active results while in_progress");
                    r1->in_progress = 0;

                    r1->traceRouteResults->traceRouteResultsTestAttempts = 5;
                    idem_rc = write_traceRouteCtlRowStatus(
                        RESERVE1, (u_char *)&v_act, ASN_INTEGER,
                        sizeof(v_act), NULL, r1_rs, OID_LENGTH(r1_rs));
                    idem_rc |= write_traceRouteCtlRowStatus(
                        RESERVE2, (u_char *)&v_act, ASN_INTEGER,
                        sizeof(v_act), NULL, r1_rs, OID_LENGTH(r1_rs));
                    idem_rc |= write_traceRouteCtlRowStatus(
                        ACTION, (u_char *)&v_act, ASN_INTEGER,
                        sizeof(v_act), NULL, r1_rs, OID_LENGTH(r1_rs));
                    idem_rc |= write_traceRouteCtlRowStatus(
                        COMMIT, (u_char *)&v_act, ASN_INTEGER,
                        sizeof(v_act), NULL, r1_rs, OID_LENGTH(r1_rs));
                    OK(idem_rc == SNMP_ERR_NOERROR &&
                       r1->traceRouteCtlRowStatus == RS_ACTIVE &&
                       r1->traceRouteResults->traceRouteResultsTestAttempts == 5,
                       "setting RowStatus=active on active row is an idempotent no-op");
                    reenable_rc = write_traceRouteCtlAdminStatus(
                        RESERVE1, (u_char *)&v_disable, ASN_INTEGER,
                        sizeof(v_disable), NULL, r1_as, OID_LENGTH(r1_as));
                    reenable_rc |= write_traceRouteCtlAdminStatus(
                        RESERVE2, (u_char *)&v_disable, ASN_INTEGER,
                        sizeof(v_disable), NULL, r1_as, OID_LENGTH(r1_as));
                    reenable_rc |= write_traceRouteCtlAdminStatus(
                        ACTION, (u_char *)&v_disable, ASN_INTEGER,
                        sizeof(v_disable), NULL, r1_as, OID_LENGTH(r1_as));
                    reenable_rc |= write_traceRouteCtlAdminStatus(
                        COMMIT, (u_char *)&v_disable, ASN_INTEGER,
                        sizeof(v_disable), NULL, r1_as, OID_LENGTH(r1_as));
                    reenable_rc |= write_traceRouteCtlAdminStatus(
                        RESERVE1, (u_char *)&v_enable, ASN_INTEGER,
                        sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                    reenable_rc |= write_traceRouteCtlAdminStatus(
                        RESERVE2, (u_char *)&v_enable, ASN_INTEGER,
                        sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                    reenable_rc |= write_traceRouteCtlAdminStatus(
                        ACTION, (u_char *)&v_enable, ASN_INTEGER,
                        sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                    reenable_rc |= write_traceRouteCtlAdminStatus(
                        COMMIT, (u_char *)&v_enable, ASN_INTEGER,
                        sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                    OK(reenable_rc == SNMP_ERR_NOERROR &&
                       r1->traceRouteResults != NULL &&
                       r1->traceRouteResults->traceRouteResultsTestAttempts == 0,
                       "re-enabling AdminStatus=1 on idle active row reinitializes traceRouteResults");

                    /* Redundant AdminStatus=1 (1->1) when enabled(1) preserves results and timer */
                    {
                        unsigned int saved_tid = r1->timer_id;
                        int stay_rc;

                        r1->traceRouteResults->traceRouteResultsTestAttempts = 9;
                        stay_rc = write_traceRouteCtlAdminStatus(
                            RESERVE1, (u_char *)&v_enable, ASN_INTEGER,
                            sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                        stay_rc |= write_traceRouteCtlAdminStatus(
                            RESERVE2, (u_char *)&v_enable, ASN_INTEGER,
                            sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                        stay_rc |= write_traceRouteCtlAdminStatus(
                            ACTION, (u_char *)&v_enable, ASN_INTEGER,
                            sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                        stay_rc |= write_traceRouteCtlAdminStatus(
                            COMMIT, (u_char *)&v_enable, ASN_INTEGER,
                            sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                        OK(stay_rc == SNMP_ERR_NOERROR &&
                           r1->traceRouteResults->traceRouteResultsTestAttempts == 9 &&
                           r1->timer_id == saved_tid,
                           "AdminStatus=1->1 while OperStatus=1 preserves results and timer");

                        /* AdminStatus=1 reinitializes when OperStatus == completed(3) */
                        r1->traceRouteResults->traceRouteResultsOperStatus = 3;
                        stay_rc = write_traceRouteCtlAdminStatus(
                            RESERVE1, (u_char *)&v_enable, ASN_INTEGER,
                            sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                        stay_rc |= write_traceRouteCtlAdminStatus(
                            RESERVE2, (u_char *)&v_enable, ASN_INTEGER,
                            sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                        stay_rc |= write_traceRouteCtlAdminStatus(
                            ACTION, (u_char *)&v_enable, ASN_INTEGER,
                            sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                        stay_rc |= write_traceRouteCtlAdminStatus(
                            COMMIT, (u_char *)&v_enable, ASN_INTEGER,
                            sizeof(v_enable), NULL, r1_as, OID_LENGTH(r1_as));
                        OK(stay_rc == SNMP_ERR_NOERROR &&
                           r1->traceRouteResults->traceRouteResultsTestAttempts == 0 &&
                           r1->traceRouteResults->traceRouteResultsOperStatus == 1,
                           "AdminStatus=1 reinitializes completed(3) traceRouteResults");
                    }

                    write_traceRouteCtlAdminStatus(
                        RESERVE1, (u_char *)&v_disable, ASN_INTEGER,
                        sizeof(v_disable), NULL, r1_as, OID_LENGTH(r1_as));
                    write_traceRouteCtlAdminStatus(
                        RESERVE2, (u_char *)&v_disable, ASN_INTEGER,
                        sizeof(v_disable), NULL, r1_as, OID_LENGTH(r1_as));
                    write_traceRouteCtlAdminStatus(
                        ACTION, (u_char *)&v_disable, ASN_INTEGER,
                        sizeof(v_disable), NULL, r1_as, OID_LENGTH(r1_as));
                    write_traceRouteCtlAdminStatus(
                        COMMIT, (u_char *)&v_disable, ASN_INTEGER,
                        sizeof(v_disable), NULL, r1_as, OID_LENGTH(r1_as));
                }

                /* Coalesced single-PDU createAndGo + AdminStatus=1 activation (both orders) */
                {
                    oid c1_ta[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4, 2, 'o', '1', 2, 'c', '1' };
                    oid c1_as[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 21, 2, 'o', '1', 2, 'c', '1' };
                    oid c1_rs[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'o', '1', 2, 'c', '1' };
                    oid c2_ta[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4, 2, 'o', '1', 2, 'c', '2' };
                    oid c2_as[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 21, 2, 'o', '1', 2, 'c', '2' };
                    oid c2_rs[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'o', '1', 2, 'c', '2' };
                    long v_one = 1;
                    unsigned int sentinel, c1_tid, c2_tid;
                    struct traceRouteCtlTable_data *c1, *c2;
                    int rc1, rc2;

                    sentinel = snmp_alarm_register(3600, 0, NULL, NULL);
                    if (sentinel)
                        snmp_alarm_unregister(sentinel);

                    /* Order A: AdminStatus commits before RowStatus */
                    rc1 = write_traceRouteCtlTargetAddress(
                        RESERVE1, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                        c1_ta, OID_LENGTH(c1_ta));
                    rc1 |= write_traceRouteCtlAdminStatus(
                        RESERVE1, (u_char *)&v_one, ASN_INTEGER, sizeof(v_one),
                        NULL, c1_as, OID_LENGTH(c1_as));
                    rc1 |= write_traceRouteCtlRowStatus(
                        RESERVE1, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg),
                        NULL, c1_rs, OID_LENGTH(c1_rs));
                    rc1 |= write_traceRouteCtlTargetAddress(
                        RESERVE2, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                        c1_ta, OID_LENGTH(c1_ta));
                    rc1 |= write_traceRouteCtlAdminStatus(
                        RESERVE2, (u_char *)&v_one, ASN_INTEGER, sizeof(v_one),
                        NULL, c1_as, OID_LENGTH(c1_as));
                    rc1 |= write_traceRouteCtlRowStatus(
                        RESERVE2, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg),
                        NULL, c1_rs, OID_LENGTH(c1_rs));
                    rc1 |= write_traceRouteCtlTargetAddress(
                        ACTION, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                        c1_ta, OID_LENGTH(c1_ta));
                    rc1 |= write_traceRouteCtlAdminStatus(
                        ACTION, (u_char *)&v_one, ASN_INTEGER, sizeof(v_one),
                        NULL, c1_as, OID_LENGTH(c1_as));
                    rc1 |= write_traceRouteCtlRowStatus(
                        ACTION, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg),
                        NULL, c1_rs, OID_LENGTH(c1_rs));
                    rc1 |= write_traceRouteCtlTargetAddress(
                        COMMIT, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                        c1_ta, OID_LENGTH(c1_ta));
                    rc1 |= write_traceRouteCtlAdminStatus(
                        COMMIT, (u_char *)&v_one, ASN_INTEGER, sizeof(v_one),
                        NULL, c1_as, OID_LENGTH(c1_as));
                    rc1 |= write_traceRouteCtlRowStatus(
                        COMMIT, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg),
                        NULL, c1_rs, OID_LENGTH(c1_rs));
                    c1 = NULL;
                    for (hc = traceRouteCtlTableStorage; hc; hc = hc->next) {
                        struct traceRouteCtlTable_data *p =
                            (struct traceRouteCtlTable_data *)hc->data;

                        if (p && strcmp(p->traceRouteCtlOwnerIndex, "o1") == 0 &&
                            strcmp(p->traceRouteCtlTestName, "c1") == 0)
                            c1 = p;
                    }
                    c1_tid = c1 ? c1->timer_id : 0;

                    /* Order B: RowStatus commits before AdminStatus */
                    rc2 = write_traceRouteCtlRowStatus(
                        RESERVE1, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg),
                        NULL, c2_rs, OID_LENGTH(c2_rs));
                    rc2 |= write_traceRouteCtlTargetAddress(
                        RESERVE1, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                        c2_ta, OID_LENGTH(c2_ta));
                    rc2 |= write_traceRouteCtlAdminStatus(
                        RESERVE1, (u_char *)&v_one, ASN_INTEGER, sizeof(v_one),
                        NULL, c2_as, OID_LENGTH(c2_as));
                    rc2 |= write_traceRouteCtlRowStatus(
                        RESERVE2, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg),
                        NULL, c2_rs, OID_LENGTH(c2_rs));
                    rc2 |= write_traceRouteCtlTargetAddress(
                        RESERVE2, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                        c2_ta, OID_LENGTH(c2_ta));
                    rc2 |= write_traceRouteCtlAdminStatus(
                        RESERVE2, (u_char *)&v_one, ASN_INTEGER, sizeof(v_one),
                        NULL, c2_as, OID_LENGTH(c2_as));
                    rc2 |= write_traceRouteCtlRowStatus(
                        ACTION, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg),
                        NULL, c2_rs, OID_LENGTH(c2_rs));
                    rc2 |= write_traceRouteCtlTargetAddress(
                        ACTION, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                        c2_ta, OID_LENGTH(c2_ta));
                    rc2 |= write_traceRouteCtlAdminStatus(
                        ACTION, (u_char *)&v_one, ASN_INTEGER, sizeof(v_one),
                        NULL, c2_as, OID_LENGTH(c2_as));
                    rc2 |= write_traceRouteCtlRowStatus(
                        COMMIT, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg),
                        NULL, c2_rs, OID_LENGTH(c2_rs));
                    rc2 |= write_traceRouteCtlTargetAddress(
                        COMMIT, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                        c2_ta, OID_LENGTH(c2_ta));
                    rc2 |= write_traceRouteCtlAdminStatus(
                        COMMIT, (u_char *)&v_one, ASN_INTEGER, sizeof(v_one),
                        NULL, c2_as, OID_LENGTH(c2_as));
                    c2 = NULL;
                    for (hc = traceRouteCtlTableStorage; hc; hc = hc->next) {
                        struct traceRouteCtlTable_data *p =
                            (struct traceRouteCtlTable_data *)hc->data;

                        if (p && strcmp(p->traceRouteCtlOwnerIndex, "o1") == 0 &&
                            strcmp(p->traceRouteCtlTestName, "c2") == 0)
                            c2 = p;
                    }
                    c2_tid = c2 ? c2->timer_id : 0;

                    OK(rc1 == SNMP_ERR_NOERROR && rc2 == SNMP_ERR_NOERROR &&
                       sentinel != 0 && c1_tid == sentinel + 1 &&
                       c2_tid == sentinel + 2 &&
                       c1 != NULL && c1->traceRouteResults != NULL &&
                       c1->traceRouteResults->traceRouteResultsOperStatus == 1 &&
                       c2 != NULL && c2->traceRouteResults != NULL &&
                       c2->traceRouteResults->traceRouteResultsOperStatus == 1,
                       "single-PDU RowStatus + AdminStatus activation coalesces alarm registration in both varbind orders");

                    if (c1) {
                        write_traceRouteCtlRowStatus(
                            RESERVE1, (u_char *)&v_del, ASN_INTEGER,
                            sizeof(v_del), NULL, c1_rs, OID_LENGTH(c1_rs));
                        write_traceRouteCtlRowStatus(
                            RESERVE2, (u_char *)&v_del, ASN_INTEGER,
                            sizeof(v_del), NULL, c1_rs, OID_LENGTH(c1_rs));
                        write_traceRouteCtlRowStatus(
                            ACTION, (u_char *)&v_del, ASN_INTEGER,
                            sizeof(v_del), NULL, c1_rs, OID_LENGTH(c1_rs));
                        write_traceRouteCtlRowStatus(
                            COMMIT, (u_char *)&v_del, ASN_INTEGER,
                            sizeof(v_del), NULL, c1_rs, OID_LENGTH(c1_rs));
                    }
                    if (c2) {
                        write_traceRouteCtlRowStatus(
                            RESERVE1, (u_char *)&v_del, ASN_INTEGER,
                            sizeof(v_del), NULL, c2_rs, OID_LENGTH(c2_rs));
                        write_traceRouteCtlRowStatus(
                            RESERVE2, (u_char *)&v_del, ASN_INTEGER,
                            sizeof(v_del), NULL, c2_rs, OID_LENGTH(c2_rs));
                        write_traceRouteCtlRowStatus(
                            ACTION, (u_char *)&v_del, ASN_INTEGER,
                            sizeof(v_del), NULL, c2_rs, OID_LENGTH(c2_rs));
                        write_traceRouteCtlRowStatus(
                            COMMIT, (u_char *)&v_del, ASN_INTEGER,
                            sizeof(v_del), NULL, c2_rs, OID_LENGTH(c2_rs));
                    }
                }

                /* Single-PDU RS_ACTIVE -> RS_NOTINSERVICE + column SETs sets OperStatus=2 */
                {
                    long v_nis = RS_NOTINSERVICE;
                    unsigned long v_pt1 = 40011, v_pt2 = 40012;
                    int nis_rc1, nis_rc2;

                    r1->traceRouteResults->traceRouteResultsOperStatus = 3;
                    nis_rc1 = write_traceRouteCtlRowStatus(
                        RESERVE1, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc1 |= write_traceRouteCtlPort(
                        RESERVE1, (u_char *)&v_pt1, ASN_UNSIGNED, sizeof(v_pt1),
                        NULL, r1_pt, OID_LENGTH(r1_pt));
                    nis_rc1 |= write_traceRouteCtlRowStatus(
                        RESERVE2, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc1 |= write_traceRouteCtlPort(
                        RESERVE2, (u_char *)&v_pt1, ASN_UNSIGNED, sizeof(v_pt1),
                        NULL, r1_pt, OID_LENGTH(r1_pt));
                    nis_rc1 |= write_traceRouteCtlRowStatus(
                        ACTION, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc1 |= write_traceRouteCtlPort(
                        ACTION, (u_char *)&v_pt1, ASN_UNSIGNED, sizeof(v_pt1),
                        NULL, r1_pt, OID_LENGTH(r1_pt));
                    nis_rc1 |= write_traceRouteCtlRowStatus(
                        COMMIT, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc1 |= write_traceRouteCtlPort(
                        COMMIT, (u_char *)&v_pt1, ASN_UNSIGNED, sizeof(v_pt1),
                        NULL, r1_pt, OID_LENGTH(r1_pt));
                    OK(nis_rc1 == SNMP_ERR_NOERROR &&
                       r1->traceRouteCtlRowStatus == RS_NOTINSERVICE &&
                       r1->traceRouteCtlPort == 40011 &&
                       r1->traceRouteResults->traceRouteResultsOperStatus == 2,
                       "single-PDU ACTIVE->NOTINSERVICE sets OperStatus=2 and allows RowStatus-first column SETs");

                    nis_rc2 = write_traceRouteCtlRowStatus(
                        RESERVE1, (u_char *)&v_act, ASN_INTEGER, sizeof(v_act),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc2 |= write_traceRouteCtlRowStatus(
                        RESERVE2, (u_char *)&v_act, ASN_INTEGER, sizeof(v_act),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc2 |= write_traceRouteCtlRowStatus(
                        ACTION, (u_char *)&v_act, ASN_INTEGER, sizeof(v_act),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc2 |= write_traceRouteCtlRowStatus(
                        COMMIT, (u_char *)&v_act, ASN_INTEGER, sizeof(v_act),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    r1->traceRouteResults->traceRouteResultsOperStatus = 3;
                    nis_rc2 |= write_traceRouteCtlPort(
                        RESERVE1, (u_char *)&v_pt2, ASN_UNSIGNED, sizeof(v_pt2),
                        NULL, r1_pt, OID_LENGTH(r1_pt));
                    nis_rc2 |= write_traceRouteCtlTargetAddress(
                        RESERVE1, (u_char *)"127.0.0.3", ASN_OCTET_STR, 9, NULL,
                        r1_ta, OID_LENGTH(r1_ta));
                    nis_rc2 |= write_traceRouteCtlRowStatus(
                        RESERVE1, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc2 |= write_traceRouteCtlPort(
                        RESERVE2, (u_char *)&v_pt2, ASN_UNSIGNED, sizeof(v_pt2),
                        NULL, r1_pt, OID_LENGTH(r1_pt));
                    nis_rc2 |= write_traceRouteCtlTargetAddress(
                        RESERVE2, (u_char *)"127.0.0.3", ASN_OCTET_STR, 9, NULL,
                        r1_ta, OID_LENGTH(r1_ta));
                    nis_rc2 |= write_traceRouteCtlRowStatus(
                        RESERVE2, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc2 |= write_traceRouteCtlPort(
                        ACTION, (u_char *)&v_pt2, ASN_UNSIGNED, sizeof(v_pt2),
                        NULL, r1_pt, OID_LENGTH(r1_pt));
                    nis_rc2 |= write_traceRouteCtlTargetAddress(
                        ACTION, (u_char *)"127.0.0.3", ASN_OCTET_STR, 9, NULL,
                        r1_ta, OID_LENGTH(r1_ta));
                    nis_rc2 |= write_traceRouteCtlRowStatus(
                        ACTION, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    nis_rc2 |= write_traceRouteCtlPort(
                        COMMIT, (u_char *)&v_pt2, ASN_UNSIGNED, sizeof(v_pt2),
                        NULL, r1_pt, OID_LENGTH(r1_pt));
                    nis_rc2 |= write_traceRouteCtlTargetAddress(
                        COMMIT, (u_char *)"127.0.0.3", ASN_OCTET_STR, 9, NULL,
                        r1_ta, OID_LENGTH(r1_ta));
                    nis_rc2 |= write_traceRouteCtlRowStatus(
                        COMMIT, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis),
                        NULL, r1_rs, OID_LENGTH(r1_rs));
                    OK(nis_rc2 == SNMP_ERR_NOERROR &&
                       r1->traceRouteCtlRowStatus == RS_NOTINSERVICE &&
                       r1->traceRouteCtlPort == 40012 &&
                       strcmp(r1->traceRouteCtlTargetAddress, "127.0.0.3") == 0 &&
                       r1->traceRouteResults->traceRouteResultsOperStatus == 2,
                       "single-PDU ACTIVE->NOTINSERVICE allows column-first SETs");
                }
            }
        }

        /* RFC 4560 notReady, empty TargetAddress rejection, TargetAddress transition */
        {
            oid nr_ta[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4, 2, 'n', 'r', 2, 't', '1' };
            oid nr_rs[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'n', 'r', 2, 't', '1' };
            oid cg_rs[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 2, 'c', 'e', 2, 't', '1' };
            long v_act = RS_ACTIVE;
            long v_nis = RS_NOTINSERVICE;
            struct traceRouteCtlTable_data *nr = NULL;
            int act_empty_rc, cg_empty_rc, nis_empty_rc;

            rc = write_traceRouteCtlRowStatus(
                RESERVE1, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw), NULL,
                nr_rs, OID_LENGTH(nr_rs));
            rc |= write_traceRouteCtlRowStatus(
                RESERVE2, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw), NULL,
                nr_rs, OID_LENGTH(nr_rs));
            rc |= write_traceRouteCtlRowStatus(
                ACTION, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw), NULL,
                nr_rs, OID_LENGTH(nr_rs));
            rc |= write_traceRouteCtlRowStatus(
                COMMIT, (u_char *)&v_cw, ASN_INTEGER, sizeof(v_cw), NULL,
                nr_rs, OID_LENGTH(nr_rs));
            for (hc = traceRouteCtlTableStorage; hc; hc = hc->next) {
                struct traceRouteCtlTable_data *p =
                    (struct traceRouteCtlTable_data *)hc->data;

                if (p && strcmp(p->traceRouteCtlOwnerIndex, "nr") == 0)
                    nr = p;
            }
            OK(rc == SNMP_ERR_NOERROR && nr != NULL &&
               nr->traceRouteCtlRowStatus == RS_NOTREADY,
               "createAndWait without TargetAddress enters RS_NOTREADY");

            act_empty_rc = write_traceRouteCtlRowStatus(
                RESERVE1, (u_char *)&v_act, ASN_INTEGER, sizeof(v_act), NULL,
                nr_rs, OID_LENGTH(nr_rs));
            act_empty_rc |= write_traceRouteCtlRowStatus(
                RESERVE2, (u_char *)&v_act, ASN_INTEGER, sizeof(v_act), NULL,
                nr_rs, OID_LENGTH(nr_rs));
            act_empty_rc |= write_traceRouteCtlRowStatus(
                ACTION, (u_char *)&v_act, ASN_INTEGER, sizeof(v_act), NULL,
                nr_rs, OID_LENGTH(nr_rs));
            write_traceRouteCtlRowStatus(
                UNDO, (u_char *)&v_act, ASN_INTEGER, sizeof(v_act), NULL,
                nr_rs, OID_LENGTH(nr_rs));

            cg_empty_rc = write_traceRouteCtlRowStatus(
                RESERVE1, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg), NULL,
                cg_rs, OID_LENGTH(cg_rs));
            cg_empty_rc |= write_traceRouteCtlRowStatus(
                RESERVE2, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg), NULL,
                cg_rs, OID_LENGTH(cg_rs));
            cg_empty_rc |= write_traceRouteCtlRowStatus(
                ACTION, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg), NULL,
                cg_rs, OID_LENGTH(cg_rs));
            write_traceRouteCtlRowStatus(
                UNDO, (u_char *)&v_cg, ASN_INTEGER, sizeof(v_cg), NULL,
                cg_rs, OID_LENGTH(cg_rs));

            nis_empty_rc = write_traceRouteCtlRowStatus(
                RESERVE1, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis), NULL,
                nr_rs, OID_LENGTH(nr_rs));
            nis_empty_rc |= write_traceRouteCtlRowStatus(
                RESERVE2, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis), NULL,
                nr_rs, OID_LENGTH(nr_rs));
            nis_empty_rc |= write_traceRouteCtlRowStatus(
                ACTION, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis), NULL,
                nr_rs, OID_LENGTH(nr_rs));
            write_traceRouteCtlRowStatus(
                UNDO, (u_char *)&v_nis, ASN_INTEGER, sizeof(v_nis), NULL,
                nr_rs, OID_LENGTH(nr_rs));

            rc = write_traceRouteCtlTargetAddress(
                RESERVE1, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                nr_ta, OID_LENGTH(nr_ta));
            rc |= write_traceRouteCtlTargetAddress(
                RESERVE2, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                nr_ta, OID_LENGTH(nr_ta));
            rc |= write_traceRouteCtlTargetAddress(
                ACTION, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                nr_ta, OID_LENGTH(nr_ta));
            rc |= write_traceRouteCtlTargetAddress(
                COMMIT, (u_char *)"127.0.0.1", ASN_OCTET_STR, 9, NULL,
                nr_ta, OID_LENGTH(nr_ta));
            OK(act_empty_rc == SNMP_ERR_INCONSISTENTVALUE &&
               cg_empty_rc == SNMP_ERR_INCONSISTENTVALUE &&
               nis_empty_rc == SNMP_ERR_INCONSISTENTVALUE &&
               rc == SNMP_ERR_NOERROR && nr != NULL &&
               nr->traceRouteCtlRowStatus == RS_NOTINSERVICE,
               "empty TargetAddress rejects active/createAndGo/notInService and TargetAddress transitions notReady->notInService");
        }

        {
            oid ro_rs[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 1, 'o', 3, 'r', 'o', '1' };
            oid ro_st[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 20, 1, 'o', 3, 'r', 'o', '1' };
            oid ro_ta[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4,  1, 'o', 3, 'r', 'o', '1' };
            oid ro_ds[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 22, 1, 'o', 3, 'r', 'o', '1' };
            long v_cw2 = RS_CREATEANDWAIT, v_nis2 = RS_NOTINSERVICE;
            long v_perm2 = ST_PERMANENT, v_ro2 = ST_READONLY;
            struct traceRouteCtlTable_data *ro = NULL;
            struct header_complex_index *hci;
            int rc_init, rc_undo, rc_comm;

            rc_init = write_traceRouteCtlRowStatus(RESERVE1, (u_char *)&v_cw2,
                                                   ASN_INTEGER, sizeof(v_cw2),
                                                   NULL, ro_rs, OID_LENGTH(ro_rs));
            rc_init |= write_traceRouteCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.1",
                                                        ASN_OCTET_STR, 9, NULL,
                                                        ro_ta, OID_LENGTH(ro_ta));
            rc_init |= write_traceRouteCtlRowStatus(RESERVE2, (u_char *)&v_cw2,
                                                    ASN_INTEGER, sizeof(v_cw2),
                                                    NULL, ro_rs, OID_LENGTH(ro_rs));
            rc_init |= write_traceRouteCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.1",
                                                        ASN_OCTET_STR, 9, NULL,
                                                        ro_ta, OID_LENGTH(ro_ta));
            rc_init |= write_traceRouteCtlRowStatus(ACTION, (u_char *)&v_cw2,
                                                    ASN_INTEGER, sizeof(v_cw2),
                                                    NULL, ro_rs, OID_LENGTH(ro_rs));
            rc_init |= write_traceRouteCtlTargetAddress(ACTION, (u_char *)"127.0.0.1",
                                                        ASN_OCTET_STR, 9, NULL,
                                                        ro_ta, OID_LENGTH(ro_ta));
            rc_init |= write_traceRouteCtlRowStatus(COMMIT, (u_char *)&v_cw2,
                                                    ASN_INTEGER, sizeof(v_cw2),
                                                    NULL, ro_rs, OID_LENGTH(ro_rs));
            rc_init |= write_traceRouteCtlTargetAddress(COMMIT, (u_char *)"127.0.0.1",
                                                        ASN_OCTET_STR, 9, NULL,
                                                        ro_ta, OID_LENGTH(ro_ta));
            for (hci = traceRouteCtlTableStorage; hci; hci = hci->next) {
                struct traceRouteCtlTable_data *p =
                    (struct traceRouteCtlTable_data *)hci->data;
                if (p && p->traceRouteCtlTestName &&
                    strcmp(p->traceRouteCtlTestName, "ro1") == 0) {
                    ro = p;
                    break;
                }
            }
            if (ro) {
                ro->storageType = ST_PERMANENT;
                ro->traceRouteCtlStorageType = v_perm2;
            }
            OK(rc_init == SNMP_ERR_NOERROR && ro != NULL &&
               ro->storageType == ST_PERMANENT &&
               ro->traceRouteCtlRowStatus == RS_NOTINSERVICE,
               "created ST_PERMANENT traceRoute row for ST_READONLY transition tests");

            /* ST_PERMANENT -> ST_READONLY alongside sibling varbind must allow ACTION and UNDO */
            rc_undo = write_traceRouteCtlStorageType(RESERVE1, (u_char *)&v_ro2,
                                                     ASN_INTEGER, sizeof(v_ro2),
                                                     NULL, ro_st, OID_LENGTH(ro_st));
            rc_undo |= write_traceRouteCtlRowStatus(RESERVE1, (u_char *)&v_nis2,
                                                    ASN_INTEGER, sizeof(v_nis2),
                                                    NULL, ro_rs, OID_LENGTH(ro_rs));
            rc_undo |= write_traceRouteCtlDescr(RESERVE1, (u_char *)"tmp",
                                                ASN_OCTET_STR, 3, NULL,
                                                ro_ds, OID_LENGTH(ro_ds));
            rc_undo |= write_traceRouteCtlStorageType(RESERVE2, (u_char *)&v_ro2,
                                                      ASN_INTEGER, sizeof(v_ro2),
                                                      NULL, ro_st, OID_LENGTH(ro_st));
            rc_undo |= write_traceRouteCtlRowStatus(RESERVE2, (u_char *)&v_nis2,
                                                    ASN_INTEGER, sizeof(v_nis2),
                                                    NULL, ro_rs, OID_LENGTH(ro_rs));
            rc_undo |= write_traceRouteCtlDescr(RESERVE2, (u_char *)"tmp",
                                                ASN_OCTET_STR, 3, NULL,
                                                ro_ds, OID_LENGTH(ro_ds));
            rc_undo |= write_traceRouteCtlStorageType(ACTION, (u_char *)&v_ro2,
                                                      ASN_INTEGER, sizeof(v_ro2),
                                                      NULL, ro_st, OID_LENGTH(ro_st));
            rc_undo |= write_traceRouteCtlRowStatus(ACTION, (u_char *)&v_nis2,
                                                    ASN_INTEGER, sizeof(v_nis2),
                                                    NULL, ro_rs, OID_LENGTH(ro_rs));
            rc_undo |= write_traceRouteCtlDescr(ACTION, (u_char *)"tmp",
                                                ASN_OCTET_STR, 3, NULL,
                                                ro_ds, OID_LENGTH(ro_ds));
            rc_undo |= write_traceRouteCtlDescr(UNDO, (u_char *)"tmp",
                                                ASN_OCTET_STR, 3, NULL,
                                                ro_ds, OID_LENGTH(ro_ds));
            rc_undo |= write_traceRouteCtlRowStatus(UNDO, (u_char *)&v_nis2,
                                                    ASN_INTEGER, sizeof(v_nis2),
                                                    NULL, ro_rs, OID_LENGTH(ro_rs));
            rc_undo |= write_traceRouteCtlStorageType(UNDO, (u_char *)&v_ro2,
                                                      ASN_INTEGER, sizeof(v_ro2),
                                                      NULL, ro_st, OID_LENGTH(ro_st));
            OK(rc_undo == SNMP_ERR_NOERROR && ro != NULL &&
               ro->storageType == ST_PERMANENT,
               "ST_PERMANENT -> ST_READONLY ACTION and UNDO succeed cleanly with siblings");

            /* Committed ST_PERMANENT -> ST_READONLY commits siblings, then RESERVE1 rejects ST_READONLY */
            rc_comm = write_traceRouteCtlStorageType(RESERVE1, (u_char *)&v_ro2,
                                                     ASN_INTEGER, sizeof(v_ro2),
                                                     NULL, ro_st, OID_LENGTH(ro_st));
            rc_comm |= write_traceRouteCtlDescr(RESERVE1, (u_char *)"locked",
                                                ASN_OCTET_STR, 6, NULL,
                                                ro_ds, OID_LENGTH(ro_ds));
            rc_comm |= write_traceRouteCtlRowStatus(RESERVE1, (u_char *)&v_nis2,
                                                    ASN_INTEGER, sizeof(v_nis2),
                                                    NULL, ro_rs, OID_LENGTH(ro_rs));
            rc_comm |= write_traceRouteCtlStorageType(RESERVE2, (u_char *)&v_ro2,
                                                      ASN_INTEGER, sizeof(v_ro2),
                                                      NULL, ro_st, OID_LENGTH(ro_st));
            rc_comm |= write_traceRouteCtlDescr(RESERVE2, (u_char *)"locked",
                                                ASN_OCTET_STR, 6, NULL,
                                                ro_ds, OID_LENGTH(ro_ds));
            rc_comm |= write_traceRouteCtlRowStatus(RESERVE2, (u_char *)&v_nis2,
                                                    ASN_INTEGER, sizeof(v_nis2),
                                                    NULL, ro_rs, OID_LENGTH(ro_rs));
            rc_comm |= write_traceRouteCtlStorageType(ACTION, (u_char *)&v_ro2,
                                                      ASN_INTEGER, sizeof(v_ro2),
                                                      NULL, ro_st, OID_LENGTH(ro_st));
            rc_comm |= write_traceRouteCtlDescr(ACTION, (u_char *)"locked",
                                                ASN_OCTET_STR, 6, NULL,
                                                ro_ds, OID_LENGTH(ro_ds));
            rc_comm |= write_traceRouteCtlRowStatus(ACTION, (u_char *)&v_nis2,
                                                    ASN_INTEGER, sizeof(v_nis2),
                                                    NULL, ro_rs, OID_LENGTH(ro_rs));
            rc_comm |= write_traceRouteCtlStorageType(COMMIT, (u_char *)&v_ro2,
                                                      ASN_INTEGER, sizeof(v_ro2),
                                                      NULL, ro_st, OID_LENGTH(ro_st));
            rc_comm |= write_traceRouteCtlDescr(COMMIT, (u_char *)"locked",
                                                ASN_OCTET_STR, 6, NULL,
                                                ro_ds, OID_LENGTH(ro_ds));
            rc_comm |= write_traceRouteCtlRowStatus(COMMIT, (u_char *)&v_nis2,
                                                    ASN_INTEGER, sizeof(v_nis2),
                                                    NULL, ro_rs, OID_LENGTH(ro_rs));
            OK(rc_comm == SNMP_ERR_NOERROR && ro != NULL &&
               ro->storageType == ST_READONLY &&
               ro->traceRouteCtlDescr != NULL &&
               strcmp(ro->traceRouteCtlDescr, "locked") == 0 &&
               write_traceRouteCtlDescr(RESERVE1, (u_char *)"x", ASN_OCTET_STR,
                                        1, NULL, ro_ds, OID_LENGTH(ro_ds)) ==
               SNMP_ERR_NOTWRITABLE &&
               write_traceRouteCtlRowStatus(RESERVE1, (u_char *)&v_nis2,
                                            ASN_INTEGER, sizeof(v_nis2), NULL,
                                            ro_rs, OID_LENGTH(ro_rs)) ==
               SNMP_ERR_NOTWRITABLE,
               "ST_PERMANENT -> ST_READONLY commits siblings and locks future RESERVE1 writes");
        }

        {
            oid rd_rs[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 27, 1, 'o', 3, 'r', 'd', '1' };
            oid rd_ta[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4,  1, 'o', 3, 'r', 'd', '1' };
            oid rd_tt[] = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 3,  1, 'o', 3, 'r', 'd', '1' };
            long v_cw2 = RS_CREATEANDWAIT, v_nis2 = RS_NOTINSERVICE;
            long v_tt0 = 0, v_tt1 = 1;
            struct traceRouteCtlTable_data *rd = NULL;
            struct header_complex_index *hci;
            int rc_cw, rc_addr_t0, rc_tt1, rc_clr, rc_tt_clr, rc_nis_clr;

            /* createAndWait + TargetAddress + TargetAddressType=0 stays RS_NOTREADY */
            rc_cw = write_traceRouteCtlRowStatus(RESERVE1, (u_char *)&v_cw2,
                                                 ASN_INTEGER, sizeof(v_cw2),
                                                 NULL, rd_rs, OID_LENGTH(rd_rs));
            rc_cw |= write_traceRouteCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.1",
                                                      ASN_OCTET_STR, 9, NULL,
                                                      rd_ta, OID_LENGTH(rd_ta));
            rc_cw |= write_traceRouteCtlTargetAddressType(RESERVE1, (u_char *)&v_tt0,
                                                          ASN_INTEGER, sizeof(v_tt0),
                                                          NULL, rd_tt,
                                                          OID_LENGTH(rd_tt));
            rc_cw |= write_traceRouteCtlRowStatus(RESERVE2, (u_char *)&v_cw2,
                                                  ASN_INTEGER, sizeof(v_cw2),
                                                  NULL, rd_rs, OID_LENGTH(rd_rs));
            rc_cw |= write_traceRouteCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.1",
                                                      ASN_OCTET_STR, 9, NULL,
                                                      rd_ta, OID_LENGTH(rd_ta));
            rc_cw |= write_traceRouteCtlTargetAddressType(RESERVE2, (u_char *)&v_tt0,
                                                          ASN_INTEGER, sizeof(v_tt0),
                                                          NULL, rd_tt,
                                                          OID_LENGTH(rd_tt));
            rc_cw |= write_traceRouteCtlRowStatus(ACTION, (u_char *)&v_cw2,
                                                  ASN_INTEGER, sizeof(v_cw2),
                                                  NULL, rd_rs, OID_LENGTH(rd_rs));
            rc_cw |= write_traceRouteCtlTargetAddress(ACTION, (u_char *)"127.0.0.1",
                                                      ASN_OCTET_STR, 9, NULL,
                                                      rd_ta, OID_LENGTH(rd_ta));
            rc_cw |= write_traceRouteCtlTargetAddressType(ACTION, (u_char *)&v_tt0,
                                                          ASN_INTEGER, sizeof(v_tt0),
                                                          NULL, rd_tt,
                                                          OID_LENGTH(rd_tt));
            rc_cw |= write_traceRouteCtlRowStatus(COMMIT, (u_char *)&v_cw2,
                                                  ASN_INTEGER, sizeof(v_cw2),
                                                  NULL, rd_rs, OID_LENGTH(rd_rs));
            rc_cw |= write_traceRouteCtlTargetAddress(COMMIT, (u_char *)"127.0.0.1",
                                                      ASN_OCTET_STR, 9, NULL,
                                                      rd_ta, OID_LENGTH(rd_ta));
            rc_cw |= write_traceRouteCtlTargetAddressType(COMMIT, (u_char *)&v_tt0,
                                                          ASN_INTEGER, sizeof(v_tt0),
                                                          NULL, rd_tt,
                                                          OID_LENGTH(rd_tt));
            for (hci = traceRouteCtlTableStorage; hci; hci = hci->next) {
                struct traceRouteCtlTable_data *p =
                    (struct traceRouteCtlTable_data *)hci->data;
                if (p && p->traceRouteCtlTestName &&
                    strcmp(p->traceRouteCtlTestName, "rd1") == 0) {
                    rd = p;
                    break;
                }
            }
            OK(rc_cw == SNMP_ERR_NOERROR && rd != NULL &&
               rd->traceRouteCtlRowStatus == RS_NOTREADY,
               "createAndWait with TargetAddressType=0 stays RS_NOTREADY");

            /* Updating TargetAddress while TargetAddressType=0 stays RS_NOTREADY */
            rc_addr_t0 = write_traceRouteCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.2",
                                                          ASN_OCTET_STR, 9, NULL,
                                                          rd_ta, OID_LENGTH(rd_ta));
            rc_addr_t0 |= write_traceRouteCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.2",
                                                           ASN_OCTET_STR, 9, NULL,
                                                           rd_ta, OID_LENGTH(rd_ta));
            rc_addr_t0 |= write_traceRouteCtlTargetAddress(ACTION, (u_char *)"127.0.0.2",
                                                           ASN_OCTET_STR, 9, NULL,
                                                           rd_ta, OID_LENGTH(rd_ta));
            rc_addr_t0 |= write_traceRouteCtlTargetAddress(COMMIT, (u_char *)"127.0.0.2",
                                                           ASN_OCTET_STR, 9, NULL,
                                                           rd_ta, OID_LENGTH(rd_ta));
            OK(rc_addr_t0 == SNMP_ERR_NOERROR && rd != NULL &&
               rd->traceRouteCtlRowStatus == RS_NOTREADY,
               "setting TargetAddress with TargetAddressType=0 stays RS_NOTREADY");

            /* Setting TargetAddressType=1 promotes RS_NOTREADY -> RS_NOTINSERVICE */
            rc_tt1 = write_traceRouteCtlTargetAddressType(RESERVE1, (u_char *)&v_tt1,
                                                          ASN_INTEGER, sizeof(v_tt1),
                                                          NULL, rd_tt,
                                                          OID_LENGTH(rd_tt));
            rc_tt1 |= write_traceRouteCtlTargetAddressType(RESERVE2, (u_char *)&v_tt1,
                                                           ASN_INTEGER, sizeof(v_tt1),
                                                           NULL, rd_tt,
                                                           OID_LENGTH(rd_tt));
            rc_tt1 |= write_traceRouteCtlTargetAddressType(ACTION, (u_char *)&v_tt1,
                                                           ASN_INTEGER, sizeof(v_tt1),
                                                           NULL, rd_tt,
                                                           OID_LENGTH(rd_tt));
            rc_tt1 |= write_traceRouteCtlTargetAddressType(COMMIT, (u_char *)&v_tt1,
                                                           ASN_INTEGER, sizeof(v_tt1),
                                                           NULL, rd_tt,
                                                           OID_LENGTH(rd_tt));
            OK(rc_tt1 == SNMP_ERR_NOERROR && rd != NULL &&
               rd->traceRouteCtlRowStatus == RS_NOTINSERVICE,
               "setting TargetAddressType!=0 promotes RS_NOTREADY to RS_NOTINSERVICE");

            /* Setting RowStatus=notInService while clearing TargetAddressType fails */
            rc_nis_clr = write_traceRouteCtlRowStatus(RESERVE1, (u_char *)&v_nis2,
                                                      ASN_INTEGER, sizeof(v_nis2),
                                                      NULL, rd_rs, OID_LENGTH(rd_rs));
            rc_nis_clr |= write_traceRouteCtlTargetAddressType(RESERVE1, (u_char *)&v_tt0,
                                                               ASN_INTEGER, sizeof(v_tt0),
                                                               NULL, rd_tt,
                                                               OID_LENGTH(rd_tt));
            rc_nis_clr |= write_traceRouteCtlRowStatus(RESERVE2, (u_char *)&v_nis2,
                                                       ASN_INTEGER, sizeof(v_nis2),
                                                       NULL, rd_rs, OID_LENGTH(rd_rs));
            rc_nis_clr |= write_traceRouteCtlTargetAddressType(RESERVE2, (u_char *)&v_tt0,
                                                               ASN_INTEGER, sizeof(v_tt0),
                                                               NULL, rd_tt,
                                                               OID_LENGTH(rd_tt));
            if (rc_nis_clr == SNMP_ERR_NOERROR) {
                rc_nis_clr = write_traceRouteCtlRowStatus(ACTION, (u_char *)&v_nis2,
                                                          ASN_INTEGER, sizeof(v_nis2),
                                                          NULL, rd_rs, OID_LENGTH(rd_rs));
                write_traceRouteCtlRowStatus(UNDO, (u_char *)&v_nis2,
                                             ASN_INTEGER, sizeof(v_nis2),
                                             NULL, rd_rs, OID_LENGTH(rd_rs));
                write_traceRouteCtlTargetAddressType(FREE, (u_char *)&v_tt0,
                                                     ASN_INTEGER, sizeof(v_tt0),
                                                     NULL, rd_tt,
                                                     OID_LENGTH(rd_tt));
            }
            OK(rc_nis_clr == SNMP_ERR_INCONSISTENTVALUE && rd != NULL &&
               rd->traceRouteCtlRowStatus == RS_NOTINSERVICE,
               "RS_NOTINSERVICE with TargetAddressType=0 fails in ACTION cleanly");

            /* Setting TargetAddressType=0 alone demotes RS_NOTINSERVICE -> RS_NOTREADY */
            rc_tt_clr = write_traceRouteCtlTargetAddressType(RESERVE1, (u_char *)&v_tt0,
                                                             ASN_INTEGER, sizeof(v_tt0),
                                                             NULL, rd_tt,
                                                             OID_LENGTH(rd_tt));
            rc_tt_clr |= write_traceRouteCtlTargetAddressType(RESERVE2, (u_char *)&v_tt0,
                                                              ASN_INTEGER, sizeof(v_tt0),
                                                              NULL, rd_tt,
                                                              OID_LENGTH(rd_tt));
            rc_tt_clr |= write_traceRouteCtlTargetAddressType(ACTION, (u_char *)&v_tt0,
                                                              ASN_INTEGER, sizeof(v_tt0),
                                                              NULL, rd_tt,
                                                              OID_LENGTH(rd_tt));
            rc_tt_clr |= write_traceRouteCtlTargetAddressType(COMMIT, (u_char *)&v_tt0,
                                                              ASN_INTEGER, sizeof(v_tt0),
                                                              NULL, rd_tt,
                                                              OID_LENGTH(rd_tt));
            OK(rc_tt_clr == SNMP_ERR_NOERROR && rd != NULL &&
               rd->traceRouteCtlRowStatus == RS_NOTREADY,
               "setting TargetAddressType=0 demotes RS_NOTINSERVICE to RS_NOTREADY");

            /* Clearing TargetAddress after restoring Type demotes RS_NOTINSERVICE -> RS_NOTREADY */
            rc_clr = write_traceRouteCtlTargetAddressType(RESERVE1, (u_char *)&v_tt1,
                                                          ASN_INTEGER, sizeof(v_tt1),
                                                          NULL, rd_tt,
                                                          OID_LENGTH(rd_tt));
            rc_clr |= write_traceRouteCtlTargetAddressType(RESERVE2, (u_char *)&v_tt1,
                                                           ASN_INTEGER, sizeof(v_tt1),
                                                           NULL, rd_tt,
                                                           OID_LENGTH(rd_tt));
            rc_clr |= write_traceRouteCtlTargetAddressType(ACTION, (u_char *)&v_tt1,
                                                           ASN_INTEGER, sizeof(v_tt1),
                                                           NULL, rd_tt,
                                                           OID_LENGTH(rd_tt));
            rc_clr |= write_traceRouteCtlTargetAddressType(COMMIT, (u_char *)&v_tt1,
                                                           ASN_INTEGER, sizeof(v_tt1),
                                                           NULL, rd_tt,
                                                           OID_LENGTH(rd_tt));
            rc_clr |= write_traceRouteCtlTargetAddress(RESERVE1, (u_char *)"",
                                                       ASN_OCTET_STR, 0, NULL,
                                                       rd_ta, OID_LENGTH(rd_ta));
            rc_clr |= write_traceRouteCtlTargetAddress(RESERVE2, (u_char *)"",
                                                       ASN_OCTET_STR, 0, NULL,
                                                       rd_ta, OID_LENGTH(rd_ta));
            rc_clr |= write_traceRouteCtlTargetAddress(ACTION, (u_char *)"",
                                                       ASN_OCTET_STR, 0, NULL,
                                                       rd_ta, OID_LENGTH(rd_ta));
            rc_clr |= write_traceRouteCtlTargetAddress(COMMIT, (u_char *)"",
                                                       ASN_OCTET_STR, 0, NULL,
                                                       rd_ta, OID_LENGTH(rd_ta));
            OK(rc_clr == SNMP_ERR_NOERROR && rd != NULL &&
               rd->traceRouteCtlRowStatus == RS_NOTREADY,
               "clearing TargetAddress demotes RS_NOTINSERVICE to RS_NOTREADY");
        }


        shutdown_traceRouteHopsTable();
        shutdown_traceRouteProbeHistoryTable();
        shutdown_traceRouteResultsTable();
        shutdown_traceRouteCtlTable();
    }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

    /* init_trResultsTable handles invalid IPv6/unknown targets safely without exit(1) */
    {
        struct traceRouteCtlTable_data *ctl6;

        init_traceRouteCtlTable();
        init_traceRouteResultsTable();
        init_traceRouteProbeHistoryTable();
        init_traceRouteHopsTable();

        ctl6 = _t141_make_ctl("o141", "v6bad");
        if (ctl6) {
            free(ctl6->traceRouteCtlTargetAddress);
            ctl6->traceRouteCtlTargetAddress = strdup("invalid..host..name");
            ctl6->traceRouteCtlTargetAddressLen =
                strlen(ctl6->traceRouteCtlTargetAddress);
            ctl6->traceRouteCtlTargetAddressType = 2;
            init_trResultsTable(ctl6);
            OK(ctl6->traceRouteResults != NULL &&
               ctl6->traceRouteResults->traceRouteResultsIpTgtAddrType == 0 &&
               ctl6->traceRouteResults->traceRouteResultsIpTgtAddrLen == 0,
               "init_trResultsTable handles invalid IPv6 target without exit(1)");
#ifndef NETSNMP_ENABLE_IPV6
            free(ctl6->traceRouteCtlTargetAddress);
            ctl6->traceRouteCtlTargetAddress = strdup("::1");
            ctl6->traceRouteCtlTargetAddressLen = 3;
            ctl6->traceRouteCtlTargetAddressType = 2;
            init_trResultsTable(ctl6);
            OK(ctl6->traceRouteResults != NULL &&
               ctl6->traceRouteResults->traceRouteResultsIpTgtAddrType == 0 &&
               ctl6->traceRouteResults->traceRouteResultsIpTgtAddrLen == 0,
               "init_trResultsTable sets unknown(0) for ipv6(2) when IPv6 is disabled");
#endif

            free(ctl6->traceRouteCtlTargetAddress);
            ctl6->traceRouteCtlTargetAddress = strdup("127.0.0.1");
            ctl6->traceRouteCtlTargetAddressLen = 9;
            ctl6->traceRouteCtlTargetAddressType = 16;
            init_trResultsTable(ctl6);
#ifdef HAVE_GETADDRINFO
            OK(ctl6->traceRouteResults != NULL &&
               ctl6->traceRouteResults->traceRouteResultsIpTgtAddrType == 1 &&
               strcmp(ctl6->traceRouteResults->traceRouteResultsIpTgtAddr,
                      "127.0.0.1") == 0,
               "init_trResultsTable handles dns(16) target resolution");
#else
            OK(ctl6->traceRouteResults != NULL &&
               ctl6->traceRouteResults->traceRouteResultsIpTgtAddrType == 0 &&
               ctl6->traceRouteResults->traceRouteResultsIpTgtAddrLen == 0,
               "init_trResultsTable dns(16) returns unknown(0) without getaddrinfo");
#endif
            {
                struct sockaddr_in s4;

                memset(&s4, 0, sizeof(s4));
                s4.sin_family = AF_INET;
                s4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                OK(sock_ntop_host_tr(NULL, 0) == NULL &&
                   sock_ntop_host_tr((struct sockaddr *)&s4, 4) == NULL &&
                   strcmp(sock_ntop_host_tr((struct sockaddr *)&s4,
                                            sizeof(s4)), "127.0.0.1") == 0,
                   "sock_ntop_host_tr checks length and formats IPv4 cleanly");
            }
        }

        shutdown_traceRouteHopsTable();
        shutdown_traceRouteProbeHistoryTable();
        shutdown_traceRouteResultsTable();
        shutdown_traceRouteCtlTable();
    }

    /* Packet bounds, undersized send_probe_v6, and deltaT clamping */
    {
        union {
            unsigned char raw[160];
            struct ip ip_align;
            struct icmp ic_align;
#ifdef NETSNMP_ENABLE_IPV6
            struct ip6_hdr ip6_align;
            struct icmp6_hdr ic6_align;
#endif
        } pkt_buf;
        unsigned char *raw = pkt_buf.raw;
        struct ip *ip4;
        struct icmp *ic4;
        struct ip *in_ip4;
        struct udphdr *up4;
        struct sockaddr_in from4;
#ifdef NETSNMP_ENABLE_IPV6
        struct icmp6_hdr *ic6;
        struct ip6_hdr *ip6;
        struct udphdr *up6;
        struct pkt_format pkt;
        struct sockaddr_in6 from6;
        char *small16;
        int seq_rc = -1;
#endif
        struct timeval t1, t2;
        char local_host[] = "localhost";
        char long_host[260];
        char bad_host[] = "invalid..host..name";
        u_char rxbuf[512];
        int wf_bad, wf_null_tp, wf_v6_bad, wf_closed;

        memset(pkt_buf.raw, 0, sizeof(pkt_buf.raw));
        memset(&from4, 0, sizeof(from4));
        OK(packet_ok(raw, 4, &from4, 1, 0x1234, 0, 33434) == 0 &&
           packet_ok(raw, -1, &from4, 1, 0x1234, 0, 33434) == 0,
           "packet_ok rejects negative/undersized IPv4 buffers");

        ip4 = (struct ip *)raw;
        ip4->ip_hl = 5;
        ic4 = (struct icmp *)(raw + 20);
        ic4->icmp_type = ICMP_TIMXCEED;
        ic4->icmp_code = ICMP_TIMXCEED_INTRANS;
        in_ip4 = &ic4->icmp_ip;
        in_ip4->ip_hl = 5;
        in_ip4->ip_p = IPPROTO_UDP;
        up4 = (struct udphdr *)((u_char *)in_ip4 + 20);
        up4->uh_sport = htons(0x1234);
        up4->uh_dport = htons(33434 + 7);
        OK(packet_ok(raw, 20 + 8 + 10, &from4, 7, 0x1234, 0, 33434) == 0 &&
           packet_ok(raw, 20 + 8 + 20 + (int)sizeof(*up4), &from4, 7, 0x1234,
                     0, 33434) == -1,
           "packet_ok enforces inner UDP bounds and accepts valid TIME_EXCEEDED");
        up4->uh_dport = htons(1);
        OK(packet_ok(raw, 20 + 8 + 20 + (int)sizeof(*up4), &from4, 2, 0x1234,
                     0, 65535) == -1,
           "packet_ok wraps port + seq modulo 65536 cleanly");
        ic4->icmp_type = ICMP_ECHOREPLY;
        ic4->icmp_code = 0;
        OK(packet_ok(raw, 20 + 8 + 20 + (int)sizeof(*up4), &from4, 2, 0x1234,
                     0, 65535) == 0,
           "packet_ok rejects ICMP_ECHOREPLY packets without quoted UDP probe");

        {
            unsigned char unaligned_pkt[96];
            struct ip inner_ip;
            struct udphdr inner_udp;
            struct icmp outer_icmp;

            memset(unaligned_pkt, 0, sizeof(unaligned_pkt));
            unaligned_pkt[1] = (4 << 4) | 5; /* IPv4, ihl=5 */
            OK(packet_ok(unaligned_pkt + 1, 10, &from4, 1, 0x1234, 0, 33434) == 0,
               "packet_ok rejects short unaligned IP packet cleanly");

            memset(&outer_icmp, 0, sizeof(outer_icmp));
            outer_icmp.icmp_type = ICMP_TIMXCEED;
            outer_icmp.icmp_code = ICMP_TIMXCEED_INTRANS;
            memset(&inner_ip, 0, sizeof(inner_ip));
            inner_ip.ip_v = 4;
            inner_ip.ip_hl = 5;
            inner_ip.ip_p = IPPROTO_UDP;
            memset(&inner_udp, 0, sizeof(inner_udp));
            inner_udp.uh_sport = htons(0x1234);
            inner_udp.uh_dport = htons(33434 + 1);
            memcpy(unaligned_pkt + 1 + 20, &outer_icmp, 8);
            memcpy(unaligned_pkt + 1 + 28, &inner_ip, sizeof(inner_ip));
            memcpy(unaligned_pkt + 1 + 28 + 20, &inner_udp, sizeof(inner_udp));
            OK(packet_ok(unaligned_pkt + 1,
                         20 + 8 + (int)sizeof(inner_ip) + (int)sizeof(inner_udp),
                         &from4, 1, 0x1234, 0, 33434) == -1,
               "packet_ok parses valid unaligned ICMP time-exceeded reply without UB");
        }

#ifdef NETSNMP_ENABLE_IPV6
        {
            struct sockaddr_in6 to6;

            memset(&to6, 0, sizeof(to6));
            to6.sin6_family = AF_INET6;
            to6.sin6_port = htons(33434);
            to6.sin6_addr = in6addr_loopback;

            memset(pkt_buf.raw, 0, sizeof(pkt_buf.raw));
            memset(&from6, 0, sizeof(from6));
            OK(packet_ok_v6(raw, -1, &from6, 1, 999, &to6) == 0 &&
               packet_ok_v6(raw, 8, &from6, 1, 999, &to6) == 0 &&
               packet_ok_v6(raw, 8 + (int)sizeof(struct ip6_hdr), &from6, 1,
                            999, &to6) == 0 &&
               packet_ok_v6(raw, 8 + (int)sizeof(struct ip6_hdr), &from6, 1,
                            999, NULL) == 0,
               "packet_ok_v6 rejects negative, NULL, and truncated IPv6 buffers");

            ic6 = (struct icmp6_hdr *)raw;
            ic6->icmp6_type = ICMP6_TIME_EXCEEDED;
            ic6->icmp6_code = ICMP6_TIME_EXCEED_TRANSIT;
            ip6 = (struct ip6_hdr *)(ic6 + 1);
            ip6->ip6_nxt = 44;
            ip6->ip6_dst = to6.sin6_addr;
            raw[8 + sizeof(*ip6)] = IPPROTO_UDP;
            up6 = (struct udphdr *)(raw + 8 + sizeof(*ip6) + 8);
            up6->uh_dport = to6.sin6_port;
            memset(&pkt, 0, sizeof(pkt));
            pkt.ident = htonl(0x4321);
            pkt.seq = htonl(3);
            memcpy(raw + 8 + sizeof(*ip6) + 8 + sizeof(struct udphdr), &pkt,
                   sizeof(pkt));
            OK(packet_ok_v6(raw,
                            8 + (int)sizeof(*ip6) + 8 + (int)sizeof(struct udphdr),
                            &from6, 3, 0x4321, &to6) == 0 &&
               packet_ok_v6(raw,
                            8 + (int)sizeof(*ip6) + 8 + (int)sizeof(struct udphdr) +
                            (int)sizeof(pkt),
                            &from6, 3, 0x4321, &to6) == -1,
               "packet_ok_v6 checks fragment + pkt_format bounds without unaligned UB");

            /* Reject wrong inner destination address or UDP destination port */
            ip6->ip6_dst.s6_addr[15] ^= 1;
            OK(packet_ok_v6(raw,
                            8 + (int)sizeof(*ip6) + 8 + (int)sizeof(struct udphdr) +
                            (int)sizeof(pkt),
                            &from6, 3, 0x4321, &to6) == 0,
               "packet_ok_v6 rejects inner IPv6 destination mismatch");
            ip6->ip6_dst = to6.sin6_addr;
            up6->uh_dport = htons(33435);
            OK(packet_ok_v6(raw,
                            8 + (int)sizeof(*ip6) + 8 + (int)sizeof(struct udphdr) +
                            (int)sizeof(pkt),
                            &from6, 3, 0x4321, &to6) == 0,
               "packet_ok_v6 rejects inner UDP destination port mismatch");
            up6->uh_dport = to6.sin6_port;

            raw[8 + sizeof(*ip6) + 3] = 0x01; /* M=1, fragment offset == 0 */
            OK(packet_ok_v6(raw,
                            8 + (int)sizeof(*ip6) + 8 + (int)sizeof(struct udphdr) +
                            (int)sizeof(pkt),
                            &from6, 3, 0x4321, &to6) == -1,
               "packet_ok_v6 accepts first IPv6 fragment (offset == 0, M == 1)");
            raw[8 + sizeof(*ip6) + 3] = 0x08; /* non-zero fragment offset */
            OK(packet_ok_v6(raw,
                            8 + (int)sizeof(*ip6) + 8 + (int)sizeof(struct udphdr) +
                            (int)sizeof(pkt),
                            &from6, 3, 0x4321, &to6) == 0,
               "packet_ok_v6 rejects non-zero IPv6 fragment offset");

            /* Multi-extension header chain: Hop-by-Hop + Fragment + DstOpts + UDP */
            {
                u_char chain[256];
                size_t off = 8 + sizeof(*ip6);
                struct udphdr chain_up;

                memset(chain, 0, sizeof(chain));
                chain[0] = ICMP6_TIME_EXCEEDED;
                chain[1] = ICMP6_TIME_EXCEED_TRANSIT;
                chain[8 + offsetof(struct ip6_hdr, ip6_nxt)] = IPPROTO_HOPOPTS;
                memcpy(&chain[8 + offsetof(struct ip6_hdr, ip6_dst)],
                       &to6.sin6_addr, sizeof(to6.sin6_addr));
                chain[off] = IPPROTO_FRAGMENT;
                chain[off + 1] = 0; /* 8 bytes */
                off += 8;
                chain[off] = IPPROTO_DSTOPTS;
                off += 8;
                chain[off] = IPPROTO_UDP;
                chain[off + 1] = 0; /* 8 bytes */
                off += 8;
                memset(&chain_up, 0, sizeof(chain_up));
                chain_up.uh_dport = to6.sin6_port;
                memcpy(chain + off, &chain_up, sizeof(chain_up));
                off += sizeof(chain_up);
                memcpy(chain + off, &pkt, sizeof(pkt));
                off += sizeof(pkt);
                OK(packet_ok_v6(chain, (int) off, &from6, 3, 0x4321,
                                &to6) == -1,
                   "packet_ok_v6 walks Hop-by-Hop + Fragment + DstOpts extension headers");
            }
        }

        small16 = calloc(1, 16);
        memset(&from6, 0, sizeof(from6));
        from6.sin6_family = AF_INET6;
        if (small16) {
            seq_rc = send_probe_v6(1, 1, small16, 1234, NULL, 0, 16, &from6,
                              local_host);
            free(small16);
        }
        OK(!small16 || seq_rc < 0, "send_probe_v6 rejects undersized datalen (< sizeof(pkt_format))");
        {
            int s6 = socket(AF_INET6, SOCK_DGRAM, 0);
            struct sockaddr_in6 b6;
            socklen_t b6len = sizeof(b6);
            int v6_ok = 0;

            memset(&b6, 0, sizeof(b6));
            b6.sin6_family = AF_INET6;
            b6.sin6_addr = in6addr_loopback;
            if (s6 >= 0 &&
                bind(s6, (struct sockaddr *)&b6, sizeof(b6)) == 0 &&
                getsockname(s6, (struct sockaddr *)&b6, &b6len) == 0) {
                char sbuf[sizeof(struct pkt_format)];
                struct pkt_format rcv_pkt;

                memset(sbuf, 0xaa, sizeof(sbuf));
                memset(&rcv_pkt, 0x55, sizeof(rcv_pkt));
                send_probe_v6(7, 1, sbuf, 0x1234, NULL, s6, (int)sizeof(sbuf),
                              &b6, local_host);
                if (_t141_recv_timeout(s6, &rcv_pkt, sizeof(rcv_pkt), 0) ==
                    (int)sizeof(rcv_pkt) &&
                    memcmp(sbuf, &rcv_pkt, sizeof(rcv_pkt)) == 0 &&
                    ntohl(rcv_pkt.ident) == 0x1234 &&
                    ntohl(rcv_pkt.seq) == 7)
                    v6_ok = 1;
                OK(v6_ok, "send_probe_v6 zeroes and serializes pkt_format cleanly");
            } else {
                OK(1, "skip send_probe_v6 loopback test when IPv6 loopback unavailable");
            }
            if (s6 >= 0)
                t141_closesocket(s6);
        }
#endif

        t1.tv_sec = 100;
        t1.tv_usec = 500000;
        t2.tv_sec = 99;
        t2.tv_usec = 0;
        memset(long_host, 'h', sizeof(long_host) - 1);
        long_host[sizeof(long_host) - 1] = '\0';
        OK(deltaT(&t1, &t2) == 0 &&
           deltaT(&t2, &t1) == 1500 &&
           gethostinfo(long_host) == NULL &&
           gethostinfo(bad_host) == NULL,
           "deltaT clamps reverse timestamps and gethostinfo returns NULL on error");
        {
            struct timeval t3, ta, tb, ts1, ts2;

            t3.tv_sec = 100;
            t3.tv_usec = 100000;
            ta.tv_sec = -1000000;
            ta.tv_usec = 900000;
            tb.tv_sec = 1000000;
            tb.tv_usec = 100000;
            ts1.tv_sec = 100;
            ts1.tv_usec = 500;
            ts2.tv_sec = 101;
            ts2.tv_usec = 400;
            OK(deltaT(&t2, &t3) == 1100 &&
               deltaT(&ta, &tb) == 1999999200UL &&
               deltaT(&ts1, &ts2) == 999,
               "deltaT widens and borrows negative usec without truncation skew");
        }
        {
            struct sockaddr_in dst4, src4;
            char *errbuf = NULL;
            int rc_null, rc_0, rc_port, rc_dr;

            rc_null = findsaddr(NULL, &src4, 0, &errbuf);
            OK(rc_null < 0 && errbuf != NULL,
               "findsaddr rejects NULL destination with error message");
            free(errbuf);
            errbuf = NULL;

            memset(&dst4, 0, sizeof(dst4));
            dst4.sin_family = AF_INET;
            dst4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            memset(&src4, 0, sizeof(src4));
            rc_0 = findsaddr(&dst4, &src4, 0, &errbuf);
            OK(rc_0 == 0 && errbuf == NULL && src4.sin_family == AF_INET &&
               src4.sin_addr.s_addr == htonl(INADDR_LOOPBACK),
               "findsaddr resolves loopback source address with default port");
            free(errbuf);
            errbuf = NULL;

            dst4.sin_port = htons(12345);
            memset(&src4, 0, sizeof(src4));
            rc_port = findsaddr(&dst4, &src4, 0, &errbuf);
            OK(rc_port == 0 && errbuf == NULL && src4.sin_family == AF_INET &&
               src4.sin_addr.s_addr == htonl(INADDR_LOOPBACK),
               "findsaddr resolves loopback source address with explicit port");
            free(errbuf);
            errbuf = NULL;

            memset(&dst4, 0, sizeof(dst4));
            dst4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            memset(&src4, 0, sizeof(src4));
            OK(findsaddr(&dst4, &src4, 0, &errbuf) == 0 && errbuf == NULL &&
               src4.sin_family == AF_INET &&
               src4.sin_addr.s_addr == htonl(INADDR_LOOPBACK),
               "findsaddr sets sin_family even when caller omits it");
            free(errbuf);
            errbuf = NULL;

            memset(&src4, 0, sizeof(src4));
            rc_dr = findsaddr(&dst4, &src4, SO_DONTROUTE, &errbuf);
            OK(rc_dr == 0 && errbuf == NULL && src4.sin_family == AF_INET &&
               src4.sin_addr.s_addr == htonl(INADDR_LOOPBACK),
               "findsaddr honors SO_DONTROUTE option cleanly on loopback");
            free(errbuf);
        }

        netsnmp_get_monotonic_clock(&t1);
        wf_bad = wait_for_reply(-1, &from4, &t1, rxbuf, 0);
        wf_null_tp = wait_for_reply(-1, &from4, NULL, rxbuf, 1);
#ifdef NETSNMP_ENABLE_IPV6
        wf_v6_bad = wait_for_reply_v6(-1, &from6, 1, 0, -1, rxbuf);
#else
        wf_v6_bad = 0;
#endif
        wf_closed = 0;
#if defined(AF_UNIX) && !defined(WIN32)
        {
            int sv[2];

            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
                static const char msg_data[] = "tr42";
                static const char late_data[] = "late";
                int wf_rx = 0, wf_empty, wf_exp = -1, wf_after = 0;
                int wf_sv_null;

                wf_sv_null = wait_for_reply(sv[0], &from4, NULL, rxbuf, 1);
                if (send(sv[1], msg_data, 4, 0) == 4) {
                    netsnmp_get_monotonic_clock(&t1);
                    wf_rx = wait_for_reply(sv[0], &from4, &t1, rxbuf, 1);
                }
                netsnmp_get_monotonic_clock(&t1);
                wf_empty = wait_for_reply(sv[0], &from4, &t1, rxbuf, 0);
                if (send(sv[1], late_data, 4, 0) == 4) {
                    netsnmp_get_monotonic_clock(&t1);
                    t1.tv_sec -= 1;
                    wf_exp = wait_for_reply(sv[0], &from4, &t1, rxbuf, 0);
                    netsnmp_get_monotonic_clock(&t1);
                    wf_after = wait_for_reply(sv[0], &from4, &t1, rxbuf, 1);
                }
                close(sv[1]);
#ifdef NETSNMP_ENABLE_IPV6
                wf_closed = wait_for_reply_v6(sv[0], &from6, 1, 1, sv[0], rxbuf);
#endif
                close(sv[0]);
                OK(wf_sv_null == 0 && wf_rx == 4 &&
                   memcmp(rxbuf, "late", 4) == 0 &&
                   wf_empty == 0 && wf_exp == 0 && wf_after == 4,
                   "_traceroute_poll_recv handles NULL deadline, POLLIN, and expired deadline");
            }
        }
#endif
        OK(wf_bad == 0 && wf_null_tp == 0 && wf_v6_bad == 0 && wf_closed == 0,
           "wait_for_reply and wait_for_reply_v6 clamp errors and NULL deadlines to 0");

        /* send_probe() misaligned outdata / IP+UDP checksum without UB */
        {
            union {
                long align;
                u_char buf[128];
            } pkt_u;
            struct ip *outip;
            struct udphdr *outudp;
            struct outdata *outdata;
            struct sockaddr_in dst, rcv_addr;
            socklen_t rlen = sizeof(rcv_addr);
            struct timeval tv_p, tv_got;
            u_char rx_pkt[128];
            int snd, rcv;

            snd = socket(AF_INET, SOCK_DGRAM, 0);
            rcv = socket(AF_INET, SOCK_DGRAM, 0);
            if (snd >= 0 && rcv >= 0) {
                memset(&rcv_addr, 0, sizeof(rcv_addr));
                rcv_addr.sin_family = AF_INET;
                rcv_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                if (bind(rcv, (struct sockaddr *)&rcv_addr, sizeof(rcv_addr)) == 0 &&
                    getsockname(rcv, (struct sockaddr *)&rcv_addr, &rlen) == 0) {
                    int plen = (int)(sizeof(*outip) + sizeof(*outudp) +
                                     sizeof(*outdata));
#ifdef MSG_DONTWAIT
                    int rx_flags = MSG_DONTWAIT;
#else
                    int rx_flags = 0;
#endif
#ifdef __hpux
                    size_t payload_off = sizeof(*outudp);
                    int exp_rx = (int)(sizeof(*outudp) + sizeof(*outdata));
#else
                    size_t payload_off = sizeof(*outip) + sizeof(*outudp);
                    int exp_rx = plen;
#endif
                    int rx_n, opt_plen;
                    u_short ip_chk, ip_chk2, opt_chk;

                    dst = rcv_addr;
                    memset(&pkt_u, 0, sizeof(pkt_u));
                    outip = (struct ip *)pkt_u.buf;
                    outip->ip_v = IPVERSION;
                    outip->ip_hl = 5;
                    outip->ip_len = plen;
                    outip->ip_p = IPPROTO_UDP;
                    outip->ip_src.s_addr = htonl(INADDR_LOOPBACK);
                    outip->ip_dst.s_addr = htonl(INADDR_LOOPBACK);
                    outudp = (struct udphdr *)(outip + 1);
                    outudp->uh_sport = htons(40000);
                    outudp->uh_ulen = htons((u_short)(sizeof(*outudp) +
                                                  sizeof(*outdata)));
                    outdata = (struct outdata *)(outudp + 1);
                    tv_p.tv_sec = 12345;
                    tv_p.tv_usec = 67890;

                    send_probe(&dst, 7, 1, &tv_p, outip, outudp, plen, 0,
                               local_host, 40000, snd, 33434, outdata);
                    ip_chk = in_checksum((u_short *)outip, sizeof(*outip));
                    send_probe(&dst, 8, 2, &tv_p, outip, outudp, plen, 0,
                               local_host, 40000, snd, 33434, outdata);
                    ip_chk2 = in_checksum((u_short *)outip, sizeof(*outip));
                    memset(rx_pkt, 0, sizeof(rx_pkt));
                    rx_n = _t141_recv_timeout(rcv, rx_pkt, sizeof(rx_pkt),
                                              rx_flags);
                    rx_n = _t141_recv_timeout(rcv, rx_pkt, sizeof(rx_pkt),
                                              rx_flags);
                    if (rx_n == exp_rx)
                        memcpy(&tv_got,
                               rx_pkt + payload_off +
                               offsetof(struct outdata, tv),
                               sizeof(tv_got));
                    else
                        memset(&tv_got, 0, sizeof(tv_got));

                    /* With 4-byte IP options, UDP checksum excludes options */
                    opt_plen = plen + 4;
                    memset(&pkt_u, 0, sizeof(pkt_u));
                    outip = (struct ip *)pkt_u.buf;
                    outip->ip_v = IPVERSION;
                    outip->ip_hl = 6;
                    outip->ip_len = opt_plen;
                    outip->ip_p = IPPROTO_UDP;
                    outip->ip_src.s_addr = htonl(INADDR_LOOPBACK);
                    outip->ip_dst.s_addr = htonl(INADDR_LOOPBACK);
                    memset((u_char *)(outip + 1), 1, 4);
                    outudp = (struct udphdr *)((u_char *)(outip + 1) + 4);
                    outudp->uh_sport = htons(40000);
                    outudp->uh_ulen = htons((u_short)(sizeof(*outudp) +
                                                  sizeof(*outdata)));
                    outdata = (struct outdata *)(outudp + 1);
                    send_probe(&dst, 9, 3, &tv_p, outip, outudp, opt_plen, 4,
                               local_host, 40000, snd, 33434, outdata);
                    opt_chk = in_checksum((u_short *)outip,
                                          (int)sizeof(*outip) + 4);

                    OK((ip_chk == 0 || outip->ip_sum == 0xffff) &&
                       ip_chk2 == 0 && opt_chk == 0 &&
                       rx_n == exp_rx &&
                       rx_pkt[payload_off] == 8 &&
                       rx_pkt[payload_off + 1] == 2 &&
                       tv_got.tv_sec == tv_p.tv_sec &&
                       tv_got.tv_usec == tv_p.tv_usec,
                       "send_probe writes misaligned outdata and IP/UDP checksums cleanly");
                } else {
                    OK(0, "bind IPv4 socket for send_probe test");
                }
            } else {
                OK(1, "skip send_probe IPv4 test");
            }
            if (snd >= 0)
                t141_closesocket(snd);
            if (rcv >= 0)
                t141_closesocket(rcv);
        }
    }

    /* send_traceRoute_trap builds 4-object RFC 2925 notification */
    {
        struct traceRouteCtlTable_data *ctl_t;
        oid comp_oid[] = { 1, 3, 6, 1, 2, 1, 81, 0, 3 };

        init_traceRouteCtlTable();
        init_traceRouteResultsTable();
        init_traceRouteProbeHistoryTable();
        init_traceRouteHopsTable();

        ctl_t = _t141_make_ctl("o141", "trap1");
        if (ctl_t) {
            ctl_t->traceRouteCtlTargetAddressType = 1;
            free(ctl_t->traceRouteCtlTargetAddress);
            ctl_t->traceRouteCtlTargetAddress = strdup("127.0.0.1");
            ctl_t->traceRouteCtlTargetAddressLen =
                strlen(ctl_t->traceRouteCtlTargetAddress);
            init_trResultsTable(ctl_t);
            _t141_trap_seen = 0;
            _t141_trap_objs_ok = 0;
            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                   SNMPD_CALLBACK_SEND_TRAP2,
                                   _t141_trap_cb, NULL);
            send_traceRoute_trap(NULL, comp_oid, OID_LENGTH(comp_oid));
            send_traceRoute_trap(ctl_t, comp_oid, OID_LENGTH(comp_oid));
            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                     SNMPD_CALLBACK_SEND_TRAP2,
                                     _t141_trap_cb, NULL, 1);
            OK(_t141_trap_seen == 1 && _t141_trap_objs_ok == 1,
               "send_traceRoute_trap emits all 4 DISMAN-TRACEROUTE-MIB notification objects");

            ctl_t->traceRouteCtlTargetAddressType = 1;
            free(ctl_t->traceRouteCtlTargetAddress);
            ctl_t->traceRouteCtlTargetAddress = strdup("invalid..host..name");
            ctl_t->traceRouteCtlTargetAddressLen =
                strlen(ctl_t->traceRouteCtlTargetAddress);
            free(ctl_t->traceRouteCtlTrapGeneration);
            ctl_t->traceRouteCtlTrapGeneration = malloc(1);
            if (ctl_t->traceRouteCtlTrapGeneration) {
                ctl_t->traceRouteCtlTrapGeneration[0] =
                    TRACEROUTETRAPGENERATION_TESTFAILED;
                ctl_t->traceRouteCtlTrapGenerationLen = 1;
            }
            ctl_t->timer_id = 99;
            init_trResultsTable(ctl_t);
            _t141_trap_seen = 0;
            snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                                   SNMPD_CALLBACK_SEND_TRAP2,
                                   _t141_trap_cb, NULL);
            run_traceRoute(0, ctl_t);
            snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                                     SNMPD_CALLBACK_SEND_TRAP2,
                                     _t141_trap_cb, NULL, 1);
            OK(ctl_t->traceRouteResults != NULL &&
               ctl_t->traceRouteResults->traceRouteResultsIpTgtAddrType == 0 &&
               ctl_t->traceRouteResults->traceRouteResultsTestAttempts == 1 &&
               ctl_t->traceRouteResults->traceRouteResultsTestSuccesses == 0 &&
               _t141_trap_seen == 1 &&
               ctl_t->timer_id == 0 &&
               ctl_t->traceRouteResults->traceRouteResultsOperStatus == 3,
               "run_traceRoute records failure outcome on invalid IPv4 target and sets completed(3)");

            ctl_t->traceRouteCtlInitialTtl = 10;
            ctl_t->traceRouteCtlMaxTtl = 5;
            ctl_t->timer_id = 101;
            modify_trResultsOper(ctl_t, 1);
            run_traceRoute(0, ctl_t);
            OK(ctl_t->timer_id == 0 &&
               ctl_t->traceRouteResults->traceRouteResultsTestAttempts == 2 &&
               ctl_t->traceRouteResults->traceRouteResultsOperStatus == 3,
               "run_traceRoute handles InitialTtl > MaxTtl and sets completed(3)");

            {
                long saved_adm = ctl_t->traceRouteCtlAdminStatus;

                ctl_t->traceRouteCtlAdminStatus = 1;
                ctl_t->traceRouteCtlFrequency = 30;
                ctl_t->timer_id = 102;
                modify_trResultsOper(ctl_t, 1);
                run_traceRoute(102, ctl_t);
                OK(ctl_t->timer_id == 0 &&
                   ctl_t->traceRouteResults->traceRouteResultsTestAttempts == 3 &&
                   ctl_t->traceRouteResults->traceRouteResultsOperStatus == 3,
                   "run_traceRoute marks OperStatus completed(3) on InitialTtl > MaxTtl even when Frequency != 0");

                ctl_t->traceRouteCtlInitialTtl = 1;
                ctl_t->traceRouteCtlMaxTtl = 5;
                ctl_t->traceRouteCtlTargetAddressType = 3;
                ctl_t->timer_id = 103;
                modify_trResultsOper(ctl_t, 1);
                run_traceRoute(103, ctl_t);
                OK(ctl_t->timer_id == 0 &&
                   ctl_t->traceRouteResults->traceRouteResultsTestAttempts == 4 &&
                   ctl_t->traceRouteResults->traceRouteResultsOperStatus == 3,
                   "run_traceRoute stops re-arming Frequency timer on unsupported TargetAddressType");

                ctl_t->traceRouteCtlFrequency = 0;
                ctl_t->traceRouteCtlAdminStatus = saved_adm;
            }

            ctl_t->traceRouteCtlTargetAddressType = 2;
            ctl_t->traceRouteCtlInitialTtl = 1;
            ctl_t->traceRouteCtlMaxTtl = 5;
            ctl_t->timer_id = 102;
            modify_trResultsOper(ctl_t, 1);
            run_traceRoute(0, ctl_t);
            OK(ctl_t->timer_id == 0 &&
               ctl_t->traceRouteResults->traceRouteResultsTestAttempts == 5 &&
               ctl_t->traceRouteResults->traceRouteResultsOperStatus == 3,
               "run_traceRoute handles invalid IPv6 target and sets completed(3)");
            if (ctl_t->traceRouteCtlTrapGeneration)
                ctl_t->traceRouteCtlTrapGenerationLen = 0;
        }

        /* _traceRoute_extract_old_hops extracts only target row's prior hops */
        {
            struct traceRouteHopsTable_data *old_hop, *other_hop;
            struct traceRouteCtlTable_data *other_ctl;
            char *old_hops[4] = { NULL, NULL, NULL, NULL };
            int hop_cnt;

            other_ctl = _t141_make_ctl("o141b", "keep");
            old_hop = ctl_t ? _t141_make_hop("o141", "trap1", 1) : NULL;
            other_hop = other_ctl ? _t141_make_hop("o141b", "keep", 1) : NULL;
            if (ctl_t && old_hop && other_hop) {
                ctl_t->traceRouteHops = old_hop;
                hop_cnt = _traceRoute_extract_old_hops(ctl_t, old_hops, 4);
                OK(hop_cnt == 1 && old_hops[0] != NULL &&
                   ctl_t->traceRouteHops == NULL &&
                   traceRouteHopsTable_count(ctl_t) == 0 &&
                   traceRouteHopsTable_count(other_ctl) == 1,
                   "_traceRoute_extract_old_hops extracts only target row's prior hops");
                free(old_hops[0]);
                {
                    struct variable vp_lgp = {
                        COLUMN_TRACEROUTERESULTSLASTGOODPATH, ASN_OCTET_STR,
                        NETSNMP_OLDAPI_RONLY, var_traceRouteResultsTable,
                        11, { 1, 3, 6, 1, 2, 1, 81, 1, 3, 1, 8 }
                    };
                    struct variable vp_hlgp = {
                        COLUMN_TRACEROUTEHOPSLASTGOODPROBE, ASN_OCTET_STR,
                        NETSNMP_OLDAPI_RONLY, var_traceRouteHopsTable,
                        11, { 1, 3, 6, 1, 2, 1, 81, 1, 5, 1, 10 }
                    };
                    oid g_lgp[MAX_OID_LEN] = {
                        1, 3, 6, 1, 2, 1, 81, 1, 3, 1, 8,
                        4, 'o', '1', '4', '1', 5, 't', 'r', 'a', 'p', '1'
                    };
                    oid gn_lgp[MAX_OID_LEN] = {
                        1, 3, 6, 1, 2, 1, 81, 1, 3, 1, 8
                    };
                    oid g_hlgp[MAX_OID_LEN] = {
                        1, 3, 6, 1, 2, 1, 81, 1, 5, 1, 10,
                        5, 'o', '1', '4', '1', 'b', 4, 'k', 'e', 'e', 'p', 1
                    };
                    size_t l_lgp = 22, l_gn = 11, l_hlgp = 23, vlen = 99;
                    size_t vlen_gn = 99, vlen_h1 = 99, vlen_h2 = 99;
                    WriteMethod *wm = NULL;
                    u_char *p1, *p2, *h1, *h2;

                    p1 = var_traceRouteResultsTable(&vp_lgp, g_lgp, &l_lgp,
                                                    1, &vlen, &wm);
                    p2 = var_traceRouteResultsTable(&vp_lgp, gn_lgp, &l_gn,
                                                    0, &vlen_gn, &wm);
                    h1 = var_traceRouteHopsTable(&vp_hlgp, g_hlgp, &l_hlgp,
                                                 1, &vlen_h1, &wm);
                    free(other_hop->traceRouteHopsLastGoodProbe);
                    other_hop->traceRouteHopsLastGoodProbe = NULL;
                    l_hlgp = 23;
                    h2 = var_traceRouteHopsTable(&vp_hlgp, g_hlgp, &l_hlgp,
                                                 1, &vlen_h2, &wm);
                    OK(p1 != NULL && vlen == 0 &&
                       p2 != NULL && vlen_gn == 0 &&
                       h1 != NULL && vlen_h1 == 0 &&
                       h2 != NULL && vlen_h2 == 0,
                       "empty LastGoodPath and LastGoodProbe return non-NULL empty OCTET STRING");

                    {
                        struct variable vp_htgt = {
                            COLUMN_TRACEROUTEHOPSIPTGTADDRESS, ASN_OCTET_STR,
                            NETSNMP_OLDAPI_RONLY, var_traceRouteHopsTable,
                            11, { 1, 3, 6, 1, 2, 1, 81, 1, 5, 1, 3 }
                        };
                        oid g_htgt[MAX_OID_LEN] = {
                            1, 3, 6, 1, 2, 1, 81, 1, 5, 1, 3,
                            5, 'o', '1', '4', '1', 'b', 4, 'k', 'e', 'e', 'p', 1
                        };
                        struct variable vp_cpc = {
                            COLUMN_TRACEROUTERESULTSCURPROBECOUNT, ASN_GAUGE,
                            NETSNMP_OLDAPI_RONLY, var_traceRouteResultsTable,
                            11, { 1, 3, 6, 1, 2, 1, 81, 1, 3, 1, 3 }
                        };
                        oid g_cpc[MAX_OID_LEN] = {
                            1, 3, 6, 1, 2, 1, 81, 1, 3, 1, 3,
                            4, 'o', '1', '4', '1', 5, 't', 'r', 'a', 'p', '1'
                        };
                        size_t l_htgt = 23, vlen_h3 = 99;
                        size_t l_cpc = 22, vlen_cpc = 99;
                        u_char *h3, *cpc_ptr;
                        unsigned long cpc0 = 99, cpc3 = 99;

                        free(other_hop->traceRouteHopsIpTgtAddress);
                        other_hop->traceRouteHopsIpTgtAddress = NULL;
                        other_hop->traceRouteHopsIpTgtAddressLen = 0;
                        h3 = var_traceRouteHopsTable(&vp_htgt, g_htgt, &l_htgt,
                                                     1, &vlen_h3, &wm);
                        cpc_ptr = var_traceRouteResultsTable(&vp_cpc, g_cpc,
                                                             &l_cpc, 1,
                                                             &vlen_cpc, &wm);
                        if (cpc_ptr && vlen_cpc == sizeof(cpc0))
                            memcpy(&cpc0, cpc_ptr, sizeof(cpc0));
                        ctl_t->traceRouteResults->traceRouteResultsCurProbeCount = 3;
                        l_cpc = 22;
                        cpc_ptr = var_traceRouteResultsTable(&vp_cpc, g_cpc,
                                                             &l_cpc, 1,
                                                             &vlen_cpc, &wm);
                        if (cpc_ptr && vlen_cpc == sizeof(cpc3))
                            memcpy(&cpc3, cpc_ptr, sizeof(cpc3));
                        OK(h3 != NULL && vlen_h3 == 0 &&
                           cpc0 == 0 && cpc3 == 3,
                           "NULL traceRouteHopsIpTgtAddress returns empty OCTET STRING and CurProbeCount reflects active probe");
                    }
                }
                {
                    struct traceRouteProbeHistoryTable_data *hp1, *hp2;

                    other_ctl->traceRouteHops = other_hop;
                    hp1 = _t141_make_hist("o141b", "keep", 1, 100);
                    hp2 = _t141_make_hist("o141b", "keep", 2, 200);
                    if (hp1 && hp2) {
                        hp2->next = hp1;
                        other_ctl->traceRouteProbeHis = hp2;
                    }
                    shutdown_traceRouteHopsTable();
                    shutdown_traceRouteProbeHistoryTable();
                    shutdown_traceRouteResultsTable();
                    OK(ctl_t->traceRouteResults == NULL &&
                       other_ctl->traceRouteHops == NULL &&
                       other_ctl->traceRouteProbeHis == NULL,
                       "child table cleaners clear parent pointers on live Ctl rows");
                }
            } else {
                shutdown_traceRouteHopsTable();
                shutdown_traceRouteProbeHistoryTable();
                shutdown_traceRouteResultsTable();
            }
        }

        shutdown_traceRouteCtlTable();
    }

    /* Re-reading the configuration files must not duplicate rows. */
    {
        struct config_line *cl;
        int i;
        char d_ctl[] =
            "\"o\" \"dup\" 1 \"127.0.0.1\" 2 0 3 3 33434 30 0 1 \"\" 0 \"\" 5 2 1 0 3 2 \"d\" 50 \"\" 2 .0.0 2 1";
        char d_res[] =
            "\"o\" \"dup\" 1 0 0 1 \"127.0.0.1\" 0 0 \"\"";
        char d_his[] =
            "\"o\" \"dup\" 7 1 1 1 \"127.0.0.1\" 10 1 0 \"\"";
        char d_hop[] =
            "\"o\" \"dup\" 1 1 \"127.0.0.1\" 1 2 1 5 1 1 \"\"";
        char d_old[] =
            "\"o\" \"dup\" 6 1 1 1 \"127.0.0.1\" 10 1 0 \"\"";
        char d_oldhop[] =
            "\"o\" \"dup\" 2 1 \"127.0.0.1\" 1 2 1 5 1 1 \"\"";
        char *d_old_after = strdup(d_old);
        char *d_oldhop_after = strdup(d_oldhop);

        init_traceRouteCtlTable();
        init_traceRouteResultsTable();
        init_traceRouteProbeHistoryTable();
        init_traceRouteHopsTable();

        for (i = 0; i < 2; i++) {
            {
                char *l = strdup(d_ctl);

                parse_traceRouteCtlTable("traceRouteCtlTable", l);
                free(l);
            }
            {
                char *l = strdup(d_res);

                parse_traceRouteResultsTable("traceRouteResultsTable", l);
                free(l);
            }
            {
                char *l = strdup(d_his);

                parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable", l);
                free(l);
            }
            {
                char *l = strdup(d_hop);

                parse_traceRouteHopsTable("traceRouteHopsTable", l);
                free(l);
            }
        }
        OK(traceRouteCtlTableStorage && !traceRouteCtlTableStorage->next &&
           traceRouteResultsTableStorage && !traceRouteResultsTableStorage->next &&
           traceRouteProbeHistoryTableStorage && !traceRouteProbeHistoryTableStorage->next &&
           traceRouteHopsTableStorage && !traceRouteHopsTableStorage->next,
           "duplicate rows are ignored");

        for (cl = read_config_get_handlers("T141tr"); cl; cl = cl->next)
            if (cl->config_token && cl->free_func &&
                strcmp(cl->config_token, "traceRouteCtlTable") == 0)
                cl->free_func();
        parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable", d_old);
        parse_traceRouteHopsTable("traceRouteHopsTable", d_oldhop);
        OK(traceRouteCtlTableStorage && !traceRouteCtlTableStorage->next &&
           traceRouteResultsTableStorage && !traceRouteResultsTableStorage->next &&
           traceRouteProbeHistoryTableStorage && !traceRouteProbeHistoryTableStorage->next &&
           traceRouteHopsTableStorage && !traceRouteHopsTableStorage->next,
           "old results of an existing row are ignored");

        snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                            SNMP_CALLBACK_POST_READ_CONFIG, NULL);
        if (d_old_after) {
            parse_traceRouteProbeHistoryTable("traceRouteProbeHistoryTable",
                                              d_old_after);
            free(d_old_after);
        }
        if (d_oldhop_after) {
            parse_traceRouteHopsTable("traceRouteHopsTable", d_oldhop_after);
            free(d_oldhop_after);
        }
        OK(traceRouteProbeHistoryTableStorage &&
           traceRouteProbeHistoryTableStorage->next &&
           !traceRouteProbeHistoryTableStorage->next->next &&
           traceRouteHopsTableStorage &&
           traceRouteHopsTableStorage->next &&
           !traceRouteHopsTableStorage->next->next,
           "history and hop rows accepted after POST_READ_CONFIG clears reloading");

        shutdown_traceRouteHopsTable();
        shutdown_traceRouteProbeHistoryTable();
        shutdown_traceRouteResultsTable();
        shutdown_traceRouteCtlTable();
    }

    {
        struct in_addr src;
        struct timeval tv = { 0, 0 };
        struct ip ip;
        struct udphdr udp;
        struct outdata od;
        struct sockaddr_in sin;

        memset(&src, 0, sizeof(src));
        OK(traceRoute_check_source("0.0.0.0", &src) < 0,
           "traceRoute_check_source rejects 0.0.0.0");

        memset(&ip, 0, sizeof(ip));
        memset(&udp, 0, sizeof(udp));
        memset(&od, 0, sizeof(od));
        memset(&sin, 0, sizeof(sin));
        errno = 0;
        OK(send_probe(&sin, 1, 1, &tv, &ip, &udp, 64, 0, NULL, 1, -1, 33434,
                      &od) < 0 && errno == EINVAL,
           "send_probe sets errno=EINVAL on invalid arguments");
    }

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    snmp_shutdown("T141tr");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
