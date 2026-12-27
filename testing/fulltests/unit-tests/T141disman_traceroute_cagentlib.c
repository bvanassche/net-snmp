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
struct traceRouteCtlTable_data *create_traceRouteCtlTable_data(void);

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
    ctl->traceRouteCtlRowStatus = RS_ACTIVE;
    if (!ctl->traceRouteCtlOwnerIndex || !ctl->traceRouteCtlTestName ||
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

    /* Teardown and empty-store guards */
    {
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
        struct traceRouteProbeHistoryTable_data *h_short;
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

        traceRouteProbeHistoryTable_del(ctl_long);
        traceRouteHopsTable_del(ctl_long);
        OK(ctl_long && ctl_long->traceRouteProbeHis == NULL &&
           ctl_long->traceRouteHops == NULL &&
           traceRouteHopsTable_count(ctl_short) == 1,
           "del helpers clear parent list pointers and preserve unrelated rows");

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

    snmp_shutdown("T141tr");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
