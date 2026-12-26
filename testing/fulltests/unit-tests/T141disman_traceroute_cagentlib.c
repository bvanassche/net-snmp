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
void            traceRouteCtlTable_cleaner(struct header_complex_index *);
void            traceRouteResultsTable_cleaner(struct header_complex_index *);
void            traceRouteProbeHistoryTable_cleaner(
                    struct header_complex_index *);
void            traceRouteHopsTable_cleaner(struct header_complex_index *);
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

    /* Parser error paths must free prior fields without leaking */
    {
        char c_empty[] = "";
        char c_one[] = "\"o\"";
        char c_trunc_src[] = "\"o\" \"n\" 1 \"127.0.0.1\" 2 0 3 3 33434 30 0 1";
        char c_trunc_type[] =
            "\"o\" \"n\" 1 \"127.0.0.1\" 2 0 3 3 33434 30 0 1 \"\" 0 \"\" 5 2 1 0 3 2 \"d\" 50 \"\" 2";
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
           "parsers reject truncated lines without leaks and accept valid rows");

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
        }


        /* ST_VOLATILE skip and ST_PERMANENT round-trip across traceroute tables */
        if (ctl_short) {
            struct traceRouteCtlTable_data *st_vol, *st_perm;
            struct traceRouteProbeHistoryTable_data *h_vol, *h_perm;
            struct traceRouteHopsTable_data *hp_vol, *hp_perm;
            char pdir[256];
            char *res_dir = NULL;
            const char *saved_pdir;
            int saved_dont_persist;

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

                OK(st_perm->traceRouteCtlRowStatus == RS_ACTIVE,
                   "store_traceRouteCtlTable keeps live RS_ACTIVE unchanged");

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
                           rc_p->traceRouteCtlRowStatus == RS_ACTIVE,
                           "traceRouteCtlTable reloads ST_PERMANENT and RS_ACTIVE");
                        OK(rr_p && rr_p->storageType == ST_PERMANENT,
                           "traceRouteResultsTable reloads ST_PERMANENT");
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
    /* Multi-row UNDO without shared static UNDO buffers and exact-len copies */
    {
        struct traceRouteCtlTable_data *r1, *r2;
        oid r1_ta[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4, 2, 'o', '1', 2, 't', '1' };
        oid r2_ta[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4, 2, 'o', '1', 2, 't', '2' };
        oid r1_sa[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 13, 2, 'o', '1', 2, 't', '1' };
        oid r1_mo[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 15, 2, 'o', '1', 2, 't', '1' };
        oid r1_dc[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 22, 2, 'o', '1', 2, 't', '1' };
        oid r1_tg[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 24, 2, 'o', '1', 2, 't', '1' };
        oid r1_ty[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 26, 2, 'o', '1', 2, 't', '1' };
        oid r2_ty[]  = { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 26, 2, 'o', '1', 2, 't', '2' };
        oid oid_v1[] = { 1, 3, 6, 1, 2, 1, 81, 3, 1 };
        oid oid_v2[] = { 1, 3, 6, 1, 2, 1, 81, 3, 2 };
        char *exact_sa, *exact_mo, *exact_dc, *exact_tg;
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
        }

        shutdown_traceRouteHopsTable();
        shutdown_traceRouteProbeHistoryTable();
        shutdown_traceRouteResultsTable();
        shutdown_traceRouteCtlTable();
    }

    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    snmp_shutdown("T141tr");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
