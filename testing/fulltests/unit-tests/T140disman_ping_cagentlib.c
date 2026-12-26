/* HEADER Testing DisMan Ping MIB module */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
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

struct pingCtlTable_data *create_pingCtlTable_data(void);
int pingCtlTable_add(struct pingCtlTable_data *thedata);
int pingResultsTable_del(struct pingCtlTable_data *thedata);
int pingProbeHistoryTable_del(struct pingCtlTable_data *thedata);
unsigned long pingProbeHistoryTable_count(struct pingCtlTable_data *thedata);
void pingCtlTable_cleaner(struct header_complex_index *thestuff);
void pingResultsTable_cleaner(struct header_complex_index *thestuff);
void pingProbeHistoryTable_cleaner(struct header_complex_index *thestuff);

static void
_t140_dummy_alarm(unsigned int clientreg, void *clientarg)
{
    (void)clientreg;
    (void)clientarg;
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

    snmp_shutdown("T140ping");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
