/* HEADER Testing DisMan NSLookup MIB module */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(USING_DISMAN_NSLOOKUP_LOOKUPCTLTABLE_MODULE) || \
    !defined(USING_DISMAN_NSLOOKUP_LOOKUPRESULTSTABLE_MODULE)
printf("1..0 # skip DisMan NSLookup modules disabled\n");
__did_plan = 1;
return 0;
#else

    int test_main(void);
    return test_main();
}

#include "header_complex.h"
#include "disman/nslookup/lookupCtlTable.h"
#include "disman/nslookup/lookupResultsTable.h"

static struct lookupTable_data *
_t139_make_ctl(const char *owner, const char *name, long addr_type,
               const char *addr)
{
    struct lookupTable_data *ctl;

    ctl = create_lookupTable_data();
    if (!ctl)
        return NULL;
    free(ctl->lookupCtlTargetAddress);
    ctl->lookupCtlOwnerIndex = strdup(owner);
    ctl->lookupCtlOwnerIndexLen = strlen(owner);
    ctl->lookupCtlOperationName = strdup(name);
    ctl->lookupCtlOperationNameLen = strlen(name);
    ctl->lookupCtlTargetAddressType = addr_type;
    ctl->lookupCtlTargetAddress = strdup(addr);
    ctl->lookupCtlTargetAddressLen = strlen(addr);
    ctl->lookupCtlRowStatus = RS_ACTIVE;
    if (!ctl->lookupCtlOwnerIndex || !ctl->lookupCtlOperationName ||
        !ctl->lookupCtlTargetAddress ||
        lookupCtlTable_add(ctl) != SNMPERR_SUCCESS) {
        free(ctl->lookupCtlOwnerIndex);
        free(ctl->lookupCtlOperationName);
        free(ctl->lookupCtlTargetAddress);
        free(ctl);
        return NULL;
    }
    return ctl;
}

static size_t
_t139_count_results(const char *owner, const char *name)
{
    struct header_complex_index *hc;
    size_t count = 0;

    for (hc = lookupResultsTableStorage; hc; hc = hc->next) {
        struct lookupResultsTable_data *r =
            (struct lookupResultsTable_data *)hc->data;
        if (r && strcmp(r->lookupCtlOwnerIndex, owner) == 0 &&
            strcmp(r->lookupCtlOperationName, name) == 0)
            count++;
    }
    return count;
}

int
test_main(void)
{
    struct lookupTable_data *ctl;

    SOCK_STARTUP;
    init_agent("T139nslookup");
    init_snmp("T139nslookup");
    {
        static oid ctl_cols[] = { 3, 4, 5, 6, 7, 8 };
        static oid res_cols[] = { 2, 3 };
        oid ctl_col_oid[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 0 };
        oid res_col_oid[] = { 1, 3, 6, 1, 2, 1, 82, 1, 4, 1, 0 };
        netsnmp_subtree *ctl_sub, *res_sub;
        int reg_ok = 1, unreg_ok = 1;
        size_t ci;

        init_lookupCtlTable();
        init_lookupResultsTable();
        ctl_col_oid[10] = 3;
        res_col_oid[10] = 2;
        ctl_sub = netsnmp_subtree_find(ctl_col_oid, OID_LENGTH(ctl_col_oid),
                                       NULL, "");
        res_sub = netsnmp_subtree_find(res_col_oid, OID_LENGTH(res_col_oid),
                                       NULL, "");
        if (!ctl_sub || !ctl_sub->reginfo || !ctl_sub->reginfo->handlerName ||
            strcmp(ctl_sub->reginfo->handlerName, "lookupCtlTable") != 0 ||
            !res_sub || !res_sub->reginfo || !res_sub->reginfo->handlerName ||
            strcmp(res_sub->reginfo->handlerName, "lookupResultsTable") != 0)
            reg_ok = 0;

        shutdown_lookupResultsTable();
        shutdown_lookupCtlTable();
        for (ci = 0; ci < sizeof(ctl_cols) / sizeof(ctl_cols[0]); ci++) {
            ctl_col_oid[10] = ctl_cols[ci];
            ctl_sub = netsnmp_subtree_find(ctl_col_oid, OID_LENGTH(ctl_col_oid),
                                           NULL, "");
            if (ctl_sub && ctl_sub->reginfo && ctl_sub->reginfo->handlerName &&
                ctl_sub->reginfo->handlerName[0] != '\0')
                unreg_ok = 0;
        }
        for (ci = 0; ci < sizeof(res_cols) / sizeof(res_cols[0]); ci++) {
            res_col_oid[10] = res_cols[ci];
            res_sub = netsnmp_subtree_find(res_col_oid, OID_LENGTH(res_col_oid),
                                           NULL, "");
            if (res_sub && res_sub->reginfo && res_sub->reginfo->handlerName &&
                res_sub->reginfo->handlerName[0] != '\0')
                unreg_ok = 0;
        }
        OK(reg_ok && unreg_ok,
           "shutdown_lookup*Table unregisters all variable2 column OIDs");
    }
    init_lookupCtlTable();
    init_lookupResultsTable();

    /* Cleanup + prefix-safe lookupResultsTable_del + double-init/shutdown */
    {
        char r_short[] = "\"o\" \"a\" 1 1 \"127.0.0.1\"";
        char r_ok[] = "\"o_del\" \"ab\" 1 1 \"127.0.0.1\"";
        struct lookupTable_data *d_ctl;

        parse_lookupResultsTable("lookupResultsTable", r_short);
        parse_lookupResultsTable("lookupResultsTable", r_ok);
        OK(_t139_count_results("o", "a") == 1 &&
           _t139_count_results("o_del", "ab") == 1,
           "parse_lookupResultsTable adds well-formed rows");

        d_ctl = _t139_make_ctl("o_del", "ab", 1, "127.0.0.1");
        OK(d_ctl != NULL && lookupResultsTable_del(d_ctl) == SNMPERR_SUCCESS &&
           _t139_count_results("o_del", "ab") == 0 &&
           _t139_count_results("o", "a") == 1,
           "lookupResultsTable_del deletes matching rows without touching shorter prefixes");

        lookupResultsTable_cleaner(lookupResultsTableStorage);
        lookupCtlTable_cleaner(lookupCtlTableStorage);
        OK(lookupCtlTableStorage == NULL && lookupResultsTableStorage == NULL,
           "lookup table cleaners free all entries without leaks");

        init_lookupCtlTable();
        init_lookupResultsTable();
        shutdown_lookupResultsTable();
        shutdown_lookupResultsTable();
        shutdown_lookupCtlTable();
        shutdown_lookupCtlTable();
        OK(lookupCtlTableStorage == NULL &&
           lookupResultsTableStorage == NULL &&
           store_lookupCtlTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS &&
           store_lookupResultsTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS,
           "double-init/shutdown and store on empty storage succeed cleanly");

        init_lookupCtlTable();
        init_lookupResultsTable();
        shutdown_lookupResultsTable();
        shutdown_lookupCtlTable();
    }


    /*
     * lookupCtlTable_cleaner removes child lookupResultsTable rows for cleaned
     * control rows without touching unrelated results.
     */
    {
        char c_cln[] = "\"o_cln\" \"c1\" 1 \"127.0.0.1\" 3 0 0 1";
        char r_cln[] = "\"o_cln\" \"c1\" 1 1 \"127.0.0.1\"";
        char r_keep[] = "\"o_keep\" \"k1\" 1 1 \"127.0.0.2\"";

        lookupResultsTable_cleaner(lookupResultsTableStorage);
        lookupResultsTableStorage = NULL;
        lookupCtlTable_cleaner(lookupCtlTableStorage);
        lookupCtlTableStorage = NULL;

        parse_lookupCtlTable("lookupCtlTable", c_cln);
        parse_lookupResultsTable("lookupResultsTable", r_cln);
        parse_lookupResultsTable("lookupResultsTable", r_keep);
        lookupCtlTable_cleaner(lookupCtlTableStorage);
        lookupCtlTableStorage = NULL;
        OK(lookupCtlTableStorage == NULL &&
           _t139_count_results("o_cln", "c1") == 0 &&
           _t139_count_results("o_keep", "k1") == 1,
           "lookupCtlTable_cleaner removes child lookupResultsTable entries cleanly");
        lookupResultsTable_cleaner(lookupResultsTableStorage);
        lookupResultsTableStorage = NULL;
    }

    (void)ctl;
    snmp_shutdown("T139nslookup");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
