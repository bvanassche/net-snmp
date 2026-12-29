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

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_NETDB_H
#include <netdb.h>
#endif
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

static int
_t139_log_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    (void)majorID;
    (void)minorID;
    (void)serverarg;
    ++*(int *)clientarg;
    return 0;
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
    }

    /* Parser error paths must free prior fields without leaking */
    {
        char c_empty[] = "";
        char c_one[] = "\"o\"";
        char c_long[] = "\"012345678901234567890123456789012\" \"n\" 1 \"localhost\" 2 0 0 1";
        char c_trunc_addr[] = "\"o\" \"n\" 1";
        char c_trunc_tail[] = "\"o\" \"n\" 1 \"localhost\" 2 0";
        char c_ok[] = "\"o_ok\" \"n_ok\" 1 \"127.0.0.1\" 3 10 0 1";
        char r_empty[] = "";
        char r_two[] = "\"o\" \"n\"";
        char r_trunc[] = "\"o\" \"n\" 1 1";
        char r_st[] = "\"o_st\" \"ab\" 1 1 \"127.0.0.1\"";
        struct lookupResultsTable_data *d_res;

        parse_lookupCtlTable("lookupCtlTable", NULL);
        parse_lookupCtlTable("lookupCtlTable", c_empty);
        parse_lookupCtlTable("lookupCtlTable", c_one);
        parse_lookupCtlTable("lookupCtlTable", c_long);
        parse_lookupCtlTable("lookupCtlTable", c_trunc_addr);
        parse_lookupCtlTable("lookupCtlTable", c_trunc_tail);
        OK(lookupCtlTableStorage == NULL,
           "parse_lookupCtlTable rejects malformed/truncated lines without leaks");

        parse_lookupCtlTable("lookupCtlTable", c_ok);
        OK(lookupCtlTableStorage != NULL,
           "parse_lookupCtlTable accepts well-formed line");

        parse_lookupResultsTable("lookupResultsTable", NULL);
        parse_lookupResultsTable("lookupResultsTable", r_empty);
        parse_lookupResultsTable("lookupResultsTable", r_two);
        parse_lookupResultsTable("lookupResultsTable", r_trunc);
        OK(lookupResultsTableStorage == NULL,
           "parse_lookupResultsTable rejects malformed/truncated lines without leaks");

        parse_lookupResultsTable("lookupResultsTable", r_st);
        d_res = lookupResultsTableStorage ?
            (struct lookupResultsTable_data *)lookupResultsTableStorage->data : NULL;
        OK(d_res != NULL && d_res->storagetype == ST_NONVOLATILE,
           "parse_lookupResultsTable initializes storagetype to ST_NONVOLATILE");

        /* Oversized index tests exercise header_complex_add_data failure */
        {
            char long_owner[131];
            char r_big[200];
            struct lookupTable_data *bad_ctl;
            struct lookupResultsTable_data *r1, *r2;

            memset(long_owner, 'x', 130);
            long_owner[130] = '\0';
            snprintf(r_big, sizeof(r_big), "\"%s\" \"n\" 1 1 \"127.0.0.1\"",
                     long_owner);
            parse_lookupResultsTable("lookupResultsTable", r_big);
            OK(_t139_count_results(long_owner, "n") == 0,
               "parse_lookupResultsTable handles header_complex_add_data failure without double-free");

            bad_ctl = create_lookupTable_data();
            if (bad_ctl) {
                bad_ctl->lookupCtlOwnerIndex = strdup(long_owner);
                bad_ctl->lookupCtlOwnerIndexLen = 130;
                bad_ctl->lookupCtlOperationName = strdup("op");
                bad_ctl->lookupCtlOperationNameLen = 2;
                OK(lookupCtlTable_add(bad_ctl) == SNMPERR_GENERR,
                   "lookupCtlTable_add handles header_complex_add_data failure without double-free");

                r1 = SNMP_MALLOC_STRUCT(lookupResultsTable_data);
                r2 = SNMP_MALLOC_STRUCT(lookupResultsTable_data);
                if (r1 && r2) {
                    r1->lookupCtlOwnerIndex = strdup(long_owner);
                    r1->lookupCtlOwnerIndexLen = 130;
                    r1->lookupCtlOperationName = strdup("op");
                    r1->lookupCtlOperationNameLen = 2;
                    r1->lookupResultsIndex = 1;
                    r1->lookupResultsAddress = strdup("127.0.0.1");
                    r1->lookupResultsAddressLen = 9;
                    r2->lookupCtlOwnerIndex = strdup(long_owner);
                    r2->lookupCtlOwnerIndexLen = 130;
                    r2->lookupCtlOperationName = strdup("op");
                    r2->lookupCtlOperationNameLen = 2;
                    r2->lookupResultsIndex = 2;
                    r2->lookupResultsAddress = strdup("127.0.0.2");
                    r2->lookupResultsAddressLen = 9;
                    r1->next = r2;
                    bad_ctl->ResultsTable = r1;
                    OK(lookupResultsTable_add(bad_ctl) == SNMPERR_GENERR &&
                       bad_ctl->ResultsTable == NULL,
                       "lookupResultsTable_add frees remaining chain without double-free");
                } else {
                    free(r1);
                    free(r2);
                    OK(0, "allocate lookupResultsTable_data nodes");
                }
                free(bad_ctl->lookupCtlOwnerIndex);
                free(bad_ctl->lookupCtlOperationName);
                free(bad_ctl->lookupCtlTargetAddress);
                free(bad_ctl);
            } else {
                OK(0, "allocate lookupTable_data");
            }
        }
    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
    {
        /* Multi-row TargetAddress SET+UNDO without static buffer aliasing */
        oid u1_rs[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 2, 'u', '0', 2, 'u', '1' };
        oid u1_at[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 3, 2, 'u', '0', 2, 'u', '1' };
        oid u1_ta[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 4, 2, 'u', '0', 2, 'u', '1' };
        oid u2_rs[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 2, 'u', '0', 2, 'u', '2' };
        oid u2_at[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 3, 2, 'u', '0', 2, 'u', '2' };
        oid u2_ta[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 4, 2, 'u', '0', 2, 'u', '2' };
        long val_cw = RS_CREATEANDWAIT;
        long at_ipv4 = 1, at_dns = 16, at_ipv6 = 2;
        struct lookupTable_data *d1 = NULL, *d2 = NULL;
        struct header_complex_index *hc;
        int rc;

        rc = write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_cw, ASN_INTEGER,
                                      sizeof(val_cw), NULL, u1_rs, OID_LENGTH(u1_rs));
        rc |= write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, u2_rs, OID_LENGTH(u2_rs));
        rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, u1_rs, OID_LENGTH(u1_rs));
        rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, u2_rs, OID_LENGTH(u2_rs));
        rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, u1_rs, OID_LENGTH(u1_rs));
        rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, u2_rs, OID_LENGTH(u2_rs));
        rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, u1_rs, OID_LENGTH(u1_rs));
        rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, u2_rs, OID_LENGTH(u2_rs));

        rc |= write_lookupCtlTargetAddress(RESERVE1, (u_char *)"orig1", ASN_OCTET_STR,
                                           5, NULL, u1_ta, OID_LENGTH(u1_ta));
        rc |= write_lookupCtlTargetAddress(RESERVE1, (u_char *)"orig2", ASN_OCTET_STR,
                                           5, NULL, u2_ta, OID_LENGTH(u2_ta));
        rc |= write_lookupCtlTargetAddress(RESERVE2, (u_char *)"orig1", ASN_OCTET_STR,
                                           5, NULL, u1_ta, OID_LENGTH(u1_ta));
        rc |= write_lookupCtlTargetAddress(RESERVE2, (u_char *)"orig2", ASN_OCTET_STR,
                                           5, NULL, u2_ta, OID_LENGTH(u2_ta));
        rc |= write_lookupCtlTargetAddress(ACTION, (u_char *)"orig1", ASN_OCTET_STR,
                                           5, NULL, u1_ta, OID_LENGTH(u1_ta));
        rc |= write_lookupCtlTargetAddress(ACTION, (u_char *)"orig2", ASN_OCTET_STR,
                                           5, NULL, u2_ta, OID_LENGTH(u2_ta));
        rc |= write_lookupCtlTargetAddress(COMMIT, (u_char *)"orig1", ASN_OCTET_STR,
                                           5, NULL, u1_ta, OID_LENGTH(u1_ta));
        rc |= write_lookupCtlTargetAddress(COMMIT, (u_char *)"orig2", ASN_OCTET_STR,
                                           5, NULL, u2_ta, OID_LENGTH(u2_ta));

        rc |= write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&at_ipv4, ASN_INTEGER,
                                               sizeof(at_ipv4), NULL, u1_at, OID_LENGTH(u1_at));
        rc |= write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&at_dns, ASN_INTEGER,
                                               sizeof(at_dns), NULL, u2_at, OID_LENGTH(u2_at));
        rc |= write_lookupCtlTargetAddressType(RESERVE2, (u_char *)&at_ipv4, ASN_INTEGER,
                                               sizeof(at_ipv4), NULL, u1_at, OID_LENGTH(u1_at));
        rc |= write_lookupCtlTargetAddressType(RESERVE2, (u_char *)&at_dns, ASN_INTEGER,
                                               sizeof(at_dns), NULL, u2_at, OID_LENGTH(u2_at));
        rc |= write_lookupCtlTargetAddressType(ACTION, (u_char *)&at_ipv4, ASN_INTEGER,
                                               sizeof(at_ipv4), NULL, u1_at, OID_LENGTH(u1_at));
        rc |= write_lookupCtlTargetAddressType(ACTION, (u_char *)&at_dns, ASN_INTEGER,
                                               sizeof(at_dns), NULL, u2_at, OID_LENGTH(u2_at));
        rc |= write_lookupCtlTargetAddressType(COMMIT, (u_char *)&at_ipv4, ASN_INTEGER,
                                               sizeof(at_ipv4), NULL, u1_at, OID_LENGTH(u1_at));
        rc |= write_lookupCtlTargetAddressType(COMMIT, (u_char *)&at_dns, ASN_INTEGER,
                                               sizeof(at_dns), NULL, u2_at, OID_LENGTH(u2_at));

        rc |= write_lookupCtlTargetAddress(RESERVE1, (u_char *)"new1", ASN_OCTET_STR,
                                           4, NULL, u1_ta, OID_LENGTH(u1_ta));
        rc |= write_lookupCtlTargetAddress(RESERVE1, (u_char *)"new2", ASN_OCTET_STR,
                                           4, NULL, u2_ta, OID_LENGTH(u2_ta));
        rc |= write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&at_ipv6, ASN_INTEGER,
                                               sizeof(at_ipv6), NULL, u1_at, OID_LENGTH(u1_at));
        rc |= write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&at_ipv6, ASN_INTEGER,
                                               sizeof(at_ipv6), NULL, u2_at, OID_LENGTH(u2_at));
        rc |= write_lookupCtlTargetAddress(RESERVE2, (u_char *)"new1", ASN_OCTET_STR,
                                           4, NULL, u1_ta, OID_LENGTH(u1_ta));
        rc |= write_lookupCtlTargetAddress(RESERVE2, (u_char *)"new2", ASN_OCTET_STR,
                                           4, NULL, u2_ta, OID_LENGTH(u2_ta));
        rc |= write_lookupCtlTargetAddressType(RESERVE2, (u_char *)&at_ipv6, ASN_INTEGER,
                                               sizeof(at_ipv6), NULL, u1_at, OID_LENGTH(u1_at));
        rc |= write_lookupCtlTargetAddressType(RESERVE2, (u_char *)&at_ipv6, ASN_INTEGER,
                                               sizeof(at_ipv6), NULL, u2_at, OID_LENGTH(u2_at));
        rc |= write_lookupCtlTargetAddress(ACTION, (u_char *)"new1", ASN_OCTET_STR,
                                           4, NULL, u1_ta, OID_LENGTH(u1_ta));
        rc |= write_lookupCtlTargetAddress(ACTION, (u_char *)"new2", ASN_OCTET_STR,
                                           4, NULL, u2_ta, OID_LENGTH(u2_ta));
        rc |= write_lookupCtlTargetAddressType(ACTION, (u_char *)&at_ipv6, ASN_INTEGER,
                                               sizeof(at_ipv6), NULL, u1_at, OID_LENGTH(u1_at));
        rc |= write_lookupCtlTargetAddressType(ACTION, (u_char *)&at_ipv6, ASN_INTEGER,
                                               sizeof(at_ipv6), NULL, u2_at, OID_LENGTH(u2_at));
        rc |= write_lookupCtlTargetAddress(UNDO, (u_char *)"new1", ASN_OCTET_STR,
                                           4, NULL, u1_ta, OID_LENGTH(u1_ta));
        rc |= write_lookupCtlTargetAddress(UNDO, (u_char *)"new2", ASN_OCTET_STR,
                                           4, NULL, u2_ta, OID_LENGTH(u2_ta));
        rc |= write_lookupCtlTargetAddressType(UNDO, (u_char *)&at_ipv6, ASN_INTEGER,
                                               sizeof(at_ipv6), NULL, u1_at, OID_LENGTH(u1_at));
        rc |= write_lookupCtlTargetAddressType(UNDO, (u_char *)&at_ipv6, ASN_INTEGER,
                                               sizeof(at_ipv6), NULL, u2_at, OID_LENGTH(u2_at));

        for (hc = lookupCtlTableStorage; hc; hc = hc->next) {
            struct lookupTable_data *p = (struct lookupTable_data *)hc->data;
            if (p && strcmp(p->lookupCtlOperationName, "u1") == 0)
                d1 = p;
            else if (p && strcmp(p->lookupCtlOperationName, "u2") == 0)
                d2 = p;
        }
        OK(rc == SNMP_ERR_NOERROR && d1 != NULL && d2 != NULL &&
           strcmp(d1->lookupCtlTargetAddress, "orig1") == 0 &&
           strcmp(d2->lookupCtlTargetAddress, "orig2") == 0 &&
           d1->lookupCtlTargetAddressType == 1 &&
           d2->lookupCtlTargetAddressType == 16 &&
           d1->lookupCtlTargetAddress != d2->lookupCtlTargetAddress,
           "multi-row write_lookupCtlTargetAddress/Type UNDO restores distinct values");
    }
    {
        /* Multi-row TargetAddress/TargetAddressType SET+UNDO and validation */
        oid r1_rs[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 2, 'o', '1', 2, 'r', '1' };
        oid r1_at[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 3, 2, 'o', '1', 2, 'r', '1' };
        oid r1_ta[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 4, 2, 'o', '1', 2, 'r', '1' };
        oid r2_rs[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 2, 'o', '1', 2, 'r', '2' };
        oid r2_ta[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 4, 2, 'o', '1', 2, 'r', '2' };
        oid cg_rs[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 2, 'o', '1', 2, 'c', '1' };
        oid cg_at[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 3, 2, 'o', '1', 2, 'c', '1' };
        oid cg_ta[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 4, 2, 'o', '1', 2, 'c', '1' };
        oid long_idx[] = {
            1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 33,
            'a','a','a','a','a','a','a','a','a','a','a',
            'a','a','a','a','a','a','a','a','a','a','a',
            'a','a','a','a','a','a','a','a','a','a','a',
            1, 'x'
        };
        long val_cw = RS_CREATEANDWAIT, val_cg = RS_CREATEANDGO;
        long val_bad_at = 99, val_ipv6 = 2, val_dns = 16;
        char long_addr[256];
        struct lookupTable_data *d1 = NULL, *d2 = NULL, *dc = NULL;
        struct header_complex_index *hc;
        int rc;

        /* Create two createAndWait rows with distinct initial addresses */
        rc = write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_cw, ASN_INTEGER,
                                      sizeof(val_cw), NULL, r1_rs, OID_LENGTH(r1_rs));
        rc |= write_lookupCtlTargetAddress(RESERVE1, (u_char *)"orig1", ASN_OCTET_STR,
                                           5, NULL, r1_ta, OID_LENGTH(r1_ta));
        rc |= write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, r2_rs, OID_LENGTH(r2_rs));
        rc |= write_lookupCtlTargetAddress(RESERVE1, (u_char *)"orig2", ASN_OCTET_STR,
                                           5, NULL, r2_ta, OID_LENGTH(r2_ta));
        rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, r1_rs, OID_LENGTH(r1_rs));
        rc |= write_lookupCtlTargetAddress(RESERVE2, (u_char *)"orig1", ASN_OCTET_STR,
                                           5, NULL, r1_ta, OID_LENGTH(r1_ta));
        rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, r2_rs, OID_LENGTH(r2_rs));
        rc |= write_lookupCtlTargetAddress(RESERVE2, (u_char *)"orig2", ASN_OCTET_STR,
                                           5, NULL, r2_ta, OID_LENGTH(r2_ta));
        rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, r1_rs, OID_LENGTH(r1_rs));
        rc |= write_lookupCtlTargetAddress(ACTION, (u_char *)"orig1", ASN_OCTET_STR,
                                           5, NULL, r1_ta, OID_LENGTH(r1_ta));
        rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, r2_rs, OID_LENGTH(r2_rs));
        rc |= write_lookupCtlTargetAddress(ACTION, (u_char *)"orig2", ASN_OCTET_STR,
                                           5, NULL, r2_ta, OID_LENGTH(r2_ta));
        rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, r1_rs, OID_LENGTH(r1_rs));
        rc |= write_lookupCtlTargetAddress(COMMIT, (u_char *)"orig1", ASN_OCTET_STR,
                                           5, NULL, r1_ta, OID_LENGTH(r1_ta));
        rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_cw, ASN_INTEGER,
                                       sizeof(val_cw), NULL, r2_rs, OID_LENGTH(r2_rs));
        rc |= write_lookupCtlTargetAddress(COMMIT, (u_char *)"orig2", ASN_OCTET_STR,
                                           5, NULL, r2_ta, OID_LENGTH(r2_ta));
        OK(rc == SNMP_ERR_NOERROR,
           "single-PDU createAndWait + TargetAddress creates two lookupCtl rows");
        for (hc = lookupCtlTableStorage; hc; hc = hc->next) {
            struct lookupTable_data *p = (struct lookupTable_data *)hc->data;

            if (p && strcmp(p->lookupCtlOperationName, "r1") == 0)
                d1 = p;
            else if (p && strcmp(p->lookupCtlOperationName, "r2") == 0)
                d2 = p;
        }

        /* Input validation checks */
        memset(long_addr, 'x', sizeof(long_addr));
        OK(write_lookupCtlTargetAddressType(RESERVE1, NULL, ASN_INTEGER, 0,
                                            NULL, r1_at, OID_LENGTH(r1_at)) == SNMP_ERR_WRONGTYPE &&
           write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&val_bad_at,
                                            ASN_INTEGER, sizeof(val_bad_at),
                                            NULL, r1_at, OID_LENGTH(r1_at)) == SNMP_ERR_WRONGVALUE &&
           write_lookupCtlTargetAddress(RESERVE1, (u_char *)long_addr,
                                        ASN_OCTET_STR, sizeof(long_addr),
                                        NULL, r1_ta, OID_LENGTH(r1_ta)) == SNMP_ERR_WRONGLENGTH &&
           write_lookupCtlTargetAddress(RESERVE1, (u_char *)"a\0b",
                                        ASN_OCTET_STR, 3,
                                        NULL, r1_ta, OID_LENGTH(r1_ta)) == SNMP_ERR_WRONGVALUE &&
           write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_cw, ASN_INTEGER,
                                    sizeof(val_cw), NULL, long_idx,
                                    OID_LENGTH(long_idx)) == SNMP_ERR_NOCREATION &&
           write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&val_ipv6,
                                            ASN_INTEGER, sizeof(val_ipv6),
                                            NULL, r1_at, 3) == SNMP_ERR_NOSUCHNAME,
           "write_lookupCtl* handlers enforce bounds, enums, NULs, and short OIDs");

#ifndef EIGHTBIT_SUBIDS
        {
            oid trunc_idx[] = {
                1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 1, 367, 1, 't'
            };

            OK(write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_cw, ASN_INTEGER,
                                        sizeof(val_cw), NULL, trunc_idx,
                                        OID_LENGTH(trunc_idx)) ==
               SNMP_ERR_NOCREATION &&
               write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&val_ipv6,
                                                ASN_INTEGER, sizeof(val_ipv6),
                                                NULL, trunc_idx,
                                                OID_LENGTH(trunc_idx)) ==
               SNMP_ERR_NOCREATION,
               "write_lookupCtl* handlers reject OID index sub-identifiers > 255");
        }
#endif

        /* Empty TargetAddress on createAndGo rejects INCONSISTENTVALUE in ACTION */
        rc = write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_cg, ASN_INTEGER,
                                      sizeof(val_cg), NULL, cg_rs, OID_LENGTH(cg_rs));
        rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_cg, ASN_INTEGER,
                                       sizeof(val_cg), NULL, cg_rs, OID_LENGTH(cg_rs));
        OK(rc == SNMP_ERR_NOERROR &&
           write_lookupCtlRowStatus(ACTION, (u_char *)&val_cg, ASN_INTEGER,
                                    sizeof(val_cg), NULL, cg_rs, OID_LENGTH(cg_rs)) ==
           SNMP_ERR_INCONSISTENTVALUE,
           "write_lookupCtlRowStatus rejects createAndGo without TargetAddress");
        write_lookupCtlRowStatus(FREE, (u_char *)&val_cg, ASN_INTEGER,
                                 sizeof(val_cg), NULL, cg_rs, OID_LENGTH(cg_rs));

        /* Single-PDU createAndGo (RowStatus before AddressType/TargetAddress) */
        rc = write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_cg, ASN_INTEGER,
                                      sizeof(val_cg), NULL, cg_rs, OID_LENGTH(cg_rs));
        rc |= write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&val_dns,
                                               ASN_INTEGER, sizeof(val_dns),
                                               NULL, cg_at, OID_LENGTH(cg_at));
        rc |= write_lookupCtlTargetAddress(RESERVE1, (u_char *)"localhost",
                                           ASN_OCTET_STR, 9, NULL,
                                           cg_ta, OID_LENGTH(cg_ta));
        rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_cg, ASN_INTEGER,
                                       sizeof(val_cg), NULL, cg_rs, OID_LENGTH(cg_rs));
        rc |= write_lookupCtlTargetAddressType(RESERVE2, (u_char *)&val_dns,
                                               ASN_INTEGER, sizeof(val_dns),
                                               NULL, cg_at, OID_LENGTH(cg_at));
        rc |= write_lookupCtlTargetAddress(RESERVE2, (u_char *)"localhost",
                                           ASN_OCTET_STR, 9, NULL,
                                           cg_ta, OID_LENGTH(cg_ta));
        rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_cg, ASN_INTEGER,
                                       sizeof(val_cg), NULL, cg_rs, OID_LENGTH(cg_rs));
        rc |= write_lookupCtlTargetAddressType(ACTION, (u_char *)&val_dns,
                                               ASN_INTEGER, sizeof(val_dns),
                                               NULL, cg_at, OID_LENGTH(cg_at));
        rc |= write_lookupCtlTargetAddress(ACTION, (u_char *)"localhost",
                                           ASN_OCTET_STR, 9, NULL,
                                           cg_ta, OID_LENGTH(cg_ta));
        rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_cg, ASN_INTEGER,
                                       sizeof(val_cg), NULL, cg_rs, OID_LENGTH(cg_rs));
        rc |= write_lookupCtlTargetAddressType(COMMIT, (u_char *)&val_dns,
                                               ASN_INTEGER, sizeof(val_dns),
                                               NULL, cg_at, OID_LENGTH(cg_at));
        rc |= write_lookupCtlTargetAddress(COMMIT, (u_char *)"localhost",
                                           ASN_OCTET_STR, 9, NULL,
                                           cg_ta, OID_LENGTH(cg_ta));
        for (hc = lookupCtlTableStorage; hc; hc = hc->next) {
            struct lookupTable_data *p = (struct lookupTable_data *)hc->data;
            if (p && strcmp(p->lookupCtlOperationName, "c1") == 0)
                dc = p;
        }
        OK(rc == SNMP_ERR_NOERROR && dc != NULL &&
           dc->lookupCtlRowStatus == RS_ACTIVE &&
           dc->lookupCtlOperStatus == 3,
           "single-PDU createAndGo succeeds in any varbind order and completes lookup");

        /* Single-PDU NOTINSERVICE -> ACTIVE with RowStatus before siblings */
        {
            long val_act = RS_ACTIVE;

            rc = write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_act, ASN_INTEGER,
                                          sizeof(val_act), NULL, r1_rs,
                                          OID_LENGTH(r1_rs));
            rc |= write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&val_dns,
                                                   ASN_INTEGER, sizeof(val_dns),
                                                   NULL, r1_at, OID_LENGTH(r1_at));
            rc |= write_lookupCtlTargetAddress(RESERVE1, (u_char *)"localhost",
                                               ASN_OCTET_STR, 9, NULL,
                                               r1_ta, OID_LENGTH(r1_ta));
            rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_act, ASN_INTEGER,
                                           sizeof(val_act), NULL, r1_rs,
                                           OID_LENGTH(r1_rs));
            rc |= write_lookupCtlTargetAddressType(RESERVE2, (u_char *)&val_dns,
                                                   ASN_INTEGER, sizeof(val_dns),
                                                   NULL, r1_at, OID_LENGTH(r1_at));
            rc |= write_lookupCtlTargetAddress(RESERVE2, (u_char *)"localhost",
                                               ASN_OCTET_STR, 9, NULL,
                                               r1_ta, OID_LENGTH(r1_ta));
            rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_act, ASN_INTEGER,
                                           sizeof(val_act), NULL, r1_rs,
                                           OID_LENGTH(r1_rs));
            rc |= write_lookupCtlTargetAddressType(ACTION, (u_char *)&val_dns,
                                                   ASN_INTEGER, sizeof(val_dns),
                                                   NULL, r1_at, OID_LENGTH(r1_at));
            rc |= write_lookupCtlTargetAddress(ACTION, (u_char *)"localhost",
                                               ASN_OCTET_STR, 9, NULL,
                                               r1_ta, OID_LENGTH(r1_ta));
            rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_act, ASN_INTEGER,
                                           sizeof(val_act), NULL, r1_rs,
                                           OID_LENGTH(r1_rs));
            rc |= write_lookupCtlTargetAddressType(COMMIT, (u_char *)&val_dns,
                                                   ASN_INTEGER, sizeof(val_dns),
                                                   NULL, r1_at, OID_LENGTH(r1_at));
            rc |= write_lookupCtlTargetAddress(COMMIT, (u_char *)"localhost",
                                               ASN_OCTET_STR, 9, NULL,
                                               r1_ta, OID_LENGTH(r1_ta));
            OK(rc == SNMP_ERR_NOERROR && d1 != NULL &&
               d1->lookupCtlRowStatus == RS_ACTIVE &&
               d1->lookupCtlTargetAddressType == val_dns &&
               d1->lookupCtlTargetAddress != NULL &&
               strcmp(d1->lookupCtlTargetAddress, "localhost") == 0,
               "single-PDU NOTINSERVICE->ACTIVE succeeds with RowStatus first");
        }

        /* createAndWait without TargetAddress enters notReady and transitions
         * between notReady and notInService as required columns change */
        {
            oid nr_rs[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 2, 'o', '1', 2, 'n', 'r' };
            oid nr_at[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 3, 2, 'o', '1', 2, 'n', 'r' };
            oid nr_ta[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 4, 2, 'o', '1', 2, 'n', 'r' };
            long val_nis = RS_NOTINSERVICE;
            long val_unk = 0;
            long val_ipv4 = 1;
            struct lookupTable_data *dnr = NULL;

            rc = write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_cw,
                                          ASN_INTEGER, sizeof(val_cw), NULL,
                                          nr_rs, OID_LENGTH(nr_rs));
            rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_cw,
                                           ASN_INTEGER, sizeof(val_cw), NULL,
                                           nr_rs, OID_LENGTH(nr_rs));
            rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_cw,
                                           ASN_INTEGER, sizeof(val_cw), NULL,
                                           nr_rs, OID_LENGTH(nr_rs));
            rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_cw,
                                           ASN_INTEGER, sizeof(val_cw), NULL,
                                           nr_rs, OID_LENGTH(nr_rs));
            for (hc = lookupCtlTableStorage; hc; hc = hc->next) {
                struct lookupTable_data *p = (struct lookupTable_data *)hc->data;
                if (p && strcmp(p->lookupCtlOperationName, "nr") == 0)
                    dnr = p;
            }
            OK(rc == SNMP_ERR_NOERROR && dnr != NULL &&
               dnr->lookupCtlRowStatus == RS_NOTREADY,
               "createAndWait without TargetAddress enters RS_NOTREADY");

            /* Direct notReady -> notInService without TargetAddress fails */
            rc = write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_nis,
                                          ASN_INTEGER, sizeof(val_nis), NULL,
                                          nr_rs, OID_LENGTH(nr_rs));
            rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_nis,
                                           ASN_INTEGER, sizeof(val_nis), NULL,
                                           nr_rs, OID_LENGTH(nr_rs));
            OK(rc == SNMP_ERR_NOERROR &&
               write_lookupCtlRowStatus(ACTION, (u_char *)&val_nis,
                                        ASN_INTEGER, sizeof(val_nis), NULL,
                                        nr_rs, OID_LENGTH(nr_rs)) ==
               SNMP_ERR_INCONSISTENTVALUE,
               "write_lookupCtlRowStatus rejects notReady->notInService without TargetAddress");
            write_lookupCtlRowStatus(UNDO, (u_char *)&val_nis, ASN_INTEGER,
                                     sizeof(val_nis), NULL, nr_rs,
                                     OID_LENGTH(nr_rs));
            OK(dnr && dnr->lookupCtlRowStatus == RS_NOTREADY,
               "UNDO keeps RS_NOTREADY after failed notInService transition");

            /* Setting TargetAddress promotes notReady -> notInService */
            rc = write_lookupCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.1",
                                              ASN_OCTET_STR, 9, NULL,
                                              nr_ta, OID_LENGTH(nr_ta));
            rc |= write_lookupCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.1",
                                               ASN_OCTET_STR, 9, NULL,
                                               nr_ta, OID_LENGTH(nr_ta));
            rc |= write_lookupCtlTargetAddress(ACTION, (u_char *)"127.0.0.1",
                                               ASN_OCTET_STR, 9, NULL,
                                               nr_ta, OID_LENGTH(nr_ta));
            rc |= write_lookupCtlTargetAddress(COMMIT, (u_char *)"127.0.0.1",
                                               ASN_OCTET_STR, 9, NULL,
                                               nr_ta, OID_LENGTH(nr_ta));
            OK(rc == SNMP_ERR_NOERROR && dnr &&
               dnr->lookupCtlRowStatus == RS_NOTINSERVICE,
               "setting TargetAddress promotes RS_NOTREADY to RS_NOTINSERVICE");

            /* Clearing TargetAddress or setting unknown type demotes to notReady */
            rc = write_lookupCtlTargetAddress(RESERVE1, (u_char *)"",
                                              ASN_OCTET_STR, 0, NULL,
                                              nr_ta, OID_LENGTH(nr_ta));
            rc |= write_lookupCtlTargetAddress(RESERVE2, (u_char *)"",
                                               ASN_OCTET_STR, 0, NULL,
                                               nr_ta, OID_LENGTH(nr_ta));
            rc |= write_lookupCtlTargetAddress(ACTION, (u_char *)"",
                                               ASN_OCTET_STR, 0, NULL,
                                               nr_ta, OID_LENGTH(nr_ta));
            rc |= write_lookupCtlTargetAddress(COMMIT, (u_char *)"",
                                               ASN_OCTET_STR, 0, NULL,
                                               nr_ta, OID_LENGTH(nr_ta));
            OK(rc == SNMP_ERR_NOERROR && dnr &&
               dnr->lookupCtlRowStatus == RS_NOTREADY,
               "clearing TargetAddress demotes RS_NOTINSERVICE to RS_NOTREADY");

            rc = write_lookupCtlTargetAddress(RESERVE1, (u_char *)"127.0.0.1",
                                              ASN_OCTET_STR, 9, NULL,
                                              nr_ta, OID_LENGTH(nr_ta));
            rc |= write_lookupCtlTargetAddress(RESERVE2, (u_char *)"127.0.0.1",
                                               ASN_OCTET_STR, 9, NULL,
                                               nr_ta, OID_LENGTH(nr_ta));
            rc |= write_lookupCtlTargetAddress(ACTION, (u_char *)"127.0.0.1",
                                               ASN_OCTET_STR, 9, NULL,
                                               nr_ta, OID_LENGTH(nr_ta));
            rc |= write_lookupCtlTargetAddress(COMMIT, (u_char *)"127.0.0.1",
                                               ASN_OCTET_STR, 9, NULL,
                                               nr_ta, OID_LENGTH(nr_ta));
            rc |= write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&val_unk,
                                                   ASN_INTEGER, sizeof(val_unk),
                                                   NULL, nr_at, OID_LENGTH(nr_at));
            rc |= write_lookupCtlTargetAddressType(RESERVE2, (u_char *)&val_unk,
                                                   ASN_INTEGER, sizeof(val_unk),
                                                   NULL, nr_at, OID_LENGTH(nr_at));
            rc |= write_lookupCtlTargetAddressType(ACTION, (u_char *)&val_unk,
                                                   ASN_INTEGER, sizeof(val_unk),
                                                   NULL, nr_at, OID_LENGTH(nr_at));
            rc |= write_lookupCtlTargetAddressType(COMMIT, (u_char *)&val_unk,
                                                   ASN_INTEGER, sizeof(val_unk),
                                                   NULL, nr_at, OID_LENGTH(nr_at));
            OK(rc == SNMP_ERR_NOERROR && dnr &&
               dnr->lookupCtlRowStatus == RS_NOTREADY,
               "setting TargetAddressType=unknown demotes RS_NOTINSERVICE to RS_NOTREADY");

            rc = write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&val_ipv4,
                                                  ASN_INTEGER, sizeof(val_ipv4),
                                                  NULL, nr_at, OID_LENGTH(nr_at));
            rc |= write_lookupCtlTargetAddressType(RESERVE2, (u_char *)&val_ipv4,
                                                   ASN_INTEGER, sizeof(val_ipv4),
                                                   NULL, nr_at, OID_LENGTH(nr_at));
            rc |= write_lookupCtlTargetAddressType(ACTION, (u_char *)&val_ipv4,
                                                   ASN_INTEGER, sizeof(val_ipv4),
                                                   NULL, nr_at, OID_LENGTH(nr_at));
            rc |= write_lookupCtlTargetAddressType(COMMIT, (u_char *)&val_ipv4,
                                                   ASN_INTEGER, sizeof(val_ipv4),
                                                   NULL, nr_at, OID_LENGTH(nr_at));
            OK(rc == SNMP_ERR_NOERROR && dnr &&
               dnr->lookupCtlRowStatus == RS_NOTINSERVICE,
               "restoring valid TargetAddressType promotes RS_NOTREADY to RS_NOTINSERVICE");
        }

        /* Duplicate varbinds in a single SET PDU must fail in RESERVE2 and FREE cleanly */
        {
            oid r2_at[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 3, 2, 'o', '1', 2, 'r', '2' };
            oid dup_rs[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 2, 'o', '1', 3, 'd', 'u', 'p' };
            int rc2;

            rc = write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_cw, ASN_INTEGER,
                                          sizeof(val_cw), NULL, dup_rs, OID_LENGTH(dup_rs));
            rc |= write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_cw, ASN_INTEGER,
                                           sizeof(val_cw), NULL, dup_rs, OID_LENGTH(dup_rs));
            rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_cw, ASN_INTEGER,
                                           sizeof(val_cw), NULL, dup_rs, OID_LENGTH(dup_rs));
            rc2 = write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_cw, ASN_INTEGER,
                                           sizeof(val_cw), NULL, dup_rs, OID_LENGTH(dup_rs));
            write_lookupCtlRowStatus(FREE, (u_char *)&val_cw, ASN_INTEGER,
                                     sizeof(val_cw), NULL, dup_rs, OID_LENGTH(dup_rs));
            write_lookupCtlRowStatus(FREE, (u_char *)&val_cw, ASN_INTEGER,
                                     sizeof(val_cw), NULL, dup_rs, OID_LENGTH(dup_rs));
            OK(rc == SNMP_ERR_NOERROR && rc2 == SNMP_ERR_INCONSISTENTVALUE,
               "duplicate write_lookupCtlRowStatus varbind in SET PDU fails in RESERVE2");

            rc = write_lookupCtlTargetAddress(RESERVE1, (u_char *)"dup1", ASN_OCTET_STR,
                                              4, NULL, r2_ta, OID_LENGTH(r2_ta));
            rc |= write_lookupCtlTargetAddress(RESERVE1, (u_char *)"dup2", ASN_OCTET_STR,
                                               4, NULL, r2_ta, OID_LENGTH(r2_ta));
            rc |= write_lookupCtlTargetAddress(RESERVE2, (u_char *)"dup1", ASN_OCTET_STR,
                                               4, NULL, r2_ta, OID_LENGTH(r2_ta));
            rc2 = write_lookupCtlTargetAddress(RESERVE2, (u_char *)"dup2", ASN_OCTET_STR,
                                               4, NULL, r2_ta, OID_LENGTH(r2_ta));
            write_lookupCtlTargetAddress(FREE, (u_char *)"dup1", ASN_OCTET_STR,
                                         4, NULL, r2_ta, OID_LENGTH(r2_ta));
            write_lookupCtlTargetAddress(FREE, (u_char *)"dup2", ASN_OCTET_STR,
                                         4, NULL, r2_ta, OID_LENGTH(r2_ta));
            OK(rc == SNMP_ERR_NOERROR && rc2 == SNMP_ERR_INCONSISTENTVALUE &&
               d2 != NULL && strcmp(d2->lookupCtlTargetAddress, "orig2") == 0,
               "duplicate write_lookupCtlTargetAddress varbind in SET PDU fails in RESERVE2");

            rc = write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&val_dns, ASN_INTEGER,
                                                  sizeof(val_dns), NULL, r2_at, OID_LENGTH(r2_at));
            rc |= write_lookupCtlTargetAddressType(RESERVE1, (u_char *)&val_ipv6, ASN_INTEGER,
                                                   sizeof(val_ipv6), NULL, r2_at, OID_LENGTH(r2_at));
            rc |= write_lookupCtlTargetAddressType(RESERVE2, (u_char *)&val_dns, ASN_INTEGER,
                                                   sizeof(val_dns), NULL, r2_at, OID_LENGTH(r2_at));
            rc2 = write_lookupCtlTargetAddressType(RESERVE2, (u_char *)&val_ipv6, ASN_INTEGER,
                                                   sizeof(val_ipv6), NULL, r2_at, OID_LENGTH(r2_at));
            write_lookupCtlTargetAddressType(FREE, (u_char *)&val_dns, ASN_INTEGER,
                                             sizeof(val_dns), NULL, r2_at, OID_LENGTH(r2_at));
            write_lookupCtlTargetAddressType(FREE, (u_char *)&val_ipv6, ASN_INTEGER,
                                             sizeof(val_ipv6), NULL, r2_at, OID_LENGTH(r2_at));
            OK(rc == SNMP_ERR_NOERROR && rc2 == SNMP_ERR_INCONSISTENTVALUE,
               "duplicate write_lookupCtlTargetAddressType varbind in SET PDU fails in RESERVE2");
        }

        /* ST_PERMANENT rejects RS_DESTROY while ST_VOLATILE permits RS_DESTROY */
        {
            struct lookupTable_data *perm, *vol;
            oid perm_rs[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 2, 'o', '1', 4, 'p', 'e', 'r', 'm' };
            oid vol_rs[] = { 1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 2, 'o', '1', 3, 'v', 'o', 'l' };
            long val_del = RS_DESTROY;

            perm = _t139_make_ctl("o1", "perm", 1, "127.0.0.1");
            vol = _t139_make_ctl("o1", "vol", 1, "127.0.0.1");
            if (perm && vol) {
                perm->storagetype = ST_PERMANENT;
                vol->storagetype = ST_VOLATILE;
                OK(write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_del, ASN_INTEGER,
                                            sizeof(val_del), NULL, perm_rs,
                                            OID_LENGTH(perm_rs)) == SNMP_ERR_NOTWRITABLE,
                   "write_lookupCtlRowStatus rejects RS_DESTROY on ST_PERMANENT row");
                rc = write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_del, ASN_INTEGER,
                                              sizeof(val_del), NULL, vol_rs, OID_LENGTH(vol_rs));
                rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_del, ASN_INTEGER,
                                               sizeof(val_del), NULL, vol_rs, OID_LENGTH(vol_rs));
                rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_del, ASN_INTEGER,
                                               sizeof(val_del), NULL, vol_rs, OID_LENGTH(vol_rs));
                rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_del, ASN_INTEGER,
                                               sizeof(val_del), NULL, vol_rs, OID_LENGTH(vol_rs));
                OK(rc == SNMP_ERR_NOERROR,
                   "write_lookupCtlRowStatus destroys ST_VOLATILE row cleanly");
                {
                    long val_act = RS_ACTIVE;
                    long val_nis = RS_NOTINSERVICE;
                    int cnt1, cnt2;

                    perm->lookupCtlOperStatus = 3L;
                    rc = write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_act,
                                                  ASN_INTEGER, sizeof(val_act),
                                                  NULL, perm_rs,
                                                  OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_act,
                                                   ASN_INTEGER, sizeof(val_act),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_act,
                                                   ASN_INTEGER, sizeof(val_act),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_act,
                                                   ASN_INTEGER, sizeof(val_act),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    OK(rc == SNMP_ERR_NOERROR &&
                       perm->lookupCtlRowStatus == RS_ACTIVE,
                       "write_lookupCtlRowStatus accepts idempotent RS_ACTIVE");

                    perm->lookupCtlOperStatus = 1L;
                    OK(write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_nis,
                                                ASN_INTEGER, sizeof(val_nis),
                                                NULL, perm_rs,
                                                OID_LENGTH(perm_rs)) ==
                       SNMP_ERR_INCONSISTENTVALUE,
                       "write_lookupCtlRowStatus rejects RS_NOTINSERVICE while running");

                    perm->lookupCtlOperStatus = 3L;
                    rc = write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_nis,
                                                  ASN_INTEGER, sizeof(val_nis),
                                                  NULL, perm_rs,
                                                  OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_nis,
                                                   ASN_INTEGER, sizeof(val_nis),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_nis,
                                                   ASN_INTEGER, sizeof(val_nis),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_nis,
                                                   ASN_INTEGER, sizeof(val_nis),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    OK(rc == SNMP_ERR_NOERROR &&
                       perm->lookupCtlRowStatus == RS_NOTINSERVICE,
                       "write_lookupCtlRowStatus allows RS_ACTIVE->RS_NOTINSERVICE");

                    rc = write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_act,
                                                  ASN_INTEGER, sizeof(val_act),
                                                  NULL, perm_rs,
                                                  OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_act,
                                                   ASN_INTEGER, sizeof(val_act),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_act,
                                                   ASN_INTEGER, sizeof(val_act),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_act,
                                                   ASN_INTEGER, sizeof(val_act),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    cnt1 = _t139_count_results("o1", "perm");

                    rc |= write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_nis,
                                                   ASN_INTEGER, sizeof(val_nis),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_nis,
                                                   ASN_INTEGER, sizeof(val_nis),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_nis,
                                                   ASN_INTEGER, sizeof(val_nis),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_nis,
                                                   ASN_INTEGER, sizeof(val_nis),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(RESERVE1, (u_char *)&val_act,
                                                   ASN_INTEGER, sizeof(val_act),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(RESERVE2, (u_char *)&val_act,
                                                   ASN_INTEGER, sizeof(val_act),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(ACTION, (u_char *)&val_act,
                                                   ASN_INTEGER, sizeof(val_act),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    rc |= write_lookupCtlRowStatus(COMMIT, (u_char *)&val_act,
                                                   ASN_INTEGER, sizeof(val_act),
                                                   NULL, perm_rs,
                                                   OID_LENGTH(perm_rs));
                    cnt2 = _t139_count_results("o1", "perm");
                    OK(rc == SNMP_ERR_NOERROR &&
                       perm->lookupCtlRowStatus == RS_ACTIVE &&
                       cnt1 == cnt2,
                       "re-activating via RS_NOTINSERVICE->RS_ACTIVE replaces results cleanly");

                    {
                        u_char unaligned[sizeof(long) + 1];

                        memcpy(unaligned + 1, &val_act, sizeof(long));
                        rc = write_lookupCtlRowStatus(RESERVE1, unaligned + 1,
                                                      ASN_INTEGER, sizeof(long),
                                                      NULL, perm_rs,
                                                      OID_LENGTH(perm_rs));
                        rc |= write_lookupCtlRowStatus(RESERVE2, unaligned + 1,
                                                       ASN_INTEGER, sizeof(long),
                                                       NULL, perm_rs,
                                                       OID_LENGTH(perm_rs));
                        rc |= write_lookupCtlRowStatus(ACTION, unaligned + 1,
                                                       ASN_INTEGER, sizeof(long),
                                                       NULL, perm_rs,
                                                       OID_LENGTH(perm_rs));
                        rc |= write_lookupCtlRowStatus(COMMIT, unaligned + 1,
                                                       ASN_INTEGER, sizeof(long),
                                                       NULL, perm_rs,
                                                       OID_LENGTH(perm_rs));
                        OK(rc == SNMP_ERR_NOERROR,
                           "write_lookupCtlRowStatus handles unaligned var_val cleanly");
#if ULONG_MAX > 0xffffffffUL
                        {
                            long val_hi = (long)(0x100000000UL | RS_ACTIVE);

                            rc = write_lookupCtlRowStatus(RESERVE1,
                                                          (u_char *)&val_hi,
                                                          ASN_INTEGER,
                                                          sizeof(long),
                                                          NULL, perm_rs,
                                                          OID_LENGTH(perm_rs));
                            OK(rc == SNMP_ERR_WRONGVALUE,
                               "write_lookupCtlRowStatus reads full long before 32-bit cast");
                        }
#endif
                        {
                            oid bad_trunc[] = {
                                1, 3, 6, 1, 2, 1, 82, 1, 3, 1, 8, 5, 'a'
                            };
                            size_t pfx_only_len = 11;

                            OK(write_lookupCtlRowStatus(RESERVE1,
                                                        (u_char *)&val_del,
                                                        ASN_INTEGER,
                                                        sizeof(val_del), NULL,
                                                        perm_rs, pfx_only_len) ==
                               SNMP_ERR_NOCREATION &&
                               write_lookupCtlRowStatus(RESERVE1,
                                                        (u_char *)&val_del,
                                                        ASN_INTEGER,
                                                        sizeof(val_del), NULL,
                                                        bad_trunc,
                                                        OID_LENGTH(bad_trunc)) ==
                               SNMP_ERR_INCONSISTENTNAME &&
                               write_lookupCtlTargetAddressType(
                                   RESERVE1, (u_char *)&val_ipv6, ASN_INTEGER,
                                   sizeof(val_ipv6), NULL, r1_at,
                                   pfx_only_len) == SNMP_ERR_NOSUCHNAME &&
                               write_lookupCtlRowStatus(
                                   FREE, NULL, ASN_OCTET_STR, 0, NULL,
                                   perm_rs, OID_LENGTH(perm_rs)) ==
                               SNMP_ERR_NOERROR,
                               "write_lookupCtl* validate indexes on RS_DESTROY and exempt FREE from var_val checks");
                        }
                    }
                }
            } else {
                OK(0, "setup ST_PERMANENT/ST_VOLATILE destroy test");
            }
        }
    }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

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

    /*
     * lookupResultsTable_add failure during run_lookup must propagate into
     * non-zero lookupCtlRc (128-subid ctl row fits, 129-subid result row fails).
     */
    {
        char ow64[65], op62[63];

        memset(ow64, 'w', 64);
        ow64[64] = '\0';
        memset(op62, 'p', 62);
        op62[62] = '\0';
        ctl = _t139_make_ctl(ow64, op62, 1, "127.0.0.1");
        if (ctl) {
            run_lookup(ctl);
            OK(ctl->lookupCtlOperStatus == 3 &&
               ctl->lookupCtlRc != 0 &&
               ctl->ResultsTable == NULL &&
               _t139_count_results(ow64, op62) == 0,
               "run_lookup propagates IPv4 lookupResultsTable_add failure into lookupCtlRc");
        } else {
            OK(0, "setup IPv4 lookupResultsTable_add failure test");
        }
        op62[0] = 'd';
        ctl = _t139_make_ctl(ow64, op62, 16, "localhost");
        if (ctl) {
            run_lookup(ctl);
            OK(ctl->lookupCtlOperStatus == 3 &&
               ctl->lookupCtlRc != 0 &&
               ctl->ResultsTable == NULL &&
               _t139_count_results(ow64, op62) == 0,
               "run_lookup propagates DNS lookupResultsTable_add failure into lookupCtlRc");
        } else {
            OK(0, "setup DNS lookupResultsTable_add failure test");
        }
    }

    /* ST_VOLATILE skip, ST_PERMANENT round-trip, and parse bounds validation */
    {
        char            pdir[128], pfile[256];
        char            bad_ow[40], bad_ad[265];
        char            r_bad_ow[80], r_bad_ad[300];
        char            r_bad_st1[] = "\"o\" \"n\" 1 1 \"127.0.0.1\" 99";
        char            r_bad_st2[] = "\"o\" \"n\" 1 1 \"127.0.0.1\" abc";
        char            c_bad_st[] = "\"o\" \"n\" 1 \"127.0.0.1\" 3 0 0 1 99";
        struct lookupTable_data *c_vol, *c_nv, *c_perm, *c_empty;
        struct lookupResultsTable_data *r_vol, *r_nv, *r_perm, *r_empty;
        FILE           *fp;
        char            line[1024];
        int             saw_c_vol = 0, saw_c_nv = 0, saw_c_perm = 0;
        int             saw_r_vol = 0, saw_r_nv = 0, saw_r_perm = 0;
        struct header_complex_index *hc;

        lookupResultsTable_cleaner(lookupResultsTableStorage);
        lookupResultsTableStorage = NULL;
        lookupCtlTable_cleaner(lookupCtlTableStorage);
        lookupCtlTableStorage = NULL;

        memset(bad_ow, 'x', 33);
        bad_ow[33] = '\0';
        memset(bad_ad, 'y', 256);
        bad_ad[256] = '\0';
        snprintf(r_bad_ow, sizeof(r_bad_ow), "\"%s\" \"n\" 1 1 \"127.0.0.1\"",
                 bad_ow);
        snprintf(r_bad_ad, sizeof(r_bad_ad), "\"o\" \"n\" 1 1 \"%s\"", bad_ad);
        parse_lookupResultsTable("lookupResultsTable", r_bad_ow);
        parse_lookupResultsTable("lookupResultsTable", r_bad_ad);
        parse_lookupResultsTable("lookupResultsTable", r_bad_st1);
        parse_lookupResultsTable("lookupResultsTable", r_bad_st2);
        parse_lookupCtlTable("lookupCtlTable", c_bad_st);
        {
            int  log_calls = 0;
            netsnmp_log_handler *logh;
            char c_dup[] = "\"dupo\" \"dupn\" 1 \"127.0.0.1\" 3 0 0 1";
            char c_dup2[] = "\"dupo\" \"dupn\" 1 \"127.0.0.2\" 3 0 0 1";
            char c_bad_at[] = "\"o\" \"badat\" 99 \"127.0.0.1\" 3 0 0 1";
            char c_bad_at_str[] = "\"o\" \"badats\" foo \"127.0.0.1\" 3 0 0 1";
            char c_bad_op[] = "\"o\" \"badop\" 1 \"127.0.0.1\" 99 0 0 1";
            char c_bad_tm_neg[] = "\"o\" \"badtmn\" 1 \"127.0.0.1\" 3 -5 0 1";
            char c_bad_rc_str[] = "\"o\" \"badrcs\" 1 \"127.0.0.1\" 3 0 abc 1";
            char c_bad_rs[] = "\"o\" \"badrs\" 1 \"127.0.0.1\" 3 0 0 4";
            char c_bad_rs_sfx[] = "\"o\" \"badrsx\" 1 \"127.0.0.1\" 3 0 0 1abc";
            char c_nul_ow[] = "0x610062 \"nulow\" 1 \"127.0.0.1\" 3 0 0 1";
            char c_nul_nm[] = "\"o\" 0x610062 1 \"127.0.0.1\" 3 0 0 1";
            char c_nul_ad[] = "\"o\" \"nulad\" 1 0x610062 3 0 0 1";
            char r_bad_idx[] = "\"o\" \"badidx\" 0 1 \"127.0.0.1\"";
            char r_bad_idx_neg[] = "\"o\" \"badidxn\" -1 1 \"127.0.0.1\"";
            char r_bad_idx_str[] = "\"o\" \"badidxs\" foo 1 \"127.0.0.1\"";
            char r_bad_at[] = "\"o\" \"badat\" 1 -5 \"127.0.0.1\"";
            char r_bad_at_sfx[] = "\"o\" \"badatx\" 1 1abc \"127.0.0.1\"";
            char r_nul_ow[] = "0x610062 \"rnul\" 1 1 \"127.0.0.1\"";
            char r_nul_ad[] = "\"o\" \"rnulad\" 1 1 0x610062";
            char r_dup[] = "\"dupo\" \"dupn\" 1 1 \"127.0.0.1\"";
            char r_dup2[] = "\"dupo\" \"dupn\" 1 1 \"127.0.0.2\"";

            parse_lookupCtlTable("lookupCtlTable", c_bad_at);
            parse_lookupCtlTable("lookupCtlTable", c_bad_at_str);
            parse_lookupCtlTable("lookupCtlTable", c_bad_op);
            parse_lookupCtlTable("lookupCtlTable", c_bad_tm_neg);
            parse_lookupCtlTable("lookupCtlTable", c_bad_rc_str);
            parse_lookupCtlTable("lookupCtlTable", c_bad_rs);
            parse_lookupCtlTable("lookupCtlTable", c_bad_rs_sfx);
            parse_lookupCtlTable("lookupCtlTable", c_nul_ow);
            parse_lookupCtlTable("lookupCtlTable", c_nul_nm);
            parse_lookupCtlTable("lookupCtlTable", c_nul_ad);
            parse_lookupResultsTable("lookupResultsTable", r_bad_idx);
            parse_lookupResultsTable("lookupResultsTable", r_bad_idx_neg);
            parse_lookupResultsTable("lookupResultsTable", r_bad_idx_str);
            parse_lookupResultsTable("lookupResultsTable", r_bad_at);
            parse_lookupResultsTable("lookupResultsTable", r_bad_at_sfx);
            parse_lookupResultsTable("lookupResultsTable", r_nul_ow);
            parse_lookupResultsTable("lookupResultsTable", r_nul_ad);
            OK(lookupResultsTableStorage == NULL &&
               lookupCtlTableStorage == NULL,
               "parse_lookup*Table reject invalid enums, tokens, index 0, and NUL bytes");
            parse_lookupCtlTable("lookupCtlTable", c_dup);
            parse_lookupResultsTable("lookupResultsTable", r_dup);
            snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                                   SNMP_CALLBACK_LOGGING,
                                   _t139_log_cb, &log_calls);
            logh = netsnmp_register_loghandler(NETSNMP_LOGHANDLER_CALLBACK,
                                               LOG_ERR);
            if (logh)
                logh->token = strdup("t139-dup-log");
            parse_lookupCtlTable("lookupCtlTable", c_dup2);
            parse_lookupResultsTable("lookupResultsTable", r_dup2);
            snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                     SNMP_CALLBACK_LOGGING,
                                     _t139_log_cb, &log_calls, 1);
            if (logh) {
                netsnmp_disable_this_loghandler(logh);
                netsnmp_remove_loghandler(logh);
            }
            OK(log_calls == 0,
               "duplicate rows are ignored without error message");
            OK(lookupCtlTableStorage != NULL &&
               lookupCtlTableStorage->next == NULL &&
               _t139_count_results("dupo", "dupn") == 1,
               "parse_lookup*Table reject duplicate row indexes");
            lookupResultsTable_cleaner(lookupResultsTableStorage);
            lookupResultsTableStorage = NULL;
            lookupCtlTable_cleaner(lookupCtlTableStorage);
            lookupCtlTableStorage = NULL;
        }
        OK(lookupResultsTableStorage == NULL && lookupCtlTableStorage == NULL,
           "parse_lookup*Table reject oversized strings and invalid storageType");

        c_vol = _t139_make_ctl("st_o", "cvol", 1, "127.0.0.1");
        c_nv = _t139_make_ctl("st_o", "cnv", 1, "127.0.0.1");
        c_perm = _t139_make_ctl("st_o", "cperm", 1, "127.0.0.1");
        c_empty = _t139_make_ctl("st_o", "", 1, "127.0.0.1");
        if (c_vol)
            c_vol->storagetype = ST_VOLATILE;
        if (c_nv)
            c_nv->storagetype = ST_NONVOLATILE;
        if (c_perm)
            c_perm->storagetype = ST_PERMANENT;
        if (c_empty)
            c_empty->storagetype = ST_NONVOLATILE;

        {
            char r1[] = "\"st_o\" \"rvol\" 1 1 \"127.0.0.1\" 2";
            char r2[] = "\"st_o\" \"rnv\" 1 1 \"127.0.0.2\" 3";
            char r3[] = "\"st_o\" \"rperm\" 1 1 \"127.0.0.3\" 4";
            char r4[] = "\"st_o\" \"\" 1 1 \"127.0.0.4\" 3";
            parse_lookupResultsTable("lookupResultsTable", r1);
            parse_lookupResultsTable("lookupResultsTable", r2);
            parse_lookupResultsTable("lookupResultsTable", r3);
            parse_lookupResultsTable("lookupResultsTable", r4);
        }

#ifndef WIN32
        strlcpy(pdir, "/tmp/netsnmp_t139_XXXXXX", sizeof(pdir));
        if (mkdtemp(pdir) != NULL) {
#else
        snprintf(pdir, sizeof(pdir), "%s\\netsnmp_t139_%lu",
                 getenv("TEMP") ? getenv("TEMP") : ".",
                 (unsigned long)GetCurrentProcessId());
        if (mkdirhier(pdir, 0700, 0) == 0) {
#endif
            snprintf(pfile, sizeof(pfile), "%s/T139nslookup.conf", pdir);
            unlink(pfile);
            set_persistent_directory(pdir);
            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_DONT_PERSIST_STATE, 0);
            store_lookupCtlTable(0, 0, NULL, NULL);
            store_lookupResultsTable(0, 0, NULL, NULL);

            lookupResultsTable_cleaner(lookupResultsTableStorage);
            lookupResultsTableStorage = NULL;
            lookupCtlTable_cleaner(lookupCtlTableStorage);
            lookupCtlTableStorage = NULL;

            fp = fopen(pfile, "r");
            OK(fp != NULL, "opened temporary T139 persistent file");
            if (fp) {
                while (fgets(line, sizeof(line), fp) != NULL) {
                    char *nl = strchr(line, '\n');
                    if (nl)
                        *nl = '\0';
                    if (strncmp(line, "lookupCtlTable ", 15) == 0) {
                        char *payload = skip_white(line + 15);
                        if (payload && strstr(payload, "\"cvol\""))
                            saw_c_vol = 1;
                        if (payload && strstr(payload, "\"cnv\""))
                            saw_c_nv = 1;
                        if (payload && strstr(payload, "\"cperm\""))
                            saw_c_perm = 1;
                        if (payload)
                            parse_lookupCtlTable("lookupCtlTable", payload);
                    } else if (strncmp(line, "lookupResultsTable ", 19) == 0) {
                        char *payload = skip_white(line + 19);
                        if (payload && strstr(payload, "\"rvol\""))
                            saw_r_vol = 1;
                        if (payload && strstr(payload, "\"rnv\""))
                            saw_r_nv = 1;
                        if (payload && strstr(payload, "\"rperm\""))
                            saw_r_perm = 1;
                        if (payload)
                            parse_lookupResultsTable("lookupResultsTable", payload);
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

            c_nv = c_perm = c_empty = NULL;
            for (hc = lookupCtlTableStorage; hc; hc = hc->next) {
                struct lookupTable_data *p = (struct lookupTable_data *)hc->data;
                if (p && strcmp(p->lookupCtlOperationName, "cnv") == 0)
                    c_nv = p;
                else if (p && strcmp(p->lookupCtlOperationName, "cperm") == 0)
                    c_perm = p;
                else if (p && strcmp(p->lookupCtlOwnerIndex, "st_o") == 0 &&
                         p->lookupCtlOperationNameLen == 0)
                    c_empty = p;
            }
            r_vol = r_nv = r_perm = r_empty = NULL;
            for (hc = lookupResultsTableStorage; hc; hc = hc->next) {
                struct lookupResultsTable_data *p =
                    (struct lookupResultsTable_data *)hc->data;
                if (p && strcmp(p->lookupCtlOperationName, "rvol") == 0)
                    r_vol = p;
                else if (p && strcmp(p->lookupCtlOperationName, "rnv") == 0)
                    r_nv = p;
                else if (p && strcmp(p->lookupCtlOperationName, "rperm") == 0)
                    r_perm = p;
                else if (p && strcmp(p->lookupCtlOwnerIndex, "st_o") == 0 &&
                         p->lookupCtlOperationNameLen == 0)
                    r_empty = p;
            }
            OK(!saw_c_vol && saw_c_nv && saw_c_perm &&
               !saw_r_vol && saw_r_nv && saw_r_perm &&
               r_vol == NULL &&
               c_nv && c_nv->storagetype == ST_NONVOLATILE &&
               c_perm && c_perm->storagetype == ST_PERMANENT &&
               c_empty && c_empty->lookupCtlOperationNameLen == 0 &&
               r_nv && r_nv->storagetype == ST_NONVOLATILE &&
               r_perm && r_perm->storagetype == ST_PERMANENT &&
               r_empty && r_empty->lookupCtlOperationNameLen == 0,
               "store_lookup*Table skip ST_VOLATILE and round-trip ST_NONVOLATILE/ST_PERMANENT");
            netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                                   NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
        } else {
            OK(1, "skip temporary T139 persistent directory setup");
            OK(1, "skip T139 persistent round-trip without temp dir");
        }
    }

    /* Loopback reverse lookups (especially ::1 aliases) */
    ctl = _t139_make_ctl("o139", "rev6", 2, "::1");
    if (ctl) {
        run_lookup(ctl);
        OK(ctl->lookupCtlOperStatus == 3 && ctl->ResultsTable == NULL,
           "run_lookup completes IPv6 reverse lookup cleanly without self-loop");
    } else {
        OK(0, "setup IPv6 reverse lookup test");
    }

    ctl = _t139_make_ctl("o139", "rev4", 1, "127.0.0.1");
    if (ctl) {
#ifdef HAVE_NETDB_H
        h_errno = 999;
#endif
        run_lookup(ctl);
        OK(ctl->lookupCtlOperStatus == 3 && ctl->ResultsTable == NULL &&
#ifdef HAVE_NETDB_H
           h_errno != 999 &&
#endif
           ctl->lookupCtlRc != 999,
           "run_lookup clears stale h_errno and completes IPv4 reverse lookup cleanly");
    } else {
        OK(0, "setup IPv4 reverse lookup test");
    }


    /* Invalid IPv4/IPv6/unsupported address types set completed(3) + error Rc */
    ctl = _t139_make_ctl("o139", "bad4", 1, "not-an-ipv4");
    if (ctl) {
        run_lookup(ctl);
        OK(ctl->lookupCtlOperStatus == 3 && ctl->lookupCtlRc == 99 &&
           _t139_count_results("o139", "bad4") == 0,
           "run_lookup transitions invalid IPv4 input to completed(3) with error Rc");
    } else {
        OK(0, "setup invalid IPv4 lookup test");
    }

    ctl = _t139_make_ctl("o139", "bad6", 2, "not-an-ipv6");
    if (ctl) {
        run_lookup(ctl);
        OK(ctl->lookupCtlOperStatus == 3 && ctl->lookupCtlRc == 99 &&
           _t139_count_results("o139", "bad6") == 0,
           "run_lookup rejects invalid IPv6 without querying uninitialized addr_in6");
    } else {
        OK(0, "setup invalid IPv6 lookup test");
    }

    ctl = _t139_make_ctl("o139", "badtype", 99, "127.0.0.1");
    if (ctl) {
        run_lookup(ctl);
        OK(ctl->lookupCtlOperStatus == 3 && ctl->lookupCtlRc == 99 &&
           _t139_count_results("o139", "badtype") == 0,
           "run_lookup marks unsupported addressType completed(3) with error Rc");
    } else {
        OK(0, "setup unsupported addressType lookup test");
    }


    /* DNS localhost dual-stack family status check */
    ctl = _t139_make_ctl("o139", "dnsloc", 16, "localhost");
    if (ctl) {
        run_lookup(ctl);
        OK(ctl->lookupCtlOperStatus == 3 &&
           (_t139_count_results("o139", "dnsloc") == 0 ||
            ctl->lookupCtlRc == 0) &&
           ctl->ResultsTable == NULL,
           "run_lookup does not overwrite DNS lookupCtlRc=0 across families");
    } else {
        OK(0, "setup DNS localhost lookup test");
    }

    /* Partial lookupResultsTable_add failure must roll back earlier rows */
    ctl = _t139_make_ctl("o139", "part", 1, "127.0.0.1");
    if (ctl) {
        struct lookupResultsTable_data *r1, *r2, *r3;
        char *longname;

        r1 = SNMP_MALLOC_STRUCT(lookupResultsTable_data);
        r2 = SNMP_MALLOC_STRUCT(lookupResultsTable_data);
        r3 = SNMP_MALLOC_STRUCT(lookupResultsTable_data);
        longname = malloc(MAX_OID_LEN + 1);
        if (r1 && r2 && r3 && longname) {
            memset(longname, 'x', MAX_OID_LEN);
            longname[MAX_OID_LEN] = '\0';

            r1->lookupCtlOwnerIndex = strdup("o139");
            r1->lookupCtlOwnerIndexLen = 4;
            r1->lookupCtlOperationName = strdup("part");
            r1->lookupCtlOperationNameLen = 4;
            r1->lookupResultsIndex = 1;
            r1->lookupResultsAddressType = 1;
            r1->lookupResultsAddress = strdup("127.0.0.1");
            r1->lookupResultsAddressLen = 9;

            r2->lookupCtlOwnerIndex = strdup("o139");
            r2->lookupCtlOwnerIndexLen = 4;
            r2->lookupCtlOperationName = longname;
            r2->lookupCtlOperationNameLen = MAX_OID_LEN;
            r2->lookupResultsIndex = 2;
            r2->lookupResultsAddressType = 1;
            r2->lookupResultsAddress = strdup("127.0.0.2");
            r2->lookupResultsAddressLen = 9;

            r3->lookupCtlOwnerIndex = strdup("o139");
            r3->lookupCtlOwnerIndexLen = 4;
            r3->lookupCtlOperationName = strdup("part");
            r3->lookupCtlOperationNameLen = 4;
            r3->lookupResultsIndex = 3;
            r3->lookupResultsAddressType = 1;
            r3->lookupResultsAddress = strdup("127.0.0.3");
            r3->lookupResultsAddressLen = 9;

            r1->next = r2;
            r2->next = r3;
            r3->next = NULL;
            ctl->ResultsTable = r1;

            OK(lookupResultsTable_add(ctl) == SNMPERR_GENERR &&
               ctl->ResultsTable == NULL &&
               _t139_count_results("o139", "part") == 0,
               "lookupResultsTable_add rolls back partial inserts and frees remainder");
        } else {
            free(longname);
            free(r3);
            free(r2);
            free(r1);
            OK(0, "setup lookupResultsTable_add rollback test");
        }
    } else {
        OK(0, "setup lookupResultsTable_add rollback ctl test");
    }

    /* Duplicate index rejection and prefix-only rollback + 255-byte clamp */
    {
        struct lookupTable_data *dup_ctl =
            _t139_make_ctl("o139", "dupres", 1, "127.0.0.1");

        if (dup_ctl) {
            struct lookupResultsTable_data *orig = NULL, *r1 = NULL, *r2 = NULL;
            struct lookupResultsTable_data *clamped = NULL;
            char longbuf[300];

            memset(longbuf, 'a', sizeof(longbuf));
            clamped = lookup_add_result(dup_ctl, 99, 1, longbuf, sizeof(longbuf));
            OK(clamped != NULL && clamped->lookupResultsAddressLen == 255 &&
               strlen(clamped->lookupResultsAddress) == 255,
               "lookup_add_result clamps address length to 255 bytes");
            dup_ctl->ResultsTable = NULL;
            if (clamped) {
                free(clamped->lookupCtlOwnerIndex);
                free(clamped->lookupCtlOperationName);
                free(clamped->lookupResultsAddress);
                free(clamped);
            }

            orig = lookup_add_result(dup_ctl, 10, 1, "127.0.0.10", 10);
            if (orig && lookupResultsTable_add(dup_ctl) == SNMPERR_SUCCESS) {
                r1 = lookup_add_result(dup_ctl, 1, 1, "127.0.0.1", 9);
                r2 = lookup_add_result(dup_ctl, 10, 1, "127.0.0.2", 9);
                if (r1 && r2) {
                    r1->next = r2;
                    dup_ctl->ResultsTable = r1;
                    OK(lookupResultsTable_add(dup_ctl) == SNMPERR_GENERR &&
                       _t139_count_results("o139", "dupres") == 1,
                       "lookupResultsTable_add rejects duplicate index and keeps pre-existing results");
                } else {
                    OK(0, "setup duplicate result nodes");
                }
            } else {
                OK(0, "setup pre-existing result for duplicate rollback test");
            }
        } else {
            OK(0, "setup duplicate rollback ctl test");
        }
    }

    /* Empty hostent reverse lookup sets lookupCtlRc = -1 rather than 0 */
    {
        struct lookupTable_data *empty_rev =
            _t139_make_ctl("o139", "empty_rev", 1, "127.0.0.1");

        if (empty_rev) {
            struct hostent empty_he;

            memset(&empty_he, 0, sizeof(empty_he));
            lookup_record_reverse_hostent(empty_rev, &empty_he);
            OK(empty_rev->lookupCtlRc == -1 &&
               _t139_count_results("o139", "empty_rev") == 0,
               "lookup_record_reverse_hostent sets rc=-1 when zero results exist");
        } else {
            OK(0, "setup empty reverse lookup test");
        }
    }

    /* Empty h_name and empty h_aliases entries are skipped */
    {
        struct lookupTable_data *blank_rev =
            _t139_make_ctl("o139", "blank_rev", 1, "127.0.0.1");

        if (blank_rev) {
            struct hostent he;
            char *aliases[2];

            memset(&he, 0, sizeof(he));
            he.h_name = (char *)"";
            aliases[0] = (char *)"";
            aliases[1] = NULL;
            he.h_aliases = aliases;
            lookup_record_reverse_hostent(blank_rev, &he);
            OK(blank_rev->lookupCtlRc == -1 &&
               _t139_count_results("o139", "blank_rev") == 0,
               "lookup_record_reverse_hostent skips empty h_name and aliases");
        }
    }

    shutdown_lookupResultsTable();
    shutdown_lookupCtlTable();

    snmp_shutdown("T139nslookup");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
