/*
 *Copyright(c)2004,Cisco URP imburses and Network Information Center in Beijing University of Posts and Telecommunications researches.
 *
 *All right reserved
 *
 *File Name:traceRouteProbeHistoryTable.c
 *File Description:Rows of traceRouteProbeHistoryTable MIB read.
 *
 *Current Version:1.0
 *Author:ChenJing
 *Date:2004.8.20
 */
#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#else
#include <strings.h>
#endif
#ifdef HAVE_LIMITS_H
#include <limits.h>
#endif
#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#include "traceRouteCtlTable.h"
#include "traceRouteResultsTable.h"
#include "traceRouteProbeHistoryTable.h"
#include "traceRouteHopsTable.h"

#include "header_complex.h"

netsnmp_feature_require(snmpd_unregister_config_handler);


oid             traceRouteProbeHistoryTable_variables_oid[] =
    { 1, 3, 6, 1, 2, 1, 81, 1, 4 };

struct variable2 traceRouteProbeHistoryTable_variables[] = {
    {COLUMN_TRACEROUTEPROBEHISTORYHADDRTYPE, ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_traceRouteProbeHistoryTable, 2, {1, 4}},
    {COLUMN_TRACEROUTEPROBEHISTORYHADDR,   ASN_OCTET_STR, NETSNMP_OLDAPI_RONLY,
     var_traceRouteProbeHistoryTable, 2, {1, 5}},
    {COLUMN_TRACEROUTEPROBEHISTORYRESPONSE, ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_traceRouteProbeHistoryTable, 2, {1, 6}},
    {COLUMN_TRACEROUTEPROBEHISTORYSTATUS,    ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_traceRouteProbeHistoryTable, 2, {1, 7}},
    {COLUMN_TRACEROUTEPROBEHISTORYLASTRC,    ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_traceRouteProbeHistoryTable, 2, {1, 8}},
    {COLUMN_TRACEROUTEPROBEHISTORYTIME,    ASN_OCTET_STR, NETSNMP_OLDAPI_RONLY,
     var_traceRouteProbeHistoryTable, 2, {1, 9}}
};


static int
traceRouteProbeHistoryTable_inadd(struct traceRouteProbeHistoryTable_data
                                  *thedata);

void
free_traceRouteProbeHistoryTable_data(struct traceRouteProbeHistoryTable_data *data)
{
    if (data) {
        free(data->traceRouteCtlOwnerIndex);
        free(data->traceRouteCtlTestName);
        free(data->traceRouteProbeHistoryHAddr);
        free(data->traceRouteProbeHistoryTime);
        free(data);
    }
}

void
traceRouteProbeHistoryTable_cleaner(struct header_complex_index *thestuff)
{
    struct header_complex_index *hciptr, *nhciptr;
    struct traceRouteProbeHistoryTable_data *StorageDel;

    DEBUGMSGTL(("traceRouteProbeHistoryTable", "cleanerout  "));
    for (hciptr = thestuff; hciptr != NULL; hciptr = nhciptr) {
        nhciptr = hciptr->next;
        StorageDel = header_complex_extract_entry
            (&traceRouteProbeHistoryTableStorage, hciptr);
        if (StorageDel != NULL) {
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
            struct header_complex_index *ctl_hci;

            for (ctl_hci = traceRouteCtlTableStorage; ctl_hci;
                 ctl_hci = ctl_hci->next) {
                struct traceRouteCtlTable_data *ctl =
                    (struct traceRouteCtlTable_data *) ctl_hci->data;
                struct traceRouteProbeHistoryTable_data **pp;

                if (!ctl)
                    continue;
                for (pp = &ctl->traceRouteProbeHis; *pp != NULL; ) {
                    if (*pp == StorageDel)
                        *pp = StorageDel->next;
                    else
                        pp = &(*pp)->next;
                }
            }
#endif
            free_traceRouteProbeHistoryTable_data(StorageDel);
        }
        DEBUGMSGTL(("traceRouteProbeHistoryTable", "cleaner  "));
    }
}

static int traceRouteProbeHistory_initialized = 0;

void
init_traceRouteProbeHistoryTable(void)
{
    if (traceRouteProbeHistory_initialized)
        return;
    traceRouteProbeHistory_initialized = 1;

    DEBUGMSGTL(("traceRouteProbeHistoryTable", "initializing...  "));


    /*
     * register ourselves with the agent to handle our mib tree 
     */
    REGISTER_MIB("traceRouteProbeHistoryTable",
                 traceRouteProbeHistoryTable_variables, variable2,
                 traceRouteProbeHistoryTable_variables_oid);


    /*
     * register our config handler(s) to deal with registrations 
     */
    snmpd_register_config_handler("traceRouteProbeHistoryTable",
                                  parse_traceRouteProbeHistoryTable, NULL,
                                  NULL);

    /*
     * we need to be called back later to store our data 
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_traceRouteProbeHistoryTable, NULL);

    DEBUGMSGTL(("traceRouteProbeHistoryTable", "done.\n"));
}

void
shutdown_traceRouteProbeHistoryTable(void)
{
    size_t          i;
    size_t          base_len =
        OID_LENGTH(traceRouteProbeHistoryTable_variables_oid);

    if (traceRouteProbeHistory_initialized) {
        traceRouteProbeHistory_initialized = 0;

        for (i = 0;
             i < sizeof(traceRouteProbeHistoryTable_variables) /
                 sizeof(traceRouteProbeHistoryTable_variables[0]);
             i++) {
            oid             var_oid[MAX_OID_LEN];
            size_t          var_len =
                traceRouteProbeHistoryTable_variables[i].namelen;

            if (base_len + var_len <= MAX_OID_LEN) {
                memcpy(var_oid, traceRouteProbeHistoryTable_variables_oid,
                       base_len * sizeof(oid));
                memcpy(var_oid + base_len,
                       traceRouteProbeHistoryTable_variables[i].name,
                       var_len * sizeof(oid));
                unregister_mib(var_oid, base_len + var_len);
            }
        }
        snmpd_unregister_config_handler("traceRouteProbeHistoryTable");
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_STORE_DATA,
                                 store_traceRouteProbeHistoryTable, NULL, 1);
    }
    traceRouteProbeHistoryTable_cleaner(traceRouteProbeHistoryTableStorage);
    traceRouteProbeHistoryTableStorage = NULL;
}

/*
 * parse_mteObjectsTable():
 *   parses .conf file entries needed to configure the mib.
 */

void
parse_traceRouteProbeHistoryTable(const char *token, char *line)
{
    int             rc;
    struct traceRouteProbeHistoryTable_data *StorageTmp;

    DEBUGMSGTL(("traceRouteProbeHistoryTable", "parsing config...  "));

    if (!line)
        return;

    StorageTmp = SNMP_MALLOC_STRUCT(traceRouteProbeHistoryTable_data);
    if (StorageTmp == NULL) {
        config_perror("malloc failure");
        return;
    }

    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlOwnerIndex,
                              &StorageTmp->traceRouteCtlOwnerIndexLen);
    if (StorageTmp->traceRouteCtlOwnerIndex == NULL ||
        StorageTmp->traceRouteCtlOwnerIndexLen > 32 ||
        (StorageTmp->traceRouteCtlOwnerIndexLen > 0 &&
         memchr(StorageTmp->traceRouteCtlOwnerIndex, '\0',
                StorageTmp->traceRouteCtlOwnerIndexLen) != NULL)) {
        config_perror("invalid specification for traceRouteCtlOwnerIndex");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlTestName");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlTestName,
                              &StorageTmp->traceRouteCtlTestNameLen);
    if (StorageTmp->traceRouteCtlTestName == NULL ||
        StorageTmp->traceRouteCtlTestNameLen > 32 ||
        (StorageTmp->traceRouteCtlTestNameLen > 0 &&
         memchr(StorageTmp->traceRouteCtlTestName, '\0',
                StorageTmp->traceRouteCtlTestNameLen) != NULL)) {
        config_perror("invalid specification for traceRouteCtlTestName");
        goto fail;
    }

    if (!traceroute_read_ulong(&line,
                               &StorageTmp->traceRouteProbeHistoryIndex) ||
        StorageTmp->traceRouteProbeHistoryIndex < 1) {
        config_perror
            ("invalid specification for traceRouteProbeHistoryIndex");
        goto fail;
    }
    if (!traceroute_read_ulong(&line,
                               &StorageTmp->traceRouteProbeHistoryHopIndex) ||
        StorageTmp->traceRouteProbeHistoryHopIndex < 1 ||
        StorageTmp->traceRouteProbeHistoryHopIndex > 255) {
        config_perror
            ("invalid specification for traceRouteProbeHistoryHopIndex");
        goto fail;
    }
    if (!traceroute_read_ulong(&line,
                               &StorageTmp->traceRouteProbeHistoryProbeIndex)
        || StorageTmp->traceRouteProbeHistoryProbeIndex < 1
        || StorageTmp->traceRouteProbeHistoryProbeIndex > 10) {
        config_perror
            ("invalid specification for traceRouteProbeHistoryProbeIndex");
        goto fail;
    }
    if (!traceroute_read_long(&line,
                              &StorageTmp->traceRouteProbeHistoryHAddrType) ||
        !TRACEROUTE_IS_VALID_INET_ADDR_TYPE(StorageTmp->
                                            traceRouteProbeHistoryHAddrType)) {
        config_perror
            ("invalid specification for traceRouteProbeHistoryHAddrType");
        goto fail;
    }
    if (!line) {
        config_perror("missing traceRouteProbeHistoryHAddr");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteProbeHistoryHAddr,
                              &StorageTmp->traceRouteProbeHistoryHAddrLen);
    if (StorageTmp->traceRouteProbeHistoryHAddr == NULL ||
        StorageTmp->traceRouteProbeHistoryHAddrLen > 255 ||
        (StorageTmp->traceRouteProbeHistoryHAddrLen > 0 &&
         memchr(StorageTmp->traceRouteProbeHistoryHAddr, '\0',
                StorageTmp->traceRouteProbeHistoryHAddrLen) != NULL)) {
        config_perror
            ("invalid specification for traceRouteProbeHistoryHAddr");
        goto fail;
    }

    if (!traceroute_read_ulong(&line,
                               &StorageTmp->traceRouteProbeHistoryResponse)) {
        config_perror
            ("invalid specification for traceRouteProbeHistoryResponse");
        goto fail;
    }
    if (!traceroute_read_long(&line,
                              &StorageTmp->traceRouteProbeHistoryStatus) ||
        StorageTmp->traceRouteProbeHistoryStatus < 1 ||
        StorageTmp->traceRouteProbeHistoryStatus > 11) {
        config_perror
            ("invalid specification for traceRouteProbeHistoryStatus");
        goto fail;
    }
    if (!traceroute_read_long(&line,
                              &StorageTmp->traceRouteProbeHistoryLastRC)) {
        config_perror
            ("invalid specification for traceRouteProbeHistoryLastRC");
        goto fail;
    }
    if (!line) {
        config_perror("missing traceRouteProbeHistoryTime");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteProbeHistoryTime,
                              &StorageTmp->traceRouteProbeHistoryTimeLen);
    if (StorageTmp->traceRouteProbeHistoryTime == NULL ||
        !traceroute_valid_datetime(StorageTmp->traceRouteProbeHistoryTime,
                                   StorageTmp->traceRouteProbeHistoryTimeLen)) {
        config_perror
            ("invalid specification for traceRouteProbeHistoryTime");
        goto fail;
    }
    StorageTmp->traceRouteProbeHistoryTime_time =
        traceroute_decode_datetime(StorageTmp->traceRouteProbeHistoryTime,
                                   StorageTmp->traceRouteProbeHistoryTimeLen);

    StorageTmp->storageType = ST_NONVOLATILE;
    line = skip_white(line);
    if (line != NULL && *line != '\0') {
        long            st;

        if (!traceroute_read_long(&line, &st) ||
            st < ST_OTHER || st > ST_READONLY ||
            (line != NULL && *line != '\0')) {
            config_perror
                ("invalid specification for traceRouteProbeHistoryStorageType");
            goto fail;
        }
        StorageTmp->storageType = (st == ST_OTHER) ? ST_NONVOLATILE : (int) st;
    }


#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
    /*
     * The results that are present in memory are more recent than the results
     * in the persistent configuration file.
     */
    if (traceRouteCtlTable_reloading(StorageTmp->traceRouteCtlOwnerIndex,
                                     StorageTmp->traceRouteCtlOwnerIndexLen,
                                     StorageTmp->traceRouteCtlTestName,
                                     StorageTmp->traceRouteCtlTestNameLen))
        goto fail;
#endif
    rc = traceRouteProbeHistoryTable_inadd(StorageTmp);
    if (rc > 0) {
        DEBUGMSGTL(("traceRouteProbeHistoryTable", "ignoring duplicate row\n"));
        goto fail;
    }
    if (rc != SNMPERR_SUCCESS) {
        config_perror("failed to add traceRouteProbeHistoryTable entry");
        goto fail;
    }
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
    {
        struct header_complex_index *hci;

        for (hci = traceRouteCtlTableStorage; hci; hci = hci->next) {
            struct traceRouteCtlTable_data *ctl = hci->data;

            if (ctl &&
                ctl->traceRouteCtlOwnerIndexLen ==
                    StorageTmp->traceRouteCtlOwnerIndexLen &&
                ctl->traceRouteCtlTestNameLen ==
                    StorageTmp->traceRouteCtlTestNameLen &&
                (ctl->traceRouteCtlOwnerIndexLen == 0 ||
                 memcmp(ctl->traceRouteCtlOwnerIndex,
                        StorageTmp->traceRouteCtlOwnerIndex,
                        ctl->traceRouteCtlOwnerIndexLen) == 0) &&
                (ctl->traceRouteCtlTestNameLen == 0 ||
                 memcmp(ctl->traceRouteCtlTestName,
                        StorageTmp->traceRouteCtlTestName,
                        ctl->traceRouteCtlTestNameLen) == 0) &&
                (ctl->traceRouteProbeHistoryMaxIndex == 0 ||
                 (StorageTmp->traceRouteProbeHistoryIndex !=
                      ctl->traceRouteProbeHistoryMaxIndex &&
                  ((uint32_t) StorageTmp->traceRouteProbeHistoryIndex -
                   (uint32_t) ctl->traceRouteProbeHistoryMaxIndex) <
                      0x80000000UL)))
                ctl->traceRouteProbeHistoryMaxIndex =
                    StorageTmp->traceRouteProbeHistoryIndex;
        }
    }
#endif

    /* traceRouteProbeHistoryTable_cleaner(traceRouteProbeHistoryTableStorage); */

    DEBUGMSGTL(("traceRouteProbeHistoryTable", "done.\n"));
    return;

fail:
    free_traceRouteProbeHistoryTable_data(StorageTmp);
}





/*
 * store_traceRouteProbeHistoryTable():
 *   stores .conf file entries needed to configure the mib.
 */

int
store_traceRouteProbeHistoryTable(int majorID, int minorID,
                                  void *serverarg, void *clientarg)
{
    char            line[SNMP_MAXBUF];
    const char     *const end = line + sizeof(line);
    char           *cptr = NULL;
    struct traceRouteProbeHistoryTable_data *StorageTmp = NULL;
    struct header_complex_index *hcindex = NULL;


    DEBUGMSGTL(("traceRouteProbeHistoryTable", "storing data...  "));

    if (!traceRouteProbeHistoryTableStorage)
        return SNMPERR_SUCCESS;

    for (hcindex = traceRouteProbeHistoryTableStorage; hcindex != NULL;
         hcindex = hcindex->next) {
        StorageTmp =
            (struct traceRouteProbeHistoryTable_data *) hcindex->data;
        if (!StorageTmp)
            continue;

        if (StorageTmp->storageType == ST_NONVOLATILE ||
            StorageTmp->storageType == ST_PERMANENT) {
            memset(line, 0, sizeof(line));
            strcat(line, "traceRouteProbeHistoryTable ");
            cptr = line + strlen(line);

            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr, end - cptr,
                                        &StorageTmp->
                                        traceRouteCtlOwnerIndex,
                                        &StorageTmp->
                                        traceRouteCtlOwnerIndexLen);

            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr,
                                        cptr ? end - cptr : 0,
                                        &StorageTmp->traceRouteCtlTestName,
                                        &StorageTmp->
                                        traceRouteCtlTestNameLen);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              traceRouteProbeHistoryIndex);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              traceRouteProbeHistoryHopIndex);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              traceRouteProbeHistoryProbeIndex);
            cptr =
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->
                                             traceRouteProbeHistoryHAddrType);
            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr,
                                        cptr ? end - cptr : 0,
                                        &StorageTmp->
                                        traceRouteProbeHistoryHAddr,
                                        &StorageTmp->
                                        traceRouteProbeHistoryHAddrLen);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              traceRouteProbeHistoryResponse);
            cptr =
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->
                                             traceRouteProbeHistoryStatus);
            cptr =
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->
                                             traceRouteProbeHistoryLastRC);
            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr,
                                        cptr ? end - cptr : 0,
                                        &StorageTmp->
                                        traceRouteProbeHistoryTime,
                                        &StorageTmp->
                                        traceRouteProbeHistoryTimeLen);
            if (StorageTmp->storageType != ST_NONVOLATILE)
                cptr =
                    read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                                 (long) StorageTmp->storageType);

            if (cptr)
                snmpd_store_config(line);
            else
                snmp_log(LOG_ERR,
                         "store_traceRouteProbeHistoryTable: line buffer too small\n");
        }
    }
    DEBUGMSGTL(("traceRouteProbeHistoryTable", "done.\n"));
    return SNMPERR_SUCCESS;
}


static int
traceRouteProbeHistoryTable_inadd(struct traceRouteProbeHistoryTable_data
                                  *thedata)
{
    netsnmp_variable_list *vars_list = NULL;

    if (!thedata ||
        !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlOwnerIndex,
                                   thedata->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlTestName,
                                   thedata->traceRouteCtlTestNameLen) ||
        !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_UNSIGNED,
                                   (char *) &thedata->
                                   traceRouteProbeHistoryIndex,
                                   sizeof(thedata->
                                          traceRouteProbeHistoryIndex)) ||
        !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_UNSIGNED,
                                   (char *) &thedata->
                                   traceRouteProbeHistoryHopIndex,
                                   sizeof(thedata->
                                          traceRouteProbeHistoryHopIndex)) ||
        !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_UNSIGNED,
                                   (char *) &thedata->
                                   traceRouteProbeHistoryProbeIndex,
                                   sizeof(thedata->
                                          traceRouteProbeHistoryProbeIndex))) {
        snmp_free_varbind(vars_list);
        return SNMPERR_GENERR;
    }

    DEBUGMSGTL(("traceRouteProbeHistoryTable", "adding data...  "));
    /*
     * add the index variables to the varbind list, which is 
     * used by header_complex to index the data 
     */

    if (header_complex_get(traceRouteProbeHistoryTableStorage, vars_list)) {
        snmp_free_varbind(vars_list);
        return 1;               /* duplicate index */
    }
    if (header_complex_add_data(&traceRouteProbeHistoryTableStorage, vars_list,
                                thedata) == NULL)
        return SNMPERR_GENERR;
    DEBUGMSGTL(("traceRouteProbeHistoryTable", "registered an entry\n"));


    DEBUGMSGTL(("traceRouteProbeHistoryTable", "done.\n"));
    return SNMPERR_SUCCESS;
}


/*
 * var_traceRouteProbeHistoryTable():
 *   Handle this table separately from the scalar value case.
 *   The workings of this are basically the same as for var_traceRouteProbeHistoryTable above.
 */
unsigned char  *
var_traceRouteProbeHistoryTable(struct variable *vp,
                                oid * name,
                                size_t *length,
                                int exact,
                                size_t *var_len,
                                WriteMethod ** write_method)
{


    struct traceRouteProbeHistoryTable_data *StorageTmp = NULL;
    static u_char   empty_str[] = "";

    *write_method = NULL;

    /*
     * this assumes you have registered all your data properly
     */
    if ((StorageTmp =
         header_complex(traceRouteProbeHistoryTableStorage, vp, name,
                        length, exact, var_len, write_method)) == NULL) {
        return NULL;
    }

    /*
     * this is where we do the value assignments for the mib results.
     */

    switch (vp->magic) {

    case COLUMN_TRACEROUTEPROBEHISTORYHADDRTYPE:
        *var_len = sizeof(StorageTmp->traceRouteProbeHistoryHAddrType);
        return (u_char *) & StorageTmp->traceRouteProbeHistoryHAddrType;

    case COLUMN_TRACEROUTEPROBEHISTORYHADDR:
        if (StorageTmp->traceRouteProbeHistoryHAddr) {
            *var_len = StorageTmp->traceRouteProbeHistoryHAddrLen;
            return (u_char *) StorageTmp->traceRouteProbeHistoryHAddr;
        }
        *var_len = 0;
        return empty_str;

    case COLUMN_TRACEROUTEPROBEHISTORYRESPONSE:
        *var_len = sizeof(StorageTmp->traceRouteProbeHistoryResponse);
        return (u_char *) & StorageTmp->traceRouteProbeHistoryResponse;

    case COLUMN_TRACEROUTEPROBEHISTORYSTATUS:
        *var_len = sizeof(StorageTmp->traceRouteProbeHistoryStatus);
        return (u_char *) & StorageTmp->traceRouteProbeHistoryStatus;

    case COLUMN_TRACEROUTEPROBEHISTORYLASTRC:
        *var_len = sizeof(StorageTmp->traceRouteProbeHistoryLastRC);
        return (u_char *) & StorageTmp->traceRouteProbeHistoryLastRC;

    case COLUMN_TRACEROUTEPROBEHISTORYTIME:
        if (StorageTmp->traceRouteProbeHistoryTime) {
            *var_len = StorageTmp->traceRouteProbeHistoryTimeLen;
            return (u_char *) StorageTmp->traceRouteProbeHistoryTime;
        }
        *var_len = 0;
        return empty_str;

    default:
        ERROR_MSG("");
    }

    return NULL;
}
