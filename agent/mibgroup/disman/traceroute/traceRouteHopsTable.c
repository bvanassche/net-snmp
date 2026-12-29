/*
 *Copyright(c)2004,Cisco URP imburses and Network Information Center in Beijing University of Posts and Telecommunications researches.
 *
 *All right reserved
 *
 *File Name:traceRouteHopsTable.c
 *File Description:Rows of traceRouteHopsTable MIB read.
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

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#include "traceRouteCtlTable.h"
#include "traceRouteResultsTable.h"
#include "traceRouteProbeHistoryTable.h"
#include "traceRouteHopsTable.h"

#include "header_complex.h"

netsnmp_feature_require(snmpd_unregister_config_handler);


oid             traceRouteHopsTable_variables_oid[] =
    { 1, 3, 6, 1, 2, 1, 81, 1, 5 };

struct variable2 traceRouteHopsTable_variables[] = {
    {COLUMN_TRACEROUTEHOPSIPTGTADDRESSTYPE, ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_traceRouteHopsTable, 2, {1, 2}},
    {COLUMN_TRACEROUTEHOPSIPTGTADDRESS,   ASN_OCTET_STR, NETSNMP_OLDAPI_RONLY,
     var_traceRouteHopsTable, 2, {1, 3}},
    {COLUMN_TRACEROUTEHOPSMINRTT,          ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_traceRouteHopsTable, 2, {1, 4}},
    {COLUMN_TRACEROUTEHOPSMAXRTT,          ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_traceRouteHopsTable, 2, {1, 5}},
    {COLUMN_TRACEROUTEHOPSAVERAGERTT,      ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_traceRouteHopsTable, 2, {1, 6}},
    {COLUMN_TRACEROUTEHOPSRTTSUMOFSQUARES, ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_traceRouteHopsTable, 2, {1, 7}},
    {COLUMN_TRACEROUTEHOPSSENTPROBES,      ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_traceRouteHopsTable, 2, {1, 8}},
    {COLUMN_TRACEROUTEHOPSPROBERESPONSES,  ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_traceRouteHopsTable, 2, {1, 9}},
    {COLUMN_TRACEROUTEHOPSLASTGOODPROBE,  ASN_OCTET_STR, NETSNMP_OLDAPI_RONLY,
     var_traceRouteHopsTable, 2, {1, 10}}
};


static int
traceRouteHopsTable_inadd(struct traceRouteHopsTable_data *thedata);

void
free_traceRouteHopsTable_data(struct traceRouteHopsTable_data *data)
{
    if (data) {
        free(data->traceRouteCtlOwnerIndex);
        free(data->traceRouteCtlTestName);
        free(data->traceRouteHopsIpTgtAddress);
        free(data->traceRouteHopsLastGoodProbe);
        free(data);
    }
}

void
traceRouteHopsTable_cleaner(struct header_complex_index *thestuff)
{
    struct header_complex_index *hciptr, *nhciptr;
    struct traceRouteHopsTable_data *StorageDel;

    DEBUGMSGTL(("traceRouteHopsTable", "cleanerout  "));
    for (hciptr = thestuff; hciptr; hciptr = nhciptr) {
        nhciptr = hciptr->next;
        StorageDel = header_complex_extract_entry(&traceRouteHopsTableStorage,
                                                  hciptr);
        if (StorageDel != NULL) {
#ifdef USING_DISMAN_TRACEROUTE_TRACEROUTECTLTABLE_MODULE
            struct header_complex_index *ctl_hci;

            for (ctl_hci = traceRouteCtlTableStorage; ctl_hci;
                 ctl_hci = ctl_hci->next) {
                struct traceRouteCtlTable_data *ctl =
                    (struct traceRouteCtlTable_data *) ctl_hci->data;
                struct traceRouteHopsTable_data **pp;

                if (!ctl)
                    continue;
                for (pp = &ctl->traceRouteHops; *pp != NULL; ) {
                    if (*pp == StorageDel)
                        *pp = StorageDel->next;
                    else
                        pp = &(*pp)->next;
                }
            }
#endif
            free_traceRouteHopsTable_data(StorageDel);
        }
        DEBUGMSGTL(("traceRouteHopsTable", "cleaner  "));
    }
}

static int traceRouteHops_initialized = 0;

void
init_traceRouteHopsTable(void)
{
    if (traceRouteHops_initialized)
        return;
    traceRouteHops_initialized = 1;

    DEBUGMSGTL(("traceRouteHopsTable", "initializing...  "));


    /*
     * register ourselves with the agent to handle our mib tree 
     */
    REGISTER_MIB("traceRouteHopsTable", traceRouteHopsTable_variables,
                 variable2, traceRouteHopsTable_variables_oid);


    /*
     * register our config handler(s) to deal with registrations 
     */
    snmpd_register_config_handler("traceRouteHopsTable",
                                  parse_traceRouteHopsTable, NULL, NULL);

    /*
     * we need to be called back later to store our data 
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_traceRouteHopsTable, NULL);

    DEBUGMSGTL(("traceRouteHopsTable", "done.\n"));
}

void
shutdown_traceRouteHopsTable(void)
{
    size_t          i;
    size_t          base_len = OID_LENGTH(traceRouteHopsTable_variables_oid);

    if (traceRouteHops_initialized) {
        traceRouteHops_initialized = 0;

        for (i = 0;
             i < sizeof(traceRouteHopsTable_variables) /
                 sizeof(traceRouteHopsTable_variables[0]);
             i++) {
            oid             var_oid[MAX_OID_LEN];
            size_t          var_len = traceRouteHopsTable_variables[i].namelen;

            if (base_len + var_len <= MAX_OID_LEN) {
                memcpy(var_oid, traceRouteHopsTable_variables_oid,
                       base_len * sizeof(oid));
                memcpy(var_oid + base_len,
                       traceRouteHopsTable_variables[i].name,
                       var_len * sizeof(oid));
                unregister_mib(var_oid, base_len + var_len);
            }
        }
        snmpd_unregister_config_handler("traceRouteHopsTable");
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_STORE_DATA,
                                 store_traceRouteHopsTable, NULL, 1);
    }
    traceRouteHopsTable_cleaner(traceRouteHopsTableStorage);
    traceRouteHopsTableStorage = NULL;
}

/*
 * parse_mteObjectsTable():
 *   parses .conf file entries needed to configure the mib.
 */

void
parse_traceRouteHopsTable(const char *token, char *line)
{
    int             rc;
    struct traceRouteHopsTable_data *StorageTmp;

    DEBUGMSGTL(("traceRouteHopsTable", "parsing config...  "));

    if (!line)
        return;

    StorageTmp = SNMP_MALLOC_STRUCT(traceRouteHopsTable_data);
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

    if (!traceroute_read_ulong(&line, &StorageTmp->traceRouteHopsHopIndex) ||
        StorageTmp->traceRouteHopsHopIndex < 1) {
        config_perror("invalid specification for traceRouteHopsHopIndex");
        goto fail;
    }
    if (!traceroute_read_long(&line,
                              &StorageTmp->traceRouteHopsIpTgtAddressType) ||
        !TRACEROUTE_IS_VALID_INET_ADDR_TYPE(StorageTmp->
                                            traceRouteHopsIpTgtAddressType)) {
        config_perror
            ("invalid specification for traceRouteHopsIpTgtAddressType");
        goto fail;
    }
    if (!line) {
        config_perror("missing traceRouteHopsIpTgtAddress");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteHopsIpTgtAddress,
                              &StorageTmp->traceRouteHopsIpTgtAddressLen);
    if (StorageTmp->traceRouteHopsIpTgtAddress == NULL ||
        StorageTmp->traceRouteHopsIpTgtAddressLen > 255 ||
        (StorageTmp->traceRouteHopsIpTgtAddressLen > 0 &&
         memchr(StorageTmp->traceRouteHopsIpTgtAddress, '\0',
                StorageTmp->traceRouteHopsIpTgtAddressLen) != NULL)) {
        config_perror
            ("invalid specification for traceRouteHopsIpTgtAddress");
        goto fail;
    }

    if (!traceroute_read_ulong(&line, &StorageTmp->traceRouteHopsMinRtt)) {
        config_perror("invalid specification for traceRouteHopsMinRtt");
        goto fail;
    }
    if (!traceroute_read_ulong(&line, &StorageTmp->traceRouteHopsMaxRtt)) {
        config_perror("invalid specification for traceRouteHopsMaxRtt");
        goto fail;
    }
    if (!traceroute_read_ulong(&line,
                               &StorageTmp->traceRouteHopsAverageRtt)) {
        config_perror("invalid specification for traceRouteHopsAverageRtt");
        goto fail;
    }
    if (!traceroute_read_ulong(&line,
                               &StorageTmp->traceRouteHopsRttSumOfSquares)) {
        config_perror
            ("invalid specification for traceRouteHopsRttSumOfSquares");
        goto fail;
    }
    if (!traceroute_read_ulong(&line, &StorageTmp->traceRouteHopsSentProbes)) {
        config_perror("invalid specification for traceRouteHopsSentProbes");
        goto fail;
    }
    if (!traceroute_read_ulong(&line,
                               &StorageTmp->traceRouteHopsProbeResponses)) {
        config_perror
            ("invalid specification for traceRouteHopsProbeResponses");
        goto fail;
    }
    if (!line) {
        config_perror("missing traceRouteHopsLastGoodProbe");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteHopsLastGoodProbe,
                              &StorageTmp->traceRouteHopsLastGoodProbeLen);
    if (StorageTmp->traceRouteHopsLastGoodProbe == NULL ||
        !traceroute_valid_datetime(StorageTmp->traceRouteHopsLastGoodProbe,
                                   StorageTmp->traceRouteHopsLastGoodProbeLen)) {
        config_perror
            ("invalid specification for traceRouteHopsLastGoodProbe");
        goto fail;
    }

    StorageTmp->storageType = ST_NONVOLATILE;
    line = skip_white(line);
    if (line != NULL && *line != '\0') {
        long            st;

        if (!traceroute_read_long(&line, &st) ||
            st < ST_OTHER || st > ST_READONLY ||
            (line != NULL && *line != '\0')) {
            config_perror("invalid specification for traceRouteHopsStorageType");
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
    rc = traceRouteHopsTable_inadd(StorageTmp);
    if (rc > 0) {
        DEBUGMSGTL(("traceRouteHopsTable", "ignoring duplicate row\n"));
        goto fail;
    }
    if (rc != SNMPERR_SUCCESS) {
        config_perror("failed to add traceRouteHopsTable entry");
        goto fail;
    }

    /* traceRouteHopsTable_cleaner(traceRouteHopsTableStorage); */

    DEBUGMSGTL(("traceRouteHopsTable", "done.\n"));
    return;

fail:
    free_traceRouteHopsTable_data(StorageTmp);
}





/*
 * store_traceRouteHopsTable():
 *   stores .conf file entries needed to configure the mib.
 */

int
store_traceRouteHopsTable(int majorID, int minorID, void *serverarg,
                          void *clientarg)
{
    char            line[SNMP_MAXBUF];
    const char     *const end = line + sizeof(line);
    char           *cptr = NULL;
    struct traceRouteHopsTable_data *StorageTmp = NULL;
    struct header_complex_index *hcindex = NULL;


    DEBUGMSGTL(("traceRouteHopsTable", "storing data...  "));

    if (!traceRouteHopsTableStorage)
        return SNMPERR_SUCCESS;

    for (hcindex = traceRouteHopsTableStorage; hcindex != NULL;
         hcindex = hcindex->next) {
        StorageTmp = (struct traceRouteHopsTable_data *) hcindex->data;
        if (!StorageTmp)
            continue;

        if (StorageTmp->storageType == ST_NONVOLATILE ||
            StorageTmp->storageType == ST_PERMANENT) {
            memset(line, 0, sizeof(line));
            strcat(line, "traceRouteHopsTable ");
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
                                              traceRouteHopsHopIndex);
            cptr =
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->
                                             traceRouteHopsIpTgtAddressType);
            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr,
                                        cptr ? end - cptr : 0,
                                        &StorageTmp->
                                        traceRouteHopsIpTgtAddress,
                                        &StorageTmp->
                                        traceRouteHopsIpTgtAddressLen);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->traceRouteHopsMinRtt);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->traceRouteHopsMaxRtt);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              traceRouteHopsAverageRtt);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              traceRouteHopsRttSumOfSquares);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              traceRouteHopsSentProbes);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              traceRouteHopsProbeResponses);
            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr,
                                        cptr ? end - cptr : 0,
                                        &StorageTmp->
                                        traceRouteHopsLastGoodProbe,
                                        &StorageTmp->
                                        traceRouteHopsLastGoodProbeLen);
            if (StorageTmp->storageType != ST_NONVOLATILE)
                cptr =
                    read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                                 (long) StorageTmp->storageType);

            if (cptr)
                snmpd_store_config(line);
            else
                snmp_log(LOG_ERR,
                         "store_traceRouteHopsTable: line buffer too small\n");
        }
    }
    DEBUGMSGTL(("traceRouteHopsTable", "done.\n"));
    return SNMPERR_SUCCESS;
}


static int
traceRouteHopsTable_inadd(struct traceRouteHopsTable_data *thedata)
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
                                   (char *) &thedata->traceRouteHopsHopIndex,
                                   sizeof(thedata->traceRouteHopsHopIndex))) {
        snmp_free_varbind(vars_list);
        return SNMPERR_GENERR;
    }

    DEBUGMSGTL(("traceRouteHopsTable", "adding data...  "));
    /*
     * add the index variables to the varbind list, which is 
     * used by header_complex to index the data 
     */

    if (header_complex_get(traceRouteHopsTableStorage, vars_list)) {
        snmp_free_varbind(vars_list);
        return 1;               /* duplicate index */
    }
    if (header_complex_add_data(&traceRouteHopsTableStorage, vars_list,
                                thedata) == NULL)
        return SNMPERR_GENERR;
    DEBUGMSGTL(("traceRouteHopsTable", "registered an entry\n"));


    DEBUGMSGTL(("traceRouteHopsTable", "done.\n"));
    return SNMPERR_SUCCESS;
}


/*
 * var_traceRouteHopsTable():
 *   Handle this table separately from the scalar value case.
 *   The workings of this are basically the same as for var_traceRouteHopsTable above.
 */
unsigned char  *
var_traceRouteHopsTable(struct variable *vp,
                        oid * name,
                        size_t *length,
                        int exact,
                        size_t *var_len, WriteMethod ** write_method)
{


    struct traceRouteHopsTable_data *StorageTmp = NULL;
    static u_char   empty_str[] = "";

    *write_method = NULL;
    /*
     * this assumes you have registered all your data properly
     */
    if ((StorageTmp =
         header_complex(traceRouteHopsTableStorage, vp, name, length,
                        exact, var_len, write_method)) == NULL) {
        return NULL;
    }

    /*
     * this is where we do the value assignments for the mib results.
     */

    switch (vp->magic) {

    case COLUMN_TRACEROUTEHOPSIPTGTADDRESSTYPE:
        *var_len = sizeof(StorageTmp->traceRouteHopsIpTgtAddressType);
        return (u_char *) & StorageTmp->traceRouteHopsIpTgtAddressType;

    case COLUMN_TRACEROUTEHOPSIPTGTADDRESS:
        if (StorageTmp->traceRouteHopsIpTgtAddress) {
            *var_len = StorageTmp->traceRouteHopsIpTgtAddressLen;
            return (u_char *) StorageTmp->traceRouteHopsIpTgtAddress;
        }
        *var_len = 0;
        return empty_str;

    case COLUMN_TRACEROUTEHOPSMINRTT:
        *var_len = sizeof(StorageTmp->traceRouteHopsMinRtt);
        return (u_char *) & StorageTmp->traceRouteHopsMinRtt;

    case COLUMN_TRACEROUTEHOPSMAXRTT:
        *var_len = sizeof(StorageTmp->traceRouteHopsMaxRtt);
        return (u_char *) & StorageTmp->traceRouteHopsMaxRtt;

    case COLUMN_TRACEROUTEHOPSAVERAGERTT:
        *var_len = sizeof(StorageTmp->traceRouteHopsAverageRtt);
        return (u_char *) & StorageTmp->traceRouteHopsAverageRtt;

    case COLUMN_TRACEROUTEHOPSRTTSUMOFSQUARES:
        *var_len = sizeof(StorageTmp->traceRouteHopsRttSumOfSquares);
        return (u_char *) & StorageTmp->traceRouteHopsRttSumOfSquares;

    case COLUMN_TRACEROUTEHOPSSENTPROBES:
        *var_len = sizeof(StorageTmp->traceRouteHopsSentProbes);
        return (u_char *) & StorageTmp->traceRouteHopsSentProbes;

    case COLUMN_TRACEROUTEHOPSPROBERESPONSES:
        *var_len = sizeof(StorageTmp->traceRouteHopsProbeResponses);
        return (u_char *) & StorageTmp->traceRouteHopsProbeResponses;

    case COLUMN_TRACEROUTEHOPSLASTGOODPROBE:
        if (StorageTmp->traceRouteHopsLastGoodProbe) {
            *var_len = StorageTmp->traceRouteHopsLastGoodProbeLen;
            return (u_char *) StorageTmp->traceRouteHopsLastGoodProbe;
        }
        *var_len = 0;
        return empty_str;

    default:
        ERROR_MSG("");
    }

    return NULL;
}
