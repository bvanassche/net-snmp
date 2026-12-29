/*
 *Copyright(c)2004,Cisco URP imburses and Network Information Center in Beijing University of Posts and Telecommunications researches.
 *
 *All right reserved
 *
 *File Name:pingResultsTable.c
 *File Description:Rows of lookupResultsTable MIB add and delete.
 *
 *Current Version:1.0
 *Author:ChenJing
 *Date:2004.8.20
 */


/*
 * This should always be included first before anything else 
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/mib_module_config.h>

netsnmp_feature_require(snmpd_unregister_config_handler);

#include <ctype.h>
#include <errno.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#else
#include <strings.h>
#endif
#include <limits.h>

#include "pingCtlTable.h"
#include "pingResultsTable.h"
#include "pingProbeHistoryTable.h"
#include "header_complex.h"


/*
 *pingResultsTable_variables_oid:
 *
 */
oid             pingResultsTable_variables_oid[] =
    { 1, 3, 6, 1, 2, 1, 80, 1, 3 };

struct variable2 pingResultsTable_variables[] = {
    {COLUMN_PINGRESULTSOPERSTATUS,       ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_pingResultsTable, 2, {1, 1}},
    {COLUMN_PINGRESULTSIPTARGETADDRESSTYPE, ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_pingResultsTable, 2, {1, 2}},
    {COLUMN_PINGRESULTSIPTARGETADDRESS, ASN_OCTET_STR, NETSNMP_OLDAPI_RONLY,
     var_pingResultsTable, 2, {1, 3}},
    {COLUMN_PINGRESULTSMINRTT,          ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_pingResultsTable, 2, {1, 4}},
    {COLUMN_PINGRESULTSMAXRTT,          ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_pingResultsTable, 2, {1, 5}},
    {COLUMN_PINGRESULTSAVERAGERTT,      ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_pingResultsTable, 2, {1, 6}},
    {COLUMN_PINGRESULTSPROBERESPONSES,  ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_pingResultsTable, 2, {1, 7}},
    {COLUMN_PINGRESULTSSENTPROBES,      ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_pingResultsTable, 2, {1, 8}},
    {COLUMN_PINGRESULTSRTTSUMOFSQUARES, ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_pingResultsTable, 2, {1, 9}},
    {COLUMN_PINGRESULTSLASTGOODPROBE,  ASN_OCTET_STR, NETSNMP_OLDAPI_RONLY,
     var_pingResultsTable, 2, {1, 10}}
};


static int      pingResults_initialized;

int
pingResultsTable_inadd(struct pingResultsTable_data *thedata);

static void
free_pingResultsTable_data(struct pingResultsTable_data *StorageDel)
{
    if (!StorageDel)
        return;
    SNMP_FREE(StorageDel->pingCtlOwnerIndex);
    SNMP_FREE(StorageDel->pingCtlTestName);
    SNMP_FREE(StorageDel->pingResultsIpTargetAddress);
    SNMP_FREE(StorageDel->pingResultsLastGoodProbe);
    free(StorageDel);
}

void
pingResultsTable_cleaner(struct header_complex_index *thestuff)
{
    struct header_complex_index *hciptr, *nhciptr;
    struct pingResultsTable_data *StorageDel;

    DEBUGMSGTL(("pingResultsTable", "cleanerout  "));
    for (hciptr = thestuff; hciptr; hciptr = nhciptr) {
        nhciptr = hciptr->next;
        StorageDel = header_complex_extract_entry(&pingResultsTableStorage,
                                                  hciptr);
        if (StorageDel != NULL) {
#ifdef USING_DISMAN_PING_PINGCTLTABLE_MODULE
            struct header_complex_index *ctl_hci;

            for (ctl_hci = pingCtlTableStorage; ctl_hci;
                 ctl_hci = ctl_hci->next) {
                struct pingCtlTable_data *ctl =
                    (struct pingCtlTable_data *) ctl_hci->data;

                if (ctl && ctl->pingResults == StorageDel)
                    ctl->pingResults = NULL;
            }
#endif
            free_pingResultsTable_data(StorageDel);
        }
        DEBUGMSGTL(("pingResultsTable", "cleaner  "));
    }
}

void
init_pingResultsTable(void)
{
    if (pingResults_initialized)
        return;

    DEBUGMSGTL(("pingResultsTable", "initializing...  "));


    /*
     * register ourselves with the agent to handle our mib tree 
     */
    REGISTER_MIB("pingResultsTable", pingResultsTable_variables, variable2,
                 pingResultsTable_variables_oid);


    /*
     * register our config handler(s) to deal with registrations 
     */
    snmpd_register_config_handler("pingResultsTable",
                                  parse_pingResultsTable, NULL, NULL);

    /*
     * we need to be called back later to store our data 
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_pingResultsTable, NULL);

    pingResults_initialized = 1;
    DEBUGMSGTL(("pingResultsTable", "done.\n"));
}

void
shutdown_pingResultsTable(void)
{
    if (pingResults_initialized) {
        size_t          i;
        size_t          base_len = OID_LENGTH(pingResultsTable_variables_oid);

        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_STORE_DATA,
                                 store_pingResultsTable, NULL, 1);
        snmpd_unregister_config_handler("pingResultsTable");
        for (i = 0;
             i < sizeof(pingResultsTable_variables) /
                 sizeof(pingResultsTable_variables[0]);
             i++) {
            oid             var_oid[MAX_OID_LEN];
            size_t          var_len = pingResultsTable_variables[i].namelen;

            if (base_len + var_len <= MAX_OID_LEN) {
                memcpy(var_oid, pingResultsTable_variables_oid,
                       base_len * sizeof(oid));
                memcpy(var_oid + base_len, pingResultsTable_variables[i].name,
                       var_len * sizeof(oid));
                unregister_mib(var_oid, base_len + var_len);
            }
        }
        pingResults_initialized = 0;
    }
    pingResultsTable_cleaner(pingResultsTableStorage);
    pingResultsTableStorage = NULL;
}

/*
 * parse_pingResultsTable():
 *   parses .conf file entries needed to configure the mib.
 */

void
parse_pingResultsTable(const char *token, char *line)
{
    int             rc;
    struct pingResultsTable_data *StorageTmp =
        SNMP_MALLOC_STRUCT(pingResultsTable_data);

    DEBUGMSGTL(("pingResultsTable", "parsing config...  "));


    if (StorageTmp == NULL) {
        config_perror("malloc failure");
        return;
    }

    if (line == NULL) {
        config_perror("invalid specification for pingCtlOwnerIndex");
        goto out;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->pingCtlOwnerIndex,
                              &StorageTmp->pingCtlOwnerIndexLen);
    if (StorageTmp->pingCtlOwnerIndex == NULL ||
        StorageTmp->pingCtlOwnerIndexLen > 32 ||
        (StorageTmp->pingCtlOwnerIndexLen > 0 &&
         memchr(StorageTmp->pingCtlOwnerIndex, '\0',
                StorageTmp->pingCtlOwnerIndexLen) != NULL)) {
        config_perror("invalid specification for pingCtlOwnerIndex");
        goto out;
    }

    if (line == NULL) {
        config_perror("invalid specification for pingCtlTestName");
        goto out;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->pingCtlTestName,
                              &StorageTmp->pingCtlTestNameLen);
    if (StorageTmp->pingCtlTestName == NULL ||
        StorageTmp->pingCtlTestNameLen > 32 ||
        (StorageTmp->pingCtlTestNameLen > 0 &&
         memchr(StorageTmp->pingCtlTestName, '\0',
                StorageTmp->pingCtlTestNameLen) != NULL)) {
        config_perror("invalid specification for pingCtlTestName");
        goto out;
    }

    if (!ping_read_long(&line, &StorageTmp->pingResultsOperStatus) ||
        StorageTmp->pingResultsOperStatus < 1 ||
        StorageTmp->pingResultsOperStatus > 3) {
        config_perror("invalid specification for pingResultsOperStatus");
        goto out;
    }
    if (!ping_read_long(&line, &StorageTmp->pingResultsIpTargetAddressType) ||
        !PING_VALID_ADDRTYPE(StorageTmp->pingResultsIpTargetAddressType)) {
        config_perror
            ("invalid specification for pingResultsIpTargetAddressType");
        goto out;
    }
    if (line == NULL) {
        config_perror
            ("invalid specification for pingResultsIpTargetAddress");
        goto out;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->pingResultsIpTargetAddress,
                              &StorageTmp->pingResultsIpTargetAddressLen);
    if (StorageTmp->pingResultsIpTargetAddress == NULL ||
        StorageTmp->pingResultsIpTargetAddressLen > 255 ||
        (StorageTmp->pingResultsIpTargetAddressLen > 0 &&
         memchr(StorageTmp->pingResultsIpTargetAddress, '\0',
                StorageTmp->pingResultsIpTargetAddressLen) != NULL)) {
        config_perror
            ("invalid specification for pingResultsIpTargetAddress");
        goto out;
    }

    if (!ping_read_ulong(&line, &StorageTmp->pingResultsMinRtt)) {
        config_perror("invalid specification for pingResultsMinRtt");
        goto out;
    }
    if (!ping_read_ulong(&line, &StorageTmp->pingResultsMaxRtt)) {
        config_perror("invalid specification for pingResultsMaxRtt");
        goto out;
    }
    if (!ping_read_ulong(&line, &StorageTmp->pingResultsAverageRtt)) {
        config_perror("invalid specification for pingResultsAverageRtt");
        goto out;
    }
    if (!ping_read_ulong(&line, &StorageTmp->pingResultsProbeResponses)) {
        config_perror("invalid specification for pingResultsProbeResponses");
        goto out;
    }
    if (!ping_read_ulong(&line, &StorageTmp->pingResultsSendProbes)) {
        config_perror("invalid specification for pingResultsSendProbes");
        goto out;
    }
    if (!ping_read_ulong(&line, &StorageTmp->pingResultsRttSumOfSquares)) {
        config_perror("invalid specification for pingResultsRttSumOfSquares");
        goto out;
    }
    if (line == NULL) {
        config_perror("invalid specification for pingResultsLastGoodProbe");
        goto out;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->pingResultsLastGoodProbe,
                              &StorageTmp->pingResultsLastGoodProbeLen);
    if (StorageTmp->pingResultsLastGoodProbe == NULL ||
        !ping_valid_datetime(StorageTmp->pingResultsLastGoodProbe,
                             StorageTmp->pingResultsLastGoodProbeLen)) {
        config_perror
            ("invalid specification for pingResultsLastGoodProbe!");
        goto out;
    }

    StorageTmp->pingResultsLastGoodProbe_time =
        ping_decode_datetime(StorageTmp->pingResultsLastGoodProbe,
                             StorageTmp->pingResultsLastGoodProbeLen);

    StorageTmp->storageType = ST_NONVOLATILE;
    line = skip_white(line);
    if (line != NULL && *line != '\0') {
        long st;

        if (!ping_read_long(&line, &st) ||
            st < ST_OTHER || st > ST_READONLY ||
            (line != NULL && *line != '\0')) {
            config_perror("invalid specification for pingResultsStorageType");
            goto out;
        }
        StorageTmp->storageType = (st == ST_OTHER) ? ST_NONVOLATILE : (int) st;
    }
#ifdef USING_DISMAN_PING_PINGCTLTABLE_MODULE
    /*
     * The results that are present in memory are more recent than the results
     * in the persistent configuration file.
     */
    if (pingCtlTable_reloading(StorageTmp->pingCtlOwnerIndex,
                               StorageTmp->pingCtlOwnerIndexLen,
                               StorageTmp->pingCtlTestName,
                               StorageTmp->pingCtlTestNameLen))
        goto out;
#endif
    rc = pingResultsTable_inadd(StorageTmp);
    if (rc > 0) {
        DEBUGMSGTL(("pingResultsTable", "ignoring duplicate row\n"));
        goto out;
    }
    if (rc != SNMPERR_SUCCESS) {
        config_perror("failed to add pingResultsTable entry");
        goto out;
    }

    DEBUGMSGTL(("pingResultsTable", "done.\n"));
    return;

out:
    free_pingResultsTable_data(StorageTmp);
}





/*
 * store_pingResultsTable():
 *   stores .conf file entries needed to configure the mib.
 */

int
store_pingResultsTable(int majorID, int minorID, void *serverarg,
                       void *clientarg)
{
    char            line[SNMP_MAXBUF];
    const char     *const end = line + sizeof(line);
    char           *cptr;
    struct pingResultsTable_data *StorageTmp;
    struct header_complex_index *hcindex;


    DEBUGMSGTL(("pingResultsTable", "storing data...  "));

    if (!pingResultsTableStorage)
        return SNMPERR_SUCCESS;

    for (hcindex = pingResultsTableStorage; hcindex != NULL;
         hcindex = hcindex->next) {
        StorageTmp = (struct pingResultsTable_data *) hcindex->data;

        if (StorageTmp->storageType == ST_NONVOLATILE ||
            StorageTmp->storageType == ST_PERMANENT) {
            memset(line, 0, sizeof(line));
            strcat(line, "pingResultsTable ");
            cptr = line + strlen(line);


            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr, end - cptr,
                                        &StorageTmp->pingCtlOwnerIndex,
                                        &StorageTmp->pingCtlOwnerIndexLen);

            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr,
                                        cptr ? end - cptr : 0,
                                        &StorageTmp->pingCtlTestName,
                                        &StorageTmp->pingCtlTestNameLen);
            cptr =
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->pingResultsOperStatus);
            cptr =
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->
                                             pingResultsIpTargetAddressType);
            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr,
                                        cptr ? end - cptr : 0,
                                        &StorageTmp->
                                        pingResultsIpTargetAddress,
                                        &StorageTmp->
                                        pingResultsIpTargetAddressLen);

            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->pingResultsMinRtt);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->pingResultsMaxRtt);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              pingResultsAverageRtt);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              pingResultsProbeResponses);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              pingResultsSendProbes);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              pingResultsRttSumOfSquares);
            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr,
                                        cptr ? end - cptr : 0,
                                        &StorageTmp->
                                        pingResultsLastGoodProbe,
                                        &StorageTmp->
                                        pingResultsLastGoodProbeLen);
            if (StorageTmp->storageType != ST_NONVOLATILE)
                cptr =
                    read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                                 (long) StorageTmp->
                                                 storageType);

            if (cptr)
                snmpd_store_config(line);
            else
                snmp_log(LOG_ERR,
                         "store_pingResultsTable: line buffer too small\n");
        }
    }
    DEBUGMSGTL(("pingResultsTable", "done.\n"));
    return SNMPERR_SUCCESS;
}

int
pingResultsTable_inadd(struct pingResultsTable_data *thedata)
{
    netsnmp_variable_list *vars_list = NULL;

    if (!thedata)
        return SNMPERR_GENERR;

    if (!snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->pingCtlOwnerIndex,
                                   thedata->pingCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->pingCtlTestName,
                                   thedata->pingCtlTestNameLen)) {
        snmp_free_varbind(vars_list);
        return SNMPERR_GENERR;
    }

    /*
     * XXX: fill in default row values here into StorageNew 
     * 
     */


    DEBUGMSGTL(("pingResultsTable", "adding data...  "));
    /*
     * add the index variables to the varbind list, which is 
     * used by header_complex to index the data 
     */

    if (header_complex_get(pingResultsTableStorage, vars_list)) {
        snmp_free_varbind(vars_list);
        return 1;               /* duplicate index */
    }
    if (header_complex_add_data(&pingResultsTableStorage, vars_list,
                                thedata) == NULL)
        return SNMPERR_GENERR;
    DEBUGMSGTL(("pingResultsTable", "registered an entry\n"));


    DEBUGMSGTL(("pingResultsTable", "done.\n"));
    return SNMPERR_SUCCESS;
}


/*
 * var_pingResultsTable():
 *   Handle this table separately from the scalar value case.
 *   The workings of this are basically the same as for var_pingResultsTable above.
 */
unsigned char  *
var_pingResultsTable(struct variable *vp,
                     oid * name,
                     size_t *length,
                     int exact,
                     size_t *var_len, WriteMethod ** write_method)
{


    struct pingResultsTable_data *StorageTmp = NULL;

    *write_method = NULL;
    /*
     * this assumes you have registered all your data properly
     */
    if ((StorageTmp =
         header_complex(pingResultsTableStorage, vp, name, length, exact,
                        var_len, write_method)) == NULL) {

        return NULL;
    }

    /*
     * this is where we do the value assignments for the mib results.
     */

    switch (vp->magic) {

    case COLUMN_PINGRESULTSOPERSTATUS:
        *var_len = sizeof(StorageTmp->pingResultsOperStatus);
        return (u_char *) & StorageTmp->pingResultsOperStatus;

    case COLUMN_PINGRESULTSIPTARGETADDRESSTYPE:
        *var_len = sizeof(StorageTmp->pingResultsIpTargetAddressType);
        return (u_char *) & StorageTmp->pingResultsIpTargetAddressType;

    case COLUMN_PINGRESULTSIPTARGETADDRESS:
        if (!StorageTmp->pingResultsIpTargetAddress) {
            static u_char empty_str[1];

            *var_len = 0;
            return empty_str;
        }
        *var_len = (StorageTmp->pingResultsIpTargetAddressLen);
        return (u_char *) StorageTmp->pingResultsIpTargetAddress;

    case COLUMN_PINGRESULTSMINRTT:
        *var_len = sizeof(StorageTmp->pingResultsMinRtt);
        return (u_char *) & StorageTmp->pingResultsMinRtt;

    case COLUMN_PINGRESULTSMAXRTT:
        *var_len = sizeof(StorageTmp->pingResultsMaxRtt);
        return (u_char *) & StorageTmp->pingResultsMaxRtt;

    case COLUMN_PINGRESULTSAVERAGERTT:
        *var_len = sizeof(StorageTmp->pingResultsAverageRtt);
        return (u_char *) & StorageTmp->pingResultsAverageRtt;

    case COLUMN_PINGRESULTSPROBERESPONSES:
        *var_len = sizeof(StorageTmp->pingResultsProbeResponses);
        return (u_char *) & StorageTmp->pingResultsProbeResponses;

    case COLUMN_PINGRESULTSSENTPROBES:
        *var_len = sizeof(StorageTmp->pingResultsSendProbes);
        return (u_char *) & StorageTmp->pingResultsSendProbes;

    case COLUMN_PINGRESULTSRTTSUMOFSQUARES:
        *var_len = sizeof(StorageTmp->pingResultsRttSumOfSquares);
        return (u_char *) & StorageTmp->pingResultsRttSumOfSquares;

    case COLUMN_PINGRESULTSLASTGOODPROBE:
        if (!StorageTmp->pingResultsLastGoodProbe) {
            static u_char empty_str[1];

            *var_len = 0;
            return empty_str;
        }
        *var_len = (StorageTmp->pingResultsLastGoodProbeLen);
        return (u_char *) StorageTmp->pingResultsLastGoodProbe;

    default:
        ERROR_MSG("");
    }

    return NULL;
}
