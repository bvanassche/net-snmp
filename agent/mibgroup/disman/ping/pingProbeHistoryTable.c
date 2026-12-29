/*
 *Copyright(c)2004,Cisco URP imburses and Network Information Center in Beijing University of Posts and Telecommunications researches.
 *
 *All right reserved
 *
 *File Name:pingProbeHistoryTable.c
 *File Description:Rows of pingProbeHistoryTable MIB read.
 *              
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
#include <errno.h>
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
#include <ctype.h>
#include <time.h>

#include "pingCtlTable.h"
#include "pingResultsTable.h"
#include "pingProbeHistoryTable.h"
#include "header_complex.h"


/*
 *pingProbeHistoryTable_variables_oid:
 *
 */

oid             pingProbeHistoryTable_variables_oid[] =
    { 1, 3, 6, 1, 2, 1, 80, 1, 4 };

struct variable2 pingProbeHistoryTable_variables[] = {
    {COLUMN_PINGPROBEHISTORYRESPONSE, ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_pingProbeHistoryTable, 2, {1, 2}},
    {COLUMN_PINGPROBEHISTORYSTATUS,    ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_pingProbeHistoryTable, 2, {1, 3}},
    {COLUMN_PINGPROBEHISTORYLASTRC,    ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_pingProbeHistoryTable, 2, {1, 4}},
    {COLUMN_PINGPROBEHISTORYTIME,    ASN_OCTET_STR, NETSNMP_OLDAPI_RONLY,
     var_pingProbeHistoryTable, 2, {1, 5}}
};


static int      pingProbeHistory_initialized;

int
pingProbeHistoryTable_inadd(struct pingProbeHistoryTable_data *thedata);

static void
free_pingProbeHistoryTable_data(struct pingProbeHistoryTable_data *StorageDel)
{
    if (!StorageDel)
        return;
    SNMP_FREE(StorageDel->pingCtlOwnerIndex);
    SNMP_FREE(StorageDel->pingCtlTestName);
    SNMP_FREE(StorageDel->pingProbeHistoryTime);
    free(StorageDel);
}

void
pingProbeHistoryTable_cleaner(struct header_complex_index *thestuff)
{
    struct header_complex_index *hciptr, *nhciptr;
    struct pingProbeHistoryTable_data *StorageDel;

    DEBUGMSGTL(("pingProbeHistoryTable", "cleanerout  "));
    for (hciptr = thestuff; hciptr; hciptr = nhciptr) {
        nhciptr = hciptr->next;
        StorageDel = header_complex_extract_entry(&pingProbeHistoryTableStorage,
                                                  hciptr);
        if (StorageDel != NULL) {
#ifdef USING_DISMAN_PING_PINGCTLTABLE_MODULE
            struct header_complex_index *ctl_hci;

            for (ctl_hci = pingCtlTableStorage; ctl_hci;
                 ctl_hci = ctl_hci->next) {
                struct pingCtlTable_data *ctl =
                    (struct pingCtlTable_data *) ctl_hci->data;
                struct pingProbeHistoryTable_data **pp;

                if (!ctl)
                    continue;
                for (pp = &ctl->pingProbeHis; *pp != NULL; ) {
                    if (*pp == StorageDel)
                        *pp = StorageDel->next;
                    else
                        pp = &(*pp)->next;
                }
            }
#endif
            free_pingProbeHistoryTable_data(StorageDel);
        }
        DEBUGMSGTL(("pingProbeHistoryTable", "cleaner  "));
    }
}

void
init_pingProbeHistoryTable(void)
{
    if (pingProbeHistory_initialized)
        return;

    DEBUGMSGTL(("pingProbeHistoryTable", "initializing...  "));


    /*
     * register ourselves with the agent to handle our mib tree 
     */
    REGISTER_MIB("pingProbeHistoryTable", pingProbeHistoryTable_variables,
                 variable2, pingProbeHistoryTable_variables_oid);


    /*
     * register our config handler(s) to deal with registrations 
     */
    snmpd_register_config_handler("pingProbeHistoryTable",
                                  parse_pingProbeHistoryTable, NULL, NULL);

    /*
     * we need to be called back later to store our data 
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_pingProbeHistoryTable, NULL);

    pingProbeHistory_initialized = 1;
    DEBUGMSGTL(("pingProbeHistoryTable", "done.\n"));
}

void
shutdown_pingProbeHistoryTable(void)
{
    if (pingProbeHistory_initialized) {
        size_t          i;
        size_t          base_len =
            OID_LENGTH(pingProbeHistoryTable_variables_oid);

        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_STORE_DATA,
                                 store_pingProbeHistoryTable, NULL, 1);
        snmpd_unregister_config_handler("pingProbeHistoryTable");
        for (i = 0;
             i < sizeof(pingProbeHistoryTable_variables) /
                 sizeof(pingProbeHistoryTable_variables[0]);
             i++) {
            oid             var_oid[MAX_OID_LEN];
            size_t          var_len =
                pingProbeHistoryTable_variables[i].namelen;

            if (base_len + var_len <= MAX_OID_LEN) {
                memcpy(var_oid, pingProbeHistoryTable_variables_oid,
                       base_len * sizeof(oid));
                memcpy(var_oid + base_len,
                       pingProbeHistoryTable_variables[i].name,
                       var_len * sizeof(oid));
                unregister_mib(var_oid, base_len + var_len);
            }
        }
        pingProbeHistory_initialized = 0;
    }
    pingProbeHistoryTable_cleaner(pingProbeHistoryTableStorage);
    pingProbeHistoryTableStorage = NULL;
}

/*
 * parse_mteObjectsTable():
 *   parses .conf file entries needed to configure the mib.
 */

void
parse_pingProbeHistoryTable(const char *token, char *line)
{
    int             rc;
    struct pingProbeHistoryTable_data *StorageTmp =
        SNMP_MALLOC_STRUCT(pingProbeHistoryTable_data);

    DEBUGMSGTL(("pingProbeHistoryTable", "parsing config...  "));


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

    if (!ping_read_ulong(&line, &StorageTmp->pingProbeHistoryIndex) ||
        StorageTmp->pingProbeHistoryIndex < 1) {
        config_perror("invalid specification for pingProbeHistoryIndex");
        goto out;
    }
    if (!ping_read_ulong(&line, &StorageTmp->pingProbeHistoryResponse)) {
        config_perror("invalid specification for pingProbeHistoryResponse");
        goto out;
    }
    if (!ping_read_long(&line, &StorageTmp->pingProbeHistoryStatus) ||
        StorageTmp->pingProbeHistoryStatus < 1 ||
        StorageTmp->pingProbeHistoryStatus > 11) {
        config_perror("invalid specification for pingProbeHistoryStatus");
        goto out;
    }
    if (!ping_read_long(&line, &StorageTmp->pingProbeHistoryLastRC)) {
        config_perror("invalid specification for pingProbeHistoryLastRC");
        goto out;
    }

    if (line == NULL) {
        config_perror("invalid specification for pingProbeHistoryTime");
        goto out;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->pingProbeHistoryTime,
                              &StorageTmp->pingProbeHistoryTimeLen);
    if (StorageTmp->pingProbeHistoryTime == NULL ||
        !ping_valid_datetime(StorageTmp->pingProbeHistoryTime,
                             StorageTmp->pingProbeHistoryTimeLen)) {
        config_perror("invalid specification for pingProbeHistoryTime");
        goto out;
    }
    StorageTmp->pingProbeHistoryTime_time =
        ping_decode_datetime(StorageTmp->pingProbeHistoryTime,
                             StorageTmp->pingProbeHistoryTimeLen);

    StorageTmp->storageType = ST_NONVOLATILE;
    line = skip_white(line);
    if (line != NULL && *line != '\0') {
        long st;

        if (!ping_read_long(&line, &st) ||
            st < ST_OTHER || st > ST_READONLY ||
            (line != NULL && *line != '\0')) {
            config_perror("invalid specification for pingProbeHistoryStorageType");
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
    rc = pingProbeHistoryTable_inadd(StorageTmp);
    if (rc > 0) {
        DEBUGMSGTL(("pingProbeHistoryTable", "ignoring duplicate row\n"));
        goto out;
    }
    if (rc != SNMPERR_SUCCESS) {
        config_perror("failed to add pingProbeHistoryTable entry");
        goto out;
    }

    DEBUGMSGTL(("pingProbeHistoryTable", "done.\n"));
    return;

out:
    free_pingProbeHistoryTable_data(StorageTmp);
}





/*
 * store_pingProbeHistoryTable():
 *   stores .conf file entries needed to configure the mib.
 */

int
store_pingProbeHistoryTable(int majorID, int minorID, void *serverarg,
                            void *clientarg)
{
    char            line[SNMP_MAXBUF];
    const char     *const end = line + sizeof(line);
    char           *cptr;
    struct pingProbeHistoryTable_data *StorageTmp;
    struct header_complex_index *hcindex;


    DEBUGMSGTL(("pingProbeHistoryTable", "storing data...  "));

    if (!pingProbeHistoryTableStorage)
        return SNMPERR_SUCCESS;

    for (hcindex = pingProbeHistoryTableStorage; hcindex != NULL;
         hcindex = hcindex->next) {
        StorageTmp = (struct pingProbeHistoryTable_data *) hcindex->data;

        if (StorageTmp->storageType == ST_NONVOLATILE ||
            StorageTmp->storageType == ST_PERMANENT) {
            memset(line, 0, sizeof(line));
            strcat(line, "pingProbeHistoryTable ");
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
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              pingProbeHistoryIndex);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->
                                              pingProbeHistoryResponse);
            cptr =
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->
                                             pingProbeHistoryStatus);
            cptr =
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->
                                             pingProbeHistoryLastRC);
            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr,
                                        cptr ? end - cptr : 0,
                                        &StorageTmp->pingProbeHistoryTime,
                                        &StorageTmp->
                                        pingProbeHistoryTimeLen);
            if (StorageTmp->storageType != ST_NONVOLATILE)
                cptr =
                    read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                                 (long) StorageTmp->
                                                 storageType);

            if (cptr)
                snmpd_store_config(line);
            else
                snmp_log(LOG_ERR,
                         "store_pingProbeHistoryTable: line buffer too small\n");
        }
    }
    DEBUGMSGTL(("pingProbeHistoryTable", "done.\n"));
    return SNMPERR_SUCCESS;
}


int
pingProbeHistoryTable_inadd(struct pingProbeHistoryTable_data *thedata)
{
    netsnmp_variable_list *vars_list = NULL;

    if (!thedata)
        return SNMPERR_GENERR;

    if (!snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->pingCtlOwnerIndex,
                                   thedata->pingCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->pingCtlTestName,
                                   thedata->pingCtlTestNameLen) ||
        !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_UNSIGNED,
                                   (char *) &thedata->pingProbeHistoryIndex,
                                   sizeof(thedata->pingProbeHistoryIndex))) {
        snmp_free_varbind(vars_list);
        return SNMPERR_GENERR;
    }

    /*
     * XXX: fill in default row values here into StorageNew 
     * 
     */


    DEBUGMSGTL(("pingProbeHistoryTable", "adding data...  "));
    /*
     * add the index variables to the varbind list, which is 
     * used by header_complex to index the data 
     */

    if (header_complex_get(pingProbeHistoryTableStorage, vars_list)) {
        snmp_free_varbind(vars_list);
        return 1;               /* duplicate index */
    }
    if (header_complex_add_data(&pingProbeHistoryTableStorage, vars_list,
                                thedata) == NULL)
        return SNMPERR_GENERR;
    DEBUGMSGTL(("pingProbeHistoryTable", "registered an entry\n"));


    DEBUGMSGTL(("pingProbeHistoryTable", "done.\n"));
    return SNMPERR_SUCCESS;
}


/*
 * var_pingProbeHistoryTable():
 *   Handle this table separately from the scalar value case.
 *   The workings of this are basically the same as for var_pingProbeHistoryTable above.
 */
unsigned char  *
var_pingProbeHistoryTable(struct variable *vp,
                          oid * name,
                          size_t *length,
                          int exact,
                          size_t *var_len, WriteMethod ** write_method)
{


    struct pingProbeHistoryTable_data *StorageTmp = NULL;

    *write_method = NULL;
    /*
     * this assumes you have registered all your data properly
     */
    if ((StorageTmp =
         header_complex(pingProbeHistoryTableStorage, vp, name, length,
                        exact, var_len, write_method)) == NULL) {

        return NULL;
    }

    /*
     * this is where we do the value assignments for the mib results.
     */

    switch (vp->magic) {

    case COLUMN_PINGPROBEHISTORYRESPONSE:
        *var_len = sizeof(StorageTmp->pingProbeHistoryResponse);
        return (u_char *) & StorageTmp->pingProbeHistoryResponse;

    case COLUMN_PINGPROBEHISTORYSTATUS:
        *var_len = sizeof(StorageTmp->pingProbeHistoryStatus);
        return (u_char *) & StorageTmp->pingProbeHistoryStatus;

    case COLUMN_PINGPROBEHISTORYLASTRC:
        *var_len = sizeof(StorageTmp->pingProbeHistoryLastRC);
        return (u_char *) & StorageTmp->pingProbeHistoryLastRC;

    case COLUMN_PINGPROBEHISTORYTIME:
        if (!StorageTmp->pingProbeHistoryTime) {
            static u_char empty_str[1];

            *var_len = 0;
            return empty_str;
        }
        *var_len = (StorageTmp->pingProbeHistoryTimeLen);
        return (u_char *) StorageTmp->pingProbeHistoryTime;

    default:
        ERROR_MSG("");
    }

    return NULL;
}
