/*
 *Copyright(c)2004,Cisco URP imburses and Network Information Center in Beijing University of Posts and Telecommunications researches.
 *
 *All right reserved
 *
 *File Name:lookupResultsTable.c
 *File Description:Rows of the lookupResultsTable MIB read.
 *
 *Current Version:1.0
 *Author:ChenJing
 *Date:2004.8.20
 */

/*
 * This should always be included first before anything else 
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#include <ctype.h>
#include <errno.h>

netsnmp_feature_require(snmpd_unregister_config_handler);

#include "lookupCtlTable.h"
#include "lookupResultsTable.h"
#include "header_complex.h"


oid             lookupResultsTable_variables_oid[] =
    { 1, 3, 6, 1, 2, 1, 82, 1, 4 };

struct variable2 lookupResultsTable_variables[] = {
    {COLUMN_LOOKUPRESULTSADDRESSTYPE, ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_lookupResultsTable, 2, {1, 2}},
    {COLUMN_LOOKUPRESULTSADDRESS,   ASN_OCTET_STR, NETSNMP_OLDAPI_RONLY,
     var_lookupResultsTable, 2, {1, 3}}
};


static int      lookupResults_initialized;

int
lookupResultsTable_inadd(struct lookupResultsTable_data *thedata);

static void
free_lookupResultsTable_data(struct lookupResultsTable_data *StorageDel)
{
    if (!StorageDel)
        return;
    SNMP_FREE(StorageDel->lookupCtlOwnerIndex);
    SNMP_FREE(StorageDel->lookupCtlOperationName);
    SNMP_FREE(StorageDel->lookupResultsAddress);
    free(StorageDel);
}

void
lookupResultsTable_cleaner(struct header_complex_index *thestuff)
{
    struct header_complex_index *hciptr, *nhciptr;
    struct lookupResultsTable_data *StorageDel;

    DEBUGMSGTL(("lookupResultsTable", "cleanerout  "));
    for (hciptr = thestuff; hciptr; hciptr = nhciptr) {
        nhciptr = hciptr->next;
        StorageDel = header_complex_extract_entry(&lookupResultsTableStorage,
                                                  hciptr);
        free_lookupResultsTable_data(StorageDel);
        DEBUGMSGTL(("lookupResultsTable", "cleaner  "));
    }
}

void
init_lookupResultsTable(void)
{
    if (lookupResults_initialized)
        return;

    DEBUGMSGTL(("lookupResultsTable", "initializing...  "));


    /*
     * register ourselves with the agent to handle our mib tree 
     */
    REGISTER_MIB("lookupResultsTable", lookupResultsTable_variables,
                 variable2, lookupResultsTable_variables_oid);


    /*
     * register our config handler(s) to deal with registrations 
     */
    snmpd_register_config_handler("lookupResultsTable",
                                  parse_lookupResultsTable, NULL, NULL);

    /*
     * we need to be called back later to store our data 
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_lookupResultsTable, NULL);

    lookupResults_initialized = 1;
    DEBUGMSGTL(("lookupResultsTable", "done.\n"));
}

void
shutdown_lookupResultsTable(void)
{
    if (lookupResults_initialized) {
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_STORE_DATA,
                                 store_lookupResultsTable, NULL, 1);
        snmpd_unregister_config_handler("lookupResultsTable");
        {
            size_t i;
            size_t base_len = OID_LENGTH(lookupResultsTable_variables_oid);

            for (i = 0; i < sizeof(lookupResultsTable_variables) /
                            sizeof(lookupResultsTable_variables[0]); i++) {
                oid var_oid[MAX_OID_LEN];
                size_t var_len = lookupResultsTable_variables[i].namelen;

                if (base_len + var_len <= MAX_OID_LEN) {
                    memcpy(var_oid, lookupResultsTable_variables_oid,
                           base_len * sizeof(oid));
                    memcpy(var_oid + base_len,
                           lookupResultsTable_variables[i].name,
                           var_len * sizeof(oid));
                    unregister_mib(var_oid, base_len + var_len);
                }
            }
        }
        lookupResults_initialized = 0;
    }
    lookupResultsTable_cleaner(lookupResultsTableStorage);
    lookupResultsTableStorage = NULL;
}

/*
 * parse_mteObjectsTable():
 *   parses .conf file entries needed to configure the mib.
 */

void
parse_lookupResultsTable(const char *token, char *line)
{
    int             rc;
    struct lookupResultsTable_data *StorageTmp =
        SNMP_MALLOC_STRUCT(lookupResultsTable_data);

    DEBUGMSGTL(("lookupResultsTable", "parsing config...  "));


    if (StorageTmp == NULL) {
        config_perror("malloc failure");
        return;
    }

    if (line == NULL) {
        config_perror("invalid specification for lookupCtlOwnerIndex");
        goto err;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->lookupCtlOwnerIndex,
                              &StorageTmp->lookupCtlOwnerIndexLen);
    if (StorageTmp->lookupCtlOwnerIndex == NULL ||
        StorageTmp->lookupCtlOwnerIndexLen > 32 ||
        (StorageTmp->lookupCtlOwnerIndexLen > 0 &&
         memchr(StorageTmp->lookupCtlOwnerIndex, '\0',
                StorageTmp->lookupCtlOwnerIndexLen) != NULL)) {
        config_perror("invalid specification for lookupCtlOwnerIndex");
        goto err;
    }

    if (line == NULL) {
        config_perror("invalid specification for lookupCtlOperationName");
        goto err;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->lookupCtlOperationName,
                              &StorageTmp->lookupCtlOperationNameLen);
    if (StorageTmp->lookupCtlOperationName == NULL ||
        StorageTmp->lookupCtlOperationNameLen > 32 ||
        (StorageTmp->lookupCtlOperationNameLen > 0 &&
         memchr(StorageTmp->lookupCtlOperationName, '\0',
                StorageTmp->lookupCtlOperationNameLen) != NULL)) {
        config_perror("invalid specification for lookupCtlOperationName");
        goto err;
    }

    if (!lookup_read_ulong_token(&line, &StorageTmp->lookupResultsIndex) ||
        StorageTmp->lookupResultsIndex == 0) {
        config_perror("invalid specification for lookupResultsIndex");
        goto err;
    }
    if (!lookup_read_long_token(&line,
                                &StorageTmp->lookupResultsAddressType) ||
        !LOOKUP_VALID_ADDR_TYPE(StorageTmp->lookupResultsAddressType)) {
        config_perror("invalid specification for lookupResultsAddressType");
        goto err;
    }
    if (line == NULL) {
        config_perror("invalid specification for lookupResultsAddress");
        goto err;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->lookupResultsAddress,
                              &StorageTmp->lookupResultsAddressLen);
    if (StorageTmp->lookupResultsAddress == NULL ||
        StorageTmp->lookupResultsAddressLen > 255 ||
        (StorageTmp->lookupResultsAddressLen > 0 &&
         memchr(StorageTmp->lookupResultsAddress, '\0',
                StorageTmp->lookupResultsAddressLen) != NULL)) {
        config_perror("invalid specification for lookupResultsAddress");
        goto err;
    }

    StorageTmp->storagetype = ST_NONVOLATILE;
    line = skip_white(line);
    if (line != NULL) {
        long st;

        if (!lookup_read_long_token(&line, &st) ||
            st < ST_OTHER || st > ST_READONLY) {
            config_perror("invalid specification for lookupResultsStorageType");
            goto err;
        }
        StorageTmp->storagetype = (int) st;
        if (line != NULL && (line = skip_white(line)) != NULL &&
            *line != '\0') {
            config_perror("unexpected trailing data in lookupResultsTable");
            goto err;
        }
    }
    rc = lookupResultsTable_inadd(StorageTmp);
    if (rc > 0) {
        /* Upon SIGHUP, keep the row that is already present. */
        DEBUGMSGTL(("lookupResultsTable", "ignoring duplicate row\n"));
        goto err;
    }
    if (rc != SNMPERR_SUCCESS) {
        config_perror("failed to add lookupResultsTable entry");
        goto err;
    }

    DEBUGMSGTL(("lookupResultsTable", "done.\n"));
    return;

err:
    free_lookupResultsTable_data(StorageTmp);
}





/*
 * store_lookupResultsTable():
 *   stores .conf file entries needed to configure the mib.
 */

int
store_lookupResultsTable(int majorID, int minorID, void *serverarg,
                         void *clientarg)
{
    char            line[SNMP_MAXBUF];
    const char     *const end = line + sizeof(line);
    char           *cptr = NULL;
    struct lookupResultsTable_data *StorageTmp = NULL;
    struct header_complex_index *hcindex = NULL;


    DEBUGMSGTL(("lookupResultsTable", "storing data...  "));

    if (!lookupResultsTableStorage)
        return SNMPERR_SUCCESS;

    for (hcindex = lookupResultsTableStorage; hcindex != NULL;
         hcindex = hcindex->next) {
        StorageTmp = (struct lookupResultsTable_data *) hcindex->data;

        if (StorageTmp->storagetype == ST_NONVOLATILE ||
            StorageTmp->storagetype == ST_PERMANENT) {
            memset(line, 0, sizeof(line));
            strcat(line, "lookupResultsTable ");
            cptr = line + strlen(line);

            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr, end - cptr,
                                        &StorageTmp->lookupCtlOwnerIndex,
                                        &StorageTmp->
                                        lookupCtlOwnerIndexLen);

            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr,
                                        cptr ? end - cptr : 0,
                                        &StorageTmp->lookupCtlOperationName,
                                        &StorageTmp->
                                        lookupCtlOperationNameLen);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->lookupResultsIndex);
            cptr =
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->
                                             lookupResultsAddressType);
            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr,
                                        cptr ? end - cptr : 0,
                                        &StorageTmp->lookupResultsAddress,
                                        &StorageTmp->
                                        lookupResultsAddressLen);
            if (StorageTmp->storagetype != ST_NONVOLATILE)
                cptr =
                    read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                                 (long) StorageTmp->
                                                 storagetype);

            if (cptr)
                snmpd_store_config(line);
            else
                snmp_log(LOG_ERR,
                         "store_lookupResultsTable: line buffer too small\n");
        }
    }
    DEBUGMSGTL(("lookupResultsTable", "done.\n"));
    return SNMPERR_SUCCESS;
}


int
lookupResultsTable_inadd(struct lookupResultsTable_data *thedata)
{
    netsnmp_variable_list *vars_list = NULL;

    if (!thedata)
        return SNMPERR_GENERR;

    if (!snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->lookupCtlOwnerIndex,
                                   thedata->lookupCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->lookupCtlOperationName,
                                   thedata->lookupCtlOperationNameLen) ||
        !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_UNSIGNED,
                                   (char *) &thedata->lookupResultsIndex,
                                   sizeof(thedata->lookupResultsIndex))) {
        snmp_free_varbind(vars_list);
        return SNMPERR_GENERR;
    }

    /*
     * XXX: fill in default row values here into StorageNew 
     * 
     */


    DEBUGMSGTL(("lookupResultsTable", "adding data...  "));
    /*
     * add the index variables to the varbind list, which is 
     * used by header_complex to index the data 
     */

    if (header_complex_get(lookupResultsTableStorage, vars_list) != NULL) {
        snmp_free_varbind(vars_list);
        return 1;               /* duplicate index */
    }

    if (header_complex_add_data(&lookupResultsTableStorage, vars_list,
                                thedata) == NULL)
        return SNMPERR_GENERR;
    DEBUGMSGTL(("lookupResultsTable", "registered an entry\n"));


    DEBUGMSGTL(("lookupResultsTable", "done.\n"));
    vars_list = NULL;
    return SNMPERR_SUCCESS;
}


/*
 * var_lookupResultsTable():
 *   Handle this table separately from the scalar value case.
 *   The workings of this are basically the same as for var_lookupResultsTable above.
 */
unsigned char  *
var_lookupResultsTable(struct variable *vp,
                       oid * name,
                       size_t *length,
                       int exact,
                       size_t *var_len, WriteMethod ** write_method)
{


    struct lookupResultsTable_data *StorageTmp = NULL;

    *write_method = NULL;
    /*
     * this assumes you have registered all your data properly
     */
    if ((StorageTmp =
         header_complex(lookupResultsTableStorage, vp, name, length, exact,
                        var_len, write_method)) == NULL) {
        return NULL;
    }

    /*
     * this is where we do the value assignments for the mib results.
     */

    switch (vp->magic) {

    case COLUMN_LOOKUPRESULTSADDRESSTYPE:
        *var_len = sizeof(StorageTmp->lookupResultsAddressType);
        return (u_char *) & StorageTmp->lookupResultsAddressType;

    case COLUMN_LOOKUPRESULTSADDRESS:
        *var_len = (StorageTmp->lookupResultsAddressLen);
        return (u_char *) StorageTmp->lookupResultsAddress;

    default:
        ERROR_MSG("");
    }

    return NULL;
}
