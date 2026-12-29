/*
 *Copyright(c)2004,Cisco URP imburses and Network Information Center in Beijing University of Posts and Telecommunications researches.
 *
 *All right reserved
 *
 *File Name:lookupCtlTable.c
 *File Description:Rows of the lookupCtlTable MIB add , delete and read.Rows of lookupResultsTable
 *              MIB add and delete.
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

netsnmp_feature_require(snmpd_unregister_config_handler);
netsnmp_feature_require(header_complex_find_entry);

#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#ifdef HAVE_NETDB_H
#include <netdb.h>
#endif
#include "inet_pton.h"
#include "inet_ntop.h"

#include "lookupCtlTable.h"
#include "lookupResultsTable.h"
#include "header_complex.h"

/*
 *For discontinuity checking.
 */

oid             lookupCtlTable_variables_oid[] =
    { 1, 3, 6, 1, 2, 1, 82, 1, 3 };


#ifndef NETSNMP_NO_WRITE_SUPPORT
struct variable2 lookupCtlTable_variables[] = {
    /*
     * magic number        , variable type , ro/rw , callback fn  , L, oidsuffix
     */
    {COLUMN_LOOKUPCTLTARGETADDRESSTYPE, ASN_INTEGER, NETSNMP_OLDAPI_RWRITE,
     var_lookupCtlTable, 2, {1, 3}},
    {COLUMN_LOOKUPCTLTARGETADDRESS,   ASN_OCTET_STR, NETSNMP_OLDAPI_RWRITE,
     var_lookupCtlTable, 2, {1, 4}},
    {COLUMN_LOOKUPCTLOPERSTATUS, ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_lookupCtlTable, 2, {1, 5}},
    {COLUMN_LOOKUPCTLTIME,      ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_lookupCtlTable, 2, {1, 6}},
    {COLUMN_LOOKUPCTLRC,         ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_lookupCtlTable, 2, {1, 7}},
    {COLUMN_LOOKUPCTLROWSTATUS, ASN_INTEGER, NETSNMP_OLDAPI_RWRITE,
     var_lookupCtlTable, 2, {1, 8}}
};
#else /* !NETSNMP_NO_WRITE_SUPPORT */
struct variable2 lookupCtlTable_variables[] = {
    /*
     * magic number        , variable type , ro/rw , callback fn  , L, oidsuffix
     */
    {COLUMN_LOOKUPCTLTARGETADDRESSTYPE, ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_lookupCtlTable, 2, {1, 3}},
    {COLUMN_LOOKUPCTLTARGETADDRESS,   ASN_OCTET_STR, NETSNMP_OLDAPI_RONLY,
     var_lookupCtlTable, 2, {1, 4}},
    {COLUMN_LOOKUPCTLOPERSTATUS, ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_lookupCtlTable, 2, {1, 5}},
    {COLUMN_LOOKUPCTLTIME,      ASN_UNSIGNED, NETSNMP_OLDAPI_RONLY,
     var_lookupCtlTable, 2, {1, 6}},
    {COLUMN_LOOKUPCTLRC,         ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_lookupCtlTable, 2, {1, 7}},
    {COLUMN_LOOKUPCTLROWSTATUS, ASN_INTEGER, NETSNMP_OLDAPI_RONLY,
     var_lookupCtlTable, 2, {1, 8}}
};
#endif /* !NETSNMP_NO_WRITE_SUPPORT */


/*
 * global storage of our data, saved in and configured by header_complex() 
 */

struct header_complex_index *lookupCtlTableStorage = NULL;
struct header_complex_index *lookupResultsTableStorage = NULL;

int modify_lookupCtlTime(struct lookupTable_data *thedata, unsigned long val);
int modify_lookupCtlOperStatus(struct lookupTable_data *thedata, long val);
int modify_lookupCtlRc(struct lookupTable_data *thedata, long val);

static int      lookupCtl_initialized;

#ifndef NETSNMP_NO_WRITE_SUPPORT
static void     lookup_cleanup_pending_ops(void);
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

void
init_lookupCtlTable(void)
{
    if (lookupCtl_initialized)
        return;

    DEBUGMSGTL(("lookupCtlTable", "initializing...  "));
    /*
     * register ourselves with the agent to handle our mib tree 
     */
    REGISTER_MIB("lookupCtlTable", lookupCtlTable_variables, variable2,
                 lookupCtlTable_variables_oid);


    /*
     * register our config handler(s) to deal with registrations 
     */
    snmpd_register_config_handler("lookupCtlTable", parse_lookupCtlTable,
                                  NULL, NULL);

    /*
     * we need to be called back later to store our data 
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_lookupCtlTable, NULL);

    lookupCtl_initialized = 1;
    DEBUGMSGTL(("lookupCtlTable", "done.\n"));
}

void
shutdown_lookupCtlTable(void)
{
#ifndef NETSNMP_NO_WRITE_SUPPORT
    lookup_cleanup_pending_ops();
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
    if (lookupCtl_initialized) {
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_STORE_DATA,
                                 store_lookupCtlTable, NULL, 1);
        snmpd_unregister_config_handler("lookupCtlTable");
        {
            size_t i;
            size_t base_len = OID_LENGTH(lookupCtlTable_variables_oid);

            for (i = 0; i < sizeof(lookupCtlTable_variables) /
                            sizeof(lookupCtlTable_variables[0]); i++) {
                oid var_oid[MAX_OID_LEN];
                size_t var_len = lookupCtlTable_variables[i].namelen;

                if (base_len + var_len <= MAX_OID_LEN) {
                    memcpy(var_oid, lookupCtlTable_variables_oid,
                           base_len * sizeof(oid));
                    memcpy(var_oid + base_len,
                           lookupCtlTable_variables[i].name,
                           var_len * sizeof(oid));
                    unregister_mib(var_oid, base_len + var_len);
                }
            }
        }
        lookupCtl_initialized = 0;
    }
    lookupCtlTable_cleaner(lookupCtlTableStorage);
    lookupCtlTableStorage = NULL;
}

struct lookupTable_data *
create_lookupTable_data(void)
{
    struct lookupTable_data *StorageNew = NULL;
    StorageNew = SNMP_MALLOC_STRUCT(lookupTable_data);
    if (StorageNew == NULL) {
        snmp_log(LOG_ERR, "Out of memory in nslookup-mib/create_lookupTable_data\n");
        return NULL;
    }
    StorageNew->lookupCtlTargetAddress = strdup("");
    if (StorageNew->lookupCtlTargetAddress == NULL) {
        free(StorageNew);
        snmp_log(LOG_ERR, "Out of memory in nslookup-mib/create_lookupTable_data\n");
        return NULL;
    }
    StorageNew->lookupCtlTargetAddressLen = 0;
    StorageNew->lookupCtlOperStatus = 2L;
    StorageNew->lookupCtlTime = 0;
    StorageNew->storagetype = ST_NONVOLATILE;
    return StorageNew;
}

/*
 * lookupCtlTable_add(): adds a structure node to our data set 
 */
int
lookupCtlTable_add(struct lookupTable_data *thedata)
{
    netsnmp_variable_list *vars = NULL;

    if (!thedata)
        return SNMPERR_GENERR;

    DEBUGMSGTL(("lookupCtlTable", "adding data...  "));
    /*
     * add the index variables to the varbind list, which is 
     * used by header_complex to index the data 
     */
    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->lookupCtlOwnerIndex,
                                   thedata->lookupCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->lookupCtlOperationName,
                                   thedata->lookupCtlOperationNameLen)) {
        snmp_free_varbind(vars);
        return SNMPERR_GENERR;
    }

    if (header_complex_get(lookupCtlTableStorage, vars) != NULL) {
        snmp_free_varbind(vars);
        return 1;               /* duplicate index */
    }

    if (header_complex_add_data(&lookupCtlTableStorage, vars, thedata) ==
        NULL)
        return SNMPERR_GENERR;
    DEBUGMSGTL(("lookupCtlTable", "registered an entry\n"));
    vars = NULL;

    DEBUGMSGTL(("lookupCtlTable", "done.\n"));
    return SNMPERR_SUCCESS;
}

static void
_lookup_free_result(struct lookupResultsTable_data *res)
{
    if (!res)
        return;
    SNMP_FREE(res->lookupCtlOwnerIndex);
    SNMP_FREE(res->lookupCtlOperationName);
    SNMP_FREE(res->lookupResultsAddress);
    free(res);
}

static void
_lookup_free_results_list(struct lookupResultsTable_data *list)
{
    while (list != NULL) {
        struct lookupResultsTable_data *next = list->next;

        _lookup_free_result(list);
        list = next;
    }
}

static void
free_lookupTable_data(struct lookupTable_data *StorageDel)
{
    if (!StorageDel)
        return;
    SNMP_FREE(StorageDel->lookupCtlOwnerIndex);
    SNMP_FREE(StorageDel->lookupCtlOperationName);
    SNMP_FREE(StorageDel->lookupCtlTargetAddress);
    _lookup_free_results_list(StorageDel->ResultsTable);
    StorageDel->ResultsTable = NULL;
    free(StorageDel);
}

int
lookupResultsTable_add(struct lookupTable_data *thedata)
{
    netsnmp_variable_list *vars_list = NULL;
    struct lookupResultsTable_data *p, *next;
    struct lookupResultsTable_data **added = NULL;
    size_t n_added = 0, cap_added = 0, i;

    if (!thedata)
        return SNMPERR_GENERR;
    p = thedata->ResultsTable;
    thedata->ResultsTable = NULL;
    while (p != NULL) {
        next = p->next;
        p->next = NULL;

        if (!snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                       (char *) p->lookupCtlOwnerIndex,
                                       p->lookupCtlOwnerIndexLen) ||
            !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                       (char *) p->lookupCtlOperationName,
                                       p->lookupCtlOperationNameLen) ||
            !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_UNSIGNED,
                                       (char *) &p->lookupResultsIndex,
                                       sizeof(p->lookupResultsIndex))) {
            snmp_free_varbind(vars_list);
            goto err_free;
        }

        if (header_complex_get(lookupResultsTableStorage, vars_list) != NULL) {
            snmp_free_varbind(vars_list);
            goto err_free;
        }

        if (n_added == cap_added) {
            size_t new_cap = cap_added ? cap_added * 2 : 8;
            struct lookupResultsTable_data **tmp =
                realloc(added, new_cap * sizeof(*tmp));

            if (!tmp) {
                snmp_free_varbind(vars_list);
                goto err_free;
            }
            added = tmp;
            cap_added = new_cap;
        }

        if (header_complex_add_data(&lookupResultsTableStorage, vars_list,
                                    p) == NULL)
            goto err_free;

        added[n_added++] = p;
        DEBUGMSGTL(("lookupResultsTable", "out finished\n"));
        vars_list = NULL;
        p = next;
    }

    free(added);
    DEBUGMSGTL(("lookupResultsTable", "done.\n"));
    return SNMPERR_SUCCESS;

err_free:
    _lookup_free_result(p);
    _lookup_free_results_list(next);
    for (i = 0; i < n_added; i++) {
        struct header_complex_index *hci =
            header_complex_find_entry(lookupResultsTableStorage, added[i]);

        if (hci != NULL) {
            struct lookupResultsTable_data *del =
                header_complex_extract_entry(&lookupResultsTableStorage, hci);

            _lookup_free_result(del);
        }
    }
    free(added);
    return SNMPERR_GENERR;
}

void
lookupCtlTable_cleaner(struct header_complex_index *thestuff)
{
    struct header_complex_index *hciptr, *nhciptr;
    struct lookupTable_data *StorageDel;

    DEBUGMSGTL(("lookupCtlTable", "cleanerout  "));
    for (hciptr = thestuff; hciptr; hciptr = nhciptr) {
        nhciptr = hciptr->next;
        StorageDel = header_complex_extract_entry(&lookupCtlTableStorage,
                                                  hciptr);
        if (StorageDel) {
            lookupResultsTable_del(StorageDel);
            free_lookupTable_data(StorageDel);
        }
        DEBUGMSGTL(("lookupCtlTable", "cleaner  "));
    }
}

int
lookup_read_long_token(char **linep, long *val)
{
    char           *tok;
    char           *endp = NULL;
    long            parsed;

    if (!linep || !*linep || !val)
        return 0;
    tok = skip_white(*linep);
    if (!tok || !*tok)
        return 0;
    errno = 0;
    parsed = strtol(tok, &endp, 10);
    if (errno != 0 || endp == tok ||
        (*endp != '\0' && !isspace((unsigned char) *endp)) ||
        parsed < INT_MIN || parsed > INT_MAX)
        return 0;
    *val = parsed;
    *linep = skip_white(endp);
    return 1;
}

int
lookup_read_ulong_token(char **linep, u_long *val)
{
    char           *tok;
    char           *endp = NULL;
    unsigned long   parsed;

    if (!linep || !*linep || !val)
        return 0;
    tok = skip_white(*linep);
    if (!tok || !*tok || *tok == '-')
        return 0;
    errno = 0;
    parsed = strtoul(tok, &endp, 10);
    if (errno != 0 || endp == tok ||
        (*endp != '\0' && !isspace((unsigned char) *endp)) ||
        parsed > UINT_MAX)
        return 0;
    *val = parsed;
    *linep = skip_white(endp);
    return 1;
}

/*
 * parse_lookupCtlTable():
 *   parses .conf file entries needed to configure the mib.
 */
void
parse_lookupCtlTable(const char *token, char *line)
{
    int             rc;
    struct lookupTable_data *StorageTmp = SNMP_MALLOC_STRUCT(lookupTable_data);

    DEBUGMSGTL(("lookupCtlTable", "parsing config...  "));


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

    if (!lookup_read_long_token(&line,
                                &StorageTmp->lookupCtlTargetAddressType) ||
        !LOOKUP_VALID_ADDR_TYPE(StorageTmp->lookupCtlTargetAddressType)) {
        config_perror("invalid specification for lookupCtlTargetAddressType");
        goto err;
    }

    if (line == NULL) {
        config_perror("invalid specification for lookupCtlTargetAddress");
        goto err;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->lookupCtlTargetAddress,
                              &StorageTmp->lookupCtlTargetAddressLen);
    if (StorageTmp->lookupCtlTargetAddress == NULL ||
        StorageTmp->lookupCtlTargetAddressLen > 255 ||
        (StorageTmp->lookupCtlTargetAddressLen > 0 &&
         memchr(StorageTmp->lookupCtlTargetAddress, '\0',
                StorageTmp->lookupCtlTargetAddressLen) != NULL)) {
        config_perror("invalid specification for lookupCtlTargetAddress");
        goto err;
    }

    if (!lookup_read_long_token(&line, &StorageTmp->lookupCtlOperStatus) ||
        StorageTmp->lookupCtlOperStatus < 1 ||
        StorageTmp->lookupCtlOperStatus > 3) {
        config_perror("invalid specification for lookupCtlOperStatus");
        goto err;
    }
    if (StorageTmp->lookupCtlOperStatus == 1L)
        StorageTmp->lookupCtlOperStatus = 2L;

    if (!lookup_read_ulong_token(&line, &StorageTmp->lookupCtlTime)) {
        config_perror("invalid specification for lookupCtlTime");
        goto err;
    }

    if (!lookup_read_long_token(&line, &StorageTmp->lookupCtlRc)) {
        config_perror("invalid specification for lookupCtlRc");
        goto err;
    }

    if (!lookup_read_long_token(&line, &StorageTmp->lookupCtlRowStatus) ||
        StorageTmp->lookupCtlRowStatus < RS_ACTIVE ||
        StorageTmp->lookupCtlRowStatus > RS_NOTREADY) {
        config_perror("invalid specification for lookupCtlRowStatus");
        goto err;
    }

    StorageTmp->storagetype = ST_NONVOLATILE;
    line = skip_white(line);
    if (line != NULL) {
        long st;

        if (!lookup_read_long_token(&line, &st) ||
            st < ST_OTHER || st > ST_READONLY) {
            config_perror("invalid specification for lookupCtlStorageType");
            goto err;
        }
        StorageTmp->storagetype = (int) st;
        if (line != NULL && (line = skip_white(line)) != NULL &&
            *line != '\0') {
            config_perror("unexpected trailing data in lookupCtlTable");
            goto err;
        }
    }
    rc = lookupCtlTable_add(StorageTmp);
    if (rc > 0) {
        /* Upon SIGHUP, keep the row that is already present. */
        DEBUGMSGTL(("lookupCtlTable", "ignoring duplicate row\n"));
        goto err;
    }
    if (rc != SNMPERR_SUCCESS) {
        config_perror("failed to add lookupCtlTable entry");
        goto err;
    }

    DEBUGMSGTL(("lookupCtlTable", "done.\n"));
    return;

err:
    free_lookupTable_data(StorageTmp);
}



/*
 * store_lookupCtlTable():
 *   stores .conf file entries needed to configure the mib.
 */
int
store_lookupCtlTable(int majorID, int minorID, void *serverarg,
                     void *clientarg)
{
    char            line[SNMP_MAXBUF];
    const char     *const end = line + sizeof(line);
    char           *cptr;
    struct lookupTable_data *StorageTmp;
    struct header_complex_index *hcindex;

    DEBUGMSGTL(("lookupCtlTable", "storing data...  "));

    if (!lookupCtlTableStorage)
        return SNMPERR_SUCCESS;

    for (hcindex = lookupCtlTableStorage; hcindex != NULL;
         hcindex = hcindex->next) {
        StorageTmp = (struct lookupTable_data *) hcindex->data;

        if (StorageTmp->storagetype == ST_NONVOLATILE ||
            StorageTmp->storagetype == ST_PERMANENT) {
            memset(line, 0, sizeof(line));
            strcat(line, "lookupCtlTable ");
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
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->
                                             lookupCtlTargetAddressType);
            cptr =
                read_config_store_data2(ASN_OCTET_STR, cptr,
                                        cptr ? end - cptr : 0,
                                        &StorageTmp->lookupCtlTargetAddress,
                                        &StorageTmp->
                                        lookupCtlTargetAddressLen);

            cptr =
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->lookupCtlOperStatus);
            cptr =
                read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                              cptr ? end - cptr : 0,
                                              StorageTmp->lookupCtlTime);
            cptr =
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->lookupCtlRc);
            cptr =
                read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                             StorageTmp->lookupCtlRowStatus);
            if (StorageTmp->storagetype != ST_NONVOLATILE)
                cptr =
                    read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                                 (long) StorageTmp->
                                                 storagetype);
            if (cptr)
                snmpd_store_config(line);
            else
                snmp_log(LOG_ERR,
                         "store_lookupCtlTable: line buffer too small\n");
        }
    }
    DEBUGMSGTL(("lookupCtlTable", "done.\n"));
    return SNMPERR_SUCCESS;
}




/*
 * var_lookupCtlTable():
 *   Handle this table separately from the scalar value case.
 *   The workings of this are basically the same as for var_mteObjectsTable above.
 */
unsigned char  *
var_lookupCtlTable(struct variable *vp,
                   oid * name,
                   size_t *length,
                   int exact, size_t *var_len, WriteMethod ** write_method)
{
    struct lookupTable_data *StorageTmp = NULL;
        *write_method = NULL;

    /*
     * this assumes you have registered all your data properly
     */
    if ((StorageTmp =
         header_complex(lookupCtlTableStorage, vp, name, length, exact,
                        var_len, write_method)) == NULL) {
#ifndef NETSNMP_NO_WRITE_SUPPORT
        switch (vp->magic) {
        case COLUMN_LOOKUPCTLTARGETADDRESSTYPE:
            *write_method = write_lookupCtlTargetAddressType;
            break;
        case COLUMN_LOOKUPCTLTARGETADDRESS:
            *write_method = write_lookupCtlTargetAddress;
            break;
        case COLUMN_LOOKUPCTLROWSTATUS:
            *write_method = write_lookupCtlRowStatus;
            break;
        }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
        return NULL;
    }

    /*
     * this is where we do the value assignments for the mib results.
     */
    switch (vp->magic) {
    case COLUMN_LOOKUPCTLTARGETADDRESSTYPE:
#ifndef NETSNMP_NO_WRITE_SUPPORT
        *write_method = write_lookupCtlTargetAddressType;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
        *var_len = sizeof(StorageTmp->lookupCtlTargetAddressType);
        return (u_char *) & StorageTmp->lookupCtlTargetAddressType;

    case COLUMN_LOOKUPCTLTARGETADDRESS:
#ifndef NETSNMP_NO_WRITE_SUPPORT
        *write_method = write_lookupCtlTargetAddress;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
        *var_len = (StorageTmp->lookupCtlTargetAddressLen);
        return (u_char *) StorageTmp->lookupCtlTargetAddress;

    case COLUMN_LOOKUPCTLOPERSTATUS:
        *var_len = sizeof(StorageTmp->lookupCtlOperStatus);
        return (u_char *) & StorageTmp->lookupCtlOperStatus;

    case COLUMN_LOOKUPCTLTIME:
        *var_len = sizeof(StorageTmp->lookupCtlTime);
        return (u_char *) & StorageTmp->lookupCtlTime;

    case COLUMN_LOOKUPCTLRC:
        *var_len = sizeof(StorageTmp->lookupCtlRc);
        return (u_char *) & StorageTmp->lookupCtlRc;

    case COLUMN_LOOKUPCTLROWSTATUS:
#ifndef NETSNMP_NO_WRITE_SUPPORT
        *write_method = write_lookupCtlRowStatus;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
        *var_len = sizeof(StorageTmp->lookupCtlRowStatus);
        return (u_char *) & StorageTmp->lookupCtlRowStatus;

    default:
        ERROR_MSG("");
    }
    return NULL;
}


struct lookupResultsTable_data *
lookup_add_result(struct lookupTable_data *item, int index,
                  int iatype, const void *data, size_t data_len)
{
    struct lookupResultsTable_data *temp;
    temp = SNMP_MALLOC_STRUCT(lookupResultsTable_data);
    if (temp == NULL) {
        snmp_log(LOG_ERR, "Out of memory in nslookup-mib/run_lookup\n");
        return NULL;
    }
    temp->lookupResultsIndex = index;
    temp->next = NULL;

    temp->lookupCtlOwnerIndex = malloc(item->lookupCtlOwnerIndexLen + 1);
    if (temp->lookupCtlOwnerIndex == NULL) {
        snmp_log(LOG_ERR, "Out of memory in nslookup-mib/run_lookup\n");
        free(temp);
        return NULL;
    }
    if (item->lookupCtlOwnerIndexLen > 0 && item->lookupCtlOwnerIndex)
        memcpy(temp->lookupCtlOwnerIndex,
               item->lookupCtlOwnerIndex,
               item->lookupCtlOwnerIndexLen);
    temp->lookupCtlOwnerIndex[item->lookupCtlOwnerIndexLen] = '\0';
    temp->lookupCtlOwnerIndexLen = item->lookupCtlOwnerIndexLen;

    temp->lookupCtlOperationName = malloc(item->lookupCtlOperationNameLen + 1);
    if (temp->lookupCtlOperationName == NULL) {
        snmp_log(LOG_ERR, "Out of memory in nslookup-mib/run_lookup\n");
        free(temp->lookupCtlOwnerIndex);
        free(temp);
        return NULL;
    }
    if (item->lookupCtlOperationNameLen > 0 && item->lookupCtlOperationName)
        memcpy(temp->lookupCtlOperationName,
               item->lookupCtlOperationName,
               item->lookupCtlOperationNameLen);
    temp->lookupCtlOperationName[item->lookupCtlOperationNameLen] = '\0';
    temp->lookupCtlOperationNameLen = item->lookupCtlOperationNameLen;

    if (data_len > 0 && !data)
        data_len = 0;
    if (data_len > 255)
        data_len = 255;

    temp->lookupResultsAddressType = iatype;
    temp->lookupResultsAddress = malloc(data_len + 1);
    if (temp->lookupResultsAddress == NULL) {
        snmp_log(LOG_ERR, "Out of memory in nslookup-mib/run_lookup\n");
        free(temp->lookupCtlOperationName);
        free(temp->lookupCtlOwnerIndex);
        free(temp);
        return NULL;
    }
    if (data_len > 0 && data)
        memcpy(temp->lookupResultsAddress, data, data_len);
    temp->lookupResultsAddress[data_len] = '\0';
    temp->lookupResultsAddressLen = data_len;
    temp->storagetype =
        (item->storagetype >= ST_OTHER && item->storagetype <= ST_READONLY) ?
        item->storagetype : ST_NONVOLATILE;
    if (!item->ResultsTable)
        item->ResultsTable = temp;

    return temp;
}

static int
_lookup_append_result(struct lookupTable_data *item,
                      struct lookupResultsTable_data **tail,
                      int *idx, int iatype,
                      const void *data, size_t data_len)
{
    struct lookupResultsTable_data *node;

    node = lookup_add_result(item, *idx, iatype, data, data_len);
    if (!node)
        return -1;
    if (!item->ResultsTable)
        item->ResultsTable = node;
    if (*tail)
        (*tail)->next = node;
    *tail = node;
    (*idx)++;
    return 0;
}

static int64_t
_lookup_elapsed_us(const struct timeval *start, const struct timeval *end)
{
    int64_t us;

    us = ((int64_t)end->tv_sec - (int64_t)start->tv_sec) * 1000000LL +
         ((int64_t)end->tv_usec - (int64_t)start->tv_usec);
    return us < 0 ? 0 : us;
}

static void
_lookup_clear_h_errno(void)
{
#ifdef WIN32
    WSASetLastError(0);
#elif defined(HAVE_NETDB_H)
    h_errno = 0;
#endif
}

static int
_lookup_get_h_errno(void)
{
#ifdef WIN32
    int             err = WSAGetLastError();

    return err ? err : -1;
#elif defined(HAVE_NETDB_H)
    int             err = h_errno;

    return err ? err : -1;
#else
    return -1;
#endif
}

/* Records reverse-lookup hostnames and sets lookupCtlRc (-1 if empty). */
void
lookup_record_reverse_hostent(struct lookupTable_data *item,
                              const struct hostent *lookup)
{
    struct lookupResultsTable_data *current = NULL;
    int                             i, n = 1, rc = 0;

    if (!item || !lookup)
        return;

    if (lookup->h_name != NULL && lookup->h_name[0] != '\0' &&
        _lookup_append_result(item, &current, &n, INETADDRESSTYPE_DNS,
                              lookup->h_name, strlen(lookup->h_name)) < 0)
        rc = -1;

    if (rc == 0 && lookup->h_aliases) {
        for (i = 0; lookup->h_aliases[i]; i++) {
            if (lookup->h_aliases[i][0] == '\0')
                continue;
            if (_lookup_append_result(item, &current, &n, INETADDRESSTYPE_DNS,
                                      lookup->h_aliases[i],
                                      strlen(lookup->h_aliases[i])) < 0) {
                rc = -1;
                break;
            }
        }
    }
    if (rc == 0 && item->ResultsTable == NULL)
        rc = -1;
    if (rc == 0 && lookupResultsTable_add(item) != SNMPERR_SUCCESS) {
        rc = -1;
        DEBUGMSGTL(("lookupResultsTable", "registered an entry error\n"));
    }
    _lookup_free_results_list(item->ResultsTable);
    item->ResultsTable = NULL;
    modify_lookupCtlRc(item, rc);
}

void
run_lookup(struct lookupTable_data *item)
{
    long            addressType;
    char           *address = NULL;
    size_t          addresslen;
    struct lookupResultsTable_data *current = NULL;
    int             i = 0, n = 1;

    struct timeval  tpstart, tpend;
    unsigned long   timeuse;
    int64_t         us4 = 0, us6 = 0;

    if (item == NULL)
        return;

    lookupResultsTable_del(item);
    modify_lookupCtlOperStatus(item, 1L);

    addressType = (long) item->lookupCtlTargetAddressType;
    addresslen = (size_t) item->lookupCtlTargetAddressLen;
    if (addresslen > 0 && !item->lookupCtlTargetAddress) {
        modify_lookupCtlTime(item, 0);
        modify_lookupCtlOperStatus(item, 3L);
        modify_lookupCtlRc(item, 99);
        return;
    }
    address = (char *) malloc(addresslen + 1);
    if (!address) {
        modify_lookupCtlTime(item, 0);
        modify_lookupCtlOperStatus(item, 3L);
        modify_lookupCtlRc(item, 99);
        return;
    }
    if (addresslen > 0)
        memcpy(address, item->lookupCtlTargetAddress, addresslen);
    address[addresslen] = '\0';

    if (addressType == INETADDRESSTYPE_IPV4) {
        struct in_addr addr_in;
        struct hostent *lookup;

        memset(&addr_in, 0, sizeof(addr_in));
        if (inet_pton(AF_INET, address, &addr_in) != 1) {
            DEBUGMSGTL(("lookupResultsTable", "Invalid argument: %s\n",
                        address));
            modify_lookupCtlTime(item, 0);
            modify_lookupCtlOperStatus(item, 3L);
            modify_lookupCtlRc(item, 99);
            free(address);
            return;
        }

        netsnmp_get_monotonic_clock(&tpstart);
        _lookup_clear_h_errno();
        lookup = netsnmp_gethostbyaddr(&addr_in, sizeof(addr_in), AF_INET);
        netsnmp_get_monotonic_clock(&tpend);
        timeuse = (unsigned long)(_lookup_elapsed_us(&tpstart, &tpend) / 1000LL);
        modify_lookupCtlTime(item, timeuse);
        modify_lookupCtlOperStatus(item, 3L);

        if (lookup == NULL) {
            DEBUGMSGTL(("lookupCtlTable",
                        "Can't get a network host entry for ipv4 address: %s\n",
                        address));
            modify_lookupCtlRc(item, _lookup_get_h_errno());
            free(address);
            return;
        }
        lookup_record_reverse_hostent(item, lookup);

        SNMP_FREE(address);
        return;
    }

    else if (addressType == INETADDRESSTYPE_DNS) {
        struct hostent *lookup;
        int             rc4 = 0, rc6 = 0, oom = 0;
#if defined(NETSNMP_ENABLE_IPV6) && defined(HAVE_GETADDRINFO)
        int             res;
        struct addrinfo *ais = NULL;
        struct addrinfo hints;

        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET6;
        hints.ai_socktype = SOCK_DGRAM;
#endif

        netsnmp_get_monotonic_clock(&tpstart);
        _lookup_clear_h_errno();
        lookup = netsnmp_gethostbyname(address);
        netsnmp_get_monotonic_clock(&tpend);
        us4 = _lookup_elapsed_us(&tpstart, &tpend);
        if (lookup == NULL) {
            DEBUGMSGTL(("lookupCtlTable",
                        "Can't get a network host entry for %s\n",
                        address));
            rc4 = _lookup_get_h_errno();
        } else if (lookup->h_addr_list) {
            i = 0;
            while (lookup->h_addr_list[i]) {
                char buf[64];

                switch (lookup->h_addrtype) {
                case AF_INET:
                    if (inet_ntop(AF_INET, lookup->h_addr_list[i],
                                  buf, sizeof(buf))) {
                        DEBUGMSGTL(("lookupCtlTable", "Adding %d %s\n", n, buf));
                        if (_lookup_append_result(item, &current, &n,
                                                  INETADDRESSTYPE_IPV4,
                                                  buf, strlen(buf)) < 0)
                            oom = 1;
                    }
                    break;
#ifdef NETSNMP_ENABLE_IPV6
                case AF_INET6:
                    if (inet_ntop(AF_INET6, lookup->h_addr_list[i],
                                  buf, sizeof(buf))) {
                        DEBUGMSGTL(("lookupCtlTable", "Adding %d %s\n", n, buf));
                        if (_lookup_append_result(item, &current, &n,
                                                  INETADDRESSTYPE_IPV6,
                                                  buf, strlen(buf)) < 0)
                            oom = 1;
                    }
                    break;
#endif /* NETSNMP_ENABLE_IPV6 */
                default:
                    snmp_log(LOG_ERR, "nslookup-mib/run_lookup: Unknown address type %d\n", lookup->h_addrtype);
                    break;
                }
                if (oom)
                    break;
                i = i + 1;
            }
        }

#ifdef NETSNMP_ENABLE_IPV6
#ifdef HAVE_GETADDRINFO
        netsnmp_get_monotonic_clock(&tpstart);
        res = netsnmp_getaddrinfo(address, NULL, &hints, &ais);
        netsnmp_get_monotonic_clock(&tpend);
        us6 = _lookup_elapsed_us(&tpstart, &tpend);

        if (res != 0) {
            DEBUGMSGTL(("lookupCtlTable",
                        "Can't get a ipv6 network host entry for %s\n",
                        address));
            rc6 = res;
        } else {
            struct addrinfo *aip = ais;
            while (aip && !oom) {
                char buf[64];

                switch (aip->ai_family) {
                case AF_INET:
                    if (aip->ai_addr &&
                        aip->ai_addrlen >= sizeof(struct sockaddr_in) &&
                        inet_ntop(aip->ai_family,
                                  &((struct sockaddr_in *)aip->ai_addr)->sin_addr,
                                  buf, sizeof(buf))) {
                        DEBUGMSGTL(("lookupCtlTable", "Adding %d %s\n", n, buf));
                        if (_lookup_append_result(item, &current, &n,
                                                  INETADDRESSTYPE_IPV4,
                                                  buf, strlen(buf)) < 0)
                            oom = 1;
                    }
                    break;
                case AF_INET6:
                    if (aip->ai_addr &&
                        aip->ai_addrlen >= sizeof(struct sockaddr_in6) &&
                        inet_ntop(aip->ai_family,
                                  &((struct sockaddr_in6 *)aip->ai_addr)->sin6_addr,
                                  buf, sizeof(buf))) {
                        DEBUGMSGTL(("lookupCtlTable", "Adding %d %s\n", n, buf));
                        if (_lookup_append_result(item, &current, &n,
                                                  INETADDRESSTYPE_IPV6,
                                                  buf, strlen(buf)) < 0)
                            oom = 1;
                    }
                    break;
                default:
                    snmp_log(LOG_ERR, "nslookup-mib/run_lookup: Unknown address type %d\n", aip->ai_family);
                    break;
                }
                aip = aip->ai_next;
            }
            if (ais)
                freeaddrinfo(ais);
        }
#elif defined(HAVE_GETHOSTBYNAME2)
        netsnmp_get_monotonic_clock(&tpstart);
        _lookup_clear_h_errno();
        lookup = gethostbyname2(address, AF_INET6);
        netsnmp_get_monotonic_clock(&tpend);
        us6 = _lookup_elapsed_us(&tpstart, &tpend);

        if (lookup == NULL) {
            DEBUGMSGTL(("lookupCtlTable",
                        "Can't get a ipv6 network host entry for %s\n",
                        address));
            rc6 = _lookup_get_h_errno();
        } else if (lookup->h_addr_list) {
            i = 0;
            while (lookup->h_addr_list[i] && !oom) {
                char buf[64];

                switch (lookup->h_addrtype) {
                case AF_INET:
                    if (inet_ntop(AF_INET, lookup->h_addr_list[i],
                                  buf, sizeof(buf))) {
                        DEBUGMSGTL(("lookupCtlTable", "Adding %d %s\n", n, buf));
                        if (_lookup_append_result(item, &current, &n,
                                                  INETADDRESSTYPE_IPV4,
                                                  buf, strlen(buf)) < 0)
                            oom = 1;
                    }
                    break;
                case AF_INET6:
                    if (inet_ntop(AF_INET6, lookup->h_addr_list[i],
                                  buf, sizeof(buf))) {
                        DEBUGMSGTL(("lookupCtlTable", "Adding %d %s\n", n, buf));
                        if (_lookup_append_result(item, &current, &n,
                                                  INETADDRESSTYPE_IPV6,
                                                  buf, strlen(buf)) < 0)
                            oom = 1;
                    }
                    break;
                default:
                    snmp_log(LOG_ERR, "nslookup-mib/run_lookup: Unknown address type %d\n", lookup->h_addrtype);
                    break;
                }
                i = i + 1;
            }
        }
#endif
#endif /* NETSNMP_ENABLE_IPV6 */

        timeuse = (unsigned long)((us4 + us6) / 1000LL);
        modify_lookupCtlTime(item, timeuse);
        modify_lookupCtlOperStatus(item, 3L);

        if (!oom && item->ResultsTable != NULL) {
            if (lookupResultsTable_add(item) != SNMPERR_SUCCESS) {
                modify_lookupCtlRc(item, -1);
                DEBUGMSGTL(("lookupResultsTable",
                            "registered an entry error\n"));
            } else {
                modify_lookupCtlRc(item, 0L);
            }
        } else {
            _lookup_free_results_list(item->ResultsTable);
            item->ResultsTable = NULL;
            if (oom)
                modify_lookupCtlRc(item, -1);
            else
                modify_lookupCtlRc(item, rc4 ? rc4 : (rc6 ? rc6 : -1));
        }
        SNMP_FREE(address);
        return;
    }

#ifdef NETSNMP_ENABLE_IPV6
    else if (addressType == INETADDRESSTYPE_IPV6) {
        struct in6_addr addr_in6;
        struct hostent *lookup;

        memset(&addr_in6, 0, sizeof(addr_in6));
        if (inet_pton(AF_INET6, address, &addr_in6) != 1) {
            DEBUGMSGTL(("lookupResultsTable", "Invalid IPv6 argument: %s\n",
                        address));
            modify_lookupCtlTime(item, 0);
            modify_lookupCtlOperStatus(item, 3L);
            modify_lookupCtlRc(item, 99);
            free(address);
            return;
        }

        netsnmp_get_monotonic_clock(&tpstart);
        _lookup_clear_h_errno();
        lookup = netsnmp_gethostbyaddr(&addr_in6, sizeof(addr_in6), AF_INET6);
        netsnmp_get_monotonic_clock(&tpend);
        timeuse = (unsigned long)(_lookup_elapsed_us(&tpstart, &tpend) / 1000LL);
        modify_lookupCtlTime(item, timeuse);
        modify_lookupCtlOperStatus(item, 3L);

        if (lookup == NULL) {
            DEBUGMSGTL(("lookupCtlTable",
                        "Can't get a network host entry for %s\n",
                        address));
            modify_lookupCtlRc(item, _lookup_get_h_errno());
            free(address);
            return;
        }
        lookup_record_reverse_hostent(item, lookup);

        SNMP_FREE(address);
        return;
    }
#endif /* NETSNMP_ENABLE_IPV6 */
    else {
        modify_lookupCtlTime(item, 0);
        modify_lookupCtlOperStatus(item, 3L);
        modify_lookupCtlRc(item, 99);
        SNMP_FREE(address);
        return;
    }
}


int
modify_lookupCtlOperStatus(struct lookupTable_data *thedata, long val)
{
    netsnmp_variable_list *vars = NULL;
    struct lookupTable_data *StorageTmp = NULL;

    if (!thedata)
        return SNMP_ERR_NOSUCHNAME;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->lookupCtlOwnerIndex,
                                   thedata->lookupCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->lookupCtlOperationName,
                                   thedata->lookupCtlOperationNameLen)) {
        snmp_free_varbind(vars);
        return SNMP_ERR_GENERR;
    }

    if ((StorageTmp =
         header_complex_get(lookupCtlTableStorage, vars)) == NULL) {
        snmp_free_varbind(vars);
        vars = NULL;
        return SNMP_ERR_NOSUCHNAME;
    }
    StorageTmp->lookupCtlOperStatus = val;

    snmp_free_varbind(vars);
    vars = NULL;

    DEBUGMSGTL(("lookupOperStatus", "done.\n"));
    return SNMPERR_SUCCESS;
}

int
modify_lookupCtlTime(struct lookupTable_data *thedata, unsigned long val)
{
    netsnmp_variable_list *vars = NULL;
    struct lookupTable_data *StorageTmp = NULL;

    if (!thedata)
        return SNMP_ERR_NOSUCHNAME;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->lookupCtlOwnerIndex,
                                   thedata->lookupCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->lookupCtlOperationName,
                                   thedata->lookupCtlOperationNameLen)) {
        snmp_free_varbind(vars);
        return SNMP_ERR_GENERR;
    }

    if ((StorageTmp =
         header_complex_get(lookupCtlTableStorage, vars)) == NULL) {
        snmp_free_varbind(vars);
        vars = NULL;
        return SNMP_ERR_NOSUCHNAME;
    }
    StorageTmp->lookupCtlTime = val;

    snmp_free_varbind(vars);
    vars = NULL;

    DEBUGMSGTL(("lookupCtlTime", "done.\n"));
    return SNMPERR_SUCCESS;
}

int
modify_lookupCtlRc(struct lookupTable_data *thedata, long val)
{
    netsnmp_variable_list *vars = NULL;
    struct lookupTable_data *StorageTmp = NULL;

    if (!thedata)
        return SNMP_ERR_NOSUCHNAME;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->lookupCtlOwnerIndex,
                                   thedata->lookupCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->lookupCtlOperationName,
                                   thedata->lookupCtlOperationNameLen)) {
        snmp_free_varbind(vars);
        return SNMP_ERR_GENERR;
    }

    if ((StorageTmp =
         header_complex_get(lookupCtlTableStorage, vars)) == NULL) {
        snmp_free_varbind(vars);
        vars = NULL;
        return SNMP_ERR_NOSUCHNAME;
    }
    StorageTmp->lookupCtlRc = val;

    snmp_free_varbind(vars);
    vars = NULL;
    DEBUGMSGTL(("lookupOperStatus", "done.\n"));
    return SNMPERR_SUCCESS;
}


int
lookupResultsTable_del(struct lookupTable_data *thedata)
{
    struct header_complex_index *hciptr2, *nhciptr2;
    struct lookupResultsTable_data *StorageDel;
    netsnmp_variable_list *vars = NULL;
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;

    if (!thedata)
        return SNMPERR_GENERR;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->lookupCtlOwnerIndex,
                                   thedata->lookupCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->lookupCtlOperationName,
                                   thedata->lookupCtlOperationNameLen)) {
        snmp_free_varbind(vars);
        return SNMPERR_GENERR;
    }
    memset(newoid, '\0', MAX_OID_LEN * sizeof(oid));
    header_complex_generate_oid(newoid, &newoid_len, NULL, 0, vars);

    snmp_free_varbind(vars);
    vars = NULL;
    if (newoid_len == 0)
        return SNMPERR_SUCCESS;
    for (hciptr2 = lookupResultsTableStorage; hciptr2; hciptr2 = nhciptr2) {
        nhciptr2 = hciptr2->next;
        if (hciptr2->namelen >= newoid_len &&
            snmp_oid_compare(newoid, newoid_len, hciptr2->name, newoid_len)
            == 0) {
            StorageDel =
                header_complex_extract_entry(&lookupResultsTableStorage,
                                             hciptr2);
            _lookup_free_result(StorageDel);
            DEBUGMSGTL(("lookupResultsTable", "delete  success!\n"));
        }
    }
    return SNMPERR_SUCCESS;
}


#ifndef NETSNMP_NO_WRITE_SUPPORT
struct lookup_rowstatus_op {
    oid             name[MAX_OID_LEN];
    size_t          name_len;
    struct lookupTable_data *storage_new;
    int             old_value;
    int             added_to_table;
    int             modified_existing;
    int             destroy_pending;
    struct lookup_rowstatus_op *next;
};

struct lookup_col_op {
    oid             name[MAX_OID_LEN];
    size_t          name_len;
    unsigned int    colnum;
    long            old_addr_type;
    long            new_addr_type;
    char           *old_addr;
    size_t          old_addr_len;
    char           *new_addr;
    size_t          new_addr_len;
    int             modified_existing;
    struct lookup_col_op *next;
};

static struct lookup_rowstatus_op *lookup_rowstatus_ops;
static struct lookup_col_op *lookup_col_ops;

static int
_lookup_row_matches_name(const oid *a, size_t alen,
                         const oid *b, size_t blen)
{
    size_t pfx = OID_LENGTH(lookupCtlTable_variables_oid) + 2;

    return alen >= pfx && blen == alen &&
           snmp_oid_compare(a + pfx, alen - pfx, b + pfx, blen - pfx) == 0;
}

static struct lookup_rowstatus_op *
lookup_rowstatus_find_op(const oid * name, size_t name_len)
{
    struct lookup_rowstatus_op *op;

    for (op = lookup_rowstatus_ops; op != NULL; op = op->next) {
        if (op->name_len == name_len &&
            snmp_oid_compare(op->name, op->name_len, name, name_len) == 0) {
            return op;
        }
    }
    return NULL;
}

static struct lookup_rowstatus_op *
lookup_rowstatus_find_row_op(const oid *name, size_t name_len)
{
    struct lookup_rowstatus_op *op;

    for (op = lookup_rowstatus_ops; op != NULL; op = op->next) {
        if (_lookup_row_matches_name(op->name, op->name_len, name, name_len))
            return op;
    }
    return NULL;
}

static void
lookup_rowstatus_remove_op(struct lookup_rowstatus_op *target)
{
    struct lookup_rowstatus_op **pp;

    for (pp = &lookup_rowstatus_ops; *pp != NULL; pp = &(*pp)->next) {
        if (*pp == target) {
            *pp = target->next;
            free(target);
            return;
        }
    }
}

static struct lookup_col_op *
lookup_col_find_op(const oid *name, size_t name_len)
{
    struct lookup_col_op *cop;

    for (cop = lookup_col_ops; cop != NULL; cop = cop->next) {
        if (cop->name_len == name_len &&
            snmp_oid_compare(cop->name, cop->name_len, name, name_len) == 0)
            return cop;
    }
    return NULL;
}

static struct lookup_col_op *
lookup_col_find_row_op(const oid *name, size_t name_len, unsigned int colnum)
{
    struct lookup_col_op *cop;

    for (cop = lookup_col_ops; cop != NULL; cop = cop->next) {
        if (cop->colnum == colnum &&
            _lookup_row_matches_name(cop->name, cop->name_len, name, name_len))
            return cop;
    }
    return NULL;
}

static void
lookup_col_remove_op(struct lookup_col_op *target)
{
    struct lookup_col_op **pp;

    for (pp = &lookup_col_ops; *pp != NULL; pp = &(*pp)->next) {
        if (*pp == target) {
            *pp = target->next;
            SNMP_FREE(target->old_addr);
            SNMP_FREE(target->new_addr);
            free(target);
            return;
        }
    }
}

static void
lookup_cleanup_pending_ops(void)
{
    while (lookup_rowstatus_ops != NULL) {
        struct lookup_rowstatus_op *op = lookup_rowstatus_ops;

        lookup_rowstatus_ops = op->next;
        if (op->storage_new != NULL && !op->added_to_table)
            free_lookupTable_data(op->storage_new);
        free(op);
    }
    while (lookup_col_ops != NULL)
        lookup_col_remove_op(lookup_col_ops);
}

static int
_lookup_parse_row_indexes(const oid *name, size_t name_len,
                          char **owner_out, size_t *owner_len_out,
                          char **opname_out, size_t *opname_len_out)
{
    size_t pfx_len = OID_LENGTH(lookupCtlTable_variables_oid) + 2;
    size_t pos;
    oid len1, len2, k;
    netsnmp_variable_list *vars = NULL, *vp;
    char *owner = NULL, *opname = NULL;

    if (name_len < pfx_len || name_len > MAX_OID_LEN)
        return SNMP_ERR_NOCREATION;

    pos = pfx_len;
    if (pos >= name_len)
        return SNMP_ERR_INCONSISTENTNAME;
    len1 = name[pos++];
    if (len1 > 32)
        return SNMP_ERR_NOCREATION;
    if (len1 > name_len - pos)
        return SNMP_ERR_INCONSISTENTNAME;
    for (k = 0; k < len1; k++, pos++) {
        if (name[pos] == 0
#ifndef EIGHTBIT_SUBIDS
            || name[pos] > 255
#endif
            )
            return SNMP_ERR_NOCREATION;
    }
    if (pos >= name_len)
        return SNMP_ERR_INCONSISTENTNAME;
    len2 = name[pos++];
    if (len2 > 32)
        return SNMP_ERR_NOCREATION;
    if (len2 != name_len - pos)
        return SNMP_ERR_INCONSISTENTNAME;
    for (k = 0; k < len2; k++, pos++) {
        if (name[pos] == 0
#ifndef EIGHTBIT_SUBIDS
            || name[pos] > 255
#endif
            )
            return SNMP_ERR_NOCREATION;
    }

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR, NULL, 0) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR, NULL, 0)) {
        snmp_free_varbind(vars);
        return SNMP_ERR_RESOURCEUNAVAILABLE;
    }

    if (header_complex_parse_oid(&name[pfx_len], name_len - pfx_len,
                                 vars) != SNMPERR_SUCCESS) {
        snmp_free_varbind(vars);
        return SNMP_ERR_INCONSISTENTNAME;
    }

    vp = vars;
    if (!vp || !vp->next_variable ||
        vp->val_len > 32 || vp->next_variable->val_len > 32 ||
        (vp->val_len > 0 && (!vp->val.string ||
                             memchr(vp->val.string, '\0', vp->val_len))) ||
        (vp->next_variable->val_len > 0 &&
         (!vp->next_variable->val.string ||
          memchr(vp->next_variable->val.string, '\0',
                 vp->next_variable->val_len)))) {
        snmp_free_varbind(vars);
        return SNMP_ERR_NOCREATION;
    }

    if (owner_out) {
        owner = malloc(vp->val_len + 1);
        opname = malloc(vp->next_variable->val_len + 1);
        if (!owner || !opname) {
            free(owner);
            free(opname);
            snmp_free_varbind(vars);
            return SNMP_ERR_RESOURCEUNAVAILABLE;
        }
        if (vp->val_len > 0)
            memcpy(owner, vp->val.string, vp->val_len);
        owner[vp->val_len] = '\0';
        if (vp->next_variable->val_len > 0)
            memcpy(opname, vp->next_variable->val.string,
                   vp->next_variable->val_len);
        opname[vp->next_variable->val_len] = '\0';
        *owner_out = owner;
        *owner_len_out = vp->val_len;
        *opname_out = opname;
        *opname_len_out = vp->next_variable->val_len;
    }

    snmp_free_varbind(vars);
    return SNMP_ERR_NOERROR;
}

static int
_lookup_valid_addr_type(long val)
{
    return LOOKUP_VALID_ADDR_TYPE(val);
}

static void
_lookup_sync_row_readiness(struct lookupTable_data *entry,
                           const oid *name, size_t name_len)
{
    struct lookup_rowstatus_op *rop;

    if (!entry)
        return;
    rop = lookup_rowstatus_find_row_op(name, name_len);
    if (rop && rop->destroy_pending)
        return;
    if (entry->lookupCtlRowStatus != RS_NOTREADY &&
        entry->lookupCtlRowStatus != RS_NOTINSERVICE)
        return;
    entry->lookupCtlRowStatus =
        (entry->lookupCtlTargetAddressLen > 0 &&
         entry->lookupCtlTargetAddressType != INETADDRESSTYPE_UNKNOWN)
        ? RS_NOTINSERVICE : RS_NOTREADY;
}

int
write_lookupCtlTargetAddressType(int action,
                                 u_char * var_val,
                                 u_char var_val_type,
                                 size_t var_val_len,
                                 u_char * statP, oid * name,
                                 size_t name_len)
{
    struct lookupTable_data *StorageTmp = NULL;
    struct lookup_col_op *cop;
    struct lookup_rowstatus_op *rop;
    size_t          pfx_len = OID_LENGTH(lookupCtlTable_variables_oid) + 2;
    size_t          newlen;
    long            type_val;

    if (name_len <= pfx_len || name_len > MAX_OID_LEN)
        return SNMP_ERR_NOSUCHNAME;

    newlen = name_len - pfx_len;
    StorageTmp = header_complex(lookupCtlTableStorage, NULL,
                                &name[pfx_len], &newlen, 1, NULL, NULL);

    if (action == FREE || action == UNDO || action == COMMIT) {
        cop = lookup_col_find_op(name, name_len);
        if (action == UNDO && cop && cop->modified_existing &&
            StorageTmp != NULL) {
            StorageTmp->lookupCtlTargetAddressType = cop->old_addr_type;
        }
        if (cop)
            lookup_col_remove_op(cop);
        if (action == COMMIT && StorageTmp != NULL) {
            _lookup_sync_row_readiness(StorageTmp, name, name_len);
            snmp_store_needed(NULL);
        }
        return SNMP_ERR_NOERROR;
    }

    if (StorageTmp && StorageTmp->storagetype == ST_READONLY)
        return SNMP_ERR_NOTWRITABLE;
    if (StorageTmp && StorageTmp->lookupCtlRowStatus == RS_ACTIVE &&
        action == RESERVE1)
        return SNMP_ERR_NOTWRITABLE;

    switch (action) {
    case RESERVE1:
        if (var_val_type != ASN_INTEGER || var_val == NULL ||
            var_val_len != sizeof(long)) {
            snmp_log(LOG_ERR,
                     "write to lookupCtlTargetAddressType not ASN_INTEGER\n");
            return SNMP_ERR_WRONGTYPE;
        }
        memcpy(&type_val, var_val, sizeof(type_val));
        if (!_lookup_valid_addr_type(type_val))
            return SNMP_ERR_WRONGVALUE;
        if (StorageTmp == NULL) {
            int rc = _lookup_parse_row_indexes(name, name_len,
                                               NULL, NULL, NULL, NULL);
            if (rc != SNMP_ERR_NOERROR)
                return rc;
        }
        break;

    case RESERVE2:
        if (lookup_col_find_op(name, name_len) != NULL)
            return SNMP_ERR_INCONSISTENTVALUE;
        cop = calloc(1, sizeof(*cop));
        if (!cop)
            return SNMP_ERR_RESOURCEUNAVAILABLE;
        memcpy(cop->name, name, name_len * sizeof(oid));
        cop->name_len = name_len;
        cop->colnum = COLUMN_LOOKUPCTLTARGETADDRESSTYPE;
        memcpy(&cop->new_addr_type, var_val, sizeof(cop->new_addr_type));
        cop->next = lookup_col_ops;
        lookup_col_ops = cop;
        break;

    case ACTION:
        cop = lookup_col_find_op(name, name_len);
        rop = lookup_rowstatus_find_row_op(name, name_len);
        if (!cop)
            return SNMP_ERR_GENERR;
        if (StorageTmp != NULL) {
            int allow_in_action = rop &&
                (rop->destroy_pending ||
                 (rop->modified_existing && rop->old_value != RS_ACTIVE));

            if (StorageTmp->lookupCtlRowStatus == RS_ACTIVE &&
                !allow_in_action)
                return SNMP_ERR_NOTWRITABLE;
            cop->old_addr_type = StorageTmp->lookupCtlTargetAddressType;
            cop->modified_existing = 1;
            StorageTmp->lookupCtlTargetAddressType = cop->new_addr_type;
        } else if (rop && rop->storage_new) {
            rop->storage_new->lookupCtlTargetAddressType = cop->new_addr_type;
        } else {
            return SNMP_ERR_NOCREATION;
        }
        break;
    }
    return SNMP_ERR_NOERROR;
}

int
write_lookupCtlTargetAddress(int action,
                             u_char * var_val,
                             u_char var_val_type,
                             size_t var_val_len,
                             u_char * statP, oid * name, size_t name_len)
{
    struct lookupTable_data *StorageTmp = NULL;
    struct lookup_col_op *cop;
    struct lookup_rowstatus_op *rop;
    size_t          pfx_len = OID_LENGTH(lookupCtlTable_variables_oid) + 2;
    size_t          newlen;

    if (name_len <= pfx_len || name_len > MAX_OID_LEN)
        return SNMP_ERR_NOSUCHNAME;

    newlen = name_len - pfx_len;
    StorageTmp = header_complex(lookupCtlTableStorage, NULL,
                                &name[pfx_len], &newlen, 1, NULL, NULL);

    if (action == FREE || action == UNDO || action == COMMIT) {
        cop = lookup_col_find_op(name, name_len);
        if (action == UNDO && cop && cop->modified_existing &&
            StorageTmp != NULL) {
            free(StorageTmp->lookupCtlTargetAddress);
            StorageTmp->lookupCtlTargetAddress = cop->old_addr;
            StorageTmp->lookupCtlTargetAddressLen = cop->old_addr_len;
            cop->old_addr = NULL;
        }
        if (cop)
            lookup_col_remove_op(cop);
        if (action == COMMIT && StorageTmp != NULL) {
            _lookup_sync_row_readiness(StorageTmp, name, name_len);
            snmp_store_needed(NULL);
        }
        return SNMP_ERR_NOERROR;
    }

    if (StorageTmp && StorageTmp->storagetype == ST_READONLY)
        return SNMP_ERR_NOTWRITABLE;
    if (StorageTmp && StorageTmp->lookupCtlRowStatus == RS_ACTIVE &&
        action == RESERVE1)
        return SNMP_ERR_NOTWRITABLE;

    switch (action) {
    case RESERVE1:
        if (var_val_type != ASN_OCTET_STR) {
            snmp_log(LOG_ERR,
                     "write to lookupCtlTargetAddress not ASN_OCTET_STR\n");
            return SNMP_ERR_WRONGTYPE;
        }
        if (var_val_len > 0 && var_val == NULL)
            return SNMP_ERR_WRONGLENGTH;
        if (var_val_len > 255)
            return SNMP_ERR_WRONGLENGTH;
        if (var_val_len > 0 && memchr(var_val, '\0', var_val_len) != NULL)
            return SNMP_ERR_WRONGVALUE;
        if (StorageTmp == NULL) {
            int rc = _lookup_parse_row_indexes(name, name_len,
                                               NULL, NULL, NULL, NULL);
            if (rc != SNMP_ERR_NOERROR)
                return rc;
        }
        break;

    case RESERVE2:
        if (lookup_col_find_op(name, name_len) != NULL)
            return SNMP_ERR_INCONSISTENTVALUE;
        cop = calloc(1, sizeof(*cop));
        if (!cop)
            return SNMP_ERR_RESOURCEUNAVAILABLE;
        cop->new_addr = malloc(var_val_len + 1);
        if (!cop->new_addr) {
            free(cop);
            return SNMP_ERR_RESOURCEUNAVAILABLE;
        }
        if (var_val_len > 0)
            memcpy(cop->new_addr, var_val, var_val_len);
        cop->new_addr[var_val_len] = '\0';
        cop->new_addr_len = var_val_len;
        memcpy(cop->name, name, name_len * sizeof(oid));
        cop->name_len = name_len;
        cop->colnum = COLUMN_LOOKUPCTLTARGETADDRESS;
        cop->next = lookup_col_ops;
        lookup_col_ops = cop;
        break;

    case ACTION:
        cop = lookup_col_find_op(name, name_len);
        rop = lookup_rowstatus_find_row_op(name, name_len);
        if (!cop)
            return SNMP_ERR_GENERR;
        if (StorageTmp != NULL) {
            int allow_in_action = rop &&
                (rop->destroy_pending ||
                 (rop->modified_existing && rop->old_value != RS_ACTIVE));

            if (StorageTmp->lookupCtlRowStatus == RS_ACTIVE &&
                !allow_in_action)
                return SNMP_ERR_NOTWRITABLE;
            cop->old_addr = StorageTmp->lookupCtlTargetAddress;
            cop->old_addr_len = StorageTmp->lookupCtlTargetAddressLen;
            cop->modified_existing = 1;
            StorageTmp->lookupCtlTargetAddress = cop->new_addr;
            StorageTmp->lookupCtlTargetAddressLen = cop->new_addr_len;
            cop->new_addr = NULL;
        } else if (rop && rop->storage_new) {
            free(rop->storage_new->lookupCtlTargetAddress);
            rop->storage_new->lookupCtlTargetAddress = cop->new_addr;
            rop->storage_new->lookupCtlTargetAddressLen = cop->new_addr_len;
            cop->new_addr = NULL;
        } else {
            return SNMP_ERR_NOCREATION;
        }
        break;
    }
    return SNMP_ERR_NOERROR;
}

int
write_lookupCtlRowStatus(int action,
                         u_char * var_val,
                         u_char var_val_type,
                         size_t var_val_len,
                         u_char * statP, oid * name, size_t name_len)
{
    struct lookupTable_data *StorageTmp = NULL;
    size_t          pfx_len = OID_LENGTH(lookupCtlTable_variables_oid) + 2;
    size_t          newlen;
    long            lval;
    int             set_value = 0;
    struct header_complex_index *hciptr = NULL;
    struct lookup_rowstatus_op *op = NULL;

    if (name_len <= pfx_len || name_len > MAX_OID_LEN)
        return SNMP_ERR_NOCREATION;

    newlen = name_len - pfx_len;
    StorageTmp =
        header_complex(lookupCtlTableStorage, NULL,
                       &name[pfx_len], &newlen, 1, NULL, NULL);

    if (action == RESERVE1 || action == RESERVE2 || action == ACTION) {
        if (var_val_type != ASN_INTEGER || var_val == NULL ||
            var_val_len != sizeof(long)) {
            snmp_log(LOG_ERR, "write to lookupCtlRowStatus not ASN_INTEGER\n");
            return SNMP_ERR_WRONGTYPE;
        }
        if (StorageTmp && StorageTmp->storagetype == ST_READONLY) {
            return SNMP_ERR_NOTWRITABLE;
        }

        memcpy(&lval, var_val, sizeof(lval));

        /*
         * check legal range, and notReady is reserved for us, not a user
         */
        if (lval < 1 || lval > 6 || lval == RS_NOTREADY)
            return SNMP_ERR_WRONGVALUE;
        set_value = (int) lval;
    }

    switch (action) {
    case RESERVE1:
        /*
         * stage one: test validity 
         */
        if (StorageTmp == NULL) {
            int rc;

            /*
             * create the row now? 
             */
            if (set_value == RS_ACTIVE || set_value == RS_NOTINSERVICE) {
                return SNMP_ERR_INCONSISTENTVALUE;
            }

            rc = _lookup_parse_row_indexes(name, name_len,
                                           NULL, NULL, NULL, NULL);
            if (rc != SNMP_ERR_NOERROR)
                return rc;

            /*
             * destroying a non-existent row is actually legal 
             */
            if (set_value == RS_DESTROY) {
                return SNMP_ERR_NOERROR;
            }
        } else {
            /*
             * row exists.  Check for a valid state change 
             */
            if (set_value == RS_CREATEANDGO
                || set_value == RS_CREATEANDWAIT) {
                /*
                 * can't create a row that exists 
                 */
                return SNMP_ERR_INCONSISTENTVALUE;
            }

            /*
             * XXX: interaction with row storage type needed 
             */

            if (StorageTmp->lookupCtlRowStatus == RS_ACTIVE) {
                if (set_value == RS_NOTINSERVICE) {
                    if (StorageTmp->lookupCtlOperStatus == 1L)
                        return SNMP_ERR_INCONSISTENTVALUE;
                } else if (set_value != RS_DESTROY && set_value != RS_ACTIVE) {
                    return SNMP_ERR_INCONSISTENTVALUE;
                }
            }
            if (set_value == RS_DESTROY &&
                (StorageTmp->storagetype == ST_PERMANENT ||
                 StorageTmp->storagetype == ST_READONLY))
                return SNMP_ERR_NOTWRITABLE;
        }
        break;




    case RESERVE2:
        /*
         * memory reservation, final preparation... 
         */
        if (name_len > MAX_OID_LEN) {
            return SNMP_ERR_GENERR;
        }
        if (lookup_rowstatus_find_op(name, name_len) != NULL) {
            return SNMP_ERR_INCONSISTENTVALUE;
        }
        op = calloc(1, sizeof(*op));
        if (!op) {
            return SNMP_ERR_RESOURCEUNAVAILABLE;
        }
        memcpy(op->name, name, name_len * sizeof(oid));
        op->name_len = name_len;

        if (StorageTmp == NULL && set_value != RS_DESTROY) {
            struct lookupTable_data *StorageNew;
            char *owner = NULL, *opname = NULL;
            size_t owner_len = 0, opname_len = 0;
            int rc;

            rc = _lookup_parse_row_indexes(name, name_len,
                                           &owner, &owner_len,
                                           &opname, &opname_len);
            if (rc != SNMP_ERR_NOERROR) {
                free(op);
                return rc;
            }

            StorageNew = create_lookupTable_data();
            if (!StorageNew) {
                free(owner);
                free(opname);
                free(op);
                return SNMP_ERR_RESOURCEUNAVAILABLE;
            }
            StorageNew->lookupCtlOwnerIndex = owner;
            StorageNew->lookupCtlOwnerIndexLen = owner_len;
            StorageNew->lookupCtlOperationName = opname;
            StorageNew->lookupCtlOperationNameLen = opname_len;

            /*
             * XXX: fill in default row values here into StorageNew 
             */

            StorageNew->lookupCtlTargetAddressType = INETADDRESSTYPE_IPV4;

            StorageNew->lookupCtlRowStatus = set_value;
            op->storage_new = StorageNew;
        }

        op->next = lookup_rowstatus_ops;
        lookup_rowstatus_ops = op;
        break;

    case FREE:
        /*
         * Release any resources that have been allocated 
         */
        op = lookup_rowstatus_find_op(name, name_len);
        if (op != NULL) {
            if (op->storage_new != NULL) {
                free_lookupTable_data(op->storage_new);
                op->storage_new = NULL;
            }
            lookup_rowstatus_remove_op(op);
        }
        break;

    case ACTION:
        /*
         * The variable has been stored in set_value for you to
         * use, and you have just been asked to do something with
         * it.  Note that anything done here must be reversible in
         * the UNDO case 
         */
        op = lookup_rowstatus_find_op(name, name_len);
        if (set_value == RS_CREATEANDGO || set_value == RS_ACTIVE ||
            set_value == RS_NOTINSERVICE) {
            struct lookupTable_data *target =
                StorageTmp ? StorageTmp : (op ? op->storage_new : NULL);
            struct lookup_col_op *addr_cop =
                lookup_col_find_row_op(name, name_len,
                                       COLUMN_LOOKUPCTLTARGETADDRESS);
            struct lookup_col_op *type_cop =
                lookup_col_find_row_op(name, name_len,
                                       COLUMN_LOOKUPCTLTARGETADDRESSTYPE);
            size_t eff_addr_len = addr_cop ? addr_cop->new_addr_len :
                (target ? target->lookupCtlTargetAddressLen : 0);
            long eff_type = type_cop ? type_cop->new_addr_type :
                (target ? target->lookupCtlTargetAddressType :
                          INETADDRESSTYPE_UNKNOWN);

            if (eff_addr_len == 0 || eff_type == INETADDRESSTYPE_UNKNOWN)
                return SNMP_ERR_INCONSISTENTVALUE;
        }
        if (StorageTmp == NULL) {
            /*
             * row creation, so add it 
             */
            if (set_value == RS_DESTROY) {
                return SNMP_ERR_NOERROR;
            }
            if (op != NULL && op->storage_new != NULL) {
                DEBUGMSGTL(("lookupCtlTable",
                            "write_lookupCtlRowStatus entering new=%d...  \n",
                            action));
                if (lookupCtlTable_add(op->storage_new) != SNMPERR_SUCCESS) {
                    return SNMP_ERR_GENERR;
                }
                op->added_to_table = 1;
            }
        } else if (set_value != RS_DESTROY) {
            /*
             * set the flag? 
             */
            if (op != NULL) {
                op->old_value = StorageTmp->lookupCtlRowStatus;
                op->modified_existing = 1;
            }
            StorageTmp->lookupCtlRowStatus = set_value;
        } else if (op != NULL) {
            /*
             * Defer extraction until COMMIT so concurrent varbinds or UNDO
             * still observe the intact row in lookupCtlTableStorage.
             */
            op->destroy_pending = 1;
        }
        break;

    case UNDO:
        /*
         * Back out any changes made in the ACTION case 
         */
        op = lookup_rowstatus_find_op(name, name_len);
        if (op == NULL) {
            break;
        }
        if (op->storage_new != NULL) {
            /*
             * row creation, so remove it again if already inserted
             */
            if (op->added_to_table) {
                struct lookupTable_data *StorageDel = NULL;

                hciptr = header_complex_find_entry(lookupCtlTableStorage,
                                                   op->storage_new);
                if (hciptr != NULL) {
                    StorageDel =
                        header_complex_extract_entry(&lookupCtlTableStorage,
                                                     hciptr);
                }
                lookupResultsTable_del(op->storage_new);
                free_lookupTable_data(StorageDel);
            } else {
                free_lookupTable_data(op->storage_new);
            }
            op->storage_new = NULL;
        } else if (StorageTmp != NULL && op->modified_existing) {
            StorageTmp->lookupCtlRowStatus = op->old_value;
        }
        lookup_rowstatus_remove_op(op);
        break;

    case COMMIT:
        /*
         * Things are working well, so it's now safe to make the change
         * permanently.  Make sure that anything done here can't fail! 
         */
        op = lookup_rowstatus_find_op(name, name_len);
        if (op != NULL) {
            int             destroy = op->destroy_pending;
            int             old_value = op->modified_existing ?
                op->old_value : 0;

            lookup_rowstatus_remove_op(op);
            if (destroy) {
                if (StorageTmp != NULL) {
                    DEBUGMSGTL(("lookupCtlTable",
                                "write_lookupCtlTable_delete 1 \n"));
                    hciptr = header_complex_find_entry(lookupCtlTableStorage,
                                                       StorageTmp);
                    if (hciptr != NULL) {
                        StorageTmp =
                            header_complex_extract_entry
                            (&lookupCtlTableStorage, hciptr);
                    }
                    DEBUGMSGTL(("lookupCtlTable",
                                "write_lookupCtlTable_delete  \n"));
                    if (StorageTmp != NULL) {
                        lookupResultsTable_del(StorageTmp);
                        free_lookupTable_data(StorageTmp);
                    }
                }
                snmp_store_needed(NULL);
                return SNMP_ERR_NOERROR;
            }
            if (StorageTmp != NULL &&
                StorageTmp->lookupCtlRowStatus == RS_ACTIVE &&
                old_value == RS_ACTIVE) {
                snmp_store_needed(NULL);
                return SNMP_ERR_NOERROR;
            }
        }
        if (StorageTmp != NULL) {
            if (StorageTmp->lookupCtlRowStatus == RS_CREATEANDGO) {
                StorageTmp->lookupCtlRowStatus = RS_ACTIVE;
            } else if (StorageTmp->lookupCtlRowStatus ==
                       RS_CREATEANDWAIT) {
                StorageTmp->lookupCtlRowStatus = RS_NOTREADY;
                _lookup_sync_row_readiness(StorageTmp, name, name_len);
            }
        } else {
            return SNMP_ERR_NOERROR;
        }
        if (StorageTmp && StorageTmp->lookupCtlRowStatus == RS_ACTIVE) {
            DEBUGMSGTL(("lookupCtlTable",
                        "write_lookupCtlRowStatus entering runbefore=%ld...  \n",
                        StorageTmp->lookupCtlTargetAddressType));

            modify_lookupCtlOperStatus(StorageTmp, 1L);
            run_lookup((struct lookupTable_data *) StorageTmp);

        }

        /** set up to save persistent store */
        snmp_store_needed(NULL);

        break;
    }
    return SNMP_ERR_NOERROR;
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
