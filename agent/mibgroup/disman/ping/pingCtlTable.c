/*
 *Copyright(c)2004,Cisco URP imburses and Network Information Center in Beijing University of Posts and Telecommunications researches.
 *
 *All right reserved
 *
 *File Name:pingCtlTable.c
 *File Description:Rows of the pingCtlTable MIB add , delete and read.Rows of lookupResultsTable
 *              MIB add and delete.Rows of pingProbeHistoryTable MIB add and delete. 
 *              The main function is also here.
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

netsnmp_feature_require(date_n_time);
netsnmp_feature_require(header_complex_find_entry);
netsnmp_feature_require(snmpd_unregister_config_handler);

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
#include <stddef.h>
#include <time.h>

#include "pingCtlTable.h"
#include "pingResultsTable.h"
#include "pingProbeHistoryTable.h"
#include "header_complex.h"

#if defined(_AIX) && !defined(MSG_DONTWAIT) && defined(MSG_NONBLOCK)
#define MSG_DONTWAIT MSG_NONBLOCK
#endif

#ifdef MSG_DONTWAIT
#define PING_MSG_DONTWAIT MSG_DONTWAIT
#else
#define PING_MSG_DONTWAIT 0
#endif

#if PING_MSG_DONTWAIT == 0 && defined(HAVE_FCNTL_H) && defined(O_NONBLOCK)
static void
_ping_set_nonblock_recv(int fd)
{
    int             flags = fcntl(fd, F_GETFL, 0);

    if (flags >= 0 && !(flags & O_NONBLOCK))
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}
#else
#define _ping_set_nonblock_recv(fd) ((void) (fd))
#endif

#ifdef NETSNMP_ENABLE_IPV6
#ifndef SOL_IPV6
#define SOL_IPV6 IPPROTO_IPV6
#endif
#ifndef SOL_ICMPV6
#define SOL_ICMPV6 IPPROTO_ICMPV6
#endif

NETSNMP_STATIC_INLINE void tvsub(struct timeval *, struct timeval *);
NETSNMP_STATIC_INLINE int schedule_exit(int, int *, long *, long *, long *, long *);
NETSNMP_STATIC_INLINE int in_flight(uint16_t *, long *, long *, long *);
NETSNMP_STATIC_INLINE void acknowledge(uint16_t, uint16_t *, long *, int *);
NETSNMP_STATIC_INLINE void advance_ntransmitted(uint16_t *, long *);
NETSNMP_STATIC_INLINE void update_interval(int, int, int *, int *);
static long long llsqrt(long long);
NETSNMP_STATIC_INLINE int ipv6_addr_any(const struct in6_addr *);
static char    *pr_addr(struct in6_addr *, int);
static char    *pr_addr_n(struct in6_addr *);
#endif /* NETSNMP_ENABLE_IPV6 */
void pingCtlTable_cleaner(struct header_complex_index *thestuff);

static char rcvd_tbl[MAX_DUP_CHK / 8];

static volatile int    exiting;
#ifdef NETSNMP_ENABLE_IPV6
static volatile int    status_snapshot;
#endif


/*
 *pingCtlTable_variables_oid:
 *                                                      
 */


oid             pingCtlTable_variables_oid[] =
    { 1, 3, 6, 1, 2, 1, 80, 1, 2 };
static const int pingCtlTable_variables_oid_len = sizeof(pingCtlTable_variables_oid)/sizeof(pingCtlTable_variables_oid[0]);

/* trap */
oid             pingProbeFailed[] = { 1, 3, 6, 1, 2, 1, 80, 0, 1 };
oid             pingTestFailed[] = { 1, 3, 6, 1, 2, 1, 80, 0, 2 };
oid             pingTestCompleted[] = { 1, 3, 6, 1, 2, 1, 80, 0, 3 };


#ifdef NETSNMP_NO_WRITE_SUPPORT
#define PING_ACCESS NETSNMP_OLDAPI_RONLY
#else
#define PING_ACCESS NETSNMP_OLDAPI_RWRITE
#endif

struct variable2 pingCtlTable_variables[] = {
    /*
     * magic number        , variable type , ro/rw , callback fn  , L, oidsuffix 
     */
    {COLUMN_PINGCTLTARGETADDRESSTYPE, ASN_INTEGER, PING_ACCESS,
     var_pingCtlTable, 2, {1, 3}},
    {COLUMN_PINGCTLTARGETADDRESS,   ASN_OCTET_STR, PING_ACCESS,
     var_pingCtlTable, 2, {1, 4}},
    {COLUMN_PINGCTLDATASIZE,         ASN_UNSIGNED, PING_ACCESS,
     var_pingCtlTable, 2, {1, 5}},
    {COLUMN_PINGCTLTIMEOUT,          ASN_UNSIGNED, PING_ACCESS,
     var_pingCtlTable, 2, {1, 6}},
    {COLUMN_PINGCTLPROBECOUNT,       ASN_UNSIGNED, PING_ACCESS,
     var_pingCtlTable, 2, {1, 7}},
    {COLUMN_PINGCTLADMINSTATUS,       ASN_INTEGER, PING_ACCESS,
     var_pingCtlTable, 2, {1, 8}},
    {COLUMN_PINGCTLDATAFILL,        ASN_OCTET_STR, PING_ACCESS,
     var_pingCtlTable, 2, {1, 9}},
    {COLUMN_PINGCTLFREQUENCY,        ASN_UNSIGNED, PING_ACCESS,
     var_pingCtlTable, 2, {1, 10}},
    {COLUMN_PINGCTLMAXROWS,          ASN_UNSIGNED, PING_ACCESS,
     var_pingCtlTable, 2, {1, 11}},
    {COLUMN_PINGCTLSTORAGETYPE,       ASN_INTEGER, PING_ACCESS,
     var_pingCtlTable, 2, {1, 12}},
    {COLUMN_PINGCTLTRAPGENERATION,  ASN_OCTET_STR, PING_ACCESS,
     var_pingCtlTable, 2, {1, 13}},
    {COLUMN_PINGCTLTRAPPROBEFAILUREFILTER, ASN_UNSIGNED, PING_ACCESS,
     var_pingCtlTable, 2, {1, 14}},
    {COLUMN_PINGCTLTRAPTESTFAILUREFILTER,  ASN_UNSIGNED, PING_ACCESS,
     var_pingCtlTable, 2, {1, 15}},
    {COLUMN_PINGCTLTYPE,            ASN_OBJECT_ID, PING_ACCESS,
     var_pingCtlTable, 2, {1, 16}},
    {COLUMN_PINGCTLDESCR,           ASN_OCTET_STR, PING_ACCESS,
     var_pingCtlTable, 2, {1, 17}},
    {COLUMN_PINGCTLSOURCEADDRESSTYPE, ASN_INTEGER, PING_ACCESS,
     var_pingCtlTable, 2, {1, 18}},
    {COLUMN_PINGCTLSOURCEADDRESS,   ASN_OCTET_STR, PING_ACCESS,
     var_pingCtlTable, 2, {1, 19}},
    {COLUMN_PINGCTLIFINDEX,           ASN_INTEGER, PING_ACCESS,
     var_pingCtlTable, 2, {1, 20}},
    {COLUMN_PINGCTLBYPASSROUTETABLE,  ASN_INTEGER, PING_ACCESS,
     var_pingCtlTable, 2, {1, 21}},
    {COLUMN_PINGCTLDSFIELD,          ASN_UNSIGNED, PING_ACCESS,
     var_pingCtlTable, 2, {1, 22}},
    {COLUMN_PINGCTLROWSTATUS,         ASN_INTEGER, PING_ACCESS,
     var_pingCtlTable, 2, {1, 23}}
};
#undef PING_ACCESS




/*
 * global storage of our data, saved in and configured by header_complex() 
 */


struct header_complex_index *pingCtlTableStorage = NULL;
struct header_complex_index *pingResultsTableStorage = NULL;
struct header_complex_index *pingProbeHistoryTableStorage = NULL;

static int      pingCtl_initialized;

/*
 * Called before the configuration files are re-read. The rows that already
 * exist are more recent than the rows in the persistent configuration file.
 */
static void
pingCtlTable_mark_reload(void)
{
    struct header_complex_index *hci;

    for (hci = pingCtlTableStorage; hci; hci = hci->next)
        ((struct pingCtlTable_data *) hci->data)->reloading = 1;
}

static int
pingCtlTable_clear_reload(int majorID, int minorID, void *serverarg,
                          void *clientarg)
{
    struct header_complex_index *hci;

    (void) majorID;
    (void) minorID;
    (void) serverarg;
    (void) clientarg;
    for (hci = pingCtlTableStorage; hci; hci = hci->next)
        ((struct pingCtlTable_data *) hci->data)->reloading = 0;
    return SNMPERR_SUCCESS;
}

/*
 * Whether the control row with the given index existed before the
 * configuration files were re-read.
 */
int
pingCtlTable_reloading(const char *owner, size_t owner_len,
                       const char *name, size_t name_len)
{
    struct header_complex_index *hci;

    for (hci = pingCtlTableStorage; hci; hci = hci->next) {
        const struct pingCtlTable_data *ctl = hci->data;

        if (ctl->reloading &&
            ctl->pingCtlOwnerIndexLen == owner_len &&
            ctl->pingCtlTestNameLen == name_len &&
            (owner_len == 0 ||
             memcmp(ctl->pingCtlOwnerIndex, owner, owner_len) == 0) &&
            (name_len == 0 ||
             memcmp(ctl->pingCtlTestName, name, name_len) == 0))
            return 1;
    }
    return 0;
}

void
init_pingCtlTable(void)
{
    if (pingCtl_initialized)
        return;

    exiting = 0;
    DEBUGMSGTL(("pingCtlTable", "initializing...  "));
    /*
     * register ourselves with the agent to handle our mib tree 
     */
    REGISTER_MIB("pingCtlTable", pingCtlTable_variables, variable2,
                 pingCtlTable_variables_oid);


    /*
     * register our config handler(s) to deal with registrations 
     */
    snmpd_register_config_handler("pingCtlTable", parse_pingCtlTable,
                                  pingCtlTable_mark_reload, NULL);

    /*
     * we need to be called back later to store our data 
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_pingCtlTable, NULL);
    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                           SNMP_CALLBACK_POST_READ_CONFIG,
                           pingCtlTable_clear_reload, NULL);

    pingCtl_initialized = 1;
    DEBUGMSGTL(("pingCtlTable", "done.\n"));
}

#ifndef NETSNMP_NO_WRITE_SUPPORT
static void ping_cleanup_pending_ops(void);
static int  ping_rowstatus_destroy_pending(const oid * name, size_t name_len);
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
void pingCtlTable_cleaner(struct header_complex_index *thestuff);
int  pingResultsTable_del(struct pingCtlTable_data *thedata);
int  pingProbeHistoryTable_del(struct pingCtlTable_data *thedata);
int  modify_ResultsOper(struct pingCtlTable_data *thedata, long val);

void shutdown_pingCtlTable(void)
{
    exiting = 1;
#ifndef NETSNMP_NO_WRITE_SUPPORT
    ping_cleanup_pending_ops();
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
    if (pingCtl_initialized) {
        size_t          i;
        size_t          base_len = (size_t) pingCtlTable_variables_oid_len;

        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_STORE_DATA,
                                 store_pingCtlTable, NULL, 1);
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_POST_READ_CONFIG,
                                 pingCtlTable_clear_reload, NULL, 1);
        snmpd_unregister_config_handler("pingCtlTable");
        for (i = 0;
             i < sizeof(pingCtlTable_variables) /
                 sizeof(pingCtlTable_variables[0]);
             i++) {
            oid             var_oid[MAX_OID_LEN];
            size_t          var_len = pingCtlTable_variables[i].namelen;

            if (base_len + var_len <= MAX_OID_LEN) {
                memcpy(var_oid, pingCtlTable_variables_oid,
                       base_len * sizeof(oid));
                memcpy(var_oid + base_len, pingCtlTable_variables[i].name,
                       var_len * sizeof(oid));
                unregister_mib(var_oid, base_len + var_len);
            }
        }
        pingCtl_initialized = 0;
    }
    pingCtlTable_cleaner(pingCtlTableStorage);
    pingCtlTableStorage = NULL;
}

struct pingCtlTable_data *
create_pingCtlTable_data(void)
{
    struct pingCtlTable_data *StorageNew = NULL;

    StorageNew = SNMP_MALLOC_STRUCT(pingCtlTable_data);
    if (StorageNew == NULL)
        return NULL;
    StorageNew->pingCtlTargetAddressType = 1;
    StorageNew->pingCtlTargetAddress = strdup("");
    if (StorageNew->pingCtlTargetAddress == NULL) {
        goto out;
    }
    StorageNew->pingCtlTargetAddressLen = 0;
    StorageNew->pingCtlDataSize = 0;
    StorageNew->pingCtlTimeOut = 3;
    StorageNew->pingCtlProbeCount = 1;
    StorageNew->pingCtlAdminStatus = 2;
    StorageNew->pingCtlDataFill = strdup("00");
    if (StorageNew->pingCtlDataFill == NULL) {
        goto out;
    }
    StorageNew->pingCtlDataFillLen = strlen(StorageNew->pingCtlDataFill);
    StorageNew->pingCtlFrequency = 0;
    StorageNew->pingCtlMaxRows = 50;
    StorageNew->pingCtlStorageType = ST_NONVOLATILE;
    StorageNew->pingCtlTrapGeneration = strdup("");
    if (StorageNew->pingCtlTrapGeneration == NULL) {
        goto out;
    }
    StorageNew->pingCtlTrapGenerationLen = 0;
    StorageNew->pingCtlTrapProbeFailureFilter = 1;
    StorageNew->pingCtlTrapTestFailureFilter = 1;
    StorageNew->pingCtlType = calloc(2, sizeof(oid));       /* 0.0 */
    if (StorageNew->pingCtlType == NULL) {
        goto out;
    }
    StorageNew->pingCtlTypeLen = 2;
    StorageNew->pingCtlDescr = strdup("");
    if (StorageNew->pingCtlDescr == NULL) {
        goto out;
    }
    StorageNew->pingCtlDescrLen = 0;
    StorageNew->pingCtlSourceAddressType = 1;
    StorageNew->pingCtlSourceAddress = strdup("");
    if (StorageNew->pingCtlSourceAddress == NULL) {
        goto out;
    }
    StorageNew->pingCtlSourceAddressLen = 0;
    StorageNew->pingCtlIfIndex = 0;
    StorageNew->pingCtlByPassRouteTable = 2;
    StorageNew->pingCtlDSField = 0;
    StorageNew->pingResults = NULL;
    StorageNew->pingProbeHis = NULL;

    StorageNew->storageType = ST_NONVOLATILE;
    StorageNew->pingProbeHistoryMaxIndex = 0;

    return StorageNew;
out:
    SNMP_FREE(StorageNew->pingCtlTargetAddress);
    SNMP_FREE(StorageNew->pingCtlDataFill);
    SNMP_FREE(StorageNew->pingCtlTrapGeneration);
    SNMP_FREE(StorageNew->pingCtlType);
    SNMP_FREE(StorageNew->pingCtlDescr);
    SNMP_FREE(StorageNew->pingCtlSourceAddress);
    free(StorageNew);
    return NULL;
}

static void free_pingCtlTable_data(struct pingCtlTable_data *StorageDel)
{
    if (!StorageDel)
        return;
    free(StorageDel->pingCtlOwnerIndex);
    free(StorageDel->pingCtlTestName);
    free(StorageDel->pingCtlTargetAddress);
    free(StorageDel->pingCtlDataFill);
    free(StorageDel->pingCtlTrapGeneration);
    free(StorageDel->pingCtlType);
    free(StorageDel->pingCtlDescr);
    free(StorageDel->pingCtlSourceAddress);
    free(StorageDel);
}

/*
 * pingCtlTable_add(): adds a structure node to our data set 
 */
int
pingCtlTable_add(struct pingCtlTable_data *thedata)
{
    netsnmp_variable_list *vars = NULL;

    if (!thedata)
        return SNMPERR_GENERR;

    DEBUGMSGTL(("pingCtlTable", "adding data...  "));
    /*
     * add the index variables to the varbind list, which is 
     * used by header_complex to index the data 
     */


    if (snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  thedata->pingCtlOwnerIndex,
                                  thedata->pingCtlOwnerIndexLen) == NULL ||
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  thedata->pingCtlTestName,
                                  thedata->pingCtlTestNameLen) == NULL) {
        snmp_free_varbind(vars);
        return SNMPERR_GENERR;
    }
    if (header_complex_get(pingCtlTableStorage, vars)) {
        snmp_free_varbind(vars);
        return 1;               /* duplicate index */
    }
    if (header_complex_add_data(&pingCtlTableStorage, vars, thedata) == NULL)
        return SNMPERR_GENERR;

    DEBUGMSGTL(("pingCtlTable", "registered an entry\n"));

    return SNMPERR_SUCCESS;
}

int
pingResultsTable_add(struct pingCtlTable_data *thedata)
{
    netsnmp_variable_list *vars_list = NULL;
    struct pingResultsTable_data *p;

    if (!thedata)
        return SNMPERR_GENERR;

    p = thedata->pingResults;
    if (p != NULL) {
        if (snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                      p->pingCtlOwnerIndex,
                                      p->pingCtlOwnerIndexLen) == NULL ||
            snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                      p->pingCtlTestName,
                                      p->pingCtlTestNameLen) == NULL) {
            snmp_free_varbind(vars_list);
            return SNMPERR_GENERR;
        }

        DEBUGMSGTL(("pingResultsTable", "adding data...  "));
        /*
         * add the index variables to the varbind list, which is 
         * used by header_complex to index the data 
         */

        if (header_complex_add_data(&pingResultsTableStorage, vars_list,
                                    p) == NULL)
            return SNMPERR_GENERR;

        DEBUGMSGTL(("pingResultsTable", "out finished\n"));
    }

    return SNMPERR_SUCCESS;
}


int
pingProbeHistoryTable_add(struct pingProbeHistoryTable_data *thedata)
{
    netsnmp_variable_list *vars_list = NULL;

    if (thedata != NULL) {
        if (snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                      thedata->pingCtlOwnerIndex,
                                      thedata->pingCtlOwnerIndexLen) == NULL ||
            snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                      thedata->pingCtlTestName,
                                      thedata->pingCtlTestNameLen) == NULL ||
            snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_UNSIGNED,
                                      &thedata->pingProbeHistoryIndex,
                                      sizeof(thedata->pingProbeHistoryIndex)) == NULL) {
            snmp_free_varbind(vars_list);
            return SNMPERR_GENERR;
        }

        DEBUGMSGTL(("pingProbeHistoryTable", "adding data...  "));
        /*
         * add the index variables to the varbind list, which is 
         * used by header_complex to index the data 
         */

        if (header_complex_add_data(&pingProbeHistoryTableStorage, vars_list,
                                    thedata) == NULL) {
            DEBUGMSGTL(("pingProbeHistoryTable", "failed\n"));
            return SNMP_ERR_INCONSISTENTNAME;
        }
        DEBUGMSGTL(("pingProbeHistoryTable", "out finished\n"));
    }
    
    return SNMPERR_SUCCESS;
}

int
pingProbeHistoryTable_addall(struct pingCtlTable_data *thedata)
{
    netsnmp_variable_list *vars_list;
    struct pingProbeHistoryTable_data *p;

    if (!thedata)
        return SNMPERR_GENERR;

    for (p = thedata->pingProbeHis; p; p = p->next) {
        vars_list = NULL;
        if (snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                      p->pingCtlOwnerIndex,
                                      p->pingCtlOwnerIndexLen) == NULL ||
            snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                      p->pingCtlTestName,
                                      p->pingCtlTestNameLen) == NULL ||
            snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_UNSIGNED,
                                      &p->pingProbeHistoryIndex,
                                      sizeof(p->pingProbeHistoryIndex)) == NULL) {
            snmp_free_varbind(vars_list);
            return SNMPERR_GENERR;
        }
        if (header_complex_add_data(&pingProbeHistoryTableStorage, vars_list,
                                    p) == NULL)
            return SNMPERR_GENERR;
    }

    return SNMPERR_SUCCESS;
}

void
pingCtlTable_cleaner(struct header_complex_index *thestuff)
{
    struct header_complex_index *hciptr, *next;
    struct pingCtlTable_data *StorageDel;

    DEBUGMSGTL(("pingCtlTable", "cleanerout  "));
    for (hciptr = thestuff; hciptr; hciptr = next) {
        next = hciptr->next;
        StorageDel = header_complex_extract_entry(&pingCtlTableStorage, hciptr);
        if (StorageDel != NULL) {
            if (StorageDel->timer_id) {
                snmp_alarm_unregister(StorageDel->timer_id);
                StorageDel->timer_id = 0;
            }
            pingResultsTable_del(StorageDel);
            pingProbeHistoryTable_del(StorageDel);
            free_pingCtlTable_data(StorageDel);
        }
        DEBUGMSGTL(("pingCtlTable", "cleaner  "));
    }
}

static int
_ping_valid_addrtype(long v)
{
    return PING_VALID_ADDRTYPE(v);
}

/*
 * parse_mteObjectsTable():
 *   parses .conf file entries needed to configure the mib.
 */
int
ping_read_long(char **linep, long *val)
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
ping_read_ulong(char **linep, u_long *val)
{
    char           *tok;
    char           *endp = NULL;
    unsigned long   parsed;

    if (!linep || !*linep || !val)
        return 0;
    tok = skip_white(*linep);
    if (!tok || !isdigit((unsigned char) *tok))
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

static int
_ping_days_in_month(int year, unsigned int month)
{
    static const int dim[12] = {
        31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };

    if (month < 1 || month > 12)
        return 0;
    if (month == 2 && year != 0 &&
        (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)))
        return 29;
    return dim[month - 1];
}

int
ping_valid_datetime(const u_char *dt, size_t len)
{
    int             year;
    unsigned int    month, day, hour, min, sec, deci;

    if (len == 0)
        return 1;
    if (!dt || (len != 8 && len != 11))
        return 0;
    year = ((int) dt[0] << 8) | dt[1];
    month = dt[2];
    day = dt[3];
    hour = dt[4];
    min = dt[5];
    sec = dt[6];
    deci = dt[7];
    if (month < 1 || month > 12 || day < 1 ||
        (int) day > _ping_days_in_month(year, month) ||
        hour > 23 || min > 59 || sec > 60 || deci > 9)
        return 0;
    if (len == 11) {
        if ((dt[8] != '+' && dt[8] != '-') || dt[9] > 13 || dt[10] > 59)
            return 0;
    }
    return 1;
}

/* Howard Hinnant's civil-from-days inverse: days since 1970-01-01 (UTC). */
static int64_t
_ping_days_from_civil(int y, unsigned int m, unsigned int d)
{
    int64_t         era, yoe, doy, doe;

    y -= m <= 2;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = (int64_t)(y - era * 400);
    doy = (153 * (int64_t)(m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

time_t
ping_decode_datetime(const u_char *dt, size_t len)
{
    int             year;

    if (len == 0 || !ping_valid_datetime(dt, len))
        return 0;
    year = ((int) dt[0] << 8) | dt[1];
    if (year == 0)
        return 0;
    if (len == 8) {
        struct tm tm_val;
        time_t    t;

        memset(&tm_val, 0, sizeof(tm_val));
        tm_val.tm_year = year - 1900;
        tm_val.tm_mon = (int) dt[2] - 1;
        tm_val.tm_mday = (int) dt[3];
        tm_val.tm_hour = (int) dt[4];
        tm_val.tm_min = (int) dt[5];
        tm_val.tm_sec = (int) dt[6];
        tm_val.tm_isdst = -1;
        t = mktime(&tm_val);
        if (t == (time_t) -1) {
            if (year >= 1969 && year <= 1970) {
                struct tm *chk = localtime(&t);

                if (chk && chk->tm_year + 1900 == year &&
                    chk->tm_mon + 1 == (int) dt[2] &&
                    chk->tm_mday == (int) dt[3] &&
                    chk->tm_hour == (int) dt[4] &&
                    chk->tm_min == (int) dt[5] &&
                    chk->tm_sec == (int) dt[6])
                    return t;
            }
            if (sizeof(time_t) < sizeof(int64_t)) {
                if ((time_t) -1 < 0)
                    return year >= 2038 ? (time_t) INT32_MAX :
                        (year <= 1901 ? (time_t) INT32_MIN : (time_t) 0);
                return year >= 2106 ? (time_t) UINT32_MAX : (time_t) 0;
            }
            return 0;
        }
        return t;
    }
    {
        int64_t days = _ping_days_from_civil(year, dt[2], dt[3]);
        int64_t secs = days * 86400LL + (int64_t) dt[4] * 3600LL +
            (int64_t) dt[5] * 60LL + (int64_t) dt[6];
        int64_t off = (int64_t) dt[9] * 3600LL + (int64_t) dt[10] * 60LL;

        secs += (dt[8] == '+') ? -off : off;
        if (sizeof(time_t) < sizeof(int64_t)) {
            if ((time_t) -1 < 0) {
                if (secs > (int64_t) INT32_MAX)
                    return (time_t) INT32_MAX;
                if (secs < (int64_t) INT32_MIN)
                    return (time_t) INT32_MIN;
            } else {
                if (secs < 0)
                    return (time_t) 0;
                if ((uint64_t) secs > (uint64_t) UINT32_MAX)
                    return (time_t) UINT32_MAX;
            }
        } else if ((time_t) -1 >= 0 && secs < 0) {
            return (time_t) 0;
        }
        return (time_t) secs;
    }
}

#ifndef NETSNMP_NO_WRITE_SUPPORT
struct ping_child_st_save {
    void                       *row;
    int                         is_hist;
    int                         old_st;
    struct ping_child_st_save  *next;
};

static void
_ping_free_child_st_save(struct ping_child_st_save **head)
{
    struct ping_child_st_save *cur = *head;

    while (cur) {
        struct ping_child_st_save *next = cur->next;

        free(cur);
        cur = next;
    }
    *head = NULL;
}

static void
_ping_restore_child_storage_type(struct ping_child_st_save **head)
{
    struct ping_child_st_save *s;

    for (s = *head; s; s = s->next) {
        struct header_complex_index *hci =
            s->is_hist ? pingProbeHistoryTableStorage : pingResultsTableStorage;

        for (; hci; hci = hci->next) {
            if (hci->data == s->row) {
                if (s->is_hist)
                    ((struct pingProbeHistoryTable_data *) s->row)->storageType =
                        s->old_st;
                else
                    ((struct pingResultsTable_data *) s->row)->storageType =
                        s->old_st;
                break;
            }
        }
    }
    _ping_free_child_st_save(head);
}

static int
_ping_sync_child_storage_type(const struct pingCtlTable_data *ctl, int st,
                              struct ping_child_st_save **save_out)
{
    struct header_complex_index *hci;

    if (!ctl)
        return 0;
    for (hci = pingResultsTableStorage; hci; hci = hci->next) {
        struct pingResultsTable_data *res = hci->data;

        if (res &&
            res->pingCtlOwnerIndexLen == ctl->pingCtlOwnerIndexLen &&
            res->pingCtlTestNameLen == ctl->pingCtlTestNameLen &&
            (ctl->pingCtlOwnerIndexLen == 0 ||
             memcmp(res->pingCtlOwnerIndex, ctl->pingCtlOwnerIndex,
                    ctl->pingCtlOwnerIndexLen) == 0) &&
            (ctl->pingCtlTestNameLen == 0 ||
             memcmp(res->pingCtlTestName, ctl->pingCtlTestName,
                    ctl->pingCtlTestNameLen) == 0)) {
            if (save_out) {
                struct ping_child_st_save *s = malloc(sizeof(*s));

                if (!s) {
                    _ping_restore_child_storage_type(save_out);
                    return -1;
                }
                s->row = res;
                s->is_hist = 0;
                s->old_st = res->storageType;
                s->next = *save_out;
                *save_out = s;
            }
            res->storageType = st;
        }
    }
    for (hci = pingProbeHistoryTableStorage; hci; hci = hci->next) {
        struct pingProbeHistoryTable_data *hist = hci->data;

        if (hist &&
            hist->pingCtlOwnerIndexLen == ctl->pingCtlOwnerIndexLen &&
            hist->pingCtlTestNameLen == ctl->pingCtlTestNameLen &&
            (ctl->pingCtlOwnerIndexLen == 0 ||
             memcmp(hist->pingCtlOwnerIndex, ctl->pingCtlOwnerIndex,
                    ctl->pingCtlOwnerIndexLen) == 0) &&
            (ctl->pingCtlTestNameLen == 0 ||
             memcmp(hist->pingCtlTestName, ctl->pingCtlTestName,
                    ctl->pingCtlTestNameLen) == 0)) {
            if (save_out) {
                struct ping_child_st_save *s = malloc(sizeof(*s));

                if (!s) {
                    _ping_restore_child_storage_type(save_out);
                    return -1;
                }
                s->row = hist;
                s->is_hist = 1;
                s->old_st = hist->storageType;
                s->next = *save_out;
                *save_out = s;
            }
            hist->storageType = st;
        }
    }
    return 0;
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

void
parse_pingCtlTable(const char *token, char *line)
{
    int             rc;
    struct pingCtlTable_data *StorageTmp =
        SNMP_MALLOC_STRUCT(pingCtlTable_data);

    DEBUGMSGTL(("pingCtlTable", "parsing config...  "));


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

    if (!ping_read_long(&line, &StorageTmp->pingCtlTargetAddressType) ||
        !_ping_valid_addrtype(StorageTmp->pingCtlTargetAddressType)) {
        config_perror("invalid specification for pingCtlTargetAddressType");
        goto out;
    }

    if (line == NULL) {
        config_perror("invalid specification for pingCtlTargetAddress");
        goto out;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->pingCtlTargetAddress,
                              &StorageTmp->pingCtlTargetAddressLen);
    if (StorageTmp->pingCtlTargetAddress == NULL ||
        StorageTmp->pingCtlTargetAddressLen > 255 ||
        (StorageTmp->pingCtlTargetAddressLen > 0 &&
         memchr(StorageTmp->pingCtlTargetAddress, '\0',
                StorageTmp->pingCtlTargetAddressLen) != NULL)) {
        config_perror("invalid specification for pingCtlTargetAddress");
        goto out;
    }

    if (!ping_read_ulong(&line, &StorageTmp->pingCtlDataSize) ||
        StorageTmp->pingCtlDataSize > 65507UL) {
        config_perror("invalid specification for pingCtlDataSize");
        goto out;
    }

    if (!ping_read_ulong(&line, &StorageTmp->pingCtlTimeOut) ||
        StorageTmp->pingCtlTimeOut < 1 || StorageTmp->pingCtlTimeOut > 60) {
        config_perror("invalid specification for pingCtlTimeOut");
        goto out;
    }

    if (!ping_read_ulong(&line, &StorageTmp->pingCtlProbeCount) ||
        StorageTmp->pingCtlProbeCount < 1 ||
        StorageTmp->pingCtlProbeCount > 15) {
        config_perror("invalid specification for pingCtlProbeCount");
        goto out;
    }

    if (!ping_read_long(&line, &StorageTmp->pingCtlAdminStatus) ||
        (StorageTmp->pingCtlAdminStatus != 1 &&
         StorageTmp->pingCtlAdminStatus != 2)) {
        config_perror("invalid specification for pingCtlAdminStatus");
        goto out;
    }

    if (line == NULL) {
        config_perror("invalid specification for pingCtlDataFill");
        goto out;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->pingCtlDataFill,
                              &StorageTmp->pingCtlDataFillLen);
    if (StorageTmp->pingCtlDataFill == NULL ||
        StorageTmp->pingCtlDataFillLen > 1024) {
        config_perror("invalid specification for pingCtlDataFill");
        goto out;
    }

    if (!ping_read_ulong(&line, &StorageTmp->pingCtlFrequency)) {
        config_perror("invalid specification for pingCtlFrequency");
        goto out;
    }

    if (!ping_read_ulong(&line, &StorageTmp->pingCtlMaxRows)) {
        config_perror("invalid specification for pingCtlMaxRows");
        goto out;
    }

    if (!ping_read_long(&line, &StorageTmp->pingCtlStorageType) ||
        StorageTmp->pingCtlStorageType < ST_OTHER ||
        StorageTmp->pingCtlStorageType > ST_READONLY) {
        config_perror("invalid specification for pingCtlStorageType");
        goto out;
    }

    if (line == NULL) {
        config_perror("invalid specification for pingCtlTrapGeneration");
        goto out;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->pingCtlTrapGeneration,
                              &StorageTmp->pingCtlTrapGenerationLen);
    if (StorageTmp->pingCtlTrapGeneration == NULL ||
        StorageTmp->pingCtlTrapGenerationLen > 1) {
        config_perror("invalid specification for pingCtlTrapGeneration");
        goto out;
    }

    if (!ping_read_ulong(&line, &StorageTmp->pingCtlTrapProbeFailureFilter) ||
        StorageTmp->pingCtlTrapProbeFailureFilter > 15UL) {
        config_perror("invalid specification for pingCtlTrapProbeFailureFilter");
        goto out;
    }

    if (!ping_read_ulong(&line, &StorageTmp->pingCtlTrapTestFailureFilter) ||
        StorageTmp->pingCtlTrapTestFailureFilter > 15UL) {
        config_perror("invalid specification for pingCtlTrapTestFailureFilter");
        goto out;
    }

    if (line == NULL) {
        config_perror("invalid specification for pingCtlType");
        goto out;
    }
    line =
        read_config_read_data(ASN_OBJECT_ID, line,
                              &StorageTmp->pingCtlType,
                              &StorageTmp->pingCtlTypeLen);
    if (StorageTmp->pingCtlType == NULL ||
        StorageTmp->pingCtlTypeLen == 0 ||
        StorageTmp->pingCtlTypeLen > MAX_OID_LEN) {
        config_perror("invalid specification for pingCtlType");
        goto out;
    }

    if (line == NULL) {
        config_perror("invalid specification for pingCtlDescr");
        goto out;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->pingCtlDescr,
                              &StorageTmp->pingCtlDescrLen);
    if (StorageTmp->pingCtlDescr == NULL ||
        StorageTmp->pingCtlDescrLen > 255) {
        config_perror("invalid specification for pingCtlDescr");
        goto out;
    }

    if (!ping_read_long(&line, &StorageTmp->pingCtlSourceAddressType) ||
        !_ping_valid_addrtype(StorageTmp->pingCtlSourceAddressType)) {
        config_perror("invalid specification for pingCtlSourceAddressType");
        goto out;
    }

    if (line == NULL) {
        config_perror("invalid specification for pingCtlSourceAddress");
        goto out;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->pingCtlSourceAddress,
                              &StorageTmp->pingCtlSourceAddressLen);
    if (StorageTmp->pingCtlSourceAddress == NULL ||
        StorageTmp->pingCtlSourceAddressLen > 255 ||
        (StorageTmp->pingCtlSourceAddressLen > 0 &&
         memchr(StorageTmp->pingCtlSourceAddress, '\0',
                StorageTmp->pingCtlSourceAddressLen) != NULL)) {
        config_perror("invalid specification for pingCtlSourceAddress");
        goto out;
    }

    if (!ping_read_long(&line, &StorageTmp->pingCtlIfIndex) ||
        StorageTmp->pingCtlIfIndex < 0 ||
        StorageTmp->pingCtlIfIndex > 2147483647L) {
        config_perror("invalid specification for pingCtlIfIndex");
        goto out;
    }

    if (!ping_read_long(&line, &StorageTmp->pingCtlByPassRouteTable) ||
        (StorageTmp->pingCtlByPassRouteTable != 1 &&
         StorageTmp->pingCtlByPassRouteTable != 2)) {
        config_perror("invalid specification for pingCtlByPassRouteTable");
        goto out;
    }

    if (!ping_read_ulong(&line, &StorageTmp->pingCtlDSField) ||
        StorageTmp->pingCtlDSField > 255UL) {
        config_perror("invalid specification for pingCtlDSField");
        goto out;
    }

    if (!ping_read_long(&line, &StorageTmp->pingCtlRowStatus) ||
        (StorageTmp->pingCtlRowStatus != RS_ACTIVE &&
         StorageTmp->pingCtlRowStatus != RS_NOTINSERVICE &&
         StorageTmp->pingCtlRowStatus != RS_NOTREADY)) {
        config_perror("invalid specification for pingCtlRowStatus");
        goto out;
    }

    line = skip_white(line);
    if (line != NULL && *line != '\0') {
        if (!ping_read_ulong(&line, &StorageTmp->pingProbeHistoryMaxIndex) ||
            (line != NULL && *line != '\0')) {
            config_perror("invalid specification for pingProbeHistoryMaxIndex");
            goto out;
        }
    }

    /*
     * Older Net-SNMP versions used other(1) as default value but treated
     * such rows as nonVolatile(3).
     */
    if (StorageTmp->pingCtlStorageType == ST_OTHER)
        StorageTmp->pingCtlStorageType = ST_NONVOLATILE;
    StorageTmp->storageType = (int) StorageTmp->pingCtlStorageType;
    rc = pingCtlTable_add(StorageTmp);
    if (rc > 0) {
        DEBUGMSGTL(("pingCtlTable", "ignoring duplicate row\n"));
        goto out;
    }
    if (rc != SNMPERR_SUCCESS) {
        config_perror("failed to add pingCtlTable entry");
        goto out;
    }

    DEBUGMSGTL(("pingCtlTable", "done.\n"));
    return;

out:
    free_pingCtlTable_data(StorageTmp);
    return;
}



static char    *
format_pingCtlTable(void *ctx, char *buf, size_t len)
{
    struct pingCtlTable_data *StorageTmp = ctx;
    const char     *const end = buf + len;
    char           *cptr;
    int             n;

    n = snprintf(buf, len, "pingCtlTable ");
    if (n < 0 || (size_t) n >= len)
        return NULL;
    cptr = buf + n;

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
                                     StorageTmp->pingCtlTargetAddressType);
    cptr =
        read_config_store_data2(ASN_OCTET_STR, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->pingCtlTargetAddress,
                                &StorageTmp->pingCtlTargetAddressLen);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->pingCtlDataSize);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->pingCtlTimeOut);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->pingCtlProbeCount);

    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->pingCtlAdminStatus);
    cptr =
        read_config_store_data2(ASN_OCTET_STR, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->pingCtlDataFill,
                                &StorageTmp->pingCtlDataFillLen);

    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->pingCtlFrequency);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->pingCtlMaxRows);

    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->pingCtlStorageType);
    cptr =
        read_config_store_data2(ASN_OCTET_STR, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->pingCtlTrapGeneration,
                                &StorageTmp->pingCtlTrapGenerationLen);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->
                                      pingCtlTrapProbeFailureFilter);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->
                                      pingCtlTrapTestFailureFilter);
    cptr =
        read_config_store_data2(ASN_OBJECT_ID, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->pingCtlType,
                                &StorageTmp->pingCtlTypeLen);
    cptr =
        read_config_store_data2(ASN_OCTET_STR, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->pingCtlDescr,
                                &StorageTmp->pingCtlDescrLen);
    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->pingCtlSourceAddressType);
    cptr =
        read_config_store_data2(ASN_OCTET_STR, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->pingCtlSourceAddress,
                                &StorageTmp->pingCtlSourceAddressLen);
    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->pingCtlIfIndex);
    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->pingCtlByPassRouteTable);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->pingCtlDSField);
    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     (StorageTmp->pingCtlRowStatus == RS_ACTIVE) ?
                                     (long) RS_NOTINSERVICE :
                                     StorageTmp->pingCtlRowStatus);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->pingProbeHistoryMaxIndex);

    return cptr;
}

/*
 * store_pingCtlTable():
 *   stores .conf file entries needed to configure the mib.
 */
int
store_pingCtlTable(int majorID, int minorID, void *serverarg,
                   void *clientarg)
{
    struct pingCtlTable_data *StorageTmp = NULL;
    struct header_complex_index *hcindex = NULL;


    DEBUGMSGTL(("pingCtlTable", "storing data...  "));

    if (!pingCtlTableStorage)
        return SNMPERR_SUCCESS;

    for (hcindex = pingCtlTableStorage; hcindex != NULL;
         hcindex = hcindex->next) {
        StorageTmp = (struct pingCtlTable_data *) hcindex->data;

        if (StorageTmp->storageType == ST_NONVOLATILE ||
            StorageTmp->storageType == ST_PERMANENT) {
            snmpd_store_config_formatted("store_pingCtlTable",
                                         format_pingCtlTable, StorageTmp);
        }
    }
    DEBUGMSGTL(("pingCtlTable", "done.\n"));
    return SNMPERR_SUCCESS;
}


#ifndef NETSNMP_NO_WRITE_SUPPORT
static WriteMethod *
_ping_write_method(int magic)
{
    switch (magic) {
    case COLUMN_PINGCTLTARGETADDRESSTYPE:
        return write_pingCtlTargetAddressType;
    case COLUMN_PINGCTLTARGETADDRESS:
        return write_pingCtlTargetAddress;
    case COLUMN_PINGCTLDATASIZE:
        return write_pingCtlDataSize;
    case COLUMN_PINGCTLTIMEOUT:
        return write_pingCtlTimeOut;
    case COLUMN_PINGCTLPROBECOUNT:
        return write_pingCtlProbeCount;
    case COLUMN_PINGCTLADMINSTATUS:
        return write_pingCtlAdminStatus;
    case COLUMN_PINGCTLDATAFILL:
        return write_pingCtlDataFill;
    case COLUMN_PINGCTLFREQUENCY:
        return write_pingCtlFrequency;
    case COLUMN_PINGCTLMAXROWS:
        return write_pingCtlMaxRows;
    case COLUMN_PINGCTLSTORAGETYPE:
        return write_pingCtlStorageType;
    case COLUMN_PINGCTLTRAPGENERATION:
        return write_pingCtlTrapGeneration;
    case COLUMN_PINGCTLTRAPPROBEFAILUREFILTER:
        return write_pingCtlTrapProbeFailureFilter;
    case COLUMN_PINGCTLTRAPTESTFAILUREFILTER:
        return write_pingCtlTrapTestFailureFilter;
    case COLUMN_PINGCTLTYPE:
        return write_pingCtlType;
    case COLUMN_PINGCTLDESCR:
        return write_pingCtlDescr;
    case COLUMN_PINGCTLSOURCEADDRESSTYPE:
        return write_pingCtlSourceAddressType;
    case COLUMN_PINGCTLSOURCEADDRESS:
        return write_pingCtlSourceAddress;
    case COLUMN_PINGCTLIFINDEX:
        return write_pingCtlIfIndex;
    case COLUMN_PINGCTLBYPASSROUTETABLE:
        return write_pingCtlByPassRouteTable;
    case COLUMN_PINGCTLDSFIELD:
        return write_pingCtlDSField;
    case COLUMN_PINGCTLROWSTATUS:
        return write_pingCtlRowStatus;
    default:
        return NULL;
    }
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

/*
 * var_pingCtlTable():
 *   Handle this table separately from the scalar value case.
 *   The workings of this are basically the same as for var_mteObjectsTable above.
 */
unsigned char  *
var_pingCtlTable(struct variable *vp,
                 oid * name,
                 size_t *length,
                 int exact, size_t *var_len, WriteMethod ** write_method)
{


    struct pingCtlTable_data *StorageTmp = NULL;

    *write_method = NULL;

    /*
     * this assumes you have registered all your data properly
     */
    if ((StorageTmp =
         header_complex(pingCtlTableStorage, vp, name, length, exact,
                        var_len, write_method)) == NULL) {
#ifndef NETSNMP_NO_WRITE_SUPPORT
        if (exact)
            *write_method = _ping_write_method(vp->magic);
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
        return NULL;
    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
    *write_method = _ping_write_method(vp->magic);
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

    /*
     * this is where we do the value assignments for the mib results.
     */
    switch (vp->magic) {


    case COLUMN_PINGCTLTARGETADDRESSTYPE:
        *var_len = sizeof(StorageTmp->pingCtlTargetAddressType);
        return (u_char *) & StorageTmp->pingCtlTargetAddressType;

    case COLUMN_PINGCTLTARGETADDRESS:
        *var_len = (StorageTmp->pingCtlTargetAddressLen);

        return (u_char *) StorageTmp->pingCtlTargetAddress;

    case COLUMN_PINGCTLDATASIZE:
        *var_len = sizeof(StorageTmp->pingCtlDataSize);

        return (u_char *) & StorageTmp->pingCtlDataSize;

    case COLUMN_PINGCTLTIMEOUT:
        *var_len = sizeof(StorageTmp->pingCtlTimeOut);

        return (u_char *) & StorageTmp->pingCtlTimeOut;

    case COLUMN_PINGCTLPROBECOUNT:
        *var_len = sizeof(StorageTmp->pingCtlProbeCount);

        return (u_char *) & StorageTmp->pingCtlProbeCount;

    case COLUMN_PINGCTLADMINSTATUS:
        *var_len = sizeof(StorageTmp->pingCtlAdminStatus);

        return (u_char *) & StorageTmp->pingCtlAdminStatus;

    case COLUMN_PINGCTLDATAFILL:
        *var_len = (StorageTmp->pingCtlDataFillLen);

        return (u_char *) StorageTmp->pingCtlDataFill;

    case COLUMN_PINGCTLFREQUENCY:
        *var_len = sizeof(StorageTmp->pingCtlFrequency);

        return (u_char *) & StorageTmp->pingCtlFrequency;

    case COLUMN_PINGCTLMAXROWS:
        *var_len = sizeof(StorageTmp->pingCtlMaxRows);

        return (u_char *) & StorageTmp->pingCtlMaxRows;

    case COLUMN_PINGCTLSTORAGETYPE:
        *var_len = sizeof(StorageTmp->pingCtlStorageType);

        return (u_char *) & StorageTmp->pingCtlStorageType;

    case COLUMN_PINGCTLTRAPGENERATION:
        *var_len = (StorageTmp->pingCtlTrapGenerationLen);

        return (u_char *) StorageTmp->pingCtlTrapGeneration;

    case COLUMN_PINGCTLTRAPPROBEFAILUREFILTER:
        *var_len = sizeof(StorageTmp->pingCtlTrapProbeFailureFilter);

        return (u_char *) & StorageTmp->pingCtlTrapProbeFailureFilter;

    case COLUMN_PINGCTLTRAPTESTFAILUREFILTER:
        *var_len = sizeof(StorageTmp->pingCtlTrapTestFailureFilter);

        return (u_char *) & StorageTmp->pingCtlTrapTestFailureFilter;

    case COLUMN_PINGCTLTYPE:
        *var_len = (StorageTmp->pingCtlTypeLen) * sizeof(oid);

        return (u_char *) StorageTmp->pingCtlType;

    case COLUMN_PINGCTLDESCR:
        *var_len = (StorageTmp->pingCtlDescrLen);

        return (u_char *) StorageTmp->pingCtlDescr;

    case COLUMN_PINGCTLSOURCEADDRESSTYPE:
        *var_len = sizeof(StorageTmp->pingCtlSourceAddressType);

        return (u_char *) & StorageTmp->pingCtlSourceAddressType;

    case COLUMN_PINGCTLSOURCEADDRESS:
        *var_len = (StorageTmp->pingCtlSourceAddressLen);

        return (u_char *) StorageTmp->pingCtlSourceAddress;

    case COLUMN_PINGCTLIFINDEX:
        *var_len = sizeof(StorageTmp->pingCtlIfIndex);

        return (u_char *) & StorageTmp->pingCtlIfIndex;

    case COLUMN_PINGCTLBYPASSROUTETABLE:
        *var_len = sizeof(StorageTmp->pingCtlByPassRouteTable);

        return (u_char *) & StorageTmp->pingCtlByPassRouteTable;

    case COLUMN_PINGCTLDSFIELD:
        *var_len = sizeof(StorageTmp->pingCtlDSField);

        return (u_char *) & StorageTmp->pingCtlDSField;



    case COLUMN_PINGCTLROWSTATUS:
        *var_len = sizeof(StorageTmp->pingCtlRowStatus);

        return (u_char *) & StorageTmp->pingCtlRowStatus;

    default:
        ERROR_MSG("");
    }
    return NULL;
}


unsigned long
pingProbeHistoryTable_count(struct pingCtlTable_data *thedata)
{
    struct header_complex_index *hciptr2 = NULL;
    netsnmp_variable_list *vars = NULL;
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;
    unsigned long   count = 0;

    if (!thedata)
        return 0;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   thedata->pingCtlOwnerIndex,
                                   thedata->pingCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   thedata->pingCtlTestName,
                                   thedata->pingCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return 0;
    }

    header_complex_generate_oid(newoid, &newoid_len, NULL, 0, vars);
    snmp_free_varbind(vars);
    if (newoid_len == 0)
        return 0;

    for (hciptr2 = pingProbeHistoryTableStorage; hciptr2 != NULL;
         hciptr2 = hciptr2->next) {
        if (hciptr2->namelen >= newoid_len &&
            snmp_oid_compare(newoid, newoid_len, hciptr2->name, newoid_len)
            == 0) {
            count = count + 1;
        }
    }
    return count;
}


static void
_ping_unlink_and_free_history(struct pingProbeHistoryTable_data *StorageDel)
{
    struct header_complex_index *hciptr;

    if (!StorageDel)
        return;
    for (hciptr = pingCtlTableStorage; hciptr; hciptr = hciptr->next) {
        struct pingCtlTable_data *tmp = hciptr->data;
        struct pingProbeHistoryTable_data **pp;

        if (!tmp)
            continue;
        for (pp = &tmp->pingProbeHis; *pp != NULL; pp = &(*pp)->next) {
            if (*pp == StorageDel) {
                *pp = StorageDel->next;
                break;
            }
        }
    }
    free(StorageDel->pingProbeHistoryTime);
    free(StorageDel->pingCtlTestName);
    free(StorageDel->pingCtlOwnerIndex);
    free(StorageDel);
}

static int
_ping_del_last_history(struct pingCtlTable_data *thedata)
{
    struct header_complex_index *hciptr2 = NULL;
    struct header_complex_index *hcilast = NULL;
    struct pingProbeHistoryTable_data *StorageTmp, *StorageDel;
    netsnmp_variable_list *vars = NULL;
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;
    time_t          last_time = 0;
    unsigned long   last_index = 0;

    if (!thedata)
        return 0;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   thedata->pingCtlOwnerIndex,
                                   thedata->pingCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   thedata->pingCtlTestName,
                                   thedata->pingCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return 0;
    }
    header_complex_generate_oid(newoid, &newoid_len, NULL, 0, vars);
    snmp_free_varbind(vars);
    if (newoid_len == 0)
        return 0;

    for (hciptr2 = pingProbeHistoryTableStorage; hciptr2 != NULL;
         hciptr2 = hciptr2->next) {
        if (hciptr2->namelen >= newoid_len &&
            snmp_oid_compare(newoid, newoid_len, hciptr2->name, newoid_len)
            == 0) {
            StorageTmp = (struct pingProbeHistoryTable_data *) hciptr2->data;
            if (!StorageTmp)
                continue;
            if (hcilast == NULL ||
                StorageTmp->pingProbeHistoryTime_time < last_time ||
                (StorageTmp->pingProbeHistoryTime_time == last_time &&
                 StorageTmp->pingProbeHistoryIndex != last_index &&
                 ((uint32_t) last_index -
                  (uint32_t) StorageTmp->pingProbeHistoryIndex) <
                     0x80000000UL)) {
                last_time = StorageTmp->pingProbeHistoryTime_time;
                last_index = StorageTmp->pingProbeHistoryIndex;
                hcilast = hciptr2;
            }
        }
    }
    if (!hcilast)
        return 0;

    StorageDel =
        header_complex_extract_entry(&pingProbeHistoryTableStorage, hcilast);
    _ping_unlink_and_free_history(StorageDel);
    DEBUGMSGTL(("pingProbeHistoryTable",
                "delete the last one success!\n"));
    return StorageDel != NULL;
}

void
pingProbeHistoryTable_delLast(struct pingCtlTable_data *thedata)
{
    _ping_del_last_history(thedata);
}

static unsigned long
_ping_next_history_index(struct pingCtlTable_data *item)
{
    unsigned long   idx;
    netsnmp_variable_list *vars = NULL;

    if (item->pingProbeHistoryMaxIndex >= 0xffffffffUL)
        item->pingProbeHistoryMaxIndex = 0;
    idx = ++(item->pingProbeHistoryMaxIndex);

    if (snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  item->pingCtlOwnerIndex,
                                  item->pingCtlOwnerIndexLen) &&
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                  item->pingCtlTestName,
                                  item->pingCtlTestNameLen) &&
        snmp_varlist_add_variable(&vars, NULL, 0, ASN_UNSIGNED,
                                  &idx, sizeof(idx))) {
        struct pingProbeHistoryTable_data *dup =
            header_complex_get(pingProbeHistoryTableStorage, vars);

        if (dup) {
            struct header_complex_index *hci =
                header_complex_find_entry(pingProbeHistoryTableStorage, dup);

            if (hci) {
                dup = header_complex_extract_entry(
                    &pingProbeHistoryTableStorage, hci);
                _ping_unlink_and_free_history(dup);
            }
        }
    }
    snmp_free_varbind(vars);
    return idx;
}

static struct pingProbeHistoryTable_data *
_ping_record_history_row(struct pingCtlTable_data *item,
                         unsigned long response, long status, long last_rc,
                         time_t timep)
{
    struct pingProbeHistoryTable_data *temp;
    u_char         *dt;

    if (!item || item->pingCtlMaxRows == 0)
        return NULL;

    temp = SNMP_MALLOC_STRUCT(pingProbeHistoryTable_data);
    if (!temp)
        return NULL;

    temp->pingCtlOwnerIndex = malloc(item->pingCtlOwnerIndexLen + 1);
    temp->pingCtlTestName = malloc(item->pingCtlTestNameLen + 1);
    if (!temp->pingCtlOwnerIndex || !temp->pingCtlTestName)
        goto fail;

    if (item->pingCtlOwnerIndexLen > 0 && item->pingCtlOwnerIndex)
        memcpy(temp->pingCtlOwnerIndex, item->pingCtlOwnerIndex,
               item->pingCtlOwnerIndexLen);
    temp->pingCtlOwnerIndex[item->pingCtlOwnerIndexLen] = '\0';
    temp->pingCtlOwnerIndexLen = item->pingCtlOwnerIndexLen;

    if (item->pingCtlTestNameLen > 0 && item->pingCtlTestName)
        memcpy(temp->pingCtlTestName, item->pingCtlTestName,
               item->pingCtlTestNameLen);
    temp->pingCtlTestName[item->pingCtlTestNameLen] = '\0';
    temp->pingCtlTestNameLen = item->pingCtlTestNameLen;

    temp->pingProbeHistoryResponse = response;
    temp->pingProbeHistoryStatus = status;
    temp->pingProbeHistoryLastRC = last_rc;
    temp->pingProbeHistoryTime_time = timep;
    temp->storageType =
        (item->storageType >= ST_OTHER && item->storageType <= ST_READONLY) ?
        item->storageType : ST_NONVOLATILE;

    dt = date_n_time(&timep, &temp->pingProbeHistoryTimeLen);
    if (!dt || temp->pingProbeHistoryTimeLen == 0) {
        temp->pingProbeHistoryTimeLen = 0;
        goto fail;
    }
    temp->pingProbeHistoryTime =
        netsnmp_memdup(dt, temp->pingProbeHistoryTimeLen);
    if (!temp->pingProbeHistoryTime) {
        temp->pingProbeHistoryTimeLen = 0;
        goto fail;
    }

    while (pingProbeHistoryTable_count(item) >= item->pingCtlMaxRows) {
        if (!_ping_del_last_history(item))
            break;
    }

    temp->pingProbeHistoryIndex = _ping_next_history_index(item);

    if (pingProbeHistoryTable_add(temp) != SNMPERR_SUCCESS) {
        DEBUGMSGTL(("pingProbeHistoryTable", "failed to add a row\n"));
        goto fail;
    }

    return temp;

fail:
    free(temp->pingCtlOwnerIndex);
    free(temp->pingCtlTestName);
    free(temp->pingProbeHistoryTime);
    free(temp);
    return NULL;
}


char           *
sock_ntop_host(const struct sockaddr *sa, socklen_t salen)
{
    static char     str[128];   /* Unix domain is largest */

    if (!sa ||
        salen < (socklen_t) (offsetof(struct sockaddr, sa_family) +
                             sizeof(sa->sa_family)))
        return NULL;

    switch (sa->sa_family) {
    case AF_INET:{
            struct sockaddr_in sin_buf;

            if (salen < (socklen_t) sizeof(sin_buf))
                return NULL;
            memcpy(&sin_buf, sa, sizeof(sin_buf));
            if (inet_ntop(AF_INET, &sin_buf.sin_addr, str, sizeof(str)) ==
                NULL)
                return (NULL);
            return (str);
        }

#ifdef NETSNMP_ENABLE_IPV6
    case AF_INET6:{
            struct sockaddr_in6 sin6_buf;

            if (salen < (socklen_t) sizeof(sin6_buf))
                return NULL;
            memcpy(&sin6_buf, sa, sizeof(sin6_buf));
            if (inet_ntop(AF_INET6, &sin6_buf.sin6_addr, str, sizeof(str)) ==
                NULL)
                return (NULL);
            return (str);
        }
#endif

#if defined(AF_UNIX) && defined(HAVE_SYS_UN_H)
    case AF_UNIX:{
            const struct sockaddr_un *unp = (const struct sockaddr_un *) sa;
            size_t          path_max;

            if ((size_t) salen <= offsetof(struct sockaddr_un, sun_path))
                return NULL;
            path_max = (size_t) salen - offsetof(struct sockaddr_un, sun_path);
            if (path_max > sizeof(unp->sun_path))
                path_max = sizeof(unp->sun_path);
            if (unp->sun_path[0] == 0)
                strlcpy(str, "(no pathname bound)", sizeof(str));
            else
                snprintf(str, sizeof(str), "%.*s", (int) path_max,
                         unp->sun_path);
            return (str);
        }
#endif

#ifdef	HAVE_SOCKADDR_DL_STRUCT
    case AF_LINK:{
            const struct sockaddr_dl *sdl = (const struct sockaddr_dl *) sa;
            size_t          data_max;

            if (salen < (socklen_t) sizeof(*sdl))
                return NULL;
            data_max = (size_t) salen - offsetof(struct sockaddr_dl, sdl_data);
            if (sdl->sdl_nlen > 0) {
                size_t nlen = sdl->sdl_nlen;

                if (nlen > data_max)
                    nlen = data_max;
                snprintf(str, sizeof(str), "%.*s", (int) nlen, sdl->sdl_data);
            } else {
                snprintf(str, sizeof(str), "AF_LINK, index=%d",
                         sdl->sdl_index);
            }
            return (str);
        }
#endif
    default:
        snprintf(str, sizeof(str),
                 "sock_ntop_host: unknown AF_xxx: %d, len %lu",
                 (int) sa->sa_family, (unsigned long) salen);
        return (str);
    }
    return (NULL);
}


#if 0
char           *
Sock_ntop_host(const struct sockaddr *sa, socklen_t salen)
{
    char           *ptr;

    if ((ptr = sock_ntop_host(sa, salen)) == NULL) {
        /* inet_ntop() sets errno */
        snmp_log_perror("pingCtlTable: sock_ntop_host()");
    }
    return (ptr);
}
#endif



static unsigned short
_ping_in_cksum(const void *addr, int len)
{
    int             nleft = len;
    int             sum = 0;
    const unsigned char *w = (const unsigned char *) addr;
    unsigned short  answer = 0;

    /*
     * Our algorithm is simple, using a 32 bit accumulator (sum), we add
     * sequential 16 bit words to it, and at the end, fold back all the
     * carry bits from the top 16 bits into the lower 16 bits.
     */
    while (nleft > 1) {
        unsigned short  word;

        memcpy(&word, w, sizeof(word));
        sum += word;
        w += sizeof(word);
        nleft -= 2;
    }

    /*
     * mop up an odd byte, if necessary
     */
    if (nleft == 1) {
        *(unsigned char *) (&answer) = *w;
        sum += answer;
    }

    /*
     * add back carry outs from top 16 bits to low 16 bits
     */
    sum = (sum >> 16) + (sum & 0xffff); /* add hi 16 to low 16 */
    sum += (sum >> 16);         /* add carry */
    answer = (u_short)~sum;     /* truncate to 16 bits */
    return (answer);
}

unsigned short
in_cksum(unsigned short *addr, int len)
{
    return _ping_in_cksum(addr, len);
}


struct addrinfo *
host_serv(const char *host, const char *serv, int family, int socktype)
{
    int             n;
    struct addrinfo hints, *res;

    memset(&hints, '\0', sizeof(struct addrinfo));
    hints.ai_flags = AI_CANONNAME;      /* always return canonical name */
    hints.ai_family = family;   /* AF_UNSPEC, AF_INET, AF_INET6, etc. */
    hints.ai_socktype = socktype;       /* 0, SOCK_STREAM, SOCK_DGRAM, etc. */

    if ((n = netsnmp_getaddrinfo(host, serv, &hints, &res)) != 0)
        return (NULL);

    return (res);               /* return pointer to first on linked list */
}

/*
 * end host_serv 
 */

#if 0
/*
 * There is no easy way to pass back the integer return code from
 * getaddrinfo() in the function above, short of adding another argument
 * that is a pointer, so the easiest way to provide the wrapper function
 * is just to duplicate the simple function as we do here.
 */

struct addrinfo *
Host_serv(const char *host, const char *serv, int family, int socktype)
{
    int             n;
    struct addrinfo hints, *res;

    memset(&hints, '\0', sizeof(struct addrinfo));
    hints.ai_flags = AI_CANONNAME;      /* always return canonical name */
    hints.ai_family = family;   /* 0, AF_INET, AF_INET6, etc. */
    hints.ai_socktype = socktype;       /* 0, SOCK_STREAM, SOCK_DGRAM, etc. */

    if ((n = netsnmp_getaddrinfo(host, serv, &hints, &res)) != 0) {
#ifdef HAVE_GAI_STRERROR
        snmp_log(LOG_ERR, "host_serv error for %s, %s: %s",
                 (host == NULL) ? "(no hostname)" : host,
                 (serv == NULL) ? "(no service name)" : serv,
                 gai_strerror(n));
#else
        snmp_log(LOG_ERR, "host_serv error for %s, %s",
                 (host == NULL) ? "(no hostname)" : host,
                 (serv == NULL) ? "(no service name)" : serv);
#endif
    }

    return (res);               /* return pointer to first on linked list */
}
#endif

static struct pingResultsTable_data *
_ping_get_results(const struct pingCtlTable_data *item)
{
    netsnmp_variable_list *vars = NULL;
    struct pingResultsTable_data *res;

    if (!item)
        return NULL;
    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   item->pingCtlOwnerIndex,
                                   item->pingCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   item->pingCtlTestName,
                                   item->pingCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return NULL;
    }
    res = header_complex_get(pingResultsTableStorage, vars);
    snmp_free_varbind(vars);
    return res;
}

static int
_ping_wait_fd(int fd, int want_err, int timeout_ms, int *ready_err)
{
#ifdef HAVE_POLL
    struct pollfd   pfd;
    int             rc;

    if (ready_err)
        *ready_err = 0;
    if (fd < 0) {
        errno = EBADF;
        return -1;
    }
    pfd.fd = fd;
    pfd.events = POLLIN | (want_err ? POLLERR : 0);
    pfd.revents = 0;
    if (timeout_ms < 0)
        timeout_ms = 0;
    rc = poll(&pfd, 1, timeout_ms);
    if (rc > 0 && (pfd.revents & POLLNVAL)) {
        errno = EBADF;
        return -1;
    }
    if (rc > 0 && (pfd.revents & POLLHUP) &&
        !(pfd.revents & (POLLIN | POLLERR))) {
        errno = EIO;
        return -1;
    }
    if (rc > 0 && !want_err && (pfd.revents & POLLERR) &&
        !(pfd.revents & POLLIN)) {
        errno = EIO;
        return -1;
    }
    if (rc > 0 && !(pfd.revents & (POLLIN | POLLERR))) {
        errno = EIO;
        return -1;
    }
    if (rc > 0 && ready_err && want_err && (pfd.revents & POLLERR))
        *ready_err = 1;
    return rc;
#else
    fd_set          rfds, efds;
    struct timeval  tv;
    int             rc;

    if (ready_err)
        *ready_err = 0;
    if (fd < 0) {
        errno = EBADF;
        return -1;
    }
#ifndef WIN32
    if (fd >= FD_SETSIZE) {
        errno = EINVAL;
        return -1;
    }
#endif
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    if (want_err) {
        FD_ZERO(&efds);
        FD_SET(fd, &efds);
    }
    if (timeout_ms < 0)
        timeout_ms = 0;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    rc = select(fd + 1, &rfds, NULL, want_err ? &efds : NULL, &tv);
    if (rc > 0 && ready_err && want_err && FD_ISSET(fd, &efds))
        *ready_err = 1;
    return rc;
#endif
}

static unsigned long
_ping_add_sum_of_squares(unsigned long cur, unsigned long rtt)
{
    uint64_t        sq_sum;

    if (rtt > 0xffffffffULL)
        return 0xffffffffUL;
    sq_sum = (uint64_t) cur + (uint64_t) rtt * (uint64_t) rtt;
    return (unsigned long) (sq_sum > 0xffffffffULL ? 0xffffffffULL : sq_sum);
}

int
readable_timeo(int fd, int sec)
{
    int             timeout_ms;

    if (fd < 0)
        return -1;
    if (sec < 0)
        timeout_ms = 0;
    else if (sec > INT_MAX / 1000)
        timeout_ms = INT_MAX;
    else
        timeout_ms = sec * 1000;

    return _ping_wait_fd(fd, 0, timeout_ms, NULL);
}

static int
_ping_add_trap_var(netsnmp_variable_list **var_list,
                   oid *col, size_t col_len,
                   netsnmp_variable_list *vars,
                   u_char type, const void *val, size_t val_len)
{
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;

    memset(newoid, '\0', sizeof(newoid));
    header_complex_generate_oid(newoid, &newoid_len, col, col_len, vars);
    if (newoid_len == 0)
        return -1;
    return snmp_varlist_add_variable(var_list, newoid, newoid_len, type,
                                     val, val_len) ? 0 : -1;
}

/*
 * send trap 
 */
void
send_ping_trap(struct pingCtlTable_data *item,
               oid * trap_oid, size_t trap_oid_len)
{
    static oid      objid_snmptrap[] = { 1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0 };     /* snmpTrapIOD.0 */
    struct pingResultsTable_data *StorageTmp = NULL;
    netsnmp_variable_list *var_list = NULL, *vars = NULL;

    oid             pingCtlTargetAddressType[] =
        { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 3 };
    oid             pingCtlTargetAddress[] =
        { 1, 3, 6, 1, 2, 1, 80, 1, 2, 1, 4 };
    oid             pingResultsOperStatus[] =
        { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 1 };
    oid             pingResultsIpTargetAddressType[] =
        { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 2 };
    oid             pingResultsIpTargetAddress[] =
        { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 3 };
    oid             pingResultsMinRtt[] =
        { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 4 };
    oid             pingResultsMaxRtt[] =
        { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 5 };
    oid             pingResultsAverageRtt[] =
        { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 6 };
    oid             pingResultsProbeResponses[] =
        { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 7 };
    oid             pingResultsSendProbes[] =
        { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 8 };
    oid             pingResultsRttSumOfSquares[] =
        { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 9 };
    oid             pingResultsLastGoodProbe[] =
        { 1, 3, 6, 1, 2, 1, 80, 1, 3, 1, 10 };

    if (!item)
        return;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   item->pingCtlOwnerIndex,
                                   item->pingCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   item->pingCtlTestName,
                                   item->pingCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return;
    }
    StorageTmp = header_complex_get(pingResultsTableStorage, vars);
    if (!StorageTmp) {
        snmp_free_varbind(vars);
        return;
    }

    /*
     * snmpTrap oid 
     */
    if (!snmp_varlist_add_variable(&var_list, objid_snmptrap,
                                   OID_LENGTH(objid_snmptrap),
                                   ASN_OBJECT_ID, (const u_char *) trap_oid,
                                   trap_oid_len * sizeof(oid))) {
        snmp_free_varbind(vars);
        snmp_free_varbind(var_list);
        return;
    }

    if (_ping_add_trap_var(&var_list, pingCtlTargetAddressType,
                           OID_LENGTH(pingCtlTargetAddressType), vars,
                           ASN_INTEGER, &item->pingCtlTargetAddressType,
                           sizeof(item->pingCtlTargetAddressType)) < 0 ||
        _ping_add_trap_var(&var_list, pingCtlTargetAddress,
                           OID_LENGTH(pingCtlTargetAddress), vars,
                           ASN_OCTET_STR,
                           item->pingCtlTargetAddress ?
                           item->pingCtlTargetAddress : "",
                           item->pingCtlTargetAddress ?
                           item->pingCtlTargetAddressLen : 0) < 0 ||
        _ping_add_trap_var(&var_list, pingResultsOperStatus,
                           OID_LENGTH(pingResultsOperStatus), vars,
                           ASN_INTEGER, &StorageTmp->pingResultsOperStatus,
                           sizeof(StorageTmp->pingResultsOperStatus)) < 0 ||
        _ping_add_trap_var(&var_list, pingResultsIpTargetAddressType,
                           OID_LENGTH(pingResultsIpTargetAddressType), vars,
                           ASN_INTEGER,
                           &StorageTmp->pingResultsIpTargetAddressType,
                           sizeof(StorageTmp->pingResultsIpTargetAddressType)) < 0 ||
        _ping_add_trap_var(&var_list, pingResultsIpTargetAddress,
                           OID_LENGTH(pingResultsIpTargetAddress), vars,
                           ASN_OCTET_STR,
                           StorageTmp->pingResultsIpTargetAddress ?
                           StorageTmp->pingResultsIpTargetAddress : "",
                           StorageTmp->pingResultsIpTargetAddress ?
                           StorageTmp->pingResultsIpTargetAddressLen : 0) < 0 ||
        _ping_add_trap_var(&var_list, pingResultsMinRtt,
                           OID_LENGTH(pingResultsMinRtt), vars,
                           ASN_UNSIGNED, &StorageTmp->pingResultsMinRtt,
                           sizeof(StorageTmp->pingResultsMinRtt)) < 0 ||
        _ping_add_trap_var(&var_list, pingResultsMaxRtt,
                           OID_LENGTH(pingResultsMaxRtt), vars,
                           ASN_UNSIGNED, &StorageTmp->pingResultsMaxRtt,
                           sizeof(StorageTmp->pingResultsMaxRtt)) < 0 ||
        _ping_add_trap_var(&var_list, pingResultsAverageRtt,
                           OID_LENGTH(pingResultsAverageRtt), vars,
                           ASN_UNSIGNED, &StorageTmp->pingResultsAverageRtt,
                           sizeof(StorageTmp->pingResultsAverageRtt)) < 0 ||
        _ping_add_trap_var(&var_list, pingResultsProbeResponses,
                           OID_LENGTH(pingResultsProbeResponses), vars,
                           ASN_UNSIGNED,
                           &StorageTmp->pingResultsProbeResponses,
                           sizeof(StorageTmp->pingResultsProbeResponses)) < 0 ||
        _ping_add_trap_var(&var_list, pingResultsSendProbes,
                           OID_LENGTH(pingResultsSendProbes), vars,
                           ASN_UNSIGNED, &StorageTmp->pingResultsSendProbes,
                           sizeof(StorageTmp->pingResultsSendProbes)) < 0 ||
        _ping_add_trap_var(&var_list, pingResultsRttSumOfSquares,
                           OID_LENGTH(pingResultsRttSumOfSquares), vars,
                           ASN_UNSIGNED, &StorageTmp->pingResultsRttSumOfSquares,
                           sizeof(StorageTmp->pingResultsRttSumOfSquares)) < 0 ||
        _ping_add_trap_var(&var_list, pingResultsLastGoodProbe,
                           OID_LENGTH(pingResultsLastGoodProbe), vars,
                           ASN_OCTET_STR,
                           StorageTmp->pingResultsLastGoodProbe ?
                           StorageTmp->pingResultsLastGoodProbe :
                           (const u_char *) "",
                           StorageTmp->pingResultsLastGoodProbe ?
                           StorageTmp->pingResultsLastGoodProbeLen : 0) < 0) {
        snmp_free_varbind(vars);
        snmp_free_varbind(var_list);
        return;
    }

    /*
     * XXX: stuff based on event table 
     */

    DEBUGMSG(("pingTest:send_ping_trap", "success!\n"));

    send_v2trap(var_list);
    snmp_free_varbind(vars);
    vars = NULL;
    snmp_free_varbind(var_list);
    var_list = NULL;
}

static int
_ping_proc_v4_internal(char *ptr, ssize_t len, struct timeval *tvrecv,
                       time_t timep, struct pingCtlTable_data *item,
                       struct addrinfo *ai, int datalen,
                       unsigned long *minrtt, unsigned long *maxrtt,
                       uint64_t *sumrtt, unsigned long *averagertt,
                       unsigned long current_probe, int success_probe,
                       int fail_probe, int flag,
                       pid_t pid, int check_seq, int *matched)
{
    int             hlen1 = 0, icmplen = 0;
    unsigned long   rtt = 0;
    struct ip       ip_hdr;
    struct icmp     icmp_hdr;
    struct timeval  tvsend_val;
    struct pingResultsTable_data *StorageNew = NULL;
    unsigned char   trap_bits = 0;

    (void) ai;
    (void) datalen;
    (void) success_probe;
    (void) fail_probe;

    if (matched)
        *matched = 0;

    if (!item || !tvrecv || !minrtt || !maxrtt || !sumrtt || !averagertt)
        return SNMP_ERR_GENERR;

    if (item->pingCtlTrapGeneration && item->pingCtlTrapGenerationLen > 0)
        trap_bits = (unsigned char) item->pingCtlTrapGeneration[0];

    DEBUGMSGTL(("pingCtlTable", "proc_v4(flag = %d)\n", flag));

    if (flag == 0) {
        long long       diff_us;

        if (!ptr || len < (ssize_t) sizeof(struct ip)) {
            DEBUGMSGTL(("pingCtlTable", "packet len (%ld) < sizeof(struct ip)\n",
                        (long) len));
            return SNMP_ERR_BADVALUE;
        }
        memcpy(&ip_hdr, ptr, sizeof(ip_hdr));
        hlen1 = ip_hdr.ip_hl << 2;
        if (hlen1 < (int) sizeof(struct ip) || (ssize_t) hlen1 > len) {
            DEBUGMSGTL(("pingCtlTable", "invalid IP header len (%d)\n", hlen1));
            return SNMP_ERR_BADVALUE;
        }

        icmplen = (int) (len - hlen1);
        if (icmplen < 8) {
            DEBUGMSGTL(("pingCtlTable", "icmplen (%d) < 8\n", icmplen));
            return SNMP_ERR_BADVALUE;
        }

        memset(&icmp_hdr, 0, sizeof(icmp_hdr));
        memcpy(&icmp_hdr, ptr + hlen1, 8);

        DEBUGMSGTL(("pingCtlTable", "ICMP type = %d (%sa reply)\n",
                    icmp_hdr.icmp_type,
                    icmp_hdr.icmp_type == ICMP_ECHOREPLY ? "" : "not a "));

        if (icmp_hdr.icmp_type != ICMP_ECHOREPLY)
            return SNMP_ERR_NOERROR;

        if ((icmp_hdr.icmp_id & 0xffff) != (pid & 0xffff)) {
            DEBUGMSGTL(("pingCtlTable", "not a response to our ECHO_REQUEST\n"));
            return SNMP_ERR_NOERROR;
        }
        if (check_seq && icmp_hdr.icmp_seq != (u_short) current_probe) {
            DEBUGMSGTL(("pingCtlTable", "sequence mismatch (%u != %lu)\n",
                        (unsigned) icmp_hdr.icmp_seq, current_probe));
            return SNMP_ERR_NOERROR;
        }
        if (icmplen < (int) (8 + sizeof(struct timeval))) {
            DEBUGMSGTL(("pingCtlTable", "icmplen (%d) < %d\n", icmplen,
                        (int) (8 + sizeof(struct timeval))));
            return SNMP_ERR_BADVALUE;
        }

        memcpy(&tvsend_val, ptr + hlen1 + 8, sizeof(tvsend_val));
        if ((long long) tvsend_val.tv_sec < 0 ||
            (long long) tvsend_val.tv_usec < 0 ||
            (long long) tvsend_val.tv_usec >= 1000000LL ||
            (long long) tvsend_val.tv_sec > (long long) tvrecv->tv_sec ||
            ((long long) tvsend_val.tv_sec == (long long) tvrecv->tv_sec &&
             (long long) tvsend_val.tv_usec > (long long) tvrecv->tv_usec)) {
            diff_us = 0;
        } else {
            long long       sec_diff =
                (long long) tvrecv->tv_sec - (long long) tvsend_val.tv_sec;
            long long       usec_diff =
                (long long) tvrecv->tv_usec - (long long) tvsend_val.tv_usec;

            if (sec_diff > (LLONG_MAX - 1000000LL) / 1000000LL)
                diff_us = LLONG_MAX;
            else
                diff_us = sec_diff * 1000000LL + usec_diff;
        }
        if ((double) diff_us / 1000.0 >= (double) ULONG_MAX)
            rtt = ULONG_MAX;
        else
            rtt = round_double((double) diff_us / 1000.0);

        StorageNew = _ping_get_results(item);
        if (!StorageNew) {
            DEBUGMSGTL(("pingCtlTable", "StorageNew == NULL\n"));
            return SNMP_ERR_NOSUCHNAME;
        }

        if (matched)
            *matched = 1;
        item->fail_series = 0;
        item->probe_failed = 0;

        if (StorageNew->pingResultsProbeResponses == 0) {
            *averagertt = rtt;
            *minrtt = rtt;
            *maxrtt = rtt;
            *sumrtt = (uint64_t) rtt;
        } else {
            if (rtt < *minrtt)
                *minrtt = rtt;
            if (rtt > *maxrtt)
                *maxrtt = rtt;
            if (*sumrtt <= UINT64_MAX - (uint64_t) rtt)
                *sumrtt += (uint64_t) rtt;
            else
                *sumrtt = UINT64_MAX;
            if (StorageNew->pingResultsProbeResponses < ULONG_MAX)
                *averagertt =
                    round_double((double) (*sumrtt) /
                                 (double) (StorageNew->pingResultsProbeResponses +
                                           1));
        }

        StorageNew->pingResultsMinRtt = *minrtt;
        StorageNew->pingResultsMaxRtt = *maxrtt;
        StorageNew->pingResultsAverageRtt = *averagertt;
        if (StorageNew->pingResultsProbeResponses < ULONG_MAX)
            StorageNew->pingResultsProbeResponses =
                StorageNew->pingResultsProbeResponses + 1;
        if (StorageNew->pingResultsSendProbes < ULONG_MAX)
            StorageNew->pingResultsSendProbes =
                StorageNew->pingResultsSendProbes + 1;
        StorageNew->pingResultsRttSumOfSquares =
            _ping_add_sum_of_squares(StorageNew->pingResultsRttSumOfSquares,
                                     rtt);

        StorageNew->pingResultsLastGoodProbe_time = timep;
        free(StorageNew->pingResultsLastGoodProbe);
        {
            u_char         *dt =
                date_n_time(&timep, &StorageNew->pingResultsLastGoodProbeLen);

            StorageNew->pingResultsLastGoodProbe =
                (dt && StorageNew->pingResultsLastGoodProbeLen > 0) ?
                netsnmp_memdup(dt, StorageNew->pingResultsLastGoodProbeLen) :
                NULL;
            if (!StorageNew->pingResultsLastGoodProbe)
                StorageNew->pingResultsLastGoodProbeLen = 0;
        }

        _ping_record_history_row(item, rtt, 1, 0, timep);
    } else if (flag == 1) {
        if (item->fail_series == 0)
            item->probe_failed = 1;
        else
            item->probe_failed = item->probe_failed + 1;
        item->fail_series = 1;
        item->test_failed = item->test_failed + 1;

        StorageNew = _ping_get_results(item);
        if (!StorageNew)
            return SNMP_ERR_NOSUCHNAME;

        if (StorageNew->pingResultsSendProbes < ULONG_MAX)
            StorageNew->pingResultsSendProbes =
                StorageNew->pingResultsSendProbes + 1;

        _ping_record_history_row(item, item->pingCtlTimeOut * 1000, 4, 1,
                                 timep);

        if ((trap_bits & PINGTRAPGENERATION_PROBEFAILED) != 0) {
            if (item->probe_failed > 0 &&
                (unsigned long) item->probe_failed >=
                item->pingCtlTrapProbeFailureFilter) {
                send_ping_trap(item, pingProbeFailed,
                               OID_LENGTH(pingProbeFailed));
                item->probe_failed = 0;
            }
        }
    }

    if (item->pingCtlProbeCount > 0 &&
        current_probe == item->pingCtlProbeCount) {
        if (item->pingCtlFrequency == 0)
            modify_ResultsOper(item, 3);
        if ((trap_bits & PINGTRAPGENERATION_TESTCOMPLETED) != 0)
            send_ping_trap(item, pingTestCompleted,
                           OID_LENGTH(pingTestCompleted));
        if ((trap_bits & PINGTRAPGENERATION_TESTFAILED) != 0) {
            if (item->test_failed > 0 &&
                (unsigned long) item->test_failed >=
                item->pingCtlTrapTestFailureFilter)
                send_ping_trap(item, pingTestFailed,
                               OID_LENGTH(pingTestFailed));
        }

        item->fail_series = 0;
        item->probe_failed = 0;
        item->test_failed = 0;
    }
    return SNMP_ERR_NOERROR;
}

static int
_ping_record_failed_probe(struct pingCtlTable_data *item,
                          unsigned char trap_bits, unsigned long response,
                          long status, long last_rc, time_t timep);
static void
_ping_finish_test(struct pingCtlTable_data *item, unsigned char trap_bits);

static int
_ping_send_fail_status(int err)
{
    return (err == ENETUNREACH || err == EHOSTUNREACH) ? 6 : 3;
}

void
readloop(struct pingCtlTable_data *item, struct addrinfo *ai, int datalen,
         unsigned long *minrtt, unsigned long *maxrtt,
         unsigned long *averagertt, pid_t pid)
{
    char           *recvbuf = NULL;
    char           *sendbuf = NULL;
    size_t          send_sz, recv_sz;
    struct sockaddr_storage recvaddr;
    int             nsent = 1;
    socklen_t       len;
    ssize_t         n;
    struct timeval  tval;
    int             sockfd;
    unsigned long   current_probe_temp;
    int             success_probe = 0;
    int             fail_probe = 0;
    uint64_t        sumrtt = 0;
    struct timeval  tv;
    const struct in_addr *target_in = NULL;
    int             check_src = 0;
    int             row_gone = 0;

    if (!item || !ai || !ai->ai_addr || !minrtt || !maxrtt || !averagertt ||
        ai->ai_addrlen > sizeof(recvaddr))
        return;

    *minrtt = 0;
    *maxrtt = 0;
    *averagertt = 0;

    if (datalen < (int) sizeof(struct timeval))
        datalen = (int) sizeof(struct timeval);
    if (datalen > 65507)
        datalen = 65507;

    send_sz = (size_t) datalen + 8;
    recv_sz = (size_t) datalen + 128;
    if (recv_sz < BUFSIZE)
        recv_sz = BUFSIZE;
    sendbuf = calloc(1, send_sz);
    recvbuf = calloc(1, recv_sz);
    if (!sendbuf || !recvbuf) {
        free(sendbuf);
        free(recvbuf);
        return;
    }

    if (ai->ai_addr->sa_family == AF_INET &&
        ai->ai_addrlen >= (socklen_t) sizeof(struct sockaddr_in)) {
        target_in = &((const struct sockaddr_in *) ai->ai_addr)->sin_addr;
        check_src = !IN_MULTICAST(ntohl(target_in->s_addr)) &&
            ntohl(target_in->s_addr) != INADDR_BROADCAST;
    }

    sockfd = socket(ai->ai_addr->sa_family, SOCK_RAW, IPPROTO_ICMP);
    if (sockfd < 0) {
        snmp_log_perror("pingCtlTable: failed to create socket");
        free(sendbuf);
        free(recvbuf);
        return;
    }
    _ping_set_nonblock_recv(sockfd);

    memset(rcvd_tbl, 0, sizeof(rcvd_tbl));
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    for (current_probe_temp = 1;
         current_probe_temp <= item->pingCtlProbeCount && !exiting;
         current_probe_temp++) {
        time_t          timep;
        struct timeval  deadline, now;
        int             matched = 0;
        int             sent_ok = 0;
        int             send_err = 0;

        errno = 0;
        if (send_v4(datalen, pid, nsent, sockfd, sendbuf, ai->ai_addr,
                    ai->ai_addrlen, (const u_char *) item->pingCtlDataFill,
                    item->pingCtlDataFillLen) == 0) {
            sent_ok = 1;
            netsnmp_get_monotonic_clock(&deadline);
            deadline.tv_sec += item->pingCtlTimeOut;

            for (;;) {
                long long       rem_ms;
                int             poll_rc;

                if (exiting)
                    break;

                netsnmp_get_monotonic_clock(&now);
                rem_ms = ((long long) deadline.tv_sec -
                          (long long) now.tv_sec) * 1000LL +
                    ((long long) deadline.tv_usec -
                     (long long) now.tv_usec) / 1000LL;
                if (rem_ms <= 0)
                    break;

                poll_rc = _ping_wait_fd(sockfd, 0,
                                        rem_ms > INT_MAX ? INT_MAX :
                                        (int) rem_ms, NULL);
                if (poll_rc < 0) {
                    if (errno == EINTR && !exiting)
                        continue;
                    send_err = errno ? errno : EIO;
                    sent_ok = 0;
                    break;
                }
                if (poll_rc == 0)
                    break;

                len = sizeof(recvaddr);
                n = recvfrom(sockfd, recvbuf, recv_sz, PING_MSG_DONTWAIT,
                             (struct sockaddr *) &recvaddr, &len);
                if (n < 0) {
                    if (errno == EINTR || errno == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                        || errno == EWOULDBLOCK
#endif
                        )
                        continue;
                    send_err = errno ? errno : EIO;
                    sent_ok = 0;
                    break;
                }
                if (check_src) {
                    const struct sockaddr_in *from_in =
                        (const struct sockaddr_in *) &recvaddr;

                    if (len < (socklen_t) sizeof(struct sockaddr_in) ||
                        from_in->sin_family != AF_INET ||
                        from_in->sin_addr.s_addr != target_in->s_addr)
                        continue;
                }

                netsnmp_get_monotonic_clock(&tval);
                time(&timep);
                if (_ping_proc_v4_internal(recvbuf, n, &tval, timep, item, ai,
                                           datalen, minrtt, maxrtt, &sumrtt,
                                           averagertt, current_probe_temp,
                                           success_probe + 1, fail_probe, 0,
                                           pid, 1, &matched) ==
                    SNMP_ERR_NOSUCHNAME) {
                    row_gone = 1;
                    break;
                }
                if (matched) {
                    success_probe++;
                    break;
                }
            }
        } else {
            send_err = errno ? errno : EIO;
        }

        if (row_gone)
            break;
        if (!sent_ok && !exiting) {
            unsigned char   trap_bits = 0;

            fail_probe++;
            time(&timep);
            if (item->pingCtlTrapGeneration &&
                item->pingCtlTrapGenerationLen > 0)
                trap_bits = (unsigned char) item->pingCtlTrapGeneration[0];
            if (_ping_record_failed_probe(item, trap_bits, 0,
                                          _ping_send_fail_status(send_err),
                                          send_err, timep) < 0)
                break;
            if (item->pingCtlProbeCount > 0 &&
                current_probe_temp == item->pingCtlProbeCount) {
                _ping_finish_test(item, trap_bits);
                item->fail_series = 0;
                item->probe_failed = 0;
                item->test_failed = 0;
            }
        } else if (!matched && !exiting) {
            fail_probe++;
            netsnmp_get_monotonic_clock(&tval);
            time(&timep);
            if (_ping_proc_v4_internal(recvbuf, -1, &tval, timep, item, ai,
                                       datalen, minrtt, maxrtt, &sumrtt,
                                       averagertt, current_probe_temp,
                                       success_probe, fail_probe, 1, pid, 1,
                                       NULL) == SNMP_ERR_NOSUCHNAME)
                break;
        }
        nsent++;
    }
    close(sockfd);
    free(sendbuf);
    free(recvbuf);
}

unsigned long
round_double(double number)
{
    if (number <= 0.0)
        return 0;
    if (number >= (double) ULONG_MAX - 0.5)
        return ULONG_MAX;
    return (unsigned long) (number + 0.5);
}

int
proc_v4(char *ptr, ssize_t len, struct timeval *tvrecv, time_t timep,
        struct pingCtlTable_data *item, struct addrinfo *ai, int datalen,
        unsigned long *minrtt, unsigned long *maxrtt,
        uint64_t *sumrtt, unsigned long *averagertt,
        unsigned long current_probe, int success_probe, int fail_probe,
        int flag, pid_t pid)
{
    return _ping_proc_v4_internal(ptr, len, tvrecv, timep, item, ai, datalen,
                                  minrtt, maxrtt, sumrtt, averagertt,
                                  current_probe, success_probe, fail_probe,
                                  flag, pid, 0, NULL);
}



int
send_v4(int datalen, pid_t pid, int nsent, int sockfd, char *sendbuf,
        const struct sockaddr *sasend, socklen_t salen,
        const u_char *fill, size_t fill_len)
{
    int             len;
    struct icmp     icmp_hdr;
    struct timeval  now_tv;
    size_t          off;
    ssize_t         sent;

    if (!sendbuf || !sasend || sockfd < 0) {
        errno = EINVAL;
        return -1;
    }

    if (datalen < (int) sizeof(struct timeval))
        datalen = (int) sizeof(struct timeval);
    if (datalen > 65507)
        datalen = 65507;

    memset(&icmp_hdr, 0, sizeof(icmp_hdr));
    icmp_hdr.icmp_type = ICMP_ECHO;
    icmp_hdr.icmp_code = 0;
    icmp_hdr.icmp_id = (u_short) pid;
    icmp_hdr.icmp_seq = (u_short) nsent;
    icmp_hdr.icmp_cksum = 0;
    memcpy(sendbuf, &icmp_hdr, 8);
    netsnmp_get_monotonic_clock(&now_tv);
    memcpy(sendbuf + 8, &now_tv, sizeof(now_tv));

    if (fill && fill_len > 0 && (size_t) datalen > sizeof(now_tv)) {
        for (off = sizeof(now_tv); off < (size_t) datalen; off++)
            sendbuf[8 + off] = (char) fill[(off - sizeof(now_tv)) % fill_len];
    }

    len = 8 + datalen;          /* checksum ICMP header and data */
    icmp_hdr.icmp_cksum = _ping_in_cksum(sendbuf, len);
    memcpy(sendbuf, &icmp_hdr, 8);

    sent = sendto(sockfd, sendbuf, len, 0, sasend, salen);
    if (sent < 0 || sent != len) {
        int save_errno = sent < 0 ? errno : EMSGSIZE;

        if (sent < 0)
            snmp_log_perror("pingCtlTable: sendto");
        errno = save_errno;
        return -1;
    }
    return 0;
}


#ifdef NETSNMP_ENABLE_IPV6
static void
_ping_run_v6(struct pingCtlTable_data *item,
             const struct sockaddr_in6 *resolved, long *fail_status)
{
    int             hold = 0, packlen = 0;
    uint8_t        *packet = NULL;
    char           *target = NULL;
    struct sockaddr_in6 firsthop;
    int             socket_errno = 0;
    struct icmp6_filter filter;
    int             err = 0;

    int             icmp_sock = -1;
    int             uid = 0;
    struct sockaddr_in6 source;
    int             preload = 0;
    unsigned char   cmsgbuf[4096];
    int             cmsglen = 0;
    struct sockaddr_in6 whereto;    /* who to ping */
    int             options = 0;
    char           *hostname = NULL;
    char           *device = NULL;
    int             interval = 1000;        /* interval between packets (msec) */
#ifdef IPV6_MTU_DISCOVER
    int             pmtudisc = -1;
#endif
    int             datalen = DEFDATALEN;
    int             timing = 0;     /* flag to do timing */
    int             working_recverr = 0;
    uint32_t        flowlabel = 0;

    int             ident = 0;      /* process id to identify our packets */
    u_char         *outpack = NULL;
    struct timeval  start_time;
    int             screen_width = INT_MAX;
    int             deadline = 0;   /* time to die */
    int             timeout = 0;

    timeout = item->pingCtlTimeOut;
    if (item->pingCtlDataSize == 0)
        datalen = DEFDATALEN;
    else if (item->pingCtlDataSize < sizeof(struct timeval))
        datalen = (int) sizeof(struct timeval);
    else if (item->pingCtlDataSize > 65487UL)
        datalen = 65487;
    else
        datalen = (int) item->pingCtlDataSize;

    memset(&source, 0, sizeof(source));
    memset(cmsgbuf, 0, sizeof(cmsgbuf));
    memset(rcvd_tbl, 0, sizeof(rcvd_tbl));
    uid = getuid();

    source.sin6_family = AF_INET6;
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
    source.sin6_len = sizeof(source);
#endif
    memset(&firsthop, 0, sizeof(firsthop));
    firsthop.sin6_family = AF_INET6;
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
    firsthop.sin6_len = sizeof(firsthop);
#endif
    preload = 1;

    target = item->pingCtlTargetAddress;
    if (!target || target[0] == '\0') {
        if (fail_status)
            *fail_status = 5;
        snmp_log(LOG_ERR, "pingCtlTable: empty IPv6 target address\n");
        goto out_v6;
    }

    memset(&whereto, 0, sizeof(struct sockaddr_in6));
    whereto.sin6_family = AF_INET6;
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
    whereto.sin6_len = sizeof(whereto);
#endif
    whereto.sin6_port = htons(IPPROTO_ICMPV6);

    if (resolved != NULL) {
        whereto = *resolved;
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
        whereto.sin6_len = sizeof(whereto);
#endif
        whereto.sin6_port = htons(IPPROTO_ICMPV6);
    } else if (inet_pton(AF_INET6, target, &whereto.sin6_addr) <= 0) {
        struct addrinfo *ai6 = host_serv(target, NULL, AF_INET6, 0);

        if (ai6 == NULL || !ai6->ai_addr ||
            ai6->ai_addrlen < (socklen_t) sizeof(struct sockaddr_in6)) {
            snmp_log(LOG_ERR, "pingCtlTable: unknown IPv6 host %s\n", target);
            if (fail_status)
                *fail_status = 5;       /* unknownDestinationAddress(5) */
            if (ai6)
                freeaddrinfo(ai6);
            goto out_v6;
        }
        memcpy(&whereto.sin6_addr,
               &((const struct sockaddr_in6 *) ai6->ai_addr)->sin6_addr, 16);
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
        whereto.sin6_scope_id =
            ((const struct sockaddr_in6 *) ai6->ai_addr)->sin6_scope_id;
#endif
        freeaddrinfo(ai6);
    }
    options |= F_NUMERIC;
    if (ipv6_addr_any(&firsthop.sin6_addr)) {
        memcpy(&firsthop.sin6_addr, &whereto.sin6_addr, 16);
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
        firsthop.sin6_scope_id = whereto.sin6_scope_id;
#endif
    }

    hostname = target;

    if (ipv6_addr_any(&source.sin6_addr)) {
        socklen_t       alen;
        int             probe_fd = socket(AF_INET6, SOCK_DGRAM, 0);

        if (probe_fd < 0) {
            snmp_log_perror("pingCtlTable: IPv6 datagram socket creation");
            goto out_v6;
        }
        if (device) {
#ifdef SO_BINDTODEVICE
            if (setsockopt
                (probe_fd, SOL_SOCKET, SO_BINDTODEVICE, device,
                 strlen(device) + 1) == -1) {
#endif
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
                if (((firsthop.sin6_addr.s6_addr[0] == 0xfe) &&
                     ((firsthop.sin6_addr.s6_addr[1] & 0xc0) == 0x80)) ||
                    (firsthop.sin6_addr.s6_addr[0] == 0xff &&
                     firsthop.sin6_addr.s6_addr[1] == 0x02)) {
                    unsigned int ifidx = 0;

# ifdef HAVE_IF_NAMETOINDEX
                    ifidx = if_nametoindex(device);
# elif defined(__linux__) && defined(SIOCGIFINDEX)
                    {
                        struct ifreq ifr;

                        memset(&ifr, 0, sizeof(ifr));
                        strlcpy(ifr.ifr_name, device, sizeof(ifr.ifr_name));
                        if (ioctl(probe_fd, SIOCGIFINDEX, &ifr) >= 0)
                            ifidx = (unsigned int) ifr.ifr_ifindex;
                    }
# endif
                    if (ifidx == 0) {
                        snmp_log(LOG_ERR, "ping: unknown iface %s\n",
                                 device);
                        close(probe_fd);
                        goto out_v6;
                    }
                    firsthop.sin6_scope_id = ifidx;
                }
#endif /* HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID */
#ifdef SO_BINDTODEVICE
            }
#endif
        }
        firsthop.sin6_port = htons(1025);
        if (connect
            (probe_fd, (struct sockaddr *) &firsthop,
             sizeof(firsthop)) == -1) {
            int save_errno = errno;

            if (fail_status)
                *fail_status = _ping_send_fail_status(save_errno);
            errno = save_errno;
            snmp_log_perror("pingCtlTable: IPv6 probe connect");
            close(probe_fd);
            goto out_v6;
        }
        alen = sizeof(source);
        if (getsockname(probe_fd, (struct sockaddr *) &source, &alen)
            == -1) {
            snmp_log_perror("pingCtlTable: IPv6 getsockname");
            close(probe_fd);
            goto out_v6;
        }
        source.sin6_port = 0;
        close(probe_fd);
    }

    icmp_sock = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    socket_errno = errno;
    if (icmp_sock < 0) {
        errno = socket_errno;
        snmp_log_perror("pingCtlTable: icmpv6 open socket");
        goto out_v6;
    }
    _ping_set_nonblock_recv(icmp_sock);

    if (whereto.sin6_addr.s6_addr[0] == 0xff) {
        if (uid) {
            if (interval < 1000) {
                snmp_log(LOG_ERR,
                         "ping: multicast ping with too short interval.\n");
                goto out_v6;
            }
#if defined(IPV6_MTU_DISCOVER) && defined(IPV6_PMTUDISC_DO)
            if (pmtudisc >= 0 && pmtudisc != IPV6_PMTUDISC_DO) {
                snmp_log(LOG_ERR,
                         "ping: multicast ping does not fragment.\n");
                goto out_v6;
            }
#endif
        }
#if defined(IPV6_MTU_DISCOVER) && defined(IPV6_PMTUDISC_DO)
        if (pmtudisc < 0)
            pmtudisc = IPV6_PMTUDISC_DO;
#endif
    }

#if defined(IPV6_MTU_DISCOVER)
    if (pmtudisc >= 0) {
        if (setsockopt
            (icmp_sock, SOL_IPV6, IPV6_MTU_DISCOVER, &pmtudisc,
             sizeof(pmtudisc)) == -1) {
            snmp_log_perror("ping: IPV6_MTU_DISCOVER");
            goto out_v6;
        }
    }
#endif
    if (bind(icmp_sock, (struct sockaddr *) &source, sizeof(source)) == -1) {
        snmp_log_perror("ping: bind icmp socket");
        goto out_v6;
    }
    if ((size_t) datalen >= sizeof(struct timeval))
        timing = 1;
    packlen = datalen + 8 + 4096 + 40 + 8;  /* 4096 for rthdr */
    if (!(packet = (uint8_t *) malloc((u_int) packlen))) {
        snmp_log(LOG_ERR, "ping: out of memory.\n");
        goto out_v6;
    }

#if defined(IPV6_RECVERR) && defined(MSG_ERRQUEUE) && defined(SO_EE_ORIGIN_ICMP6)
    working_recverr = 1;
    hold = 1;
    if (setsockopt
        (icmp_sock, SOL_IPV6, IPV6_RECVERR, (char *) &hold, sizeof(hold))) {
        DEBUGMSGTL(("pingCtlTable",
                    "WARNING: kernel lacks IPV6_RECVERR support.\n"));
        working_recverr = 0;
    }
#else
    working_recverr = 0;
#endif

    hold = datalen + 8;
    hold += ((hold + 511) / 512) * (40 + 16 + 64 + 160);
    sock_setbufs(icmp_sock, hold, preload);

    /*
     * select icmp echo reply as icmp type to receive
     */
    ICMPV6_FILTER_SETBLOCKALL(&filter);

    if (!working_recverr) {
        ICMPV6_FILTER_SETPASS(ICMP6_DST_UNREACH, &filter);
        ICMPV6_FILTER_SETPASS(ICMP6_PACKET_TOO_BIG, &filter);
        ICMPV6_FILTER_SETPASS(ICMP6_TIME_EXCEEDED, &filter);
        ICMPV6_FILTER_SETPASS(ICMP6_PARAM_PROB, &filter);
    }

    ICMPV6_FILTER_SETPASS(ICMP6_ECHO_REPLY, &filter);

    err = setsockopt(icmp_sock, SOL_ICMPV6, ICMP6_FILTER, &filter,
                     sizeof(struct icmp6_filter));

    if (err < 0) {
        snmp_log_perror("setsockopt(ICMP6_FILTER)");
        goto out_v6;
    }

    {
#if defined(IPV6_RECVHOPLIMIT) || defined(IPV6_HOPLIMIT)
        int             on = 1;
#endif
        int             res = 0;

#ifdef IPV6_RECVHOPLIMIT
        res = setsockopt(icmp_sock, IPPROTO_IPV6, IPV6_RECVHOPLIMIT,
                         &on, sizeof(on));
#elif defined(IPV6_HOPLIMIT)
        res = setsockopt(icmp_sock, IPPROTO_IPV6, IPV6_HOPLIMIT,
                         &on, sizeof(on));
#endif
        if (res < 0) {
            snmp_log_perror("can't receive hop limit");
            goto out_v6;
        }
    }

    DEBUGMSGTL(("pingCtlTable", "PING %s(%s) ", hostname,
                pr_addr(&whereto.sin6_addr, options)));
    if (flowlabel)
        DEBUGMSGTL(("pingCtlTable", ", flow 0x%05x, ",
                    (unsigned) ntohl(flowlabel)));
    if (device || (options & F_NUMERIC)) {
        DEBUGMSGTL(("pingCtlTable", "from %s %s: ",
                    pr_addr_n(&source.sin6_addr), device ? device : ""));
    }
    DEBUGMSGTL(("pingCtlTable", "%d data bytes\n", datalen));

    outpack = calloc(1, MAX_PACKET);
    if (!outpack) {
        snmp_log(LOG_ERR, "ping: out of memory.\n");
        goto out_v6;
    }

    if (item->pingCtlDataFill && item->pingCtlDataFillLen > 0) {
        int             i;

        options |= F_PINGFILLED;
        for (i = 0; i < datalen; i++)
            outpack[8 + i] =
                (u_char) item->pingCtlDataFill[i % item->pingCtlDataFillLen];
    }

    setup(icmp_sock, options, uid, timeout, preload, interval, datalen,
          (char *) outpack, &ident, &start_time, &screen_width, &deadline);

    main_loop(item, icmp_sock, preload, packet, packlen, cmsglen,
              (char *) cmsgbuf, &whereto, options, uid, hostname,
              interval, datalen, timing, working_recverr,
              (char *) outpack, &ident, &start_time, &screen_width,
              &deadline);

out_v6:
    if (icmp_sock >= 0)
        close(icmp_sock);
    free(packet);
    free(outpack);
}
#endif /* NETSNMP_ENABLE_IPV6 */

static int
_ping_record_failed_probe(struct pingCtlTable_data *item,
                          unsigned char trap_bits, unsigned long response,
                          long status, long last_rc, time_t timep)
{
    struct pingResultsTable_data *StorageNew;

    if (item->fail_series == 0)
        item->probe_failed = 1;
    else
        item->probe_failed = item->probe_failed + 1;
    item->fail_series = 1;
    item->test_failed = item->test_failed + 1;

    StorageNew = _ping_get_results(item);
    if (!StorageNew)
        return -1;

    if (StorageNew->pingResultsSendProbes < ULONG_MAX)
        StorageNew->pingResultsSendProbes =
            StorageNew->pingResultsSendProbes + 1;

    _ping_record_history_row(item, response, status, last_rc, timep);
    if ((trap_bits & PINGTRAPGENERATION_PROBEFAILED) != 0) {
        if (item->probe_failed > 0 &&
            (unsigned long) item->probe_failed >=
            item->pingCtlTrapProbeFailureFilter) {
            send_ping_trap(item, pingProbeFailed,
                           OID_LENGTH(pingProbeFailed));
            item->probe_failed = 0;
        }
    }
    return 0;
}

/* Updates the operational status and sends notifications after a test */
static void
_ping_finish_test(struct pingCtlTable_data *item, unsigned char trap_bits)
{
    if (item->pingCtlFrequency == 0)
        modify_ResultsOper(item, 3);
    if ((trap_bits & PINGTRAPGENERATION_TESTCOMPLETED) != 0)
        send_ping_trap(item, pingTestCompleted,
                       OID_LENGTH(pingTestCompleted));
    if ((trap_bits & PINGTRAPGENERATION_TESTFAILED) != 0) {
        if (item->test_failed > 0 &&
            (unsigned long) item->test_failed >=
            item->pingCtlTrapTestFailureFilter)
            send_ping_trap(item, pingTestFailed,
                           OID_LENGTH(pingTestFailed));
    }
}

/*
 * Makes all probes of a test fail, e.g. because the target address could not
 * be resolved or because there is no route to the target.
 */
static void
_ping_fail_test(struct pingCtlTable_data *item, long status)
{
    unsigned char   trap_bits = 0;
    unsigned long   i;

    if (item->pingCtlTrapGeneration && item->pingCtlTrapGenerationLen > 0)
        trap_bits = (unsigned char) item->pingCtlTrapGeneration[0];
    for (i = 0; i < item->pingCtlProbeCount; i++)
        if (_ping_record_failed_probe(item, trap_bits, 0, status, 0,
                                      time(NULL)) < 0)
            return;
    _ping_finish_test(item, trap_bits);
    item->fail_series = 0;
    item->probe_failed = 0;
    item->test_failed = 0;
}

void
run_ping(unsigned int clientreg, void *clientarg)
/* run_ping(struct pingCtlTable_data *item) */
{
    struct pingCtlTable_data *item = clientarg;
    struct pingResultsTable_data *StorageNew = NULL;
    long            fail_status = 3;    /* internalError(3) */

    (void) clientreg;

    if (!item || exiting || item->in_progress)
        return;
    if (clientreg != 0 && item->timer_id == clientreg)
        item->timer_id = 0;
    else if (item->pingCtlFrequency == 0 && item->timer_id != 0) {
        snmp_alarm_unregister(item->timer_id);
        item->timer_id = 0;
    }

    if (clientreg != 0 &&
        (item->pingCtlRowStatus != RS_ACTIVE ||
         item->pingCtlAdminStatus != 1))
        return;

    item->in_progress = 1;
    item->probe_failed = 0;
    item->test_failed = 0;
    item->fail_series = 0;

    StorageNew = _ping_get_results(item);
    if (!StorageNew) {
        item->in_progress = 0;
        return;
    }

    StorageNew->pingResultsMinRtt = 0;
    StorageNew->pingResultsMaxRtt = 0;
    StorageNew->pingResultsAverageRtt = 0;
    StorageNew->pingResultsSendProbes = 0;
    StorageNew->pingResultsProbeResponses = 0;
    StorageNew->pingResultsRttSumOfSquares = 0;

    if (item->pingCtlTargetAddressType == 1
        || item->pingCtlTargetAddressType == 16) {
        char           *host = NULL;
        pid_t           pid;    /* our PID */
        int             datalen;
        int             family;
        unsigned long  *minrtt = NULL;
        unsigned long  *maxrtt = NULL;
        unsigned long  *averagertt = NULL;
        struct addrinfo *ai = NULL;

        if (item->pingCtlDataSize == 0)
            datalen = 56;
        else if (item->pingCtlDataSize < sizeof(struct timeval))
            datalen = (int) sizeof(struct timeval);
        else if (item->pingCtlDataSize > 65507UL)
            datalen = 65507;
        else
            datalen = (int) item->pingCtlDataSize;

        minrtt = calloc(1, sizeof(unsigned long));
        maxrtt = calloc(1, sizeof(unsigned long));
        averagertt = calloc(1, sizeof(unsigned long));
        if (!minrtt || !maxrtt || !averagertt) {
            SNMP_FREE(minrtt);
            SNMP_FREE(maxrtt);
            SNMP_FREE(averagertt);
            item->in_progress = 0;
            return;
        }
        host = item->pingCtlTargetAddress;
        /* ICMP echo identifiers are 16 bits; system PIDs may be wider. */
        pid = getpid() & 0xffff;

#ifdef NETSNMP_ENABLE_IPV6
        family = (item->pingCtlTargetAddressType == 1) ? AF_INET : AF_UNSPEC;
#else
        family = AF_INET;
#endif
        ai = (host && host[0] != '\0') ? host_serv(host, NULL, family, 0) : NULL;

        if (ai && ai->ai_family == AF_INET) {
            const char *addrstr = sock_ntop_host(ai->ai_addr, ai->ai_addrlen);

            DEBUGMSGTL(("pingCtlTable", "PING %s (%s): %d data bytes\n",
                        ai->ai_canonname ? ai->ai_canonname : host,
                        addrstr ? addrstr : "?", datalen));
            readloop(item, ai, datalen, minrtt, maxrtt, averagertt, pid);
#ifdef NETSNMP_ENABLE_IPV6
        } else if (ai && ai->ai_family == AF_INET6 && ai->ai_addr &&
                   ai->ai_addrlen >= (socklen_t) sizeof(struct sockaddr_in6)) {
            _ping_run_v6(item, (const struct sockaddr_in6 *) ai->ai_addr,
                         &fail_status);
#endif
        } else if (ai) {
            snmp_log(LOG_ERR, "unknown address family %d\n", ai->ai_family);
        } else {
            snmp_log(LOG_ERR, "PING: name resolution for %s failed.\n",
                     host ? host : "");
            fail_status = 5;            /* unknownDestinationAddress(5) */
        }

        SNMP_FREE(minrtt);
        SNMP_FREE(maxrtt);
        SNMP_FREE(averagertt);
        if (ai)
            freeaddrinfo(ai);
    }
#ifdef NETSNMP_ENABLE_IPV6
    else if (item->pingCtlTargetAddressType == 2) {
        _ping_run_v6(item, NULL, &fail_status);
    }
#endif
    /* Report a test that ended before the first probe as a failure. */
    StorageNew = _ping_get_results(item);
    if (!exiting && item->pingCtlProbeCount > 0 && StorageNew &&
        StorageNew->pingResultsSendProbes == 0)
        _ping_fail_test(item, fail_status);
    if (item->pingCtlFrequency == 0)
        modify_ResultsOper(item, 3);
    item->in_progress = 0;
    if (clientreg != 0 && !exiting && item->pingCtlFrequency != 0 &&
        item->pingCtlRowStatus == RS_ACTIVE &&
        item->pingCtlAdminStatus == 1 && item->timer_id == 0) {
        item->timer_id =
            snmp_alarm_register(item->pingCtlFrequency, 0, run_ping, item);
    }
    return;
}

void
init_resultsTable(struct pingCtlTable_data *item)
{
    struct pingResultsTable_data *StorageTmp = NULL;
    struct pingResultsTable_data *StorageNew = NULL;
    struct addrinfo *ai = NULL;
    char           *host = NULL;
    char           *ip_addr = NULL;
    long            ip_type = 0;

    if (!item)
        return;

    host = item->pingCtlTargetAddress;
    if ((item->pingCtlTargetAddressType == 1 ||
         item->pingCtlTargetAddressType == 16) && host && host[0] != '\0') {
        const char     *str;
        int             family;

#ifdef NETSNMP_ENABLE_IPV6
        family = (item->pingCtlTargetAddressType == 1) ? AF_INET : AF_UNSPEC;
#else
        family = AF_INET;
#endif
        ai = host_serv(host, NULL, family, 0);
        if (ai) {
            ip_type = (ai->ai_family == AF_INET6) ? 2 : 1;
            str = sock_ntop_host(ai->ai_addr, ai->ai_addrlen);
            ip_addr = strdup(str ? str : "");
        } else {
            ip_type = 0;
            ip_addr = strdup("");
        }
#ifdef NETSNMP_ENABLE_IPV6
    } else if (item->pingCtlTargetAddressType == 2 && host && host[0] != '\0') {
        struct in6_addr addr6;

        if (inet_pton(AF_INET6, host, &addr6) > 0) {
            ip_type = 2;
            ip_addr = strdup(host);
        } else {
            ai = host_serv(host, NULL, AF_INET6, 0);
            if (ai && ai->ai_addr &&
                ai->ai_addrlen >= (socklen_t) sizeof(struct sockaddr_in6)) {
                const char *hostname = sock_ntop_host(ai->ai_addr, ai->ai_addrlen);

                if (hostname) {
                    ip_type = 2;
                    ip_addr = strdup(hostname);
                }
            }
        }
        if (!ip_addr) {
            ip_type = 0;
            ip_addr = strdup("");
        }
#endif
    } else {
        ip_type = 0;
        ip_addr = strdup("");
    }

    if (!ip_addr) {
        if (ai)
            freeaddrinfo(ai);
        return;
    }

    StorageNew = _ping_get_results(item);
    if (StorageNew) {
        item->pingResults = StorageNew;
        StorageNew->pingResultsOperStatus = 1;
        StorageNew->pingResultsIpTargetAddressType = ip_type;
        free(StorageNew->pingResultsIpTargetAddress);
        StorageNew->pingResultsIpTargetAddress = ip_addr;
        StorageNew->pingResultsIpTargetAddressLen = strlen(ip_addr);
        StorageNew->pingResultsMinRtt = 0;
        StorageNew->pingResultsMaxRtt = 0;
        StorageNew->pingResultsAverageRtt = 0;
        StorageNew->pingResultsProbeResponses = 0;
        StorageNew->pingResultsSendProbes = 0;
        StorageNew->pingResultsRttSumOfSquares = 0;
        SNMP_FREE(StorageNew->pingResultsLastGoodProbe);
        StorageNew->pingResultsLastGoodProbeLen = 0;
        StorageNew->pingResultsLastGoodProbe_time = 0;
        if (ai)
            freeaddrinfo(ai);
        return;
    }

    StorageTmp = SNMP_MALLOC_STRUCT(pingResultsTable_data);
    if (!StorageTmp) {
        free(ip_addr);
        if (ai)
            freeaddrinfo(ai);
        return;
    }

    StorageTmp->pingCtlOwnerIndex = malloc(item->pingCtlOwnerIndexLen + 1);
    StorageTmp->pingCtlTestName = malloc(item->pingCtlTestNameLen + 1);
    if (!StorageTmp->pingCtlOwnerIndex || !StorageTmp->pingCtlTestName) {
        free(StorageTmp->pingCtlOwnerIndex);
        free(StorageTmp->pingCtlTestName);
        free(StorageTmp);
        free(ip_addr);
        if (ai)
            freeaddrinfo(ai);
        return;
    }

    if (item->pingCtlOwnerIndexLen > 0 && item->pingCtlOwnerIndex)
        memcpy(StorageTmp->pingCtlOwnerIndex, item->pingCtlOwnerIndex,
               item->pingCtlOwnerIndexLen);
    StorageTmp->pingCtlOwnerIndex[item->pingCtlOwnerIndexLen] = '\0';
    StorageTmp->pingCtlOwnerIndexLen = item->pingCtlOwnerIndexLen;

    if (item->pingCtlTestNameLen > 0 && item->pingCtlTestName)
        memcpy(StorageTmp->pingCtlTestName, item->pingCtlTestName,
               item->pingCtlTestNameLen);
    StorageTmp->pingCtlTestName[item->pingCtlTestNameLen] = '\0';
    StorageTmp->pingCtlTestNameLen = item->pingCtlTestNameLen;

    StorageTmp->pingResultsOperStatus = 1;
    StorageTmp->pingResultsIpTargetAddressType = ip_type;
    StorageTmp->pingResultsIpTargetAddress = ip_addr;
    StorageTmp->pingResultsIpTargetAddressLen = strlen(ip_addr);

    StorageTmp->pingResultsMinRtt = 0;
    StorageTmp->pingResultsMaxRtt = 0;
    StorageTmp->pingResultsAverageRtt = 0;
    StorageTmp->pingResultsProbeResponses = 0;
    StorageTmp->pingResultsSendProbes = 0;
    StorageTmp->pingResultsRttSumOfSquares = 0;
    StorageTmp->pingResultsLastGoodProbeLen = 0;
    StorageTmp->storageType =
        (item->storageType >= ST_OTHER && item->storageType <= ST_READONLY) ?
        item->storageType : ST_NONVOLATILE;

    item->pingResults = StorageTmp;
    if (pingResultsTable_add(item) != SNMPERR_SUCCESS) {
        DEBUGMSGTL(("pingResultsTable", "init an entry error\n"));
        item->pingResults = NULL;
        free(StorageTmp->pingCtlOwnerIndex);
        free(StorageTmp->pingCtlTestName);
        free(StorageTmp->pingResultsIpTargetAddress);
        free(StorageTmp);
    }
    if (ai)
        freeaddrinfo(ai);
}


int
modify_ResultsOper(struct pingCtlTable_data *thedata, long val)
{
    netsnmp_variable_list *vars = NULL;
    struct pingResultsTable_data *StorageTmp = NULL;

    if (!thedata)
        return SNMP_ERR_NOSUCHNAME;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   thedata->pingCtlOwnerIndex,
                                   thedata->pingCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   thedata->pingCtlTestName,
                                   thedata->pingCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return SNMP_ERR_GENERR;
    }

    StorageTmp = header_complex_get(pingResultsTableStorage, vars);
    snmp_free_varbind(vars);
    if (!StorageTmp)
        return SNMP_ERR_NOSUCHNAME;
    StorageTmp->pingResultsOperStatus = val;

    DEBUGMSGTL(("pingResultsOperStatus", "done.\n"));
    return SNMPERR_SUCCESS;
}


int
pingResultsTable_del(struct pingCtlTable_data *thedata)
{
    struct header_complex_index *hciptr2, *next;
    struct pingResultsTable_data *StorageDel = NULL;
    netsnmp_variable_list *vars = NULL;
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;

    if (!thedata)
        return SNMPERR_GENERR;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   thedata->pingCtlOwnerIndex,
                                   thedata->pingCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   thedata->pingCtlTestName,
                                   thedata->pingCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return SNMPERR_GENERR;
    }
    header_complex_generate_oid(newoid, &newoid_len, NULL, 0, vars);
    snmp_free_varbind(vars);
    if (newoid_len == 0)
        return SNMPERR_SUCCESS;

    for (hciptr2 = pingResultsTableStorage; hciptr2; hciptr2 = next) {
        next = hciptr2->next;
        if (hciptr2->namelen >= newoid_len &&
            snmp_oid_compare(newoid, newoid_len, hciptr2->name, newoid_len)
            == 0) {
            StorageDel =
                header_complex_extract_entry(&pingResultsTableStorage,
                                             hciptr2);
            if (StorageDel != NULL) {
                SNMP_FREE(StorageDel->pingCtlOwnerIndex);
                SNMP_FREE(StorageDel->pingCtlTestName);
                SNMP_FREE(StorageDel->pingResultsIpTargetAddress);
                SNMP_FREE(StorageDel->pingResultsLastGoodProbe);
                SNMP_FREE(StorageDel);
            }
            DEBUGMSGTL(("pingResultsTable", "delete  success!\n"));

        }
    }
    thedata->pingResults = NULL;
    return SNMPERR_SUCCESS;
}


int
pingProbeHistoryTable_del(struct pingCtlTable_data *thedata)
{
    struct header_complex_index *hciptr2, *next;
    struct pingProbeHistoryTable_data *StorageDel = NULL;
    netsnmp_variable_list *vars = NULL;
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;

    if (!thedata)
        return SNMPERR_GENERR;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   thedata->pingCtlOwnerIndex,
                                   thedata->pingCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   thedata->pingCtlTestName,
                                   thedata->pingCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return SNMPERR_GENERR;
    }
    header_complex_generate_oid(newoid, &newoid_len, NULL, 0, vars);
    snmp_free_varbind(vars);
    if (newoid_len == 0)
        return SNMPERR_SUCCESS;

    for (hciptr2 = pingProbeHistoryTableStorage; hciptr2; hciptr2 = next) {
        next = hciptr2->next;
        if (hciptr2->namelen >= newoid_len &&
            snmp_oid_compare(newoid, newoid_len, hciptr2->name, newoid_len)
            == 0) {
            StorageDel =
                header_complex_extract_entry(&pingProbeHistoryTableStorage,
                                             hciptr2);
            if (StorageDel != NULL) {
                SNMP_FREE(StorageDel->pingCtlOwnerIndex);
                SNMP_FREE(StorageDel->pingCtlTestName);
                SNMP_FREE(StorageDel->pingProbeHistoryTime);
                SNMP_FREE(StorageDel);
            }
            DEBUGMSGTL(("pingProbeHistoryTable", "delete  success!\n"));

        }
    }
    thedata->pingProbeHis = NULL;
    return SNMPERR_SUCCESS;
}


#ifndef NETSNMP_NO_WRITE_SUPPORT
enum ping_col_kind {
    PING_COL_LONG,
    PING_COL_ULONG,
    PING_COL_STR,
    PING_COL_OID,
    PING_COL_ADMIN,
    PING_COL_STORAGE
};

struct ping_col_spec {
    unsigned int        colnum;
    u_char              asn_type;
    enum ping_col_kind  kind;
    size_t              val_offset;
    size_t              len_offset;
    long                smin;
    unsigned long       umax;
    int                 is_addrtype;
    int                 no_nul;
    const char         *name;
};

struct ping_col_op {
    oid                 name[MAX_OID_LEN];
    size_t              name_len;
    unsigned int        colnum;
    long                old_long;
    long                new_long;
    unsigned long       old_ulong;
    unsigned long       new_ulong;
    int                 old_storage_type;
    struct ping_child_st_save *saved_child_st;
    char               *old_str;
    size_t              old_str_len;
    char               *new_str;
    size_t              new_str_len;
    oid                *old_oid;
    size_t              old_oid_len;
    oid                *new_oid;
    size_t              new_oid_len;
    int                 acted;
    struct ping_col_op *next;
};

struct ping_rowstatus_op {
    oid                     name[MAX_OID_LEN];
    size_t                  name_len;
    struct pingCtlTable_data *storage_new;
    int                     old_value;
    int                     target_status;
    int                     added_to_table;
    int                     modified_existing;
    int                     destroy_pending;
    struct ping_rowstatus_op *next;
};

static struct ping_col_op *ping_col_ops;
static struct ping_rowstatus_op *ping_rowstatus_ops;

static int
_ping_row_matches_name(const oid *a, size_t alen, const oid *b, size_t blen)
{
    size_t          pfx = OID_LENGTH(pingCtlTable_variables_oid) + 2;

    return alen >= pfx && blen == alen &&
           snmp_oid_compare(a + pfx, alen - pfx, b + pfx, blen - pfx) == 0;
}

static struct ping_col_op *
ping_col_find_op(const oid *name, size_t name_len)
{
    struct ping_col_op *cop;

    for (cop = ping_col_ops; cop != NULL; cop = cop->next) {
        if (cop->name_len == name_len &&
            snmp_oid_compare(cop->name, cop->name_len, name, name_len) == 0)
            return cop;
    }
    return NULL;
}

static struct ping_col_op *
ping_col_find_row_op(const oid *name, size_t name_len, unsigned int colnum)
{
    struct ping_col_op *cop;

    for (cop = ping_col_ops; cop != NULL; cop = cop->next) {
        if (cop->colnum == colnum &&
            _ping_row_matches_name(cop->name, cop->name_len, name, name_len))
            return cop;
    }
    return NULL;
}

static void
ping_col_remove_op(struct ping_col_op *target)
{
    struct ping_col_op **pp;

    for (pp = &ping_col_ops; *pp != NULL; pp = &(*pp)->next) {
        if (*pp == target) {
            *pp = target->next;
            SNMP_FREE(target->old_str);
            SNMP_FREE(target->new_str);
            SNMP_FREE(target->old_oid);
            SNMP_FREE(target->new_oid);
            _ping_free_child_st_save(&target->saved_child_st);
            free(target);
            return;
        }
    }
}

static struct ping_rowstatus_op *
ping_rowstatus_find_op(const oid *name, size_t name_len)
{
    struct ping_rowstatus_op *op;

    for (op = ping_rowstatus_ops; op != NULL; op = op->next) {
        if (op->name_len == name_len &&
            snmp_oid_compare(op->name, op->name_len, name, name_len) == 0)
            return op;
    }
    return NULL;
}

static struct ping_rowstatus_op *
ping_rowstatus_find_creating_op(const oid *name, size_t name_len)
{
    struct ping_rowstatus_op *op;

    for (op = ping_rowstatus_ops; op != NULL; op = op->next) {
        if (op->storage_new != NULL &&
            _ping_row_matches_name(op->name, op->name_len, name, name_len))
            return op;
    }
    return NULL;
}

static struct ping_rowstatus_op *
ping_rowstatus_find_row_op(const oid *name, size_t name_len)
{
    struct ping_rowstatus_op *op;

    for (op = ping_rowstatus_ops; op != NULL; op = op->next) {
        if (_ping_row_matches_name(op->name, op->name_len, name, name_len))
            return op;
    }
    return NULL;
}

static void
ping_rowstatus_remove_op(struct ping_rowstatus_op *target)
{
    struct ping_rowstatus_op **pp;

    for (pp = &ping_rowstatus_ops; *pp != NULL; pp = &(*pp)->next) {
        if (*pp == target) {
            *pp = target->next;
            free(target);
            return;
        }
    }
}

static void
ping_cleanup_pending_ops(void)
{
    while (ping_rowstatus_ops != NULL) {
        struct ping_rowstatus_op *op = ping_rowstatus_ops;

        if (op->storage_new != NULL && !op->added_to_table)
            free_pingCtlTable_data(op->storage_new);
        ping_rowstatus_remove_op(op);
    }
    while (ping_col_ops != NULL)
        ping_col_remove_op(ping_col_ops);
}

static int
ping_rowstatus_destroy_pending(const oid *name, size_t name_len)
{
    struct ping_rowstatus_op *op;

    for (op = ping_rowstatus_ops; op != NULL; op = op->next) {
        if (!op->destroy_pending)
            continue;
        if (_ping_row_matches_name(op->name, op->name_len, name, name_len))
            return 1;
    }
    return 0;
}

static int
_ping_parse_row_indexes(const oid *name, size_t name_len,
                        char **owner_out, size_t *owner_len_out,
                        char **test_out, size_t *test_len_out)
{
    size_t          pfx_len = OID_LENGTH(pingCtlTable_variables_oid) + 2;
    size_t          pos;
    oid             len1, len2, k;
    netsnmp_variable_list *vars = NULL, *vp;
    char           *owner = NULL, *tname = NULL;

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

    if (header_complex_parse_oid(&name[pfx_len], name_len - pfx_len, vars) !=
        SNMPERR_SUCCESS) {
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

    if (owner_out && test_out) {
        owner = malloc(vp->val_len + 1);
        tname = malloc(vp->next_variable->val_len + 1);
        if (!owner || !tname) {
            free(owner);
            free(tname);
            snmp_free_varbind(vars);
            return SNMP_ERR_RESOURCEUNAVAILABLE;
        }
        if (vp->val_len > 0)
            memcpy(owner, vp->val.string, vp->val_len);
        owner[vp->val_len] = '\0';
        if (vp->next_variable->val_len > 0)
            memcpy(tname, vp->next_variable->val.string,
                   vp->next_variable->val_len);
        tname[vp->next_variable->val_len] = '\0';

        *owner_out = owner;
        *owner_len_out = vp->val_len;
        *test_out = tname;
        *test_len_out = vp->next_variable->val_len;
    }

    snmp_free_varbind(vars);
    return SNMP_ERR_NOERROR;
}

static int
_ping_write_col_handle(const struct ping_col_spec *spec, int action,
                       const u_char *var_val, u_char var_val_type,
                       size_t var_val_len, oid *name, size_t name_len)
{
    const size_t    pfx_len = OID_LENGTH(pingCtlTable_variables_oid) + 2;
    size_t          newlen;
    struct pingCtlTable_data *StorageTmp = NULL;
    struct pingCtlTable_data *target = NULL;
    struct ping_rowstatus_op *rsop = NULL;
    struct ping_col_op *cop = NULL;

    if (name_len <= pfx_len || name_len > MAX_OID_LEN)
        return (action == COMMIT) ? SNMP_ERR_NOERROR : SNMP_ERR_NOSUCHNAME;

    newlen = name_len - pfx_len;
    StorageTmp = header_complex(pingCtlTableStorage, NULL, &name[pfx_len],
                                &newlen, 1, NULL, NULL);

    if (StorageTmp == NULL &&
        (action == FREE || action == UNDO || action == COMMIT)) {
        cop = ping_col_find_op(name, name_len);
        if (cop)
            ping_col_remove_op(cop);
        return SNMP_ERR_NOERROR;
    }

    target = StorageTmp;
    if (target == NULL && action == ACTION) {
        rsop = ping_rowstatus_find_creating_op(name, name_len);
        if (rsop)
            target = rsop->storage_new;
        if (target == NULL)
            return SNMP_ERR_NOSUCHNAME;
    }

    if (target != NULL &&
        (action == RESERVE1 || action == RESERVE2) &&
        target->storageType == ST_READONLY)
        return SNMP_ERR_NOTWRITABLE;
    if (target != NULL && action == ACTION &&
        spec->kind != PING_COL_ADMIN &&
        target->pingCtlRowStatus == RS_ACTIVE) {
        int allow_in_action = 0;

        rsop = ping_rowstatus_find_row_op(name, name_len);
        if (rsop &&
            (rsop->destroy_pending ||
             rsop->target_status == RS_DESTROY ||
             rsop->target_status == RS_NOTINSERVICE ||
             (rsop->modified_existing && rsop->old_value != RS_ACTIVE)))
            allow_in_action = 1;
        if (!allow_in_action)
            return SNMP_ERR_NOTWRITABLE;
    }

    switch (action) {
    case RESERVE1:
        if (StorageTmp == NULL) {
            if (_ping_parse_row_indexes(name, name_len, NULL, NULL,
                                        NULL, NULL) != SNMP_ERR_NOERROR)
                return SNMP_ERR_NOSUCHNAME;
        }
        if (var_val_type != spec->asn_type) {
            snmp_log(LOG_ERR, "write to %s has wrong type\n", spec->name);
            return SNMP_ERR_WRONGTYPE;
        }
        switch (spec->kind) {
        case PING_COL_LONG:
        case PING_COL_ADMIN:
        case PING_COL_STORAGE:{
            long            val;
            long            cur_stype;

            if (var_val == NULL || var_val_len != sizeof(val))
                return SNMP_ERR_WRONGLENGTH;
            memcpy(&val, var_val, sizeof(val));
            if (spec->is_addrtype) {
                if (!_ping_valid_addrtype(val))
                    return SNMP_ERR_WRONGVALUE;
            } else if (val < spec->smin || (unsigned long) val > spec->umax) {
                return SNMP_ERR_WRONGVALUE;
            }
            if (spec->kind == PING_COL_STORAGE) {
                cur_stype =
                    target ? target->pingCtlStorageType : ST_NONVOLATILE;
                if (target &&
                    (cur_stype == ST_PERMANENT || cur_stype == ST_READONLY))
                    return SNMP_ERR_WRONGVALUE;
                if ((cur_stype == ST_VOLATILE || cur_stype == ST_NONVOLATILE) &&
                    (val == ST_PERMANENT || val == ST_READONLY))
                    return SNMP_ERR_WRONGVALUE;
            }
            break;
        }
        case PING_COL_ULONG:{
            unsigned long   uval;

            if (var_val == NULL || var_val_len != sizeof(uval))
                return SNMP_ERR_WRONGLENGTH;
            memcpy(&uval, var_val, sizeof(uval));
            if (uval < (unsigned long) spec->smin || uval > spec->umax)
                return SNMP_ERR_WRONGVALUE;
            break;
        }
        case PING_COL_STR:
            if (var_val_len > spec->umax)
                return SNMP_ERR_WRONGLENGTH;
            if (var_val_len > 0 && var_val == NULL)
                return SNMP_ERR_WRONGVALUE;
            if (spec->no_nul && var_val_len > 0 &&
                memchr(var_val, '\0', var_val_len) != NULL)
                return SNMP_ERR_WRONGVALUE;
            break;
        case PING_COL_OID:
            if (var_val == NULL || var_val_len == 0 ||
                (var_val_len % sizeof(oid)) != 0)
                return SNMP_ERR_WRONGLENGTH;
            if ((var_val_len / sizeof(oid)) > spec->umax)
                return SNMP_ERR_WRONGVALUE;
            break;
        }
        break;

    case RESERVE2:
        if (ping_col_find_op(name, name_len) != NULL)
            return SNMP_ERR_INCONSISTENTVALUE;
        cop = calloc(1, sizeof(*cop));
        if (!cop)
            return SNMP_ERR_RESOURCEUNAVAILABLE;
        memcpy(cop->name, name, name_len * sizeof(oid));
        cop->name_len = name_len;
        cop->colnum = spec->colnum;

        if (spec->kind == PING_COL_LONG || spec->kind == PING_COL_ADMIN ||
            spec->kind == PING_COL_STORAGE) {
            memcpy(&cop->new_long, var_val, sizeof(cop->new_long));
        } else if (spec->kind == PING_COL_ULONG) {
            memcpy(&cop->new_ulong, var_val, sizeof(cop->new_ulong));
        } else if (spec->kind == PING_COL_STR) {
            cop->new_str = malloc(var_val_len + 1);
            if (!cop->new_str) {
                free(cop);
                return SNMP_ERR_RESOURCEUNAVAILABLE;
            }
            if (var_val_len > 0)
                memcpy(cop->new_str, var_val, var_val_len);
            cop->new_str[var_val_len] = '\0';
            cop->new_str_len = var_val_len;
        } else if (spec->kind == PING_COL_OID) {
            cop->new_oid = malloc(var_val_len);
            if (!cop->new_oid) {
                free(cop);
                return SNMP_ERR_RESOURCEUNAVAILABLE;
            }
            memcpy(cop->new_oid, var_val, var_val_len);
            cop->new_oid_len = var_val_len / sizeof(oid);
        }

        cop->next = ping_col_ops;
        ping_col_ops = cop;
        break;

    case FREE:
        cop = ping_col_find_op(name, name_len);
        if (cop)
            ping_col_remove_op(cop);
        break;

    case ACTION:
        cop = ping_col_find_op(name, name_len);
        if (!cop)
            return SNMP_ERR_GENERR;
        switch (spec->kind) {
        case PING_COL_LONG:
        case PING_COL_ADMIN:{
            long           *fp = (long *) ((char *) target + spec->val_offset);

            cop->old_long = *fp;
            *fp = cop->new_long;
            break;
        }
        case PING_COL_STORAGE:{
            long           *fp = (long *) ((char *) target + spec->val_offset);

            cop->old_long = *fp;
            cop->old_storage_type = target->storageType;
            *fp = cop->new_long;
            target->storageType = (int) *fp;
            if (_ping_sync_child_storage_type(target, target->storageType,
                                              &cop->saved_child_st) < 0) {
                *fp = cop->old_long;
                target->storageType = cop->old_storage_type;
                return SNMP_ERR_RESOURCEUNAVAILABLE;
            }
            break;
        }
        case PING_COL_ULONG:{
            unsigned long  *fp =
                (unsigned long *) ((char *) target + spec->val_offset);

            cop->old_ulong = *fp;
            *fp = cop->new_ulong;
            break;
        }
        case PING_COL_STR:{
            char          **sp = (char **) ((char *) target + spec->val_offset);
            size_t         *lp = (size_t *) ((char *) target + spec->len_offset);

            cop->old_str = *sp;
            cop->old_str_len = *lp;
            *sp = cop->new_str;
            *lp = cop->new_str_len;
            cop->new_str = NULL;
            cop->new_str_len = 0;
            break;
        }
        case PING_COL_OID:{
            oid           **op_fld =
                (oid **) ((char *) target + spec->val_offset);
            size_t         *lp = (size_t *) ((char *) target + spec->len_offset);

            cop->old_oid = *op_fld;
            cop->old_oid_len = *lp;
            *op_fld = cop->new_oid;
            *lp = cop->new_oid_len;
            cop->new_oid = NULL;
            cop->new_oid_len = 0;
            break;
        }
        }
        cop->acted = 1;
        break;

    case UNDO:
        cop = ping_col_find_op(name, name_len);
        if (!cop)
            break;
        target = StorageTmp;
        if (!target) {
            rsop = ping_rowstatus_find_creating_op(name, name_len);
            if (rsop)
                target = rsop->storage_new;
        }
        if (target && cop->acted) {
            switch (spec->kind) {
            case PING_COL_LONG:
            case PING_COL_ADMIN:{
                long       *fp = (long *) ((char *) target + spec->val_offset);
                *fp = cop->old_long;
                break;
            }
            case PING_COL_STORAGE:{
                long       *fp = (long *) ((char *) target + spec->val_offset);
                *fp = cop->old_long;
                target->storageType = cop->old_storage_type;
                _ping_restore_child_storage_type(&cop->saved_child_st);
                break;
            }
            case PING_COL_ULONG:{
                unsigned long *fp =
                    (unsigned long *) ((char *) target + spec->val_offset);
                *fp = cop->old_ulong;
                break;
            }
            case PING_COL_STR:{
                char      **sp = (char **) ((char *) target + spec->val_offset);
                size_t     *lp = (size_t *) ((char *) target + spec->len_offset);
                SNMP_FREE(*sp);
                *sp = cop->old_str;
                *lp = cop->old_str_len;
                cop->old_str = NULL;
                break;
            }
            case PING_COL_OID:{
                oid       **op_fld =
                    (oid **) ((char *) target + spec->val_offset);
                size_t     *lp = (size_t *) ((char *) target + spec->len_offset);
                SNMP_FREE(*op_fld);
                *op_fld = cop->old_oid;
                *lp = cop->old_oid_len;
                cop->old_oid = NULL;
                break;
            }
            }
        }
        ping_col_remove_op(cop);
        break;

    case COMMIT: {
        long            old_admin = 0;

        cop = ping_col_find_op(name, name_len);
        if (cop) {
            if (cop->acted && spec->kind == PING_COL_ADMIN)
                old_admin = cop->old_long;
            ping_col_remove_op(cop);
        }
        if (StorageTmp != NULL &&
            !ping_rowstatus_destroy_pending(name, name_len)) {
            if ((spec->colnum == COLUMN_PINGCTLTARGETADDRESS ||
                 spec->colnum == COLUMN_PINGCTLTARGETADDRESSTYPE) &&
                (StorageTmp->pingCtlRowStatus == RS_NOTREADY ||
                 StorageTmp->pingCtlRowStatus == RS_NOTINSERVICE))
                StorageTmp->pingCtlRowStatus =
                    (StorageTmp->pingCtlTargetAddressLen > 0 &&
                     StorageTmp->pingCtlTargetAddressType != 0) ?
                    RS_NOTINSERVICE : RS_NOTREADY;
            if (spec->kind == PING_COL_ADMIN) {
                if (StorageTmp->pingCtlAdminStatus == 1 &&
                    StorageTmp->pingCtlRowStatus == RS_ACTIVE) {
                    if (StorageTmp->pingResults == NULL ||
                        (!StorageTmp->in_progress &&
                         (old_admin != 1 ||
                          StorageTmp->pingResults->pingResultsOperStatus == 3)))
                        init_resultsTable(StorageTmp);
                    if (StorageTmp->pingResults != NULL) {
                        StorageTmp->pingResults->pingResultsOperStatus = 1;
                        modify_ResultsOper(StorageTmp, 1);
                    }
                    if (StorageTmp->timer_id) {
                        snmp_alarm_unregister(StorageTmp->timer_id);
                        StorageTmp->timer_id = 0;
                    }
                    if (StorageTmp->pingCtlFrequency != 0)
                        StorageTmp->timer_id =
                            snmp_alarm_register(StorageTmp->pingCtlFrequency,
                                                0, run_ping, StorageTmp);
                    else
                        StorageTmp->timer_id =
                            snmp_alarm_register(1, 0, run_ping, StorageTmp);
                } else if (StorageTmp->pingCtlAdminStatus == 2 &&
                           StorageTmp->pingCtlRowStatus == RS_ACTIVE) {
                    if (StorageTmp->timer_id) {
                        snmp_alarm_unregister(StorageTmp->timer_id);
                        StorageTmp->timer_id = 0;
                    }
                    {
                        struct pingResultsTable_data *res =
                            _ping_get_results(StorageTmp);

                        if (res != NULL) {
                            res->pingResultsOperStatus = 2;
                            modify_ResultsOper(StorageTmp, 2);
                        }
                    }
                }
            }
        }
        snmp_store_needed(NULL);
        break;
    }
    }
    return SNMP_ERR_NOERROR;
}

static const struct ping_col_spec ping_col_specs[] = {
    {COLUMN_PINGCTLTARGETADDRESSTYPE, ASN_INTEGER, PING_COL_LONG,
     offsetof(struct pingCtlTable_data, pingCtlTargetAddressType), 0,
     0, 16, 1, 0, "pingCtlTargetAddressType"},
    {COLUMN_PINGCTLTARGETADDRESS, ASN_OCTET_STR, PING_COL_STR,
     offsetof(struct pingCtlTable_data, pingCtlTargetAddress),
     offsetof(struct pingCtlTable_data, pingCtlTargetAddressLen),
     0, 255, 0, 1, "pingCtlTargetAddress"},
    {COLUMN_PINGCTLDATASIZE, ASN_UNSIGNED, PING_COL_ULONG,
     offsetof(struct pingCtlTable_data, pingCtlDataSize), 0,
     0, 65507, 0, 0, "pingCtlDataSize"},
    {COLUMN_PINGCTLTIMEOUT, ASN_UNSIGNED, PING_COL_ULONG,
     offsetof(struct pingCtlTable_data, pingCtlTimeOut), 0,
     1, 60, 0, 0, "pingCtlTimeOut"},
    {COLUMN_PINGCTLPROBECOUNT, ASN_UNSIGNED, PING_COL_ULONG,
     offsetof(struct pingCtlTable_data, pingCtlProbeCount), 0,
     1, 15, 0, 0, "pingCtlProbeCount"},
    {COLUMN_PINGCTLADMINSTATUS, ASN_INTEGER, PING_COL_ADMIN,
     offsetof(struct pingCtlTable_data, pingCtlAdminStatus), 0,
     1, 2, 0, 0, "pingCtlAdminStatus"},
    {COLUMN_PINGCTLDATAFILL, ASN_OCTET_STR, PING_COL_STR,
     offsetof(struct pingCtlTable_data, pingCtlDataFill),
     offsetof(struct pingCtlTable_data, pingCtlDataFillLen),
     0, 1024, 0, 0, "pingCtlDataFill"},
    {COLUMN_PINGCTLFREQUENCY, ASN_UNSIGNED, PING_COL_ULONG,
     offsetof(struct pingCtlTable_data, pingCtlFrequency), 0,
     0, 0xffffffffUL, 0, 0, "pingCtlFrequency"},
    {COLUMN_PINGCTLMAXROWS, ASN_UNSIGNED, PING_COL_ULONG,
     offsetof(struct pingCtlTable_data, pingCtlMaxRows), 0,
     0, 0xffffffffUL, 0, 0, "pingCtlMaxRows"},
    {COLUMN_PINGCTLSTORAGETYPE, ASN_INTEGER, PING_COL_STORAGE,
     offsetof(struct pingCtlTable_data, pingCtlStorageType), 0,
     2, 5, 0, 0, "pingCtlStorageType"},
    {COLUMN_PINGCTLTRAPGENERATION, ASN_OCTET_STR, PING_COL_STR,
     offsetof(struct pingCtlTable_data, pingCtlTrapGeneration),
     offsetof(struct pingCtlTable_data, pingCtlTrapGenerationLen),
     0, 1, 0, 0, "pingCtlTrapGeneration"},
    {COLUMN_PINGCTLTRAPPROBEFAILUREFILTER, ASN_UNSIGNED, PING_COL_ULONG,
     offsetof(struct pingCtlTable_data, pingCtlTrapProbeFailureFilter), 0,
     0, 15, 0, 0, "pingCtlTrapProbeFailureFilter"},
    {COLUMN_PINGCTLTRAPTESTFAILUREFILTER, ASN_UNSIGNED, PING_COL_ULONG,
     offsetof(struct pingCtlTable_data, pingCtlTrapTestFailureFilter), 0,
     0, 15, 0, 0, "pingCtlTrapTestFailureFilter"},
    {COLUMN_PINGCTLTYPE, ASN_OBJECT_ID, PING_COL_OID,
     offsetof(struct pingCtlTable_data, pingCtlType),
     offsetof(struct pingCtlTable_data, pingCtlTypeLen),
     1, MAX_OID_LEN, 0, 0, "pingCtlType"},
    {COLUMN_PINGCTLDESCR, ASN_OCTET_STR, PING_COL_STR,
     offsetof(struct pingCtlTable_data, pingCtlDescr),
     offsetof(struct pingCtlTable_data, pingCtlDescrLen),
     0, 255, 0, 0, "pingCtlDescr"},
    {COLUMN_PINGCTLSOURCEADDRESSTYPE, ASN_INTEGER, PING_COL_LONG,
     offsetof(struct pingCtlTable_data, pingCtlSourceAddressType), 0,
     0, 16, 1, 0, "pingCtlSourceAddressType"},
    {COLUMN_PINGCTLSOURCEADDRESS, ASN_OCTET_STR, PING_COL_STR,
     offsetof(struct pingCtlTable_data, pingCtlSourceAddress),
     offsetof(struct pingCtlTable_data, pingCtlSourceAddressLen),
     0, 255, 0, 1, "pingCtlSourceAddress"},
    {COLUMN_PINGCTLIFINDEX, ASN_INTEGER, PING_COL_LONG,
     offsetof(struct pingCtlTable_data, pingCtlIfIndex), 0,
     0, 2147483647L, 0, 0, "pingCtlIfIndex"},
    {COLUMN_PINGCTLBYPASSROUTETABLE, ASN_INTEGER, PING_COL_LONG,
     offsetof(struct pingCtlTable_data, pingCtlByPassRouteTable), 0,
     1, 2, 0, 0, "pingCtlByPassRouteTable"},
    {COLUMN_PINGCTLDSFIELD, ASN_UNSIGNED, PING_COL_ULONG,
     offsetof(struct pingCtlTable_data, pingCtlDSField), 0,
     0, 255, 0, 0, "pingCtlDSField"},
};

#define DEFINE_PING_COL_WRITER(fn, idx)                                     \
int                                                                         \
fn(int action, u_char *var_val, u_char var_val_type, size_t var_val_len,   \
   u_char *statP, oid *name, size_t name_len)                               \
{                                                                           \
    (void) statP;                                                           \
    return _ping_write_col_handle(&ping_col_specs[(idx)], action, var_val,  \
                                  var_val_type, var_val_len, name,          \
                                  name_len);                                \
}

DEFINE_PING_COL_WRITER(write_pingCtlTargetAddressType, 0)
DEFINE_PING_COL_WRITER(write_pingCtlTargetAddress, 1)
DEFINE_PING_COL_WRITER(write_pingCtlDataSize, 2)
DEFINE_PING_COL_WRITER(write_pingCtlTimeOut, 3)
DEFINE_PING_COL_WRITER(write_pingCtlProbeCount, 4)
DEFINE_PING_COL_WRITER(write_pingCtlAdminStatus, 5)
DEFINE_PING_COL_WRITER(write_pingCtlDataFill, 6)
DEFINE_PING_COL_WRITER(write_pingCtlFrequency, 7)
DEFINE_PING_COL_WRITER(write_pingCtlMaxRows, 8)
DEFINE_PING_COL_WRITER(write_pingCtlStorageType, 9)
DEFINE_PING_COL_WRITER(write_pingCtlTrapGeneration, 10)
DEFINE_PING_COL_WRITER(write_pingCtlTrapProbeFailureFilter, 11)
DEFINE_PING_COL_WRITER(write_pingCtlTrapTestFailureFilter, 12)
DEFINE_PING_COL_WRITER(write_pingCtlType, 13)
DEFINE_PING_COL_WRITER(write_pingCtlDescr, 14)
DEFINE_PING_COL_WRITER(write_pingCtlSourceAddressType, 15)
DEFINE_PING_COL_WRITER(write_pingCtlSourceAddress, 16)
DEFINE_PING_COL_WRITER(write_pingCtlIfIndex, 17)
DEFINE_PING_COL_WRITER(write_pingCtlByPassRouteTable, 18)
DEFINE_PING_COL_WRITER(write_pingCtlDSField, 19)

#undef DEFINE_PING_COL_WRITER









int
write_pingCtlRowStatus(int action,
                       u_char * var_val,
                       u_char var_val_type,
                       size_t var_val_len,
                       u_char * statP, oid * name, size_t name_len)
{
    const size_t    pfx_len = OID_LENGTH(pingCtlTable_variables_oid) + 2;
    struct pingCtlTable_data *StorageTmp = NULL;
    size_t          newlen;
    long            set_value;
    struct header_complex_index *hciptr = NULL;
    struct ping_rowstatus_op *op = NULL;

    (void) statP;

    if (var_val_type != ASN_INTEGER) {
        snmp_log(LOG_ERR, "write to pingCtlRowStatus not ASN_INTEGER\n");
        return SNMP_ERR_WRONGTYPE;
    }
    if (var_val == NULL || var_val_len != sizeof(set_value))
        return SNMP_ERR_WRONGLENGTH;
    if (name_len <= pfx_len || name_len > MAX_OID_LEN)
        return (action == COMMIT) ? SNMP_ERR_NOERROR : SNMP_ERR_NOSUCHNAME;

    newlen = name_len - pfx_len;
    StorageTmp =
        header_complex(pingCtlTableStorage, NULL, &name[pfx_len], &newlen,
                       1, NULL, NULL);

    memcpy(&set_value, var_val, sizeof(set_value));

    /*
     * check legal range, and notReady is reserved for us, not a user
     */
    if (set_value < 1 || set_value > 6 || set_value == RS_NOTREADY)
        return SNMP_ERR_INCONSISTENTVALUE;

    switch (action) {
    case RESERVE1:
        if (StorageTmp && StorageTmp->storageType == ST_READONLY)
            return SNMP_ERR_NOTWRITABLE;
        if (StorageTmp == NULL) {
            if (set_value == RS_DESTROY)
                return SNMP_ERR_NOERROR;
            if (set_value == RS_ACTIVE || set_value == RS_NOTINSERVICE)
                return SNMP_ERR_INCONSISTENTVALUE;
            return _ping_parse_row_indexes(name, name_len, NULL, NULL,
                                           NULL, NULL);
        } else {
            if (set_value == RS_CREATEANDGO ||
                set_value == RS_CREATEANDWAIT)
                return SNMP_ERR_INCONSISTENTVALUE;
            if (StorageTmp->pingCtlRowStatus == RS_ACTIVE) {
                if (set_value == RS_NOTINSERVICE) {
                    struct pingResultsTable_data *results =
                        _ping_get_results(StorageTmp);

                    if (StorageTmp->in_progress ||
                        (results != NULL &&
                         results->pingResultsOperStatus == 1))
                        return SNMP_ERR_INCONSISTENTVALUE;
                } else if (set_value != RS_DESTROY && set_value != RS_ACTIVE) {
                    return SNMP_ERR_INCONSISTENTVALUE;
                }
            }
            if (set_value == RS_DESTROY &&
                StorageTmp->storageType != ST_NONVOLATILE &&
                StorageTmp->storageType != ST_VOLATILE)
                return SNMP_ERR_NOTWRITABLE;
        }
        break;

    case RESERVE2:
        if (StorageTmp && StorageTmp->storageType == ST_READONLY)
            return SNMP_ERR_NOTWRITABLE;
        if (ping_rowstatus_find_op(name, name_len) != NULL)
            return SNMP_ERR_INCONSISTENTVALUE;
        op = calloc(1, sizeof(*op));
        if (!op)
            return SNMP_ERR_RESOURCEUNAVAILABLE;
        memcpy(op->name, name, name_len * sizeof(oid));
        op->name_len = name_len;
        op->target_status = set_value;

        if (StorageTmp == NULL && set_value != RS_DESTROY) {
            char           *owner = NULL, *tname = NULL;
            size_t          owner_len = 0, tname_len = 0;
            struct pingCtlTable_data *StorageNew;
            int             rc;

            rc = _ping_parse_row_indexes(name, name_len, &owner, &owner_len,
                                         &tname, &tname_len);
            if (rc != SNMP_ERR_NOERROR) {
                free(op);
                return rc;
            }
            StorageNew = create_pingCtlTable_data();
            if (!StorageNew) {
                free(owner);
                free(tname);
                free(op);
                return SNMP_ERR_RESOURCEUNAVAILABLE;
            }
            StorageNew->pingCtlOwnerIndex = owner;
            StorageNew->pingCtlOwnerIndexLen = owner_len;
            StorageNew->pingCtlTestName = tname;
            StorageNew->pingCtlTestNameLen = tname_len;
            StorageNew->pingCtlRowStatus = set_value;
            op->storage_new = StorageNew;
        }

        op->next = ping_rowstatus_ops;
        ping_rowstatus_ops = op;
        break;

    case FREE:
        op = ping_rowstatus_find_op(name, name_len);
        if (op != NULL) {
            if (op->storage_new != NULL) {
                free_pingCtlTable_data(op->storage_new);
                op->storage_new = NULL;
            }
            ping_rowstatus_remove_op(op);
        }
        break;

    case ACTION:
        op = ping_rowstatus_find_op(name, name_len);
        if (set_value == RS_CREATEANDGO || set_value == RS_ACTIVE ||
            set_value == RS_NOTINSERVICE) {
            struct pingCtlTable_data *target =
                StorageTmp ? StorageTmp : (op ? op->storage_new : NULL);
            struct ping_col_op *addr_cop =
                ping_col_find_row_op(name, name_len,
                                     COLUMN_PINGCTLTARGETADDRESS);
            struct ping_col_op *type_cop =
                ping_col_find_row_op(name, name_len,
                                     COLUMN_PINGCTLTARGETADDRESSTYPE);
            size_t          eff_addr_len =
                (addr_cop && !addr_cop->acted) ? addr_cop->new_str_len :
                (target ? target->pingCtlTargetAddressLen : 0);
            long            eff_type =
                (type_cop && !type_cop->acted) ? type_cop->new_long :
                (target ? target->pingCtlTargetAddressType : 0);

            if (eff_addr_len == 0 || eff_type == 0)
                return SNMP_ERR_INCONSISTENTVALUE;
        }
        if (StorageTmp == NULL) {
            if (set_value == RS_DESTROY)
                return SNMP_ERR_NOERROR;
            if (op != NULL && op->storage_new != NULL) {
                if (pingCtlTable_add(op->storage_new) != SNMPERR_SUCCESS)
                    return SNMP_ERR_GENERR;
                op->added_to_table = 1;
            }
        } else if (set_value != RS_DESTROY) {
            if (op != NULL) {
                op->old_value = StorageTmp->pingCtlRowStatus;
                op->modified_existing = 1;
            }
            StorageTmp->pingCtlRowStatus = set_value;
        } else if (op != NULL) {
            op->destroy_pending = 1;
        }
        break;

    case UNDO:
        op = ping_rowstatus_find_op(name, name_len);
        if (op == NULL)
            break;
        if (op->storage_new != NULL) {
            if (op->added_to_table) {
                struct pingCtlTable_data *StorageDel = NULL;

                hciptr = header_complex_find_entry(pingCtlTableStorage,
                                                   op->storage_new);
                if (hciptr != NULL) {
                    StorageDel =
                        header_complex_extract_entry(&pingCtlTableStorage,
                                                     hciptr);
                }
                free_pingCtlTable_data(StorageDel);
            } else {
                free_pingCtlTable_data(op->storage_new);
            }
            op->storage_new = NULL;
        } else if (StorageTmp != NULL && op->modified_existing) {
            StorageTmp->pingCtlRowStatus = op->old_value;
        }
        ping_rowstatus_remove_op(op);
        break;

    case COMMIT:
        op = ping_rowstatus_find_op(name, name_len);
        if (op != NULL) {
            int             destroy = op->destroy_pending;
            int             old_value = op->modified_existing ?
                op->old_value : 0;

            ping_rowstatus_remove_op(op);
            if (destroy) {
                if (StorageTmp != NULL) {
                    hciptr = header_complex_find_entry(pingCtlTableStorage,
                                                       StorageTmp);
                    if (hciptr != NULL) {
                        StorageTmp =
                            header_complex_extract_entry(&pingCtlTableStorage,
                                                         hciptr);
                    }
                    if (StorageTmp != NULL) {
                        if (StorageTmp->timer_id) {
                            snmp_alarm_unregister(StorageTmp->timer_id);
                            StorageTmp->timer_id = 0;
                        }
                        pingResultsTable_del(StorageTmp);
                        pingProbeHistoryTable_del(StorageTmp);
                        free_pingCtlTable_data(StorageTmp);
                    }
                }
                snmp_store_needed(NULL);
                return SNMP_ERR_NOERROR;
            }
            if (StorageTmp != NULL &&
                StorageTmp->pingCtlRowStatus == RS_ACTIVE &&
                old_value == RS_ACTIVE) {
                snmp_store_needed(NULL);
                return SNMP_ERR_NOERROR;
            }
        }
        if (StorageTmp != NULL) {
            if (StorageTmp->pingCtlRowStatus == RS_CREATEANDGO)
                StorageTmp->pingCtlRowStatus = RS_ACTIVE;
            else if (StorageTmp->pingCtlRowStatus == RS_CREATEANDWAIT)
                StorageTmp->pingCtlRowStatus =
                    (StorageTmp->pingCtlTargetAddressLen > 0 &&
                     StorageTmp->pingCtlTargetAddressType != 0) ?
                    RS_NOTINSERVICE : RS_NOTREADY;
            if (StorageTmp->pingCtlRowStatus == RS_NOTINSERVICE) {
                if (StorageTmp->timer_id) {
                    snmp_alarm_unregister(StorageTmp->timer_id);
                    StorageTmp->timer_id = 0;
                }
                if (_ping_get_results(StorageTmp) != NULL)
                    modify_ResultsOper(StorageTmp, 2);
            }
        } else if (set_value == RS_DESTROY) {
            return SNMP_ERR_NOERROR;
        }
        if (StorageTmp && StorageTmp->pingCtlRowStatus == RS_ACTIVE) {
            if (StorageTmp->pingCtlAdminStatus == 1) {
                init_resultsTable(StorageTmp);
                if (StorageTmp->timer_id) {
                    snmp_alarm_unregister(StorageTmp->timer_id);
                    StorageTmp->timer_id = 0;
                }
                if (StorageTmp->pingCtlFrequency != 0)
                    StorageTmp->timer_id =
                        snmp_alarm_register(StorageTmp->pingCtlFrequency,
                                            0, run_ping, StorageTmp);
                else
                    StorageTmp->timer_id =
                        snmp_alarm_register(1, 0, run_ping, StorageTmp);
            }
        }
        snmp_store_needed(NULL);
        break;
    }
    return SNMP_ERR_NOERROR;
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */


#ifdef NETSNMP_ENABLE_IPV6
NETSNMP_STATIC_INLINE void
tvsub(struct timeval *out, struct timeval *in)
{
    long long out_sec, out_usec, in_sec, in_usec, sec_diff, usec_diff;

    if (!out || !in)
        return;
    out_sec = (long long) out->tv_sec;
    out_usec = (long long) out->tv_usec;
    in_sec = (long long) in->tv_sec;
    in_usec = (long long) in->tv_usec;
    if (in_sec < 0 || in_sec > out_sec ||
        in_usec < 0 || in_usec >= 1000000LL ||
        out_usec < 0 || out_usec >= 1000000LL) {
        out->tv_sec = 0;
        out->tv_usec = 0;
        return;
    }
    sec_diff = out_sec - in_sec;
    usec_diff = out_usec - in_usec;
    if (usec_diff < 0) {
        if (sec_diff == 0) {
            out->tv_sec = 0;
            out->tv_usec = 0;
            return;
        }
        sec_diff--;
        usec_diff += 1000000LL;
    }
    out->tv_sec = (time_t) sec_diff;
    out->tv_usec = (suseconds_t) usec_diff;
}


NETSNMP_STATIC_INLINE int
schedule_exit(int next, int *deadline, long *npackets, long *nreceived,
              long *ntransmitted, long *tmax)
{
    if ((*npackets) && (*ntransmitted) >= (*npackets) && !(*deadline))
        next = __schedule_exit(next, nreceived, tmax);
    return next;
}

NETSNMP_STATIC_INLINE int
in_flight(uint16_t * acked, long *nreceived, long *ntransmitted,
          long *nerrors)
{
    uint16_t        diff = (uint16_t) (*ntransmitted) - (*acked);
    return (diff <=
            0x7FFF) ? diff : (*ntransmitted) - (*nreceived) - (*nerrors);
}

NETSNMP_STATIC_INLINE void
acknowledge(uint16_t seq, uint16_t * acked, long *ntransmitted, int *pipesize)
{
    uint16_t        diff = (uint16_t) (*ntransmitted) - seq;
    if (diff <= 0x7FFF) {
        if ((int) diff + 1 > (*pipesize))
            (*pipesize) = (int) diff + 1;
        if ((int16_t) (seq - (*acked)) > 0 ||
            (uint16_t) (*ntransmitted) - (*acked) > 0x7FFF)
            *acked = seq;
    }
}

NETSNMP_STATIC_INLINE void
advance_ntransmitted(uint16_t * acked, long *ntransmitted)
{
    (*ntransmitted)++;
    /*
     * Invalidate acked, if 16 bit seq overflows. 
     */
    if ((uint16_t) (*ntransmitted) - (*acked) > 0x7FFF)
        *acked = (uint16_t) (*ntransmitted) + 1;
}


NETSNMP_STATIC_INLINE void
update_interval(int uid, int interval, int *rtt_addend, int *rtt)
{
    int             est = (*rtt) ? (*rtt) / 8 : interval * 1000;

    interval = (est + (*rtt_addend) + 500) / 1000;
    if (uid && interval < MINUSERINTERVAL)
        interval = MINUSERINTERVAL;
}



int
__schedule_exit(int next, long *nreceived, long *tmax)
{
    unsigned long long waittime;
    unsigned long long wait_ms;
#if 0
    struct itimerval it;
#endif

    if (*nreceived) {
        waittime = (*tmax > 0) ? 2ULL * (unsigned long long) (*tmax) : 0ULL;
        if (waittime < 1000000ULL)
            waittime = 1000000ULL;
    } else
        waittime = (unsigned long long) MAXWAIT * 1000000ULL;

    wait_ms = waittime / 1000ULL;
    if (wait_ms > (unsigned long long) INT_MAX)
        wait_ms = (unsigned long long) INT_MAX;
    if (next < 0 || (unsigned long long) next < wait_ms)
        next = (int) wait_ms;

#if 0
    it.it_interval.tv_sec = 0;
    it.it_interval.tv_usec = 0;
    it.it_value.tv_sec = waittime / 1000000;
    it.it_value.tv_usec = waittime % 1000000;
    setitimer(ITIMER_REAL, &it, NULL);
#endif
    return next;
}


/*
 * pinger --
 *      Compose and transmit an ICMP ECHO REQUEST packet.  The IP packet
 * will be added on by the kernel.  The ID field is our UNIX process ID,
 * and the sequence number is an ascending integer.  The first 8 bytes
 * of the data portion are used to hold a UNIX "timeval" struct in VAX
 * byte-order, to compute the round-trip time.
 */

static int _receive_error_msg_seq(int icmp_sock, struct sockaddr_in6 *whereto,
                                  int options, int *ident, long *nerrors,
                                  uint16_t *err_seq, int *errq_errno);

static int
_ping_pinger_v6(int icmp_sock, int preload, int cmsglen, char *cmsgbuf,
                struct sockaddr_in6 *whereto, int *rtt_addend, int options,
                int uid, int interval, int datalen, int timing, char *outpack,
                int *rtt, int *ident, int *screen_width, int *deadline,
                uint16_t * acked, long *npackets, long *nreceived,
                long *ntransmitted, long *nerrors, int *confirm_flag,
                int *confirm, int *pipesize, struct timeval *cur_time,
                int *tokens, int *send_rc, int *send_err,
                uint16_t *err_seq_out, long *err_delta_out)
{
    int             i;
    int             resend_tries = 0;

    if (send_rc)
        *send_rc = 0;
    if (send_err)
        *send_err = 0;
    if (err_seq_out)
        *err_seq_out = 0;
    if (err_delta_out)
        *err_delta_out = 0;

    /*
     * Have we already sent enough? If we have, return an arbitrary positive value. 
     */

    if (exiting
        || ((*npackets) && (*ntransmitted) >= (*npackets)
            && !(*deadline))) {

        return 1000;
    }
    /*
     * Check that packets < rate*time + preload 
     */
    if ((*cur_time).tv_sec == 0) {
        netsnmp_get_monotonic_clock(cur_time);
        *tokens = interval * (preload - 1);
    } else {
        long            ntokens;
        struct timeval  tv;

        netsnmp_get_monotonic_clock(&tv);
        ntokens = (tv.tv_sec - (*cur_time).tv_sec) * 1000 +
            (tv.tv_usec - (*cur_time).tv_usec) / 1000;
        if (!interval) {
            /*
             * Case of unlimited flood is special;
             * * if we see no reply, they are limited to 100pps 
             */
            if (ntokens < MININTERVAL
                && in_flight(acked, nreceived, ntransmitted,
                             nerrors) >= preload)
                return MININTERVAL - ntokens;
        }
        ntokens += *tokens;

        if (ntokens > interval * preload)
            ntokens = interval * preload;

        if (ntokens < interval) {
            return interval - ntokens;
        }
        *cur_time = tv;
        *tokens = (int) (ntokens - interval);
    }

  resend:
    i = send_v6(icmp_sock, cmsglen, cmsgbuf, whereto, datalen, timing,
                outpack, ident, ntransmitted, confirm);

    if (i == 0) {
        advance_ntransmitted(acked, ntransmitted);
        if (!(options & F_QUIET) && (options & F_FLOOD)) {
            /*
             * Very silly, but without this output with
             * * high preload or pipe size is very confusing. 
             */
            if ((preload < (*screen_width)
                 && (*pipesize) < (*screen_width))
                || in_flight(acked, nreceived, ntransmitted,
                             nerrors) < (*screen_width))
                NETSNMP_IGNORE_RESULT(write(STDOUT_FILENO, ".", 1));
        }

        return interval - *tokens;
    }

    /*
     * And handle various errors... 
     */
    if (i > 0) {
        snmp_log(LOG_ERR, "ping: partial IPv6 send (%d)\n", i);
        if (send_err)
            *send_err = EMSGSIZE;
        if (send_rc)
            *send_rc = 1;
        return SCHINT(interval);
    } else if (errno == ENOBUFS || errno == ENOMEM) {
        int save_errno = errno;

        /*
         * Device queue overflow or OOM. Packet is not sent. 
         */
        *tokens = 0;
        /*
         * Slowdown. This works only in adaptive mode (option -A) 
         */
        (*rtt_addend) += ((*rtt) < 8 * 50000 ? (*rtt) / 8 : 50000);
        if (options & F_ADAPTIVE)
            update_interval(uid, interval, rtt_addend, rtt);
        if (send_err)
            *send_err = save_errno;
        if (send_rc)
            *send_rc = 1;

        return SCHINT(interval);
    } else if (errno == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
               || errno == EWOULDBLOCK
#endif
        ) {
        int save_errno = errno;

        /*
         * Socket buffer is full. 
         */
        *tokens += interval;
        if (send_err)
            *send_err = save_errno;
        if (send_rc)
            *send_rc = 1;

        return MININTERVAL;
    } else {
        long     err_delta = 0;
        uint16_t err_seq = 0;

        i = _receive_error_msg_seq(icmp_sock, whereto, options, ident,
                                   &err_delta, &err_seq, NULL);
        if (i > 0 ||
            (i < 0 && err_seq >= 1 && (long) err_seq <= *ntransmitted)) {
            int save_errno = errno;

            /*
             * An ICMP or local error for a prior probe arrived.
             */
            *tokens += interval;
            if (err_seq_out)
                *err_seq_out = err_seq;
            if (err_delta_out)
                *err_delta_out = err_delta;
            else
                *nerrors += err_delta;
            if (send_err)
                *send_err = save_errno ? save_errno : EIO;
            if (send_rc)
                *send_rc = 1;

            return MININTERVAL;
        }
        /*
         * Compatibility with old linuces. 
         */
        if (i == 0 && (*confirm_flag) && errno == EINVAL) {
            *confirm_flag = 0;
            errno = 0;
        }
        if (i == 0 && !errno && resend_tries < 3) {
            resend_tries++;
            goto resend;
        }

        /*
         * Hard local error. Pretend we sent packet. 
         */
        if (i < 0)
            *nerrors += err_delta;
        advance_ntransmitted(acked, ntransmitted);

        if (i == 0 && !(options & F_QUIET)) {
            int save_errno = errno;

            if (options & F_FLOOD)
                NETSNMP_IGNORE_RESULT(write(STDOUT_FILENO, "E", 1));
            else
                snmp_log_perror("ping: sendmsg");
            errno = save_errno;
        }
        *tokens = 0;
        if (send_err)
            *send_err = errno ? errno : EIO;
        if (send_rc)
            *send_rc = -1;

        return SCHINT(interval);
    }
}

int
pinger(int icmp_sock, int preload, int cmsglen, char *cmsgbuf,
       struct sockaddr_in6 *whereto, int *rtt_addend, int options, int uid,
       int interval, int datalen, int timing, char *outpack, int *rtt,
       int *ident, int *screen_width, int *deadline, uint16_t * acked,
       long *npackets, long *nreceived, long *ntransmitted, long *nerrors,
       int *confirm_flag, int *confirm, int *pipesize,
       struct timeval *cur_time, int *tokens)
{
    return _ping_pinger_v6(icmp_sock, preload, cmsglen, cmsgbuf, whereto,
                           rtt_addend, options, uid, interval, datalen, timing,
                           outpack, rtt, ident, screen_width, deadline, acked,
                           npackets, nreceived, ntransmitted, nerrors,
                           confirm_flag, confirm, pipesize, cur_time, tokens,
                           NULL, NULL, NULL, NULL);
}

/*
 * Set socket buffers, "alloc" is an estimate of memory taken by single packet. 
 */

void
sock_setbufs(int icmp_sock, int alloc, int preload)
{
    int             rcvbuf, hold;
    socklen_t       tmplen = sizeof(hold);
    int             sndbuf = alloc;

    setsockopt(icmp_sock, SOL_SOCKET, SO_SNDBUF, (char *) &sndbuf,
               sizeof(sndbuf));

    rcvbuf = hold = alloc * preload;
    if (hold < 65536)
        hold = 65536;
    setsockopt(icmp_sock, SOL_SOCKET, SO_RCVBUF, (char *) &hold,
               sizeof(hold));
    if (getsockopt
        (icmp_sock, SOL_SOCKET, SO_RCVBUF, (char *) &hold, &tmplen) == 0) {
        if (hold < rcvbuf)
            snmp_log(LOG_WARNING,
                     "WARNING: probably, rcvbuf is not enough to hold preload.\n");
    }
}

/*
 * Protocol independent setup and parameter checks. 
 */

void
setup(int icmp_sock, int options, int uid, int timeout, int preload,
      int interval, int datalen, char *outpack, int *ident,
      struct timeval *start_time, int *screen_width, int *deadline)
{
    int             hold;
    struct timeval  tv;

    if ((options & F_FLOOD) && !(options & F_INTERVAL))
        interval = 0;

    if (uid && interval < MINUSERINTERVAL) {
        snmp_log(LOG_ERR,
                 "ping: cannot flood; minimal interval, allowed for user, is %dms\n",
                 MINUSERINTERVAL);
        return;
    }

    if (interval >= INT_MAX / preload) {
        snmp_log(LOG_ERR, "ping: illegal preload and/or interval\n");
        return;
    }

    hold = 1;
    if (options & F_SO_DEBUG)
        setsockopt(icmp_sock, SOL_SOCKET, SO_DEBUG, (char *) &hold,
                   sizeof(hold));
    if (options & F_SO_DONTROUTE)
        setsockopt(icmp_sock, SOL_SOCKET, SO_DONTROUTE, (char *) &hold,
                   sizeof(hold));

    /*
     * Set some SNDTIMEO to prevent blocking forever
     * * on sends, when device is too slow or stalls. Just put limit
     * * of one second, or "interval", if it is less.
     */
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    if (interval < 1000) {
        tv.tv_sec = 0;
        tv.tv_usec = 1000 * SCHINT(interval);
    }
    setsockopt(icmp_sock, SOL_SOCKET, SO_SNDTIMEO, (char *) &tv,
               sizeof(tv));

    /*
     * Set RCVTIMEO to "interval". Note, it is just an optimization
     * * allowing to avoid redundant poll(). 
     */

    tv.tv_sec = timeout;
    tv.tv_usec = 0;
    if (setsockopt
        (icmp_sock, SOL_SOCKET, SO_RCVTIMEO, (char *) &tv, sizeof(tv)))
        options |= F_FLOOD_POLL;

    if (!(options & F_PINGFILLED)) {
        int             i;
        char           *p = outpack + 8;

        /*
         * Do not forget about case of small datalen,
         * * fill timestamp area too!
         */
        for (i = 0; i < datalen; ++i)
            *p++ = i;
    }

    *ident = getpid() & 0xFFFF;

    netsnmp_get_monotonic_clock(start_time);

#if 0
    if (*deadline) {
        struct itimerval it;

        it.it_interval.tv_sec = 0;
        it.it_interval.tv_usec = 0;
        it.it_value.tv_sec = (*deadline);
        it.it_value.tv_usec = 0;
    }
#endif

#ifdef TIOCGWINSZ
    if (isatty(STDOUT_FILENO)) {
        struct winsize  w;

        if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &w) != -1) {
            if (w.ws_col > 0)
                *screen_width = w.ws_col;
        }
    }
#endif
}

static int
_ping_record_v6_timeout(struct pingCtlTable_data *item,
                        unsigned char trap_bits, time_t timep)
{
    return _ping_record_failed_probe(item, trap_bits,
                                     item->pingCtlTimeOut * 1000, 4, 1, timep);
}

static int
_ping_match_and_record_errq(struct pingCtlTable_data *item,
                            unsigned char trap_bits,
                            unsigned char *probe_timed_out,
                            long ntransmitted, uint16_t err_seq,
                            long err_delta, int ferr, time_t timep,
                            long *nerrors)
{
    long target_ek = -1;

    if (err_seq >= 1 && err_seq <= 16 && (long) err_seq <= ntransmitted) {
        long cand = (long) err_seq - 1;

        if (!probe_timed_out[cand] && !TST(err_seq % MAX_DUP_CHK))
            target_ek = cand;
    }
    if (target_ek < 0 && err_seq == 0) {
        long tracked_err = ntransmitted < 16 ? ntransmitted : 16;
        long ek;

        for (ek = 0; ek < tracked_err; ek++) {
            uint16_t seq1 = (uint16_t) (ek + 1);

            if (!probe_timed_out[ek] && !TST(seq1 % MAX_DUP_CHK)) {
                target_ek = ek;
                break;
            }
        }
    }
    if (target_ek >= 0) {
        *nerrors += err_delta;
        probe_timed_out[target_ek] = 1;
        if (_ping_record_failed_probe(item, trap_bits, 0,
                                      _ping_send_fail_status(ferr),
                                      ferr, timep) < 0)
            return -1;
    }
    return 0;
}

void
main_loop(struct pingCtlTable_data *item, int icmp_sock, int preload,
          uint8_t * packet, int packlen, int cmsglen, char *cmsgbuf,
          struct sockaddr_in6 *whereto, int options, int uid,
          char *hostname, int interval, int datalen, int timing,
          int working_recverr, char *outpack, int *ident,
          struct timeval *start_time, int *screen_width, int *deadline)
{
    struct sockaddr_storage addrbuf;
    char            ans_data[4096];
    struct iovec    iov;
    struct msghdr   msg;
    int             cc = 0;
    int             next = 0;
    int             rtt = 0;
    int             rtt_addend = 0;

    uint16_t        acked = 0;
    /*
     * counters 
     */
    long            npackets = 0;       /* max packets to transmit */
    long            nreceived = 0;      /* # of packets we got back */
    long            nrepeats = 0;       /* number of duplicates */
    long            ntransmitted = 0;   /* sequence # for outbound packets = #sent */
    long            nchecksum = 0;      /* replies with bad checksum */
    long            nerrors = 0;        /* icmp errors */

    /*
     * timing 
     */
    long            tmin = LONG_MAX;    /* minimum round trip time */
    long            tmax = 0;   /* maximum round trip time */
    long long       tsum = 0;   /* sum of all times, for doing average */
    long long       tsum2 = 0;

    int             confirm_flag = MSG_CONFIRM;
    int             confirm = 0;

    int             pipesize = -1;
    struct timeval  cur_time;
    struct timeval  probe_send_time[16];
    unsigned char   probe_timed_out[16];
    int             tokens = 0;
    int             transient_err = 0;
    int             hard_err = 0;
    int             last_send_err = 0;
    int             early_abort = 0;
    int             no_results = 0;
    int             poll_err_supported = working_recverr;
    int             errq_eagain = 0;
    unsigned char   trap_bits = 0;

    cur_time.tv_sec = 0;
    cur_time.tv_usec = 0;
    memset(probe_send_time, 0, sizeof(probe_send_time));
    memset(probe_timed_out, 0, sizeof(probe_timed_out));

    if (item->pingCtlTrapGeneration && item->pingCtlTrapGenerationLen > 0)
        trap_bits = (unsigned char) item->pingCtlTrapGeneration[0];

    iov.iov_base = (char *) packet;
    npackets = item->pingCtlProbeCount;
    if (npackets > 16)
        npackets = 16;
    for (;;) {
        long long       timeout_ms = (long long) item->pingCtlTimeOut * 1000LL;
        long long       rem_oldest_ms = -1;
        long            pending = 0;
        long            tracked_tx, k;
        struct timeval  now;
        struct pingResultsTable_data *StorageNew;

        if (exiting || npackets <= 0)
            break;
        if (nreceived >= npackets) {
            DEBUGMSGTL(("pingCtlTable", "npackets,nreceived=%ld\n", nreceived));
            break;
        }
        if (deadline && *deadline && nerrors) {
            DEBUGMSGTL(("pingCtlTable", "deadline\n"));
            early_abort = 1;
            break;
        }

        /*
         * Expire only probes whose full pingCtlTimeOut elapsed since send.
         */
        netsnmp_get_monotonic_clock(&now);
        tracked_tx = ntransmitted < 16 ? ntransmitted : 16;
        for (k = 0; k < tracked_tx; k++) {
            uint16_t        seq1 = (uint16_t) (k + 1);
            long long       elapsed_ms, rem_ms;

            if (probe_timed_out[k] || TST(seq1 % MAX_DUP_CHK))
                continue;
            elapsed_ms =
                ((long long) now.tv_sec - (long long) probe_send_time[k].tv_sec) *
                1000LL +
                ((long long) now.tv_usec - (long long) probe_send_time[k].tv_usec) /
                1000LL;
            if (elapsed_ms >= timeout_ms) {
                time_t timep = time(NULL);

                probe_timed_out[k] = 1;
                if (_ping_record_v6_timeout(item, trap_bits, timep) < 0) {
                    no_results = 1;
                    break;
                }
            } else {
                pending++;
                rem_ms = timeout_ms - elapsed_ms;
                if (rem_oldest_ms < 0 || rem_ms < rem_oldest_ms)
                    rem_oldest_ms = rem_ms;
            }
        }
        if (no_results)
            break;
        StorageNew = _ping_get_results(item);
        if (!StorageNew) {
            no_results = 1;
            break;
        }
        if (ntransmitted >= npackets && pending == 0 &&
            (in_flight(&acked, &nreceived, &ntransmitted, &nerrors) == 0 ||
             StorageNew->pingResultsSendProbes >= (unsigned long) npackets)) {
            DEBUGMSGTL(("pingCtlTable", "all IPv6 probes finished or timed out\n"));
            break;
        }

        if (status_snapshot)
            status(timing, &rtt, &nreceived, &nrepeats, &ntransmitted,
                   &tmin, &tmax, &tsum, &tsum2);

        /*
         * Send probes scheduled to this time and record each probe send time.
         */
        do {
            long     prev_tx = ntransmitted;
            int      send_rc = 0;
            int      send_err = 0;
            uint16_t send_err_seq = 0;
            long     send_err_delta = 0;

            DEBUGMSGTL(("pingCtlTable", "pinger\n"));
            next =
                _ping_pinger_v6(icmp_sock, preload, cmsglen, cmsgbuf, whereto,
                                &rtt_addend, options, uid, interval, datalen,
                                timing, outpack, &rtt, ident, screen_width,
                                deadline, &acked, &npackets, &nreceived,
                                &ntransmitted, &nerrors, &confirm_flag,
                                &confirm, &pipesize, &cur_time, &tokens,
                                &send_rc, &send_err, &send_err_seq,
                                &send_err_delta);
            if (send_rc < 0) {
                last_send_err = send_err ? send_err : EIO;
                hard_err = 1;
                break;
            }
            if (send_rc > 0) {
                if (send_err_delta > 0) {
                    if (_ping_match_and_record_errq(
                            item, trap_bits, probe_timed_out, ntransmitted,
                            send_err_seq, send_err_delta,
                            send_err ? send_err : EIO, time(NULL),
                            &nerrors) < 0) {
                        no_results = 1;
                        break;
                    }
                    if (deadline && *deadline && nerrors) {
                        early_abort = 1;
                        break;
                    }
                }
                if (++transient_err >= 5) {
                    advance_ntransmitted(&acked, &ntransmitted);
                    last_send_err = send_err ? send_err : EIO;
                    hard_err = 1;
                    break;
                }
            } else if (ntransmitted > prev_tx) {
                struct timeval stv;
                long tx_idx;

                transient_err = 0;
                netsnmp_get_monotonic_clock(&stv);
                for (tx_idx = prev_tx; tx_idx < ntransmitted && tx_idx < 16;
                     tx_idx++) {
                    probe_send_time[tx_idx] = stv;
                    probe_timed_out[tx_idx] = 0;
                }
            }
            next =
                schedule_exit(next, deadline, &npackets, &nreceived,
                              &ntransmitted, &tmax);
        } while (next <= 0);

        if (no_results || early_abort)
            break;

        if (hard_err) {
            int err = last_send_err ? last_send_err : EIO;

            /* This probe failed. Continue with the next probe. */
            hard_err = 0;
            last_send_err = 0;
            transient_err = 0;
            if (ntransmitted > 0 && ntransmitted <= 16)
                probe_timed_out[ntransmitted - 1] = 1;
            if (_ping_record_failed_probe(item, trap_bits, 0,
                                          _ping_send_fail_status(err), err,
                                          time(NULL)) < 0) {
                no_results = 1;
                break;
            }
            continue;
        }

        /* Recompute oldest pending probe remaining timeout after sending. */
        netsnmp_get_monotonic_clock(&now);
        tracked_tx = ntransmitted < 16 ? ntransmitted : 16;
        rem_oldest_ms = -1;
        pending = 0;
        for (k = 0; k < tracked_tx; k++) {
            uint16_t        seq1 = (uint16_t) (k + 1);
            long long       elapsed_ms, rem_ms;

            if (probe_timed_out[k] || TST(seq1 % MAX_DUP_CHK))
                continue;
            elapsed_ms =
                ((long long) now.tv_sec - (long long) probe_send_time[k].tv_sec) *
                1000LL +
                ((long long) now.tv_usec - (long long) probe_send_time[k].tv_usec) /
                1000LL;
            if (elapsed_ms >= timeout_ms) {
                time_t timep = time(NULL);

                probe_timed_out[k] = 1;
                if (_ping_record_v6_timeout(item, trap_bits, timep) < 0) {
                    no_results = 1;
                    break;
                }
            } else {
                pending++;
                rem_ms = timeout_ms - elapsed_ms;
                if (rem_oldest_ms < 0 || rem_ms < rem_oldest_ms)
                    rem_oldest_ms = rem_ms;
            }
        }
        if (no_results)
            break;
        StorageNew = _ping_get_results(item);
        if (!StorageNew) {
            no_results = 1;
            break;
        }
        if (ntransmitted >= npackets && pending == 0 &&
            (in_flight(&acked, &nreceived, &ntransmitted, &nerrors) == 0 ||
             StorageNew->pingResultsSendProbes >= (unsigned long) npackets)) {
            DEBUGMSGTL(("pingCtlTable", "all IPv6 probes finished or timed out\n"));
            break;
        }

        /* Bound wait by min(next, rem_oldest_ms) and never block in recvmsg(). */
        {
            long long       wait_ms = next;
            struct timeval  poll_end, poll_now;
            int             poll_rc = 0;
            int             ready_err = 0;

            if (rem_oldest_ms >= 0 && (wait_ms <= 0 || rem_oldest_ms < wait_ms))
                wait_ms = rem_oldest_ms;
            if (wait_ms > 0) {
                long long rem_poll_ms;

                netsnmp_get_monotonic_clock(&poll_end);
                poll_end.tv_sec += wait_ms / 1000LL;
                poll_end.tv_usec += (wait_ms % 1000LL) * 1000LL;
                if (poll_end.tv_usec >= 1000000) {
                    poll_end.tv_sec += poll_end.tv_usec / 1000000;
                    poll_end.tv_usec %= 1000000;
                }
                for (;;) {
                    if (exiting) {
                        poll_rc = -1;
                        break;
                    }
                    netsnmp_get_monotonic_clock(&poll_now);
                    rem_poll_ms =
                        ((long long) poll_end.tv_sec -
                         (long long) poll_now.tv_sec) * 1000LL +
                        ((long long) poll_end.tv_usec -
                         (long long) poll_now.tv_usec) / 1000LL;
                    if (rem_poll_ms <= 0) {
                        poll_rc = 0;
                        break;
                    }
                    poll_rc = _ping_wait_fd(icmp_sock, poll_err_supported,
                                            rem_poll_ms > INT_MAX ?
                                            INT_MAX : (int) rem_poll_ms,
                                            &ready_err);
                    if (poll_rc < 0 && errno == EINTR && !exiting)
                        continue;
                    break;
                }
            }
            if (poll_rc < 0) {
                int err = errno ? errno : EIO;

                if (exiting)
                    break;
                /* The socket is not usable. All remaining probes failed. */
                while ((StorageNew = _ping_get_results(item)) != NULL &&
                       StorageNew->pingResultsSendProbes <
                       (unsigned long) npackets) {
                    if (_ping_record_failed_probe(item, trap_bits, 0,
                                                  _ping_send_fail_status(err),
                                                  err, time(NULL)) < 0) {
                        no_results = 1;
                        break;
                    }
                }
                if (StorageNew == NULL)
                    no_results = 1;
                ntransmitted = npackets;
                break;
            }
            if (poll_rc == 0)
                continue;

        for (;;) {
            struct timeval *recv_timep = NULL;
            struct timeval  recv_time;
            int             not_ours = 0;       /* Raw socket can receive messages
                                                 * destined to other running pings. */
            int             recv_errno;
            time_t          timep;

            iov.iov_len = packlen;
            msg.msg_name = &addrbuf;
            msg.msg_namelen = sizeof(addrbuf);
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            msg.msg_control = ans_data;
            msg.msg_controllen = sizeof(ans_data);
            msg.msg_flags = 0;

            cc = -1;
#if PING_MSG_DONTWAIT == 0
            if (ready_err && poll_err_supported) {
                errno = EAGAIN;
            } else
#endif
            cc = recvmsg(icmp_sock, &msg, PING_MSG_DONTWAIT);
            recv_errno = errno;
            time(&timep);
            errno = recv_errno;

            if (cc < 0) {
                if (recv_errno == EINTR)
                    break;
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                else if (recv_errno == EAGAIN || recv_errno == EWOULDBLOCK) {
#else
                else if (recv_errno == EAGAIN) {
#endif
                    if (ready_err) {
                        int      err_rc;
                        int      saved_err;
                        int      errq_errno = 0;
                        long     err_delta = 0;
                        uint16_t err_seq = 0;

                        ready_err = 0;
                        if (!poll_err_supported) {
                            errno = EIO;
                            break;
                        }
                        errno = 0;
                        err_rc = _receive_error_msg_seq(icmp_sock, whereto,
                                                        options, ident,
                                                        &err_delta, &err_seq,
                                                        &errq_errno);
                        saved_err = errno;
                        if (err_rc != 0) {
                            int ferr = saved_err ? saved_err : EIO;

                            errq_eagain = 0;
                            if (_ping_match_and_record_errq(
                                    item, trap_bits, probe_timed_out,
                                    ntransmitted, err_seq, err_delta,
                                    ferr, timep, &nerrors) < 0) {
                                no_results = 1;
                                break;
                            }
                            if (deadline && *deadline && nerrors)
                                break;
                        } else if (errq_errno < 0) {
                            if (++errq_eagain >= 3)
                                poll_err_supported = 0;
                            break;
                        } else if (errq_errno > 0) {
                            if (errq_errno != EINTR && errq_errno != EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
                                && errq_errno != EWOULDBLOCK
#endif
                                )
                                poll_err_supported = 0;
                            else if (errq_errno != EINTR && ++errq_eagain >= 3)
                                poll_err_supported = 0;
                            break;
                        } else {
                            errq_eagain = 0;
                            not_ours = 1;
                        }
                    } else {
                        break;
                    }
                } else if (!receive_error_msg
                           (icmp_sock, whereto, options, ident, &nerrors)) {
                    if (errno) {
                        snmp_log_perror("ping: recvmsg");
                        break;
                    }
                    not_ours = 1;
                }
            } else {
                errq_eagain = 0;
                DEBUGMSGTL(("pingCtlTable", "cc>=0,else\n"));
                netsnmp_get_monotonic_clock(&recv_time);
                recv_timep = &recv_time;

                not_ours =
                    _ping_parse_v6_reply(&item->fail_series, item, &msg, cc,
                                         &addrbuf, recv_timep, timep, uid,
                                         whereto, &rtt_addend, options,
                                         interval, datalen, timing,
                                         working_recverr, outpack, &rtt, ident,
                                         &acked, &nreceived, &nrepeats,
                                         &ntransmitted, &nchecksum, &nerrors,
                                         &tmin, &tmax, &tsum, &tsum2,
                                         &confirm_flag, &confirm, &pipesize,
                                         probe_timed_out,
                                         sizeof(probe_timed_out));
                if (not_ours < 0) {
                    no_results = 1;
                    break;
                }
            }

            /*
             * See? ... someone runs another ping on this host. 
             */
            if (not_ours)
                install_filter(icmp_sock, ident);

            /*
             * If nothing is in flight, "break" returns us to pinger. 
             */
            if (in_flight(&acked, &nreceived, &ntransmitted, &nerrors) ==
                0)
                break;

#if PING_MSG_DONTWAIT == 0
            if (_ping_wait_fd(icmp_sock, poll_err_supported, 0,
                              &ready_err) <= 0)
                break;
#endif

            /*
             * Otherwise, try to recvmsg() again. recvmsg()
             * * is nonblocking after the first iteration, so that
             * * if nothing is queued, it will receive EAGAIN
             * * and return to pinger. 
             */
        }
        }
        if (no_results)
            break;
    }

    if (npackets > 0 && !exiting && !no_results) {
        struct pingResultsTable_data *res;

        if (ntransmitted >= npackets ||
            (early_abort && ntransmitted > 0 &&
             (res = _ping_get_results(item)) != NULL &&
             res->pingResultsSendProbes > 0))
            _ping_finish_test(item, trap_bits);
    }
    item->fail_series = 0;
    item->probe_failed = 0;
    item->test_failed = 0;

    finish(options, hostname, interval, timing, &rtt, start_time, deadline,
           &npackets, &nreceived, &nrepeats, &ntransmitted, &nchecksum,
           &nerrors, &tmin, &tmax, &tsum, &tsum2, &pipesize, &cur_time);
}

static unsigned long
_ping_us_to_ms(long long us)
{
    unsigned long long ms;

    if (us <= 0)
        return 0;
    ms = ((unsigned long long) us + 500ULL) / 1000ULL;
    if (ms > ULONG_MAX)
        return ULONG_MAX;
    return (unsigned long) ms;
}

int
gather_statistics(int *series, struct pingCtlTable_data *item, uint8_t * ptr,
                  int cc, uint16_t seq, int hops, int csfailed,
                  struct timeval *tv, time_t timep, int *rtt_addend,
                  int uid, int options, char *from, int interval,
                  int datalen, int timing, char *outpack, int *rtt,
                  uint16_t * acked, long *nreceived, long *nrepeats,
                  long *ntransmitted, long *nchecksum, long *tmin,
                  long *tmax, long long *tsum, long long *tsum2,
                  int *confirm_flag, int *confirm, int *pipesize)
{
    int             dupflag = 0;
    long            triptime = 0;
    int             mx_dup_ck = MAX_DUP_CHK;

    struct pingResultsTable_data *StorageNew = NULL;
    unsigned long   rtt_ms;
    long long       min_us, max_us, avg_us;

    if (!item || !tv)
        return 1;

    ++(*nreceived);
    if (!csfailed)
        acknowledge(seq, acked, ntransmitted, pipesize);

    if (csfailed) {
        ++(*nchecksum);
        --(*nreceived);
    } else if (TST(seq % mx_dup_ck)) {
        ++(*nrepeats);
        --(*nreceived);
        dupflag = 1;
    } else {
        SET(seq % mx_dup_ck);
        dupflag = 0;
        if (series)
            *series = 0;
        item->probe_failed = 0;
    }

    if (timing && !csfailed && !dupflag &&
        cc >= (int) (8 + sizeof(struct timeval))) {
        struct timeval  tmp_tv;
        long long       trip_ll;

        memcpy(&tmp_tv, ptr, sizeof(tmp_tv));
        if ((long long) tmp_tv.tv_sec < 0 ||
            (long long) tmp_tv.tv_usec < 0 ||
            (long long) tmp_tv.tv_usec >= 1000000LL ||
            (long long) tmp_tv.tv_sec > (long long) tv->tv_sec ||
            ((long long) tmp_tv.tv_sec == (long long) tv->tv_sec &&
             (long long) tmp_tv.tv_usec > (long long) tv->tv_usec)) {
            triptime = 0;
        } else {
            tvsub(tv, &tmp_tv);
            if ((long long) tv->tv_sec > (LLONG_MAX - 1000000LL) / 1000000LL)
                trip_ll = LLONG_MAX;
            else
                trip_ll = (long long) tv->tv_sec * 1000000LL +
                          (long long) tv->tv_usec;
            triptime = (trip_ll > LONG_MAX) ? LONG_MAX : (long) trip_ll;
            if (triptime >= 0 && (long long) triptime <= LLONG_MAX - *tsum)
                *tsum += triptime;
            else if (triptime >= 0)
                *tsum = LLONG_MAX;
            if ((unsigned long long) triptime <= 3037000499ULL) {
                long long sq = (long long) triptime * (long long) triptime;

                if (sq <= LLONG_MAX - *tsum2)
                    *tsum2 += sq;
                else
                    *tsum2 = LLONG_MAX;
            } else {
                *tsum2 = LLONG_MAX;
            }
            if (triptime <= INT_MAX / 8) {
                if (!(*rtt))
                    *rtt = (int) (triptime * 8);
                else
                    *rtt += (int) (triptime - (*rtt) / 8);
            }
            if (options & F_ADAPTIVE)
                update_interval(uid, interval, rtt_addend, rtt);
        }
        if (triptime < (*tmin))
            (*tmin) = triptime;
        if (triptime > (*tmax))
            (*tmax) = triptime;
    }
    *confirm = *confirm_flag;

    if (options & F_FLOOD) {
        if (!(options & F_QUIET)) {
            if (!csfailed)
                NETSNMP_IGNORE_RESULT(write(STDOUT_FILENO, "\b \b", 3));
            else
                NETSNMP_IGNORE_RESULT(write(STDOUT_FILENO, "\bC", 1));
        }
    } else if (!(options & F_QUIET)) {
        int             i;
        uint8_t        *cp, *dp;

        DEBUGMSGTL(("pingCtlTable", "%d bytes from %s: icmp_seq=%u", cc, from,
                    seq));

        if (hops >= 0)
            DEBUGMSGTL(("pingCtlTable", " ttl=%d", hops));

        if (cc < datalen + 8) {
            DEBUGMSGTL(("pingCtlTable", " (truncated)\n"));
            goto update_results;
        }
        if (timing) {
            if (triptime >= 100000)
                DEBUGMSGTL(("pingCtlTable", " time=%ld ms", triptime / 1000));
            else if (triptime >= 10000)
                DEBUGMSGTL(("pingCtlTable", " time=%ld.%01ld ms",
                            triptime / 1000, (triptime % 1000) / 100));
            else if (triptime >= 1000)
                DEBUGMSGTL(("pingCtlTable", " time=%ld.%02ld ms",
                            triptime / 1000, (triptime % 1000) / 10));
            else
                DEBUGMSGTL(("pingCtlTable", " time=%ld.%03ld ms",
                            triptime / 1000, triptime % 1000));
        }
        if (dupflag)
            DEBUGMSGTL(("pingCtlTable", " (DUP!)"));
        if (csfailed)
            DEBUGMSGTL(("pingCtlTable", " (BAD CHECKSUM!)"));

        /*
         * check the data 
         */
        if (datalen + 8 <= cc) {
            cp = ((u_char *) ptr) + sizeof(struct timeval);
            dp = (u_char *)&outpack[8 + sizeof(struct timeval)];
            for (i = sizeof(struct timeval); i < datalen; ++i, ++cp, ++dp) {
                if (*cp != *dp) {
                    DEBUGMSGTL(("pingCtlTable",
                                "\nwrong data byte #%d should be 0x%x but was 0x%x",
                                i, *dp, *cp));
                    cp = (u_char *) ptr + sizeof(struct timeval);
                    for (i = sizeof(struct timeval); i < datalen; ++i, ++cp) {
                        if ((i % 32) == sizeof(struct timeval))
                            DEBUGMSGTL(("pingCtlTable", "\n#%d\t", i));
                        DEBUGMSGTL(("pingCtlTable", "%x ", *cp));
                    }
                    break;
                }
            }
        }
    }

update_results:
    if (csfailed || dupflag)
        return 0;

    StorageNew = _ping_get_results(item);
    if (!StorageNew)
        return SNMP_ERR_NOSUCHNAME;

    rtt_ms = _ping_us_to_ms(triptime);
    min_us = (*tmin == LONG_MAX || *tmin < 0) ? 0 : *tmin;
    max_us = (*tmax < 0) ? 0 : *tmax;
    if (*tsum >= 0) {
        unsigned long long denom =
            (StorageNew->pingResultsProbeResponses < ULONG_MAX) ?
            (unsigned long long) StorageNew->pingResultsProbeResponses + 1ULL :
            (unsigned long long) ULONG_MAX;

        avg_us = (long long) ((unsigned long long) (*tsum) / denom);
    } else {
        avg_us = 0;
    }

    StorageNew->pingResultsMinRtt = _ping_us_to_ms(min_us);
    StorageNew->pingResultsMaxRtt = _ping_us_to_ms(max_us);
    StorageNew->pingResultsAverageRtt = _ping_us_to_ms(avg_us);
    if (StorageNew->pingResultsProbeResponses < ULONG_MAX)
        StorageNew->pingResultsProbeResponses =
            StorageNew->pingResultsProbeResponses + 1;
    if (StorageNew->pingResultsSendProbes < ULONG_MAX)
        StorageNew->pingResultsSendProbes =
            StorageNew->pingResultsSendProbes + 1;
    StorageNew->pingResultsRttSumOfSquares =
        _ping_add_sum_of_squares(StorageNew->pingResultsRttSumOfSquares,
                                 rtt_ms);

    StorageNew->pingResultsLastGoodProbe_time = timep;
    free(StorageNew->pingResultsLastGoodProbe);
    {
        u_char         *dt =
            date_n_time(&timep, &StorageNew->pingResultsLastGoodProbeLen);

        StorageNew->pingResultsLastGoodProbe =
            (dt && StorageNew->pingResultsLastGoodProbeLen > 0) ?
            netsnmp_memdup(dt, StorageNew->pingResultsLastGoodProbeLen) :
            NULL;
        if (!StorageNew->pingResultsLastGoodProbe)
            StorageNew->pingResultsLastGoodProbeLen = 0;
    }

    /* ProbeHistory               */
    _ping_record_history_row(item, rtt_ms, 1, 0, timep);
    return 0;
}

static long long
llsqrt(long long a)
{
    unsigned long long prev = ULLONG_MAX;
    unsigned long long ua, x;

    if (a <= 0)
        return 0;
    ua = (unsigned long long) a;
    x = ua;
    while (x < prev) {
        prev = x;
        x = (x + (ua / x)) / 2;
    }

    return (long long) x;
}

/*
 * finish --
 *      Print out statistics, and give up.
 */
void
finish(int options, char *hostname, int interval, int timing, int *rtt,
       struct timeval *start_time, int *deadline, long *npackets,
       long *nreceived, long *nrepeats, long *ntransmitted,
       long *nchecksum, long *nerrors, long *tmin, long *tmax,
       long long *tsum, long long *tsum2, int *pipesize,
       struct timeval *cur_time)
{
    struct timeval  tv = *cur_time;

    tvsub(&tv, start_time);

    DEBUGMSGTL(("pingCtlTable", "--- %s ping statistics ---\n", hostname));

    if (*nrepeats)
        DEBUGMSGTL(("pingCtlTable", ", +%ld duplicates", *nrepeats));
    if (*nchecksum)
        DEBUGMSGTL(("pingCtlTable", ", +%ld corrupted", *nchecksum));
    if (*nerrors)
        DEBUGMSGTL(("pingCtlTable", ", +%ld errors", *nerrors));
    if (*ntransmitted) {
        long long       total_ms =
            ((long long) tv.tv_sec > (LLONG_MAX - 1000LL) / 1000LL) ?
            LLONG_MAX :
            (long long) tv.tv_sec * 1000LL + (long long) (tv.tv_usec / 1000);

        DEBUGMSGTL(("pingCtlTable", ", %lld%% loss",
                    (((long long) (*ntransmitted) -
                      (long long) (*nreceived)) * 100LL) /
                    (long long) (*ntransmitted)));
        DEBUGMSGTL(("pingCtlTable", ", time %lldms", total_ms));
    }

    if ((*nreceived) && timing) {
        long long       ntotal =
            (long long) (*nreceived) + (long long) (*nrepeats);

        if (ntotal > 0) {
            long long       mean = (*tsum) / ntotal;
            long long       mean_sq = (*tsum2) / ntotal;
            long long       var = 0, tmdev;

            *tsum = mean;
            *tsum2 = mean_sq;
            if (mean >= 0 && (unsigned long long) mean <= 3037000499ULL) {
                long long sq_mean = mean * mean;

                if (mean_sq > sq_mean)
                    var = mean_sq - sq_mean;
            }
            tmdev = llsqrt(var);

            DEBUGMSGTL(("pingCtlTable",
                        "rtt min/avg/max/mdev = %ld.%03ld/%llu.%03llu"
                        "/%ld.%03ld/%lld.%03lld ms",
                        (*tmin) / 1000, (*tmin) % 1000,
                        (unsigned long long) (mean / 1000),
                        (unsigned long long) (mean % 1000),
                        (*tmax) / 1000, (*tmax) % 1000, tmdev / 1000,
                        tmdev % 1000));
        }
    }
    if ((*pipesize) > 1)
        DEBUGMSGTL(("pingCtlTable", ", pipe %d", *pipesize));
    if ((*ntransmitted) > 1
        && (!interval || (options & (F_FLOOD | F_ADAPTIVE)))) {
        long long       elapsed_us =
            ((long long) tv.tv_sec > (LLONG_MAX - 1000000LL) / 1000000LL) ?
            LLONG_MAX :
            (1000000LL * (long long) tv.tv_sec + (long long) tv.tv_usec);
        long long       ipg = elapsed_us / ((long long) (*ntransmitted) - 1);

        DEBUGMSGTL(("pingCtlTable", ", ipg/ewma %lld.%03lld/%d.%03d ms",
                    ipg / 1000, ipg % 1000,
                    (*rtt) / 8000, ((*rtt) / 8) % 1000));
    }
    return;
    /* return(deadline ? (*nreceived)<(*npackets) : (*nreceived)==0); */
}


void
status(int timing, int *rtt, long *nreceived, long *nrepeats,
       long *ntransmitted, long *tmin, long *tmax, long long *tsum,
       long long *tsum2)
{
    int             loss = 0;

    status_snapshot = 0;

    if (*ntransmitted)
        loss = (int) ((((long long) (*ntransmitted) -
                        (long long) (*nreceived)) * 100LL) /
                      (long long) (*ntransmitted));

    DEBUGMSGTL(("pingCtlTable", "\n%ld/%ld packets, %d%% loss", *ntransmitted,
                *nreceived, loss));

    if ((*nreceived) && timing) {
        long long       ntotal =
            (long long) (*nreceived) + (long long) (*nrepeats);

        if (ntotal > 0) {
            long long       tavg = (*tsum) / ntotal;

            DEBUGMSGTL(("pingCtlTable",
                        ", min/avg/ewma/max = %ld.%03ld/%llu.%03llu"
                        "/%d.%03d/%ld.%03ld ms",
                        (*tmin) / 1000, (*tmin) % 1000,
                        (unsigned long long) (tavg / 1000),
                        (unsigned long long) (tavg % 1000),
                        (*rtt) / 8000, ((*rtt) / 8) % 1000, (*tmax) / 1000,
                        (*tmax) % 1000));
        }
    }
    DEBUGMSGTL(("pingCtlTable", "\n"));
}


NETSNMP_STATIC_INLINE int
ipv6_addr_any(const struct in6_addr *addr)
{
    static const struct in6_addr in6_anyaddr;
    return (memcmp(addr, &in6_anyaddr, 16) == 0);
}

static int
_receive_error_msg_seq(int icmp_sock, struct sockaddr_in6 *whereto,
                       int options, int *ident, long *nerrors,
                       uint16_t *err_seq, int *errq_errno)
{
#if defined(IPV6_RECVERR) && defined(MSG_ERRQUEUE) && defined(SO_EE_ORIGIN_ICMP6)
    int             res;
    char            cbuf[512];
    struct iovec    iov;
    struct msghdr   msg;
    struct cmsghdr *cmsg;
    struct sock_extended_err e_storage, *e;
    struct icmp6_hdr icmph;
    struct sockaddr_in6 target;
    int             net_errors = 0;
    int             local_errors = 0;
    int             saved_errno = errno;

    if (err_seq)
        *err_seq = 0;
    if (errq_errno)
        *errq_errno = 0;
    iov.iov_base = &icmph;
    iov.iov_len = sizeof(icmph);
    msg.msg_name = (void *) &target;
    msg.msg_namelen = sizeof(target);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_flags = 0;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    res = recvmsg(icmp_sock, &msg, MSG_ERRQUEUE | PING_MSG_DONTWAIT);
    if (res < 0) {
        if (errq_errno)
            *errq_errno = errno ? errno : EIO;
        goto out;
    }

    e = NULL;
    for (cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_IPV6 && cmsg->cmsg_type == IPV6_RECVERR) {
            if (cmsg->cmsg_len >= CMSG_LEN(sizeof(e_storage))) {
                memcpy(&e_storage, CMSG_DATA(cmsg), sizeof(e_storage));
                e = &e_storage;
            }
        }
    }
    if (e == NULL) {
        snmp_log(LOG_ERR, "ping: missing IPV6_RECVERR cmsg\n");
        if (errq_errno)
            *errq_errno = -1;
        goto out;
    }

    if (e->ee_origin == SO_EE_ORIGIN_LOCAL) {
        local_errors++;
        (*nerrors)++;
        if (err_seq && (size_t) res >= sizeof(icmph) &&
            icmph.icmp6_type == ICMP6_ECHO_REQUEST &&
            icmph.icmp6_id == (uint16_t) *ident)
            *err_seq = icmph.icmp6_seq;
        if (e->ee_errno != 0)
            saved_errno = e->ee_errno;
        if (options & F_QUIET)
            goto out;
        if (options & F_FLOOD)
            NETSNMP_IGNORE_RESULT(write(STDOUT_FILENO, "E", 1));
        else if (e->ee_errno != EMSGSIZE)
            snmp_log(LOG_ERR, "ping: local error: %s\n",
                     e->ee_errno ? strerror(e->ee_errno) : "unknown error");
        else
            snmp_log(LOG_ERR, "ping: local error: Message too long, mtu=%u\n",
                     e->ee_info);
    } else if (e->ee_origin == SO_EE_ORIGIN_ICMP6) {
        if ((size_t) res < sizeof(icmph) ||
            msg.msg_namelen < (socklen_t) sizeof(target) ||
            memcmp(&target.sin6_addr, &(whereto->sin6_addr), 16) ||
            icmph.icmp6_type != ICMP6_ECHO_REQUEST ||
            icmph.icmp6_id != (uint16_t) *ident) {
            /*
             * Not our error, not an error at all. Clear. 
             */
            saved_errno = 0;
            goto out;
        }

        net_errors++;
        (*nerrors)++;
        if (err_seq)
            *err_seq = icmph.icmp6_seq;
        if (e->ee_errno != 0)
            saved_errno = e->ee_errno;
        if (options & F_QUIET)
            goto out;
        if (options & F_FLOOD) {
            NETSNMP_IGNORE_RESULT(write(STDOUT_FILENO, "\bE", 2));
        } else {
            fflush(stdout);
        }
    } else if (errq_errno) {
        *errq_errno = -1;
    }

  out:
    errno = saved_errno;
    return net_errors ? net_errors : -local_errors;
#else
    (void) icmp_sock;
    (void) whereto;
    (void) options;
    (void) ident;
    (void) nerrors;
    if (err_seq)
        *err_seq = 0;
    if (errq_errno)
#ifdef ENOTSUP
        *errq_errno = ENOTSUP;
#else
        *errq_errno = EIO;
#endif
    return 0;
#endif
}

int
receive_error_msg(int icmp_sock, struct sockaddr_in6 *whereto, int options,
                  int *ident, long *nerrors)
{
    return _receive_error_msg_seq(icmp_sock, whereto, options, ident, nerrors,
                                  NULL, NULL);
}

int
send_v6(int icmp_sock, int cmsglen, char *cmsgbuf,
        struct sockaddr_in6 *whereto, int datalen, int timing,
        char *outpack, int *ident, long *ntransmitted, int *confirm)
{
    struct icmp6_hdr icmph;
    int             cc;
    int             i;
    int             mx_dup_ck = MAX_DUP_CHK;

    if (icmp_sock < 0) {
        errno = EBADF;
        return -1;
    }
    if (!whereto || !outpack || !ident || !ntransmitted || !confirm ||
        cmsglen < 0 || (cmsglen > 0 && !cmsgbuf) ||
        datalen < 0 || datalen > MAX_PACKET - 8 ||
        (timing && (size_t) datalen < sizeof(struct timeval))) {
        errno = EINVAL;
        return -1;
    }

    cc = datalen + 8;           /* skips ICMP portion */

    memset(&icmph, 0, sizeof(icmph));
    icmph.icmp6_type = ICMP6_ECHO_REQUEST;
    icmph.icmp6_code = 0;
    icmph.icmp6_cksum = 0;
    icmph.icmp6_seq = (uint16_t) ((*ntransmitted) + 1);
    icmph.icmp6_id = (uint16_t) *ident;
    memcpy(outpack, &icmph, sizeof(icmph));

    CLR(icmph.icmp6_seq % mx_dup_ck);

    if (timing) {
        struct timeval now_tv;

        netsnmp_get_monotonic_clock(&now_tv);
        memcpy(&outpack[8], &now_tv, sizeof(now_tv));
    }

    if (cmsglen == 0) {
        i = sendto(icmp_sock, (char *) outpack, cc, *confirm,
                   (struct sockaddr *) whereto,
                   sizeof(struct sockaddr_in6));
    } else {
        struct msghdr   mhdr;
        struct iovec    iov;

        iov.iov_len = cc;
        iov.iov_base = outpack;

        memset(&mhdr, 0, sizeof(mhdr));
        mhdr.msg_name = whereto;
        mhdr.msg_namelen = sizeof(struct sockaddr_in6);
        mhdr.msg_iov = &iov;
        mhdr.msg_iovlen = 1;
        mhdr.msg_control = cmsgbuf;
        mhdr.msg_controllen = cmsglen;

        i = sendmsg(icmp_sock, &mhdr, *confirm);
    }
    *confirm = 0;

    return (cc == i ? 0 : i);
}

static int
_ping_valid_v6_seq(uint16_t seq, const long *ntransmitted)
{
    uint16_t diff;

    if (!ntransmitted || *ntransmitted <= 0)
        return 0;
    diff = (uint16_t) ((uint16_t) (*ntransmitted) - seq);
    if (*ntransmitted <= 0x7FFF)
        return diff < (uint16_t) (*ntransmitted);
    return diff <= 0x7FFF;
}

/*
 * parse_reply --
 *      Print out the packet, if it came from us.  This logic is necessary
 * because ALL readers of the ICMP socket get a copy of ALL ICMP packets
 * which arrive ('tis only fair).  This permits multiple copies of this
 * program to be run without having intermingled output (or statistics!).
 */
int
_ping_parse_v6_reply(int *series, struct pingCtlTable_data *item,
                     struct msghdr *msg, int cc, void *addr,
                     struct timeval *tv, time_t timep, int uid,
                     struct sockaddr_in6 *whereto, int *rtt_addend,
                     int options, int interval, int datalen, int timing,
                     int working_recverr, char *outpack, int *rtt, int *ident,
                     uint16_t * acked, long *nreceived, long *nrepeats,
                     long *ntransmitted, long *nchecksum, long *nerrors,
                     long *tmin, long *tmax, long long *tsum, long long *tsum2,
                     int *confirm_flag, int *confirm, int *pipesize,
                     unsigned char *probe_timed_out, size_t n_timed_out)
{
    struct sockaddr_in6 from_addr;
    uint8_t        *buf;
    struct cmsghdr *c;
    struct icmp6_hdr icmph_buf, *icmph;
    int             hops = -1;

    if (!msg || !msg->msg_iov || !msg->msg_iov->iov_base)
        return 1;
    if (msg->msg_name != NULL) {
        if (msg->msg_namelen < (socklen_t) sizeof(from_addr))
            return 1;
        memcpy(&from_addr, msg->msg_name, sizeof(from_addr));
    } else if (addr != NULL) {
        memcpy(&from_addr, addr, sizeof(from_addr));
    } else {
        return 1;
    }
    buf = msg->msg_iov->iov_base;

    for (c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
        if (c->cmsg_level != SOL_IPV6)
            continue;
#ifdef IPV6_HOPLIMIT
        if (c->cmsg_type == IPV6_HOPLIMIT &&
            c->cmsg_len >= CMSG_LEN(sizeof(int))) {
            memcpy(&hops, CMSG_DATA(c), sizeof(hops));
            continue;
        }
#endif
#if defined(IPV6_RECVHOPLIMIT) && defined(IPV6_HOPLIMIT) && (IPV6_RECVHOPLIMIT != IPV6_HOPLIMIT)
        if (c->cmsg_type == IPV6_RECVHOPLIMIT &&
            c->cmsg_len >= CMSG_LEN(sizeof(int))) {
            memcpy(&hops, CMSG_DATA(c), sizeof(hops));
        }
#endif
    }


    /*
     * Now the ICMP part 
     */

    if (cc < 8) {
        if (options & F_VERBOSE)
            snmp_log(LOG_ERR, "ping: packet too short (%d bytes)\n", cc);
        return 1;
    }
    memcpy(&icmph_buf, buf, sizeof(icmph_buf));
    icmph = &icmph_buf;
    if (icmph->icmp6_type == ICMP6_ECHO_REPLY) {
        if (icmph->icmp6_id != (uint16_t) *ident ||
            !_ping_valid_v6_seq(icmph->icmp6_seq, ntransmitted))
            return 1;
        if (probe_timed_out != NULL && icmph->icmp6_seq >= 1 &&
            (size_t) (icmph->icmp6_seq - 1) < n_timed_out &&
            probe_timed_out[icmph->icmp6_seq - 1])
            return 0;
        if (gather_statistics(series, item, buf + sizeof(struct icmp6_hdr), cc,
                              icmph->icmp6_seq,
                              hops, 0, tv, timep, rtt_addend, uid, options,
                              pr_addr(&from_addr.sin6_addr, options), interval,
                              datalen, timing, outpack, rtt, acked,
                              nreceived, nrepeats, ntransmitted, nchecksum,
                              tmin, tmax, tsum, tsum2, confirm_flag,
                              confirm, pipesize))
            return 0;
    } else {
        int             nexthdr;
        struct ip6_hdr  iph1;
        struct icmp6_hdr icmph1;
        const uint8_t  *inner;

        /*
         * We must not ever fall here. All the messages but
         * * echo reply are blocked by filter and error are
         * * received with IPV6_RECVERR. Ugly code is preserved
         * * however, just to remember what crap we avoided
         * * using RECVRERR. :-)
         */

        if (cc < (int) (8 + sizeof(struct ip6_hdr) + 8))
            return 1;

        inner = buf + 8;
        memcpy(&iph1, inner, sizeof(iph1));
        if (memcmp(&iph1.ip6_dst, &(whereto->sin6_addr), 16))
            return 1;

        nexthdr = iph1.ip6_nxt;
        inner += sizeof(struct ip6_hdr);

        if (nexthdr == 44) {
            if (cc < (int) (8 + sizeof(struct ip6_hdr) + 8 + 8))
                return 1;
            nexthdr = *inner;
            inner += 8;
        }
        if (nexthdr == IPPROTO_ICMPV6) {
            memcpy(&icmph1, inner, sizeof(icmph1));
            if (icmph1.icmp6_type != ICMP6_ECHO_REQUEST ||
                icmph1.icmp6_id != (uint16_t) *ident ||
                !_ping_valid_v6_seq(icmph1.icmp6_seq, ntransmitted))
                return 1;
            if (probe_timed_out != NULL && icmph1.icmp6_seq >= 1 &&
                (size_t) (icmph1.icmp6_seq - 1) < n_timed_out &&
                probe_timed_out[icmph1.icmp6_seq - 1])
                return 0;
            if (TST(icmph1.icmp6_seq % MAX_DUP_CHK))
                return 0;
            acknowledge(icmph1.icmp6_seq, acked, ntransmitted,
                        pipesize);
            if (working_recverr)
                return 0;
            (*nerrors)++;
            if (item != NULL && probe_timed_out != NULL &&
                icmph1.icmp6_seq >= 1 &&
                (size_t) (icmph1.icmp6_seq - 1) < n_timed_out) {
                unsigned char trap_bits = 0;
                int           err_code = EHOSTUNREACH;

                switch (icmph->icmp6_type) {
#if defined(ICMP6_PACKET_TOO_BIG) && defined(EMSGSIZE)
                case ICMP6_PACKET_TOO_BIG:
                    err_code = EMSGSIZE;
                    break;
#endif
#if defined(ICMP6_TIME_EXCEEDED) && defined(ETIMEDOUT)
                case ICMP6_TIME_EXCEEDED:
                    err_code = ETIMEDOUT;
                    break;
#endif
#if defined(ICMP6_PARAM_PROB) && defined(EPROTO)
                case ICMP6_PARAM_PROB:
                    err_code = EPROTO;
                    break;
#endif
                default:
                    break;
                }
                if (item->pingCtlTrapGeneration != NULL &&
                    item->pingCtlTrapGenerationLen > 0)
                    trap_bits = (unsigned char) item->pingCtlTrapGeneration[0];
                probe_timed_out[icmph1.icmp6_seq - 1] = 1;
                if (_ping_record_failed_probe(
                        item, trap_bits, 0,
                        _ping_send_fail_status(err_code),
                        err_code, timep) < 0)
                    return -1;
            }
            if (options & F_FLOOD) {
                NETSNMP_IGNORE_RESULT(write(STDOUT_FILENO, "\bE", 2));
                return 0;
            }
            DEBUGMSGTL(("pingCtlTable", "From %s: icmp_seq=%u ",
                        pr_addr(&from_addr.sin6_addr, options),
                        icmph1.icmp6_seq));
        } else {
            /*
             * We've got something other than an ECHOREPLY 
             */
            if (!(options & F_VERBOSE) || uid)
                return 1;
            DEBUGMSGTL(("pingCtlTable", "From %s: ",
                        pr_addr(&from_addr.sin6_addr, options)));
        }
        /* pr_icmph(icmph->icmp6_type, icmph->icmp6_code, ntohl(icmph->icmp6_mtu)); */
    }

    return 0;
}

int
parse_reply(int *series, struct pingCtlTable_data *item,
            struct msghdr *msg, int cc, void *addr, struct timeval *tv,
            time_t timep, int uid, struct sockaddr_in6 *whereto,
            int *rtt_addend, int options, int interval, int datalen,
            int timing, int working_recverr, char *outpack, int *rtt,
            int *ident, uint16_t * acked, long *nreceived, long *nrepeats,
            long *ntransmitted, long *nchecksum, long *nerrors, long *tmin,
            long *tmax, long long *tsum, long long *tsum2,
            int *confirm_flag, int *confirm, int *pipesize)
{
    return _ping_parse_v6_reply(series, item, msg, cc, addr, tv, timep, uid,
                                whereto, rtt_addend, options, interval, datalen,
                                timing, working_recverr, outpack, rtt, ident,
                                acked, nreceived, nrepeats, ntransmitted,
                                nchecksum, nerrors, tmin, tmax, tsum, tsum2,
                                confirm_flag, confirm, pipesize, NULL, 0);
}



#if defined(__linux__) && defined(SO_ATTACH_FILTER)
#include <linux/filter.h>
void
install_filter(int icmp_sock, int *ident)
{
    struct sock_filter insns[] = {
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4),  /* Load icmp echo ident */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0xAAAA, 0, 1),      /* Ours? */
        BPF_STMT(BPF_RET | BPF_K, ~0U), /* Yes, it passes. */
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),  /* Load icmp type */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ICMP6_ECHO_REPLY, 1, 0),   /* Echo? */
        BPF_STMT(BPF_RET | BPF_K, ~0U), /* No. It passes. This must not happen. */
        BPF_STMT(BPF_RET | BPF_K, 0),   /* Echo with wrong ident. Reject. */
    };
    struct sock_fprog filter;

    if (icmp_sock < 0 || !ident)
        return;

    /*
     * Patch bpflet for current identifier. 
     */
    insns[1].k = (uint32_t) htons(*ident);
    filter.len = sizeof(insns) / sizeof(insns[0]);
    filter.filter = insns;

    if (setsockopt
        (icmp_sock, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof(filter)))
        DEBUGMSGTL(("pingCtlTable",
                    "WARNING: failed to install socket filter\n"));
}
#else
void
install_filter(int icmp_sock, int *ident)
{
    (void) icmp_sock;
    (void) ident;
}
#endif


/*
 * pr_addr --
 *      Return an ascii host address as a dotted quad and optionally with
 * a hostname.
 */
static char    *
pr_addr(struct in6_addr *addr, int options)
{
    struct hostent *hp = NULL;

    if (!(options & F_NUMERIC))
        hp = netsnmp_gethostbyaddr((uint8_t *) addr, sizeof(struct in6_addr),
                                   AF_INET6);

    return hp ? hp->h_name : pr_addr_n(addr);
}

static char    *
pr_addr_n(struct in6_addr *addr)
{
    static char     str[64];
    inet_ntop(AF_INET6, addr, str, sizeof(str));
    return str;
}
#endif /* NETSNMP_ENABLE_IPV6 */
