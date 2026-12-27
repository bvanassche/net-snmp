/*
 *Copyright(c)2004,Cisco URP imburses and Network Information Center in Beijing University of Posts and Telecommunications researches.
 *
 *All right reserved
 *
 *File Name:traceRouteCtlTable.c
 *File Description:Rows of traceRouteCtlTable MIB add delete ans read.
 *              Rows of traceRouteResultsTable MIB add and delete.
 *              Rows of traceRouteProbeHistoryTable MIB add and delete.
 *              Rows of traceRouteHopsTable MIB add and delete.
 *              The main function is also here.
 *
 *Current Version:1.0
 *Author:ChenJing
 *Date:2004.8.20
 */


#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <pthread.h>
#include <math.h>
#include <stddef.h>
#ifdef HAVE_POLL
#ifdef HAVE_SYS_POLL_H
#include <sys/poll.h>
#elif defined(HAVE_POLL_H) || defined(HAVE_POLL)
#include <poll.h>
#endif
#endif

netsnmp_feature_require(header_complex_find_entry);
netsnmp_feature_require(snmpd_unregister_config_handler);

#include "traceRouteCtlTable.h"
#include "traceRouteResultsTable.h"
#include "traceRouteProbeHistoryTable.h"
#include "traceRouteHopsTable.h"
#include "header_complex.h"

oid             traceRouteCtlTable_variables_oid[] =
    { 1, 3, 6, 1, 2, 1, 81, 1, 2 };

/* trap */
oid             traceRoutePathChange[] = { 1, 3, 6, 1, 2, 1, 81, 0, 1 };
oid             traceRouteTestFailed[] = { 1, 3, 6, 1, 2, 1, 81, 0, 2 };
oid             traceRouteTestCompleted[] = { 1, 3, 6, 1, 2, 1, 81, 0, 3 };

#ifdef NETSNMP_NO_WRITE_SUPPORT
#define TRACEROUTE_ACCESS NETSNMP_OLDAPI_RONLY
#else
#define TRACEROUTE_ACCESS NETSNMP_OLDAPI_RWRITE
#endif

struct variable2 traceRouteCtlTable_variables[] = {
    /*
     * magic number        , variable type , ro/rw , callback fn  , L, oidsuffix 
     */

    {COLUMN_TRACEROUTECTLTARGETADDRESSTYPE, ASN_INTEGER, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 3}},
    {COLUMN_TRACEROUTECTLTARGETADDRESS,   ASN_OCTET_STR, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 4}},
    {COLUMN_TRACEROUTECTLBYPASSROUTETABLE,  ASN_INTEGER, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 5}},
    {COLUMN_TRACEROUTECTLDATASIZE,     ASN_UNSIGNED, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 6}},
    {COLUMN_TRACEROUTECTLTIMEOUT,      ASN_UNSIGNED, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 7}},
    {COLUMN_TRACEROUTECTLPROBESPERHOP, ASN_UNSIGNED, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 8}},
    {COLUMN_TRACEROUTECTLPORT,         ASN_UNSIGNED, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 9}},
    {COLUMN_TRACEROUTECTLMAXTTL,       ASN_UNSIGNED, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 10}},
    {COLUMN_TRACEROUTECTLDSFIELD,      ASN_UNSIGNED, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 11}},
    {COLUMN_TRACEROUTECTLSOURCEADDRESSTYPE, ASN_INTEGER, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 12}},
    {COLUMN_TRACEROUTECTLSOURCEADDRESS,   ASN_OCTET_STR, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 13}},
    {COLUMN_TRACEROUTECTLIFINDEX,       ASN_INTEGER, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 14}},
    {COLUMN_TRACEROUTECTLMISCOPTIONS, ASN_OCTET_STR, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 15}},
    {COLUMN_TRACEROUTECTLMAXFAILURES,  ASN_UNSIGNED, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 16}},
    {COLUMN_TRACEROUTECTLDONTFRAGMENT,  ASN_INTEGER, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 17}},
    {COLUMN_TRACEROUTECTLINITIALTTL,   ASN_UNSIGNED, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 18}},
    {COLUMN_TRACEROUTECTLFREQUENCY,    ASN_UNSIGNED, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 19}},
    {COLUMN_TRACEROUTECTLSTORAGETYPE,   ASN_INTEGER, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 20}},
    {COLUMN_TRACEROUTECTLADMINSTATUS,   ASN_INTEGER, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 21}},
    {COLUMN_TRACEROUTECTLDESCR,       ASN_OCTET_STR, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 22}},
    {COLUMN_TRACEROUTECTLMAXROWS,      ASN_UNSIGNED, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 23}},
    {COLUMN_TRACEROUTECTLTRAPGENERATION,  ASN_OCTET_STR, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 24}},
    {COLUMN_TRACEROUTECTLCREATEHOPSENTRIES, ASN_INTEGER, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 25}},
    {COLUMN_TRACEROUTECTLTYPE,        ASN_OBJECT_ID, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 26}},
    {COLUMN_TRACEROUTECTLROWSTATUS,     ASN_INTEGER, TRACEROUTE_ACCESS,
     var_traceRouteCtlTable, 2, {1, 27}}

};
#undef TRACEROUTE_ACCESS

/*
 * global storage of our data, saved in and configured by header_complex() 
 */

struct header_complex_index *traceRouteCtlTableStorage = NULL;
struct header_complex_index *traceRouteResultsTableStorage = NULL;
struct header_complex_index *traceRouteProbeHistoryTableStorage = NULL;
struct header_complex_index *traceRouteHopsTableStorage = NULL;

static char *
findsaddr(const struct sockaddr_in *to, struct sockaddr_in *from);
static void
free_ifaddrlist(void);
static void
free_traceRouteCtlTable_data(struct traceRouteCtlTable_data *StorageDel);
#ifndef NETSNMP_NO_WRITE_SUPPORT
static void
_traceroute_cleanup_pending_ops(void);
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
int
traceRouteResultsTable_add(struct traceRouteCtlTable_data *thedata);
int
traceRouteResultsTable_del(struct traceRouteCtlTable_data *thedata);
int
traceRouteProbeHistoryTable_del(struct traceRouteCtlTable_data *thedata);
int
traceRouteHopsTable_del(struct traceRouteCtlTable_data *thedata);

static int      traceRouteCtl_initialized = 0;
static volatile int exiting = 0;
static int      _traceroute_active = 0;

void
init_traceRouteCtlTable(void)
{
    if (traceRouteCtl_initialized)
        return;
    traceRouteCtl_initialized = 1;
    exiting = 0;

    DEBUGMSGTL(("traceRouteCtlTable", "initializing...  "));
    /*
     * register ourselves with the agent to handle our mib tree 
     */
    REGISTER_MIB("traceRouteCtlTable", traceRouteCtlTable_variables,
                 variable2, traceRouteCtlTable_variables_oid);

    /*
     * register our config handler(s) to deal with registrations 
     */
    snmpd_register_config_handler("traceRouteCtlTable",
                                  parse_traceRouteCtlTable, NULL, NULL);

    /*
     * we need to be called back later to store our data 
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_traceRouteCtlTable, NULL);

    DEBUGMSGTL(("traceRouteCtlTable", "done.\n"));
}

static void
init_trResultsTable_ipv4(char *host,
                         struct traceRouteResultsTable_data *StorageTmp)
{
    struct sockaddr whereto;        /* Who to try to reach */
    struct sockaddr_in *to = (struct sockaddr_in *) &whereto;
    struct hostinfo *hi;
    const char     *addr_str;

    if (!host || !*host) {
        StorageTmp->traceRouteResultsIpTgtAddrType = 0;
        StorageTmp->traceRouteResultsIpTgtAddr = strdup("");
        StorageTmp->traceRouteResultsIpTgtAddrLen = 0;
        return;
    }

    hi = gethostinfo(host);
    if (hi == NULL || hi->n <= 0) {
        DEBUGMSGTL(("traceRouteCtlTable", "init_trResultsTable_ipv4 failed for %s\n",
                    host));
        if (hi)
            freehostinfo(hi);
        StorageTmp->traceRouteResultsIpTgtAddrType = 0;
        StorageTmp->traceRouteResultsIpTgtAddr = strdup("");
        StorageTmp->traceRouteResultsIpTgtAddrLen = 0;
        return;
    }

    setsin(to, hi->addrs[0]);
    addr_str = inet_ntoa(to->sin_addr);
    if (addr_str == NULL) {
        StorageTmp->traceRouteResultsIpTgtAddrType = 0;
        StorageTmp->traceRouteResultsIpTgtAddr = strdup("");
        StorageTmp->traceRouteResultsIpTgtAddrLen = 0;
    } else {
        StorageTmp->traceRouteResultsIpTgtAddr = strdup(addr_str);
        if (StorageTmp->traceRouteResultsIpTgtAddr == NULL) {
            StorageTmp->traceRouteResultsIpTgtAddrType = 0;
            StorageTmp->traceRouteResultsIpTgtAddrLen = 0;
        } else {
            StorageTmp->traceRouteResultsIpTgtAddrType = 1;
            StorageTmp->traceRouteResultsIpTgtAddrLen = strlen(addr_str);
        }
    }
    freehostinfo(hi);
}

#ifdef NETSNMP_ENABLE_IPV6
static void
init_trResultsTable_ipv6(char *host,
                         struct traceRouteResultsTable_data *StorageTmp)
{
    struct sockaddr_in6 whereto;    /* Who to try to reach */
    struct sockaddr_in6 *to = (struct sockaddr_in6 *) &whereto;
    struct addrinfo *ai = NULL;
    char            pa[64];

    memset(pa, '\0', sizeof(pa));
    memset(&whereto, 0, sizeof(whereto));
    to->sin6_family = AF_INET6;
    to->sin6_port = htons(33434);

    if (host && *host && inet_pton(AF_INET6, host, &to->sin6_addr) > 0) {
        StorageTmp->traceRouteResultsIpTgtAddr = strdup(host);
        if (StorageTmp->traceRouteResultsIpTgtAddr == NULL) {
            StorageTmp->traceRouteResultsIpTgtAddrType = 0;
            StorageTmp->traceRouteResultsIpTgtAddrLen = 0;
            return;
        }
        StorageTmp->traceRouteResultsIpTgtAddrType = 2;
        StorageTmp->traceRouteResultsIpTgtAddrLen = strlen(host);
    } else {
        ai = (host && *host) ? host_serv_tr(host, NULL, AF_INET6, 0) : NULL;
        if (ai != NULL && ai->ai_family == AF_INET6 && ai->ai_addr &&
            ai->ai_addrlen >= (socklen_t) sizeof(struct sockaddr_in6)) {
            const char     *hostname;

            memcpy(&to->sin6_addr,
                   &((const struct sockaddr_in6 *) ai->ai_addr)->sin6_addr,
                   sizeof(to->sin6_addr));
            freeaddrinfo(ai);
            ai = NULL;
            hostname = inet_ntop(AF_INET6, &to->sin6_addr, pa, sizeof(pa));
            if (hostname != NULL) {
                StorageTmp->traceRouteResultsIpTgtAddr = strdup(hostname);
                if (StorageTmp->traceRouteResultsIpTgtAddr != NULL) {
                    StorageTmp->traceRouteResultsIpTgtAddrType = 2;
                    StorageTmp->traceRouteResultsIpTgtAddrLen =
                        strlen(hostname);
                    return;
                }
            }
        }
        if (ai != NULL)
            freeaddrinfo(ai);
        DEBUGMSGTL(("traceRouteCtlTable",
                    "traceroute: unknown host %s\n", host ? host : ""));
        StorageTmp->traceRouteResultsIpTgtAddrType = 0;
        StorageTmp->traceRouteResultsIpTgtAddr = strdup("");
        StorageTmp->traceRouteResultsIpTgtAddrLen = 0;
    }
}
#endif /* NETSNMP_ENABLE_IPV6 */

void
init_trResultsTable(struct traceRouteCtlTable_data *item)
{
    struct traceRouteResultsTable_data *StorageTmp = NULL;
    netsnmp_variable_list *vars = NULL;
    char           *host = NULL;

    if (!item)
        return;

    host = malloc(item->traceRouteCtlTargetAddressLen + 1);
    if (host == NULL) {
        DEBUGMSGTL(("traceRouteCtlTable", "host malloc failed\n"));
        return;
    }
    if (item->traceRouteCtlTargetAddressLen > 0 &&
        item->traceRouteCtlTargetAddress)
        memcpy(host, item->traceRouteCtlTargetAddress,
               item->traceRouteCtlTargetAddressLen);
    host[item->traceRouteCtlTargetAddressLen] = '\0';

    StorageTmp = SNMP_MALLOC_STRUCT(traceRouteResultsTable_data);
    if (StorageTmp == NULL) {
        DEBUGMSGTL(("traceRouteCtlTable", "StorageTmp malloc failed\n"));
        free(host);
        return;
    }

    StorageTmp->traceRouteCtlOwnerIndex =
        malloc(item->traceRouteCtlOwnerIndexLen + 1);
    StorageTmp->traceRouteCtlTestName =
        malloc(item->traceRouteCtlTestNameLen + 1);
    if (!StorageTmp->traceRouteCtlOwnerIndex ||
        !StorageTmp->traceRouteCtlTestName) {
        free_traceRouteResultsTable_data(StorageTmp);
        free(host);
        return;
    }

    if (item->traceRouteCtlOwnerIndexLen > 0 && item->traceRouteCtlOwnerIndex)
        memcpy(StorageTmp->traceRouteCtlOwnerIndex,
               item->traceRouteCtlOwnerIndex,
               item->traceRouteCtlOwnerIndexLen);
    StorageTmp->traceRouteCtlOwnerIndex[item->traceRouteCtlOwnerIndexLen] =
        '\0';
    StorageTmp->traceRouteCtlOwnerIndexLen =
        item->traceRouteCtlOwnerIndexLen;

    if (item->traceRouteCtlTestNameLen > 0 && item->traceRouteCtlTestName)
        memcpy(StorageTmp->traceRouteCtlTestName, item->traceRouteCtlTestName,
               item->traceRouteCtlTestNameLen);
    StorageTmp->traceRouteCtlTestName[item->traceRouteCtlTestNameLen] = '\0';
    StorageTmp->traceRouteCtlTestNameLen = item->traceRouteCtlTestNameLen;

    StorageTmp->traceRouteResultsOperStatus =
        (item->traceRouteCtlAdminStatus == 1) ? 1 : 2;
    StorageTmp->storageType =
        (item->storageType >= ST_OTHER && item->storageType <= ST_READONLY) ?
        item->storageType : ST_NONVOLATILE;

    switch (item->traceRouteCtlTargetAddressType) {
    case 1:
        init_trResultsTable_ipv4(host, StorageTmp);
        break;
    case 16: {
        struct addrinfo *ai;
        int             family;

#ifdef NETSNMP_ENABLE_IPV6
        family = AF_UNSPEC;
#else
        family = AF_INET;
#endif
        ai = (host[0] != '\0') ? host_serv_tr(host, NULL, family, 0) : NULL;
        if (ai && (ai->ai_family == AF_INET
#ifdef NETSNMP_ENABLE_IPV6
                   || ai->ai_family == AF_INET6
#endif
            )) {
            const char     *s = sock_ntop_host_tr(ai->ai_addr, ai->ai_addrlen);

            StorageTmp->traceRouteResultsIpTgtAddr = strdup(s ? s : "");
            if (s != NULL && StorageTmp->traceRouteResultsIpTgtAddr != NULL) {
                StorageTmp->traceRouteResultsIpTgtAddrType =
                    (ai->ai_family == AF_INET) ? 1 : 2;
                StorageTmp->traceRouteResultsIpTgtAddrLen =
                    strlen(StorageTmp->traceRouteResultsIpTgtAddr);
            } else {
                StorageTmp->traceRouteResultsIpTgtAddrType = 0;
                StorageTmp->traceRouteResultsIpTgtAddrLen = 0;
            }
        } else {
            StorageTmp->traceRouteResultsIpTgtAddrType = 0;
            StorageTmp->traceRouteResultsIpTgtAddr = strdup("");
            StorageTmp->traceRouteResultsIpTgtAddrLen = 0;
        }
        if (ai)
            freeaddrinfo(ai);
        break;
    }
#ifdef NETSNMP_ENABLE_IPV6
    case 2:
        init_trResultsTable_ipv6(host, StorageTmp);
        break;
#endif
    default:
        StorageTmp->traceRouteResultsIpTgtAddrType = 0;
        StorageTmp->traceRouteResultsIpTgtAddr = strdup("");
        StorageTmp->traceRouteResultsIpTgtAddrLen = 0;
        break;
    }

    if (!StorageTmp->traceRouteResultsIpTgtAddr) {
        free_traceRouteResultsTable_data(StorageTmp);
        free(host);
        return;
    }

    StorageTmp->traceRouteResultsCurHopCount = 0;
    StorageTmp->traceRouteResultsCurProbeCount = 0;
    StorageTmp->traceRouteResultsTestAttempts = 0;
    StorageTmp->traceRouteResultsTestSuccesses = 0;

    StorageTmp->traceRouteResultsLastGoodPathLen = 0;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) item->traceRouteCtlOwnerIndex,
                                   item->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) item->traceRouteCtlTestName,
                                   item->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars);
        free_traceRouteResultsTable_data(StorageTmp);
        free(host);
        return;
    }
    if (header_complex_get(traceRouteResultsTableStorage, vars) != NULL &&
        traceRouteResultsTable_del(item) != SNMPERR_SUCCESS) {
        snmp_free_varbind(vars);
        free_traceRouteResultsTable_data(StorageTmp);
        free(host);
        return;
    }
    snmp_free_varbind(vars);
    vars = NULL;
    item->traceRouteResults = StorageTmp;
    if (item->traceRouteResults != NULL) {
        if (traceRouteResultsTable_add(item) != SNMPERR_SUCCESS) {
            DEBUGMSGTL(("traceRouteResultsTable",
                        "init an entry error\n"));
            free_traceRouteResultsTable_data(item->traceRouteResults);
            item->traceRouteResults = NULL;
        }
    }
    free(host);
}



int
modify_trResultsOper(struct traceRouteCtlTable_data *thedata, long val)
{
    netsnmp_variable_list *vars = NULL;
    struct traceRouteResultsTable_data *StorageTmp = NULL;

    if (!thedata ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlOwnerIndex,
                                   thedata->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlTestName,
                                   thedata->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return SNMP_ERR_GENERR;
    }

    if ((StorageTmp =
         header_complex_get(traceRouteResultsTableStorage,
                            vars)) == NULL) {
        snmp_free_varbind(vars);
        return SNMP_ERR_NOSUCHNAME;
    }
    StorageTmp->traceRouteResultsOperStatus = val;
    DEBUGMSGTL(("traceRouteResultsOperStatus", "done.\n"));
    snmp_free_varbind(vars);
    return SNMPERR_SUCCESS;
}


struct traceRouteCtlTable_data *
create_traceRouteCtlTable_data(void)
{
    struct traceRouteCtlTable_data *StorageNew = NULL;

    StorageNew = SNMP_MALLOC_STRUCT(traceRouteCtlTable_data);
    if (StorageNew == NULL)
        return NULL;

    StorageNew->traceRouteCtlTargetAddressType = 1;
    StorageNew->traceRouteCtlTargetAddress = strdup("");
    StorageNew->traceRouteCtlTargetAddressLen = 0;
    StorageNew->traceRouteCtlByPassRouteTable = 2;
    StorageNew->traceRouteCtlDataSize = 0;
    StorageNew->traceRouteCtlTimeOut = 3;
    StorageNew->traceRouteCtlProbesPerHop = 3;
    StorageNew->traceRouteCtlPort = 33434;
    StorageNew->traceRouteCtlMaxTtl = 30;
    StorageNew->traceRouteCtlDSField = 0;
    StorageNew->traceRouteCtlSourceAddressType = 0;
    StorageNew->traceRouteCtlSourceAddress = strdup("");
    StorageNew->traceRouteCtlSourceAddressLen = 0;
    StorageNew->traceRouteCtlIfIndex = 0;
    StorageNew->traceRouteCtlMiscOptions = strdup("");
    StorageNew->traceRouteCtlMiscOptionsLen = 0;
    StorageNew->traceRouteCtlMaxFailures = 5;
    StorageNew->traceRouteCtlDontFragment = 2;
    StorageNew->traceRouteCtlInitialTtl = 1;
    StorageNew->traceRouteCtlFrequency = 0;
    StorageNew->traceRouteCtlStorageType = ST_NONVOLATILE;
    StorageNew->traceRouteCtlAdminStatus = 2;
    StorageNew->traceRouteCtlDescr = strdup("00");
    StorageNew->traceRouteCtlDescrLen = 2;

    StorageNew->traceRouteCtlMaxRows = 50;
    StorageNew->traceRouteCtlTrapGeneration = strdup("");
    StorageNew->traceRouteCtlTrapGenerationLen = 0;
    StorageNew->traceRouteCtlCreateHopsEntries = 2;

    StorageNew->traceRouteCtlType = calloc(2, sizeof(oid)); /* 0.0 */
    StorageNew->traceRouteCtlTypeLen = 2;

    StorageNew->traceRouteResults = NULL;
    StorageNew->traceRouteProbeHis = NULL;
    StorageNew->traceRouteHops = NULL;

    StorageNew->storageType = ST_NONVOLATILE;

    if (!StorageNew->traceRouteCtlTargetAddress ||
        !StorageNew->traceRouteCtlSourceAddress ||
        !StorageNew->traceRouteCtlMiscOptions ||
        !StorageNew->traceRouteCtlDescr ||
        !StorageNew->traceRouteCtlTrapGeneration ||
        !StorageNew->traceRouteCtlType) {
        free_traceRouteCtlTable_data(StorageNew);
        return NULL;
    }
    return StorageNew;
}


/*
 * traceRouteCtlTable_add(): adds a structure node to our data set 
 */
int
traceRouteCtlTable_add(struct traceRouteCtlTable_data *thedata)
{
    netsnmp_variable_list *vars = NULL;

    if (!thedata)
        return SNMPERR_GENERR;

    DEBUGMSGTL(("traceRouteCtlTable", "adding data...  "));
    /*
     * add the index variables to the varbind list, which is
     * used by header_complex to index the data
     */
    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlOwnerIndex,
                                   thedata->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlTestName,
                                   thedata->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return SNMPERR_GENERR;
    }

    if (header_complex_add_data(&traceRouteCtlTableStorage, vars, thedata)
        == NULL) {
        return SNMPERR_GENERR;
    } else {

        DEBUGMSGTL(("traceRouteCtlTable", "registered an entry\n"));


        DEBUGMSGTL(("traceRouteCtlTable", "done.\n"));
        return SNMPERR_SUCCESS;
    }
}

int
traceRouteResultsTable_add(struct traceRouteCtlTable_data *thedata)
{
    netsnmp_variable_list *vars_list = NULL;
    struct traceRouteResultsTable_data *p;

    if (!thedata || !thedata->traceRouteResults) {
        DEBUGMSGTL(("traceRouteResultsTable", "error.\n"));
        return SNMP_ERR_INCONSISTENTNAME;
    }

    p = thedata->traceRouteResults;
    if (!snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                   (char *) p->traceRouteCtlOwnerIndex,
                                   p->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
                                   (char *) p->traceRouteCtlTestName,
                                   p->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars_list);
        return SNMPERR_GENERR;
    }

    DEBUGMSGTL(("traceRouteResultsTable", "adding data...  "));
    /*
     * add the index variables to the varbind list, which is
     * used by header_complex to index the data
     */
    if (header_complex_add_data(&traceRouteResultsTableStorage, vars_list, p)
        == NULL)
        return SNMPERR_GENERR;

    DEBUGMSGTL(("traceRouteResultsTable", "out finished\n"));
    DEBUGMSGTL(("traceRouteResultsTable", "done.\n"));
    return SNMPERR_SUCCESS;
}


int
traceRouteProbeHistoryTable_add(struct traceRouteProbeHistoryTable_data
                                *thedata)
{
    netsnmp_variable_list *vars_list = NULL;

    if (!thedata)
        return SNMP_ERR_INCONSISTENTNAME;

    if (!snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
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
    if (header_complex_add_data(&traceRouteProbeHistoryTableStorage, vars_list,
                                thedata) == NULL)
        return SNMP_ERR_INCONSISTENTNAME;

    DEBUGMSGTL(("traceRouteProbeHistoryTable", "out finished\n"));
    DEBUGMSGTL(("traceRouteProbeHistoryTable", "done.\n"));
    return SNMPERR_SUCCESS;
}

int
traceRouteProbeHistoryTable_addall(struct traceRouteCtlTable_data *thedata)
{
    struct traceRouteProbeHistoryTable_data *p;

    if (!thedata || !thedata->traceRouteProbeHis)
        return SNMP_ERR_INCONSISTENTNAME;

    for (p = thedata->traceRouteProbeHis; p != NULL; p = p->next) {
        if (traceRouteProbeHistoryTable_add(p) != SNMPERR_SUCCESS)
            return SNMP_ERR_INCONSISTENTNAME;
    }
    return SNMPERR_SUCCESS;
}



int
traceRouteHopsTable_add(struct traceRouteHopsTable_data *thedata)
{
    netsnmp_variable_list *vars_list = NULL;

    if (!thedata)
        return SNMPERR_GENERR;

    if (!snmp_varlist_add_variable(&vars_list, NULL, 0, ASN_OCTET_STR,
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
    if (header_complex_add_data(&traceRouteHopsTableStorage, vars_list,
                                thedata) == NULL)
        return SNMP_ERR_INCONSISTENTNAME;

    DEBUGMSGTL(("traceRouteHopsTable", "out finished\n"));
    DEBUGMSGTL(("traceRouteHopsTable", "done.\n"));
    return SNMPERR_SUCCESS;
}

int
traceRouteHopsTable_addall(struct traceRouteCtlTable_data *thedata)
{
    struct traceRouteHopsTable_data *p;

    if (!thedata || !thedata->traceRouteHops)
        return SNMP_ERR_INCONSISTENTNAME;

    for (p = thedata->traceRouteHops; p != NULL; p = p->next) {
        if (traceRouteHopsTable_add(p) != SNMPERR_SUCCESS)
            return SNMP_ERR_INCONSISTENTNAME;
    }
    DEBUGMSGTL(("traceRouteHopsTable", "done.\n"));
    return SNMPERR_SUCCESS;
}


unsigned long
traceRouteProbeHistoryTable_count(struct traceRouteCtlTable_data *thedata)
{
    struct header_complex_index *hciptr2 = NULL;
    netsnmp_variable_list *vars = NULL;
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;
    unsigned long   count = 0;

    if (!thedata)
        return 0;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlOwnerIndex,
                                   thedata->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlTestName,
                                   thedata->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return 0;
    }

    header_complex_generate_oid(newoid, &newoid_len, NULL, 0, vars);
    snmp_free_varbind(vars);
    vars = NULL;
    if (newoid_len == 0)
        return 0;
    for (hciptr2 = traceRouteProbeHistoryTableStorage; hciptr2 != NULL;
         hciptr2 = hciptr2->next) {
        if (hciptr2->namelen >= newoid_len &&
            snmp_oid_compare(newoid, newoid_len, hciptr2->name, newoid_len)
            == 0) {
            count = count + 1;
        }
    }
    return count;
}



unsigned long
traceRouteHopsTable_count(struct traceRouteCtlTable_data *thedata)
{
    struct header_complex_index *hciptr2 = NULL;
    netsnmp_variable_list *vars = NULL;
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;
    unsigned long   count = 0;

    if (!thedata)
        return 0;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlOwnerIndex,
                                   thedata->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlTestName,
                                   thedata->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return 0;
    }

    header_complex_generate_oid(newoid, &newoid_len, NULL, 0, vars);
    snmp_free_varbind(vars);
    vars = NULL;
    if (newoid_len == 0)
        return 0;
    for (hciptr2 = traceRouteHopsTableStorage; hciptr2 != NULL;
         hciptr2 = hciptr2->next) {
        if (hciptr2->namelen >= newoid_len &&
            snmp_oid_compare(newoid, newoid_len, hciptr2->name, newoid_len)
            == 0) {
            count = count + 1;
        }
    }
    return count;
}



void
traceRouteProbeHistoryTable_delLast(struct traceRouteCtlTable_data
                                    *thedata)
{
    struct header_complex_index *hciptr2 = NULL;
    struct header_complex_index *hcilast = NULL;
    struct traceRouteProbeHistoryTable_data *StorageTmp = NULL;
    struct traceRouteProbeHistoryTable_data *extracted;
    netsnmp_variable_list *vars = NULL;
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;
    time_t          last_time = 0;
    time_t          tp;
    unsigned long   last_index = 0;
    int             found = 0;

    if (!thedata)
        return;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlOwnerIndex,
                                   thedata->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlTestName,
                                   thedata->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return;
    }

    memset(newoid, '\0', sizeof(oid) * MAX_OID_LEN);
    header_complex_generate_oid(newoid, &newoid_len, NULL, 0, vars);
    snmp_free_varbind(vars);
    vars = NULL;
    if (newoid_len == 0)
        return;

    for (hciptr2 = traceRouteProbeHistoryTableStorage;
         hciptr2 != NULL; hciptr2 = hciptr2->next) {
        if (hciptr2->namelen >= newoid_len &&
            snmp_oid_compare(newoid, newoid_len, hciptr2->name, newoid_len)
            == 0) {
            StorageTmp =
                (struct traceRouteProbeHistoryTable_data *) hciptr2->data;
            if (!StorageTmp)
                continue;
            tp = StorageTmp->traceRouteProbeHistoryTime_time;

            if (!found || tp < last_time ||
                (tp == last_time &&
                 StorageTmp->traceRouteProbeHistoryIndex < last_index)) {
                last_time = tp;
                last_index = StorageTmp->traceRouteProbeHistoryIndex;
                hcilast = hciptr2;
                found = 1;
            }
        }
    }
    if (!hcilast)
        return;

    extracted =
        header_complex_extract_entry(&traceRouteProbeHistoryTableStorage,
                                     hcilast);
    if (extracted) {
        struct traceRouteProbeHistoryTable_data **pp;

        for (pp = &thedata->traceRouteProbeHis; *pp != NULL;
             pp = &(*pp)->next) {
            if (*pp == extracted) {
                *pp = extracted->next;
                break;
            }
        }
        free_traceRouteProbeHistoryTable_data(extracted);
    }
    DEBUGMSGTL(("traceRouteProbeHistoryTable",
                "delete the last one success!\n"));
}



void
traceRouteCtlTable_cleaner(struct header_complex_index *thestuff)
{
    struct header_complex_index *hciptr, *nhciptr;
    struct traceRouteCtlTable_data *StorageDel;

    DEBUGMSGTL(("traceRouteCtlTable", "cleanerout  "));
    for (hciptr = thestuff; hciptr; hciptr = nhciptr) {
        nhciptr = hciptr->next;
        StorageDel =
            header_complex_extract_entry(&traceRouteCtlTableStorage,
                                         hciptr);
        if (StorageDel != NULL) {
            if (StorageDel->timer_id) {
                snmp_alarm_unregister(StorageDel->timer_id);
                StorageDel->timer_id = 0;
            }
            traceRouteResultsTable_del(StorageDel);
            traceRouteProbeHistoryTable_del(StorageDel);
            traceRouteHopsTable_del(StorageDel);
            free_traceRouteCtlTable_data(StorageDel);
        }
        DEBUGMSGTL(("traceRouteCtlTable", "cleaner  "));
    }
}

void
shutdown_traceRouteCtlTable(void)
{
    size_t          i;
    size_t          base_len = OID_LENGTH(traceRouteCtlTable_variables_oid);

    if (traceRouteCtl_initialized) {
        traceRouteCtl_initialized = 0;
        exiting = 1;

        for (i = 0;
             i < sizeof(traceRouteCtlTable_variables) /
                 sizeof(traceRouteCtlTable_variables[0]);
             i++) {
            oid             var_oid[MAX_OID_LEN];
            size_t          var_len = traceRouteCtlTable_variables[i].namelen;

            if (base_len + var_len <= MAX_OID_LEN) {
                memcpy(var_oid, traceRouteCtlTable_variables_oid,
                       base_len * sizeof(oid));
                memcpy(var_oid + base_len,
                       traceRouteCtlTable_variables[i].name,
                       var_len * sizeof(oid));
                unregister_mib(var_oid, base_len + var_len);
            }
        }
        snmpd_unregister_config_handler("traceRouteCtlTable");
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_STORE_DATA,
                                 store_traceRouteCtlTable, NULL, 1);
    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
    _traceroute_cleanup_pending_ops();
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
    traceRouteCtlTable_cleaner(traceRouteCtlTableStorage);
    traceRouteCtlTableStorage = NULL;
    free_ifaddrlist();
}


/*
 * parse_mteObjectsTable():
 *   parses .conf file entries needed to configure the mib.
 */
void
parse_traceRouteCtlTable(const char *token, char *line)
{
    struct traceRouteCtlTable_data *StorageTmp;

    DEBUGMSGTL(("traceRouteCtlTable", "parsing config...  "));

    if (!line)
        return;

    StorageTmp = SNMP_MALLOC_STRUCT(traceRouteCtlTable_data);
    if (StorageTmp == NULL) {
        config_perror("malloc failure");
        return;
    }

    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlOwnerIndex,
                              &StorageTmp->traceRouteCtlOwnerIndexLen);
    if (StorageTmp->traceRouteCtlOwnerIndex == NULL ||
        StorageTmp->traceRouteCtlOwnerIndexLen > 32) {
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
        StorageTmp->traceRouteCtlTestNameLen > 32) {
        config_perror("invalid specification for traceRouteCtlTestName");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlTargetAddressType");
        goto fail;
    }
    line =
        read_config_read_data_long(line,
                                   &StorageTmp->
                                   traceRouteCtlTargetAddressType);

    if (!line) {
        config_perror("missing traceRouteCtlTargetAddress");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlTargetAddress,
                              &StorageTmp->traceRouteCtlTargetAddressLen);
    if (StorageTmp->traceRouteCtlTargetAddress == NULL ||
        StorageTmp->traceRouteCtlTargetAddressLen > 255) {
        config_perror
            ("invalid specification for traceRouteCtlTargetAddress");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlByPassRouteTable");
        goto fail;
    }
    line =
        read_config_read_data_long(line,
                                   &StorageTmp->traceRouteCtlByPassRouteTable);
    if (!line) {
        config_perror("missing traceRouteCtlDataSize");
        goto fail;
    }
    line =
        read_config_read_data_ulong(ASN_UNSIGNED, line,
                                    &StorageTmp->traceRouteCtlDataSize);

    if (!line) {
        config_perror("missing traceRouteCtlTimeOut");
        goto fail;
    }
    line =
        read_config_read_data_ulong(ASN_UNSIGNED, line,
                                    &StorageTmp->traceRouteCtlTimeOut);

    if (!line) {
        config_perror("missing traceRouteCtlProbesPerHop");
        goto fail;
    }
    line =
        read_config_read_data_ulong(ASN_UNSIGNED, line,
                                    &StorageTmp->traceRouteCtlProbesPerHop);

    if (!line) {
        config_perror("missing traceRouteCtlPort");
        goto fail;
    }
    line =
        read_config_read_data_ulong(ASN_UNSIGNED, line,
                                    &StorageTmp->traceRouteCtlPort);

    if (!line) {
        config_perror("missing traceRouteCtlMaxTtl");
        goto fail;
    }
    line =
        read_config_read_data_ulong(ASN_UNSIGNED, line,
                                    &StorageTmp->traceRouteCtlMaxTtl);

    if (!line) {
        config_perror("missing traceRouteCtlDSField");
        goto fail;
    }
    line =
        read_config_read_data_ulong(ASN_UNSIGNED, line,
                                    &StorageTmp->traceRouteCtlDSField);

    if (!line) {
        config_perror("missing traceRouteCtlSourceAddressType");
        goto fail;
    }
    line =
        read_config_read_data_long(line,
                                   &StorageTmp->
                                   traceRouteCtlSourceAddressType);

    if (!line) {
        config_perror("missing traceRouteCtlSourceAddress");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlSourceAddress,
                              &StorageTmp->traceRouteCtlSourceAddressLen);
    if (StorageTmp->traceRouteCtlSourceAddress == NULL ||
        StorageTmp->traceRouteCtlSourceAddressLen > 255) {
        config_perror
            ("invalid specification for traceRouteCtlSourceAddress");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlIfIndex");
        goto fail;
    }
    line =
        read_config_read_data_long(line, &StorageTmp->traceRouteCtlIfIndex);

    if (!line) {
        config_perror("missing traceRouteCtlMiscOptions");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlMiscOptions,
                              &StorageTmp->traceRouteCtlMiscOptionsLen);
    if (StorageTmp->traceRouteCtlMiscOptions == NULL) {
        config_perror
            ("invalid specification for traceRouteCtlMiscOptions");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlMaxFailures");
        goto fail;
    }
    line =
        read_config_read_data_ulong(ASN_UNSIGNED, line,
                                    &StorageTmp->traceRouteCtlMaxFailures);

    if (!line) {
        config_perror("missing traceRouteCtlDontFragment");
        goto fail;
    }
    line =
        read_config_read_data_long(line,
                                   &StorageTmp->traceRouteCtlDontFragment);

    if (!line) {
        config_perror("missing traceRouteCtlInitialTtl");
        goto fail;
    }
    line =
        read_config_read_data_ulong(ASN_UNSIGNED, line,
                                    &StorageTmp->traceRouteCtlInitialTtl);

    if (!line) {
        config_perror("missing traceRouteCtlFrequency");
        goto fail;
    }
    line =
        read_config_read_data_ulong(ASN_UNSIGNED, line,
                                    &StorageTmp->traceRouteCtlFrequency);

    if (!line) {
        config_perror("missing traceRouteCtlStorageType");
        goto fail;
    }
    line =
        read_config_read_data_long(line,
                                   &StorageTmp->traceRouteCtlStorageType);

    if (!line) {
        config_perror("missing traceRouteCtlAdminStatus");
        goto fail;
    }
    line =
        read_config_read_data_long(line,
                                   &StorageTmp->traceRouteCtlAdminStatus);

    if (!line) {
        config_perror("missing traceRouteCtlDescr");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlDescr,
                              &StorageTmp->traceRouteCtlDescrLen);
    if (StorageTmp->traceRouteCtlDescr == NULL) {
        config_perror("invalid specification for traceRouteCtlTrapDescr");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlMaxRows");
        goto fail;
    }
    line =
        read_config_read_data_ulong(ASN_UNSIGNED, line,
                                    &StorageTmp->traceRouteCtlMaxRows);

    if (!line) {
        config_perror("missing traceRouteCtlTrapGeneration");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlTrapGeneration,
                              &StorageTmp->traceRouteCtlTrapGenerationLen);
    if (StorageTmp->traceRouteCtlTrapGeneration == NULL) {
        config_perror
            ("invalid specification for traceRouteCtlTrapGeneration");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlCreateHopsEntries");
        goto fail;
    }
    line =
        read_config_read_data_long(line,
                                   &StorageTmp->
                                   traceRouteCtlCreateHopsEntries);

    if (!line) {
        config_perror("missing traceRouteCtlType");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OBJECT_ID, line,
                              &StorageTmp->traceRouteCtlType,
                              &StorageTmp->traceRouteCtlTypeLen);
    if (StorageTmp->traceRouteCtlType == NULL) {
        config_perror("invalid specification for traceRouteCtlType");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlRowStatus");
        goto fail;
    }
    line =
        read_config_read_data_long(line, &StorageTmp->traceRouteCtlRowStatus);

    if (!line) {
        config_perror("missing traceRouteProbeHistoryMaxIndex");
        goto fail;
    }
    line =
        read_config_read_data_ulong(ASN_UNSIGNED, line,
                                    &StorageTmp->
                                    traceRouteProbeHistoryMaxIndex);

    if (StorageTmp->traceRouteCtlStorageType >= ST_OTHER &&
        StorageTmp->traceRouteCtlStorageType <= ST_READONLY)
        StorageTmp->storageType = (int) StorageTmp->traceRouteCtlStorageType;
    else
        StorageTmp->storageType = ST_NONVOLATILE;
    if (traceRouteCtlTable_add(StorageTmp) != SNMPERR_SUCCESS) {
        config_perror("failed to add traceRouteCtlTable entry");
        goto fail;
    }
    /*     traceRouteCtlTable_cleaner(traceRouteCtlTableStorage); */

    DEBUGMSGTL(("traceRouteCtlTable", "done.\n"));
    return;

fail:
    free_traceRouteCtlTable_data(StorageTmp);
}



static char    *
format_traceRouteCtlTable(void *ctx, char *buf, size_t len)
{
    struct traceRouteCtlTable_data *StorageTmp = ctx;
    const char     *const end = buf + len;
    char           *cptr;
    int             n;

    n = snprintf(buf, len, "traceRouteCtlTable ");
    if (n < 0 || (size_t) n >= len)
        return NULL;
    cptr = buf + n;

    cptr =
        read_config_store_data2(ASN_OCTET_STR, cptr, end - cptr,
                                &StorageTmp->traceRouteCtlOwnerIndex,
                                &StorageTmp->traceRouteCtlOwnerIndexLen);
    cptr =
        read_config_store_data2(ASN_OCTET_STR, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->traceRouteCtlTestName,
                                &StorageTmp->traceRouteCtlTestNameLen);
    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->
                                     traceRouteCtlTargetAddressType);
    cptr =
        read_config_store_data2(ASN_OCTET_STR, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->traceRouteCtlTargetAddress,
                                &StorageTmp->traceRouteCtlTargetAddressLen);
    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->traceRouteCtlByPassRouteTable);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->traceRouteCtlDataSize);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->traceRouteCtlTimeOut);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->traceRouteCtlProbesPerHop);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->traceRouteCtlPort);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->traceRouteCtlMaxTtl);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->traceRouteCtlDSField);

    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->
                                     traceRouteCtlSourceAddressType);
    cptr =
        read_config_store_data2(ASN_OCTET_STR, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->traceRouteCtlSourceAddress,
                                &StorageTmp->traceRouteCtlSourceAddressLen);
    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->traceRouteCtlIfIndex);
    cptr =
        read_config_store_data2(ASN_OCTET_STR, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->traceRouteCtlMiscOptions,
                                &StorageTmp->traceRouteCtlMiscOptionsLen);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->traceRouteCtlMaxFailures);
    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->traceRouteCtlDontFragment);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->traceRouteCtlInitialTtl);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->traceRouteCtlFrequency);

    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->traceRouteCtlStorageType);
    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->traceRouteCtlAdminStatus);
    cptr =
        read_config_store_data2(ASN_OCTET_STR, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->traceRouteCtlDescr,
                                &StorageTmp->traceRouteCtlDescrLen);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->traceRouteCtlMaxRows);
    cptr =
        read_config_store_data2(ASN_OCTET_STR, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->traceRouteCtlTrapGeneration,
                                &StorageTmp->traceRouteCtlTrapGenerationLen);
    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->
                                     traceRouteCtlCreateHopsEntries);
    cptr =
        read_config_store_data2(ASN_OBJECT_ID, cptr,
                                cptr ? end - cptr : 0,
                                &StorageTmp->traceRouteCtlType,
                                &StorageTmp->traceRouteCtlTypeLen);
    cptr =
        read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                     StorageTmp->traceRouteCtlRowStatus);
    cptr =
        read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                      cptr ? end - cptr : 0,
                                      StorageTmp->
                                      traceRouteProbeHistoryMaxIndex);

    return cptr;
}

/*
 * store_traceRouteCtlTable():
 *   stores .conf file entries needed to configure the mib.
 */
int
store_traceRouteCtlTable(int majorID, int minorID, void *serverarg,
                         void *clientarg)
{
    struct traceRouteCtlTable_data *StorageTmp = NULL;
    struct header_complex_index *hcindex = NULL;


    DEBUGMSGTL(("traceRouteCtlTable", "storing data...  "));

    if (!traceRouteCtlTableStorage)
        return SNMPERR_SUCCESS;

    for (hcindex = traceRouteCtlTableStorage; hcindex != NULL;
         hcindex = hcindex->next) {
        StorageTmp = (struct traceRouteCtlTable_data *) hcindex->data;
        if (!StorageTmp)
            continue;

        if (StorageTmp->storageType == ST_NONVOLATILE ||
            StorageTmp->storageType == ST_PERMANENT)
            snmpd_store_config_formatted("store_traceRouteCtlTable",
                                         format_traceRouteCtlTable, StorageTmp);
    }
    DEBUGMSGTL(("traceRouteCtlTable", "done.\n"));
    return SNMPERR_SUCCESS;
}




#ifndef NETSNMP_NO_WRITE_SUPPORT
static WriteMethod *
_traceroute_write_method(int magic)
{
    switch (magic) {
    case COLUMN_TRACEROUTECTLTARGETADDRESSTYPE:
        return write_traceRouteCtlTargetAddressType;
    case COLUMN_TRACEROUTECTLTARGETADDRESS:
        return write_traceRouteCtlTargetAddress;
    case COLUMN_TRACEROUTECTLBYPASSROUTETABLE:
        return write_traceRouteCtlByPassRouteTable;
    case COLUMN_TRACEROUTECTLDATASIZE:
        return write_traceRouteCtlDataSize;
    case COLUMN_TRACEROUTECTLTIMEOUT:
        return write_traceRouteCtlTimeOut;
    case COLUMN_TRACEROUTECTLPROBESPERHOP:
        return write_traceRouteCtlProbesPerHop;
    case COLUMN_TRACEROUTECTLPORT:
        return write_traceRouteCtlPort;
    case COLUMN_TRACEROUTECTLMAXTTL:
        return write_traceRouteCtlMaxTtl;
    case COLUMN_TRACEROUTECTLDSFIELD:
        return write_traceRouteCtlDSField;
    case COLUMN_TRACEROUTECTLSOURCEADDRESSTYPE:
        return write_traceRouteCtlSourceAddressType;
    case COLUMN_TRACEROUTECTLSOURCEADDRESS:
        return write_traceRouteCtlSourceAddress;
    case COLUMN_TRACEROUTECTLIFINDEX:
        return write_traceRouteCtlIfIndex;
    case COLUMN_TRACEROUTECTLMISCOPTIONS:
        return write_traceRouteCtlMiscOptions;
    case COLUMN_TRACEROUTECTLMAXFAILURES:
        return write_traceRouteCtlMaxFailures;
    case COLUMN_TRACEROUTECTLDONTFRAGMENT:
        return write_traceRouteCtlDontFragment;
    case COLUMN_TRACEROUTECTLINITIALTTL:
        return write_traceRouteCtlInitialTtl;
    case COLUMN_TRACEROUTECTLFREQUENCY:
        return write_traceRouteCtlFrequency;
    case COLUMN_TRACEROUTECTLSTORAGETYPE:
        return write_traceRouteCtlStorageType;
    case COLUMN_TRACEROUTECTLADMINSTATUS:
        return write_traceRouteCtlAdminStatus;
    case COLUMN_TRACEROUTECTLDESCR:
        return write_traceRouteCtlDescr;
    case COLUMN_TRACEROUTECTLMAXROWS:
        return write_traceRouteCtlMaxRows;
    case COLUMN_TRACEROUTECTLTRAPGENERATION:
        return write_traceRouteCtlTrapGeneration;
    case COLUMN_TRACEROUTECTLCREATEHOPSENTRIES:
        return write_traceRouteCtlCreateHopsEntries;
    case COLUMN_TRACEROUTECTLTYPE:
        return write_traceRouteCtlType;
    case COLUMN_TRACEROUTECTLROWSTATUS:
        return write_traceRouteCtlRowStatus;
    default:
        return NULL;
    }
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

/*
 * var_traceRouteCtlTable():
 *   Handle this table separately from the scalar value case.
 *   The workings of this are basically the same as for var_mteObjectsTable above.
 */
unsigned char  *
var_traceRouteCtlTable(struct variable *vp,
                       oid * name,
                       size_t *length,
                       int exact,
                       size_t *var_len, WriteMethod ** write_method)
{

    struct traceRouteCtlTable_data *StorageTmp = NULL;

    *write_method = NULL;

    /*
     * this assumes you have registered all your data properly
     */
    if ((StorageTmp =
         header_complex(traceRouteCtlTableStorage, vp, name, length, exact,
                        var_len, write_method)) == NULL) {
#ifndef NETSNMP_NO_WRITE_SUPPORT
        *write_method = _traceroute_write_method(vp->magic);
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
        return NULL;
    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
    *write_method = _traceroute_write_method(vp->magic);
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

    /*
     * this is where we do the value assignments for the mib results.
     */
    switch (vp->magic) {


    case COLUMN_TRACEROUTECTLTARGETADDRESSTYPE:
        *var_len = sizeof(StorageTmp->traceRouteCtlTargetAddressType);

        return (u_char *) & StorageTmp->traceRouteCtlTargetAddressType;

    case COLUMN_TRACEROUTECTLTARGETADDRESS:
        *var_len = (StorageTmp->traceRouteCtlTargetAddressLen);

        return (u_char *) StorageTmp->traceRouteCtlTargetAddress;

    case COLUMN_TRACEROUTECTLBYPASSROUTETABLE:
        *var_len = sizeof(StorageTmp->traceRouteCtlByPassRouteTable);

        return (u_char *) & StorageTmp->traceRouteCtlByPassRouteTable;

    case COLUMN_TRACEROUTECTLDATASIZE:
        *var_len = sizeof(StorageTmp->traceRouteCtlDataSize);

        return (u_char *) & StorageTmp->traceRouteCtlDataSize;

    case COLUMN_TRACEROUTECTLTIMEOUT:
        *var_len = sizeof(StorageTmp->traceRouteCtlTimeOut);

        return (u_char *) & StorageTmp->traceRouteCtlTimeOut;

    case COLUMN_TRACEROUTECTLPROBESPERHOP:
        *var_len = sizeof(StorageTmp->traceRouteCtlProbesPerHop);

        return (u_char *) & StorageTmp->traceRouteCtlProbesPerHop;

    case COLUMN_TRACEROUTECTLPORT:
        *var_len = sizeof(StorageTmp->traceRouteCtlPort);

        return (u_char *) & StorageTmp->traceRouteCtlPort;

    case COLUMN_TRACEROUTECTLMAXTTL:
        *var_len = sizeof(StorageTmp->traceRouteCtlMaxTtl);

        return (u_char *) & StorageTmp->traceRouteCtlMaxTtl;

    case COLUMN_TRACEROUTECTLDSFIELD:
        *var_len = sizeof(StorageTmp->traceRouteCtlDSField);

        return (u_char *) & StorageTmp->traceRouteCtlDSField;

    case COLUMN_TRACEROUTECTLSOURCEADDRESSTYPE:
        *var_len = sizeof(StorageTmp->traceRouteCtlSourceAddressType);

        return (u_char *) & StorageTmp->traceRouteCtlSourceAddressType;

    case COLUMN_TRACEROUTECTLSOURCEADDRESS:
        *var_len = (StorageTmp->traceRouteCtlSourceAddressLen);

        return (u_char *) StorageTmp->traceRouteCtlSourceAddress;

    case COLUMN_TRACEROUTECTLIFINDEX:
        *var_len = sizeof(StorageTmp->traceRouteCtlIfIndex);

        return (u_char *) & StorageTmp->traceRouteCtlIfIndex;

    case COLUMN_TRACEROUTECTLMISCOPTIONS:
        *var_len = (StorageTmp->traceRouteCtlMiscOptionsLen);

        return (u_char *) StorageTmp->traceRouteCtlMiscOptions;

    case COLUMN_TRACEROUTECTLMAXFAILURES:
        *var_len = sizeof(StorageTmp->traceRouteCtlMaxFailures);

        return (u_char *) & StorageTmp->traceRouteCtlMaxFailures;

    case COLUMN_TRACEROUTECTLDONTFRAGMENT:
        *var_len = sizeof(StorageTmp->traceRouteCtlDontFragment);

        return (u_char *) & StorageTmp->traceRouteCtlDontFragment;

    case COLUMN_TRACEROUTECTLINITIALTTL:
        *var_len = sizeof(StorageTmp->traceRouteCtlInitialTtl);

        return (u_char *) & StorageTmp->traceRouteCtlInitialTtl;

    case COLUMN_TRACEROUTECTLFREQUENCY:
        *var_len = sizeof(StorageTmp->traceRouteCtlFrequency);

        return (u_char *) & StorageTmp->traceRouteCtlFrequency;

    case COLUMN_TRACEROUTECTLSTORAGETYPE:
        *var_len = sizeof(StorageTmp->traceRouteCtlStorageType);

        return (u_char *) & StorageTmp->traceRouteCtlStorageType;

    case COLUMN_TRACEROUTECTLADMINSTATUS:
        *var_len = sizeof(StorageTmp->traceRouteCtlAdminStatus);

        return (u_char *) & StorageTmp->traceRouteCtlAdminStatus;

    case COLUMN_TRACEROUTECTLDESCR:
        *var_len = (StorageTmp->traceRouteCtlDescrLen);

        return (u_char *) StorageTmp->traceRouteCtlDescr;

    case COLUMN_TRACEROUTECTLMAXROWS:
        *var_len = sizeof(StorageTmp->traceRouteCtlMaxRows);

        return (u_char *) & StorageTmp->traceRouteCtlMaxRows;

    case COLUMN_TRACEROUTECTLTRAPGENERATION:
        *var_len = (StorageTmp->traceRouteCtlTrapGenerationLen);

        return (u_char *) StorageTmp->traceRouteCtlTrapGeneration;

    case COLUMN_TRACEROUTECTLCREATEHOPSENTRIES:
        *var_len = sizeof(StorageTmp->traceRouteCtlCreateHopsEntries);

        return (u_char *) & StorageTmp->traceRouteCtlCreateHopsEntries;

    case COLUMN_TRACEROUTECTLTYPE:
        *var_len = (StorageTmp->traceRouteCtlTypeLen) * sizeof(oid);

        return (u_char *) StorageTmp->traceRouteCtlType;

    case COLUMN_TRACEROUTECTLROWSTATUS:
        *var_len = sizeof(StorageTmp->traceRouteCtlRowStatus);

        return (u_char *) & StorageTmp->traceRouteCtlRowStatus;

    default:
        ERROR_MSG("");
    }
    return NULL;
}



int
traceRouteResultsTable_del(struct traceRouteCtlTable_data *thedata)
{
    struct header_complex_index *hciptr2, *nhciptr2;
    netsnmp_variable_list *vars = NULL;
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;

    if (!thedata)
        return SNMPERR_SUCCESS;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlOwnerIndex,
                                   thedata->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlTestName,
                                   thedata->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return SNMPERR_GENERR;
    }

    memset(newoid, '\0', sizeof(oid) * MAX_OID_LEN);
    header_complex_generate_oid(newoid, &newoid_len, NULL, 0, vars);
    snmp_free_varbind(vars);
    vars = NULL;
    if (newoid_len == 0)
        return SNMPERR_GENERR;

    thedata->traceRouteResults = NULL;

    for (hciptr2 = traceRouteResultsTableStorage; hciptr2; hciptr2 = nhciptr2) {
        nhciptr2 = hciptr2->next;
        if (hciptr2->namelen >= newoid_len &&
            snmp_oid_compare(newoid, newoid_len, hciptr2->name, newoid_len)
            == 0) {
            struct traceRouteResultsTable_data *extracted =
                header_complex_extract_entry(&traceRouteResultsTableStorage,
                                             hciptr2);
            if (extracted)
                free_traceRouteResultsTable_data(extracted);
            DEBUGMSGTL(("traceRouteResultsTable", "delete  success!\n"));

        }
    }
    return SNMPERR_SUCCESS;
}




int
traceRouteProbeHistoryTable_del(struct traceRouteCtlTable_data *thedata)
{
    struct header_complex_index *hciptr2, *nhciptr2;
    netsnmp_variable_list *vars = NULL;
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;

    if (!thedata)
        return SNMPERR_SUCCESS;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlOwnerIndex,
                                   thedata->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlTestName,
                                   thedata->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return SNMPERR_GENERR;
    }

    memset(newoid, '\0', sizeof(oid) * MAX_OID_LEN);

    header_complex_generate_oid(newoid, &newoid_len, NULL, 0, vars);
    snmp_free_varbind(vars);
    vars = NULL;
    if (newoid_len == 0)
        return SNMPERR_GENERR;

    thedata->traceRouteProbeHis = NULL;

    for (hciptr2 = traceRouteProbeHistoryTableStorage; hciptr2;
         hciptr2 = nhciptr2) {
        nhciptr2 = hciptr2->next;
        if (hciptr2->namelen >= newoid_len &&
            snmp_oid_compare(newoid, newoid_len, hciptr2->name, newoid_len)
            == 0) {
            struct traceRouteProbeHistoryTable_data *extracted =
                header_complex_extract_entry(&traceRouteProbeHistoryTableStorage,
                                             hciptr2);
            if (extracted) {
                free_traceRouteProbeHistoryTable_data(extracted);
            }
            DEBUGMSGTL(("traceRouteProbeHistoryTable",
                        "delete  success!\n"));

        }
    }
    return SNMPERR_SUCCESS;
}


int
traceRouteHopsTable_del(struct traceRouteCtlTable_data *thedata)
{
    struct header_complex_index *hciptr2, *nhciptr2;
    netsnmp_variable_list *vars = NULL;
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;

    if (!thedata)
        return SNMPERR_SUCCESS;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlOwnerIndex,
                                   thedata->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) thedata->traceRouteCtlTestName,
                                   thedata->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return SNMPERR_GENERR;
    }

    memset(newoid, '\0', sizeof(oid) * MAX_OID_LEN);

    header_complex_generate_oid(newoid, &newoid_len, NULL, 0, vars);
    snmp_free_varbind(vars);
    vars = NULL;
    if (newoid_len == 0)
        return SNMPERR_GENERR;

    thedata->traceRouteHops = NULL;

    for (hciptr2 = traceRouteHopsTableStorage; hciptr2; hciptr2 = nhciptr2) {
        nhciptr2 = hciptr2->next;
        if (hciptr2->namelen >= newoid_len &&
            snmp_oid_compare(newoid, newoid_len, hciptr2->name, newoid_len)
            == 0) {
            struct traceRouteHopsTable_data *extracted =
                header_complex_extract_entry(&traceRouteHopsTableStorage, hciptr2);
            if (extracted) {
                free_traceRouteHopsTable_data(extracted);
            }
            DEBUGMSGTL(("traceRouteHopsTable", "delete  success!\n"));
        }
    }
    return SNMPERR_SUCCESS;
}

/*
 * send trap 
 */

void
send_traceRoute_trap(struct traceRouteCtlTable_data *item,
                     oid * trap_oid, size_t trap_oid_len)
{
    static oid      objid_snmptrap[] = { 1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0 };     /* snmpTrapIOD.0 */
    struct traceRouteHopsTable_data *StorageHops = NULL;
    netsnmp_variable_list *var_list = NULL;
    netsnmp_variable_list *vars = NULL;
    netsnmp_variable_list *var_hops = NULL;
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;

    oid             indexoid[MAX_OID_LEN];
    size_t          indexoid_len = 0;

    struct header_complex_index *hciptr;
    oid             tempoid[MAX_OID_LEN];
    size_t          tempoid_len = 0;

    oid             traceRouteCtlTargetAddress[] =
        { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4 };
    oid             traceRouteHopsIpTgAddress[] =
        { 1, 3, 6, 1, 2, 1, 81, 1, 5, 1, 3 };

    snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR, (char *) item->traceRouteCtlOwnerIndex, item->traceRouteCtlOwnerIndexLen); /* traceRouteCtlOwnerIndex */
    snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR, (char *) item->traceRouteCtlTestName, item->traceRouteCtlTestNameLen);     /* traceRouteCtlTestName */

    /*
     * snmpTrap oid 
     */
    snmp_varlist_add_variable(&var_list, objid_snmptrap,
                              OID_LENGTH(objid_snmptrap),
                              ASN_OBJECT_ID, (u_char *) trap_oid,
                              trap_oid_len * sizeof(oid));

    /*
     * traceRouteCtlTargetAddress 
     */
    memset(newoid, '\0', MAX_OID_LEN * sizeof(oid));
    header_complex_generate_oid(newoid, &newoid_len,
                                traceRouteCtlTargetAddress,
                                sizeof(traceRouteCtlTargetAddress) /
                                sizeof(oid), vars);
    if (newoid_len == 0) {
        snmp_free_varbind(vars);
        snmp_free_varbind(var_list);
        return;
    }

    snmp_varlist_add_variable(&var_list, newoid,
                              newoid_len,
                              ASN_OCTET_STR,
                              (u_char *) item->traceRouteCtlTargetAddress,
                              item->traceRouteCtlTargetAddressLen);

    for (hciptr = traceRouteHopsTableStorage; hciptr != NULL;
         hciptr = hciptr->next) {
	memset(indexoid, '\0', MAX_OID_LEN * sizeof(oid));
        header_complex_generate_oid(indexoid, &indexoid_len, NULL, 0,
                                    vars);
        if (indexoid_len > 0 &&
            snmp_oid_compare(indexoid, indexoid_len, hciptr->name,
                             indexoid_len) == 0) {
            StorageHops =
                (struct traceRouteHopsTable_data *)
                header_complex_get_from_oid(traceRouteHopsTableStorage,
                                            hciptr->name, hciptr->namelen);
            if (StorageHops == NULL)
                continue;
            memset(tempoid, '\0', MAX_OID_LEN * sizeof(oid));
            header_complex_generate_oid(tempoid, &tempoid_len,
                                        traceRouteHopsIpTgAddress,
                                        sizeof(traceRouteHopsIpTgAddress) /
                                        sizeof(oid), vars);
            if (tempoid_len == 0) {
                snmp_free_varbind(vars);
                snmp_free_varbind(var_list);
                return;
            }
            snmp_varlist_add_variable(&var_hops, NULL, 0, ASN_UNSIGNED, (char *) &StorageHops->traceRouteHopsHopIndex, sizeof(StorageHops->traceRouteHopsHopIndex));    /* traceRouteCtlTestName */
            memset(newoid, '\0', MAX_OID_LEN * sizeof(oid));
            header_complex_generate_oid(newoid, &newoid_len, tempoid,
                                        tempoid_len, var_hops);
            snmp_free_varbind(var_hops);
            var_hops = NULL;
            if (newoid_len == 0) {
                snmp_free_varbind(vars);
                snmp_free_varbind(var_list);
                return;
            }
            snmp_varlist_add_variable(&var_list, newoid, newoid_len,
                                      ASN_OCTET_STR,
                                      (u_char *) StorageHops->
                                      traceRouteHopsIpTgtAddress,
                                      StorageHops->
                                      traceRouteHopsIpTgtAddressLen);
        }
    }

    /*
     * XXX: stuff based on event table 
     */

    DEBUGMSG(("pingTest:send_traceRoute_trap", "success!\n"));

    send_v2trap(var_list);
    snmp_free_varbind(vars);
    vars = NULL;
    snmp_free_varbind(var_list);
    var_list = NULL;
}


static void
free_traceRouteCtlTable_data(struct traceRouteCtlTable_data *StorageDel)
{
    if (!StorageDel)
        return;
    SNMP_FREE(StorageDel->traceRouteCtlOwnerIndex);
    SNMP_FREE(StorageDel->traceRouteCtlTestName);
    SNMP_FREE(StorageDel->traceRouteCtlTargetAddress);
    SNMP_FREE(StorageDel->traceRouteCtlSourceAddress);
    SNMP_FREE(StorageDel->traceRouteCtlMiscOptions);
    SNMP_FREE(StorageDel->traceRouteCtlDescr);
    SNMP_FREE(StorageDel->traceRouteCtlTrapGeneration);
    SNMP_FREE(StorageDel->traceRouteCtlType);
    free(StorageDel);
}

#ifndef NETSNMP_NO_WRITE_SUPPORT
struct traceroute_rowstatus_op {
    oid             name[MAX_OID_LEN];
    size_t          name_len;
    struct traceRouteCtlTable_data *storage_new;
    int             old_value;
    int             target_status;
    int             added_to_table;
    int             modified_existing;
    int             destroy_pending;
    struct traceroute_rowstatus_op *next;
};

static struct traceroute_rowstatus_op *traceroute_rowstatus_ops;

enum traceroute_col_kind {
    TR_COL_LONG,
    TR_COL_ULONG,
    TR_COL_STR,
    TR_COL_OID
};

struct traceroute_col_def {
    int                     magic;
    enum traceroute_col_kind kind;
    u_char                  asn_type;
    size_t                  offset;
    size_t                  len_offset;
    long                    min_val;
    unsigned long           max_val;
    int                     allow_active;
    const char             *name;
    int                   (*validate)(const struct traceRouteCtlTable_data *,
                                      const u_char *, size_t);
};

struct traceroute_col_op {
    oid             name[MAX_OID_LEN];
    size_t          name_len;
    int             magic;
    int             acted;
    long            old_long;
    unsigned long   old_ulong;
    long            new_long;
    unsigned long   new_ulong;
    int             old_storage_type;
    char           *old_str;
    size_t          old_len;
    char           *new_str;
    size_t          new_str_len;
    oid            *old_oid;
    size_t          old_oid_len;
    oid            *new_oid;
    size_t          new_oid_len;
    struct traceroute_col_op *next;
};

static struct traceroute_col_op *traceroute_col_ops;

static int
_validate_inet_addr_type(const struct traceRouteCtlTable_data *row,
                         const u_char *var_val, size_t var_val_len)
{
    long            val;

    (void) row;
    (void) var_val_len;
    memcpy(&val, var_val, sizeof(val));
    if (val != 0 && val != 1 && val != 2 && val != 3 && val != 4 &&
        val != 16)
        return SNMP_ERR_WRONGVALUE;
    return SNMP_ERR_NOERROR;
}

static int
_validate_storage_type(const struct traceRouteCtlTable_data *row,
                       const u_char *var_val, size_t var_val_len)
{
    long            val, cur;

    (void) var_val_len;
    memcpy(&val, var_val, sizeof(val));
    if (val < ST_VOLATILE || val > ST_READONLY)
        return SNMP_ERR_WRONGVALUE;
    cur = row ? row->traceRouteCtlStorageType : ST_NONVOLATILE;
    if ((cur == ST_VOLATILE || cur == ST_NONVOLATILE) &&
        (val == ST_PERMANENT || val == ST_READONLY))
        return SNMP_ERR_WRONGVALUE;
    if ((cur == ST_PERMANENT || cur == ST_READONLY) &&
        (val == ST_VOLATILE || val == ST_NONVOLATILE))
        return SNMP_ERR_WRONGVALUE;
    return SNMP_ERR_NOERROR;
}

static int
_validate_trap_generation(const struct traceRouteCtlTable_data *row,
                          const u_char *var_val, size_t var_val_len)
{
    const u_char    valid_bits = TRACEROUTETRAPGENERATION_PATHCHANGE |
                                 TRACEROUTETRAPGENERATION_TESTFAILED |
                                 TRACEROUTETRAPGENERATION_TESTCOMPLETED;

    (void) row;
    if (var_val_len > 0 && (var_val[0] & ~valid_bits) != 0)
        return SNMP_ERR_WRONGVALUE;
    return SNMP_ERR_NOERROR;
}

static const struct traceroute_col_def traceroute_col_defs[] = {
    {COLUMN_TRACEROUTECTLTARGETADDRESSTYPE, TR_COL_LONG, ASN_INTEGER,
     offsetof(struct traceRouteCtlTable_data,
              traceRouteCtlTargetAddressType),
     0, 0, 16, 0, "traceRouteCtlTargetAddressType",
     _validate_inet_addr_type},
    {COLUMN_TRACEROUTECTLTARGETADDRESS, TR_COL_STR, ASN_OCTET_STR,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlTargetAddress),
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlTargetAddressLen),
     0, 255, 0, "traceRouteCtlTargetAddress", NULL},
    {COLUMN_TRACEROUTECTLBYPASSROUTETABLE, TR_COL_LONG, ASN_INTEGER,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlByPassRouteTable),
     0, 1, 2, 0, "traceRouteCtlByPassRouteTable", NULL},
    {COLUMN_TRACEROUTECTLDATASIZE, TR_COL_ULONG, ASN_UNSIGNED,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlDataSize),
     0, 0, 65507UL, 0, "traceRouteCtlDataSize", NULL},
    {COLUMN_TRACEROUTECTLTIMEOUT, TR_COL_ULONG, ASN_UNSIGNED,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlTimeOut),
     0, 1, 60UL, 0, "traceRouteCtlTimeOut", NULL},
    {COLUMN_TRACEROUTECTLPROBESPERHOP, TR_COL_ULONG, ASN_UNSIGNED,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlProbesPerHop),
     0, 1, 10UL, 0, "traceRouteCtlProbesPerHop", NULL},
    {COLUMN_TRACEROUTECTLPORT, TR_COL_ULONG, ASN_UNSIGNED,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlPort),
     0, 1, 65535UL, 0, "traceRouteCtlPort", NULL},
    {COLUMN_TRACEROUTECTLMAXTTL, TR_COL_ULONG, ASN_UNSIGNED,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlMaxTtl),
     0, 1, 255UL, 0, "traceRouteCtlMaxTtl", NULL},
    {COLUMN_TRACEROUTECTLDSFIELD, TR_COL_ULONG, ASN_UNSIGNED,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlDSField),
     0, 0, 255UL, 0, "traceRouteCtlDSField", NULL},
    {COLUMN_TRACEROUTECTLSOURCEADDRESSTYPE, TR_COL_LONG, ASN_INTEGER,
     offsetof(struct traceRouteCtlTable_data,
              traceRouteCtlSourceAddressType),
     0, 0, 16, 0, "traceRouteCtlSourceAddressType",
     _validate_inet_addr_type},
    {COLUMN_TRACEROUTECTLSOURCEADDRESS, TR_COL_STR, ASN_OCTET_STR,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlSourceAddress),
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlSourceAddressLen),
     0, 255, 0, "traceRouteCtlSourceAddress", NULL},
    {COLUMN_TRACEROUTECTLIFINDEX, TR_COL_LONG, ASN_INTEGER,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlIfIndex),
     0, 0, 2147483647UL, 0, "traceRouteCtlIfIndex", NULL},
    {COLUMN_TRACEROUTECTLMISCOPTIONS, TR_COL_STR, ASN_OCTET_STR,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlMiscOptions),
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlMiscOptionsLen),
     0, 255, 0, "traceRouteCtlMiscOptions", NULL},
    {COLUMN_TRACEROUTECTLMAXFAILURES, TR_COL_ULONG, ASN_UNSIGNED,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlMaxFailures),
     0, 0, 255UL, 0, "traceRouteCtlMaxFailures", NULL},
    {COLUMN_TRACEROUTECTLDONTFRAGMENT, TR_COL_LONG, ASN_INTEGER,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlDontFragment),
     0, 1, 2, 0, "traceRouteCtlDontFragment", NULL},
    {COLUMN_TRACEROUTECTLINITIALTTL, TR_COL_ULONG, ASN_UNSIGNED,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlInitialTtl),
     0, 1, 255UL, 0, "traceRouteCtlInitialTtl", NULL},
    {COLUMN_TRACEROUTECTLFREQUENCY, TR_COL_ULONG, ASN_UNSIGNED,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlFrequency),
     0, 0, 0xffffffffUL, 0, "traceRouteCtlFrequency", NULL},
    {COLUMN_TRACEROUTECTLSTORAGETYPE, TR_COL_LONG, ASN_INTEGER,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlStorageType),
     0, ST_VOLATILE, ST_READONLY, 0, "traceRouteCtlStorageType",
     _validate_storage_type},
    {COLUMN_TRACEROUTECTLADMINSTATUS, TR_COL_LONG, ASN_INTEGER,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlAdminStatus),
     0, 1, 2, 1, "traceRouteCtlAdminStatus", NULL},
    {COLUMN_TRACEROUTECTLDESCR, TR_COL_STR, ASN_OCTET_STR,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlDescr),
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlDescrLen),
     0, 255, 0, "traceRouteCtlDescr", NULL},
    {COLUMN_TRACEROUTECTLMAXROWS, TR_COL_ULONG, ASN_UNSIGNED,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlMaxRows),
     0, 0, 0xffffffffUL, 0, "traceRouteCtlMaxRows", NULL},
    {COLUMN_TRACEROUTECTLTRAPGENERATION, TR_COL_STR, ASN_OCTET_STR,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlTrapGeneration),
     offsetof(struct traceRouteCtlTable_data,
              traceRouteCtlTrapGenerationLen),
     0, 1, 0, "traceRouteCtlTrapGeneration", _validate_trap_generation},
    {COLUMN_TRACEROUTECTLCREATEHOPSENTRIES, TR_COL_LONG, ASN_INTEGER,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlCreateHopsEntries),
     0, 1, 2, 0, "traceRouteCtlCreateHopsEntries", NULL},
    {COLUMN_TRACEROUTECTLTYPE, TR_COL_OID, ASN_OBJECT_ID,
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlType),
     offsetof(struct traceRouteCtlTable_data, traceRouteCtlTypeLen),
     0, MAX_OID_LEN * sizeof(oid), 0, "traceRouteCtlType", NULL}
};

static const struct traceroute_col_def *
_traceroute_find_col_def(int magic)
{
    size_t          i;

    for (i = 0;
         i < sizeof(traceroute_col_defs) / sizeof(traceroute_col_defs[0]);
         i++) {
        if (traceroute_col_defs[i].magic == magic)
            return &traceroute_col_defs[i];
    }
    return NULL;
}

static struct traceroute_rowstatus_op *
traceroute_rowstatus_find_op(const oid * name, size_t name_len)
{
    struct traceroute_rowstatus_op *op;

    for (op = traceroute_rowstatus_ops; op != NULL; op = op->next) {
        if (op->name_len == name_len &&
            snmp_oid_compare(op->name, op->name_len, name, name_len) == 0) {
            return op;
        }
    }
    return NULL;
}

static void
traceroute_rowstatus_remove_op(struct traceroute_rowstatus_op *target)
{
    struct traceroute_rowstatus_op **pp;

    for (pp = &traceroute_rowstatus_ops; *pp != NULL; pp = &(*pp)->next) {
        if (*pp == target) {
            *pp = target->next;
            free(target);
            return;
        }
    }
}

static struct traceroute_rowstatus_op *
_traceroute_rowstatus_find_row_op(const oid * name, size_t name_len)
{
    const size_t    prefix_len =
        OID_LENGTH(traceRouteCtlTable_variables_oid) + 2;
    struct traceroute_rowstatus_op *op;

    if (name_len <= prefix_len)
        return NULL;
    for (op = traceroute_rowstatus_ops; op != NULL; op = op->next) {
        if (op->name_len <= prefix_len)
            continue;
        if (snmp_oid_compare(&op->name[prefix_len], op->name_len - prefix_len,
                             &name[prefix_len], name_len - prefix_len) == 0)
            return op;
    }
    return NULL;
}

static struct traceRouteCtlTable_data *
_traceroute_rowstatus_find_storage(const oid * name, size_t name_len)
{
    struct traceroute_rowstatus_op *op =
        _traceroute_rowstatus_find_row_op(name, name_len);

    return op ? op->storage_new : NULL;
}

static int
_traceroute_parse_row_indexes(const oid * name, size_t name_len,
                              char **owner_out, size_t *owner_len_out,
                              char **test_out, size_t *test_len_out)
{
    const size_t    prefix_len =
        OID_LENGTH(traceRouteCtlTable_variables_oid) + 2;
    netsnmp_variable_list *vars = NULL, *vp;
    char           *owner = NULL, *tname = NULL;

    if (name_len <= prefix_len || name_len > MAX_OID_LEN)
        return SNMP_ERR_NOCREATION;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR, NULL, 0) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR, NULL, 0)) {
        snmp_free_varbind(vars);
        return SNMP_ERR_RESOURCEUNAVAILABLE;
    }
    if (header_complex_parse_oid(&name[prefix_len], name_len - prefix_len,
                                 vars) != SNMPERR_SUCCESS) {
        snmp_free_varbind(vars);
        return SNMP_ERR_NOCREATION;
    }

    vp = vars;
    if (!vp || !vp->next_variable ||
        vp->val_len > 32 || vp->next_variable->val_len > 32 ||
        (vp->val_len > 0 && (!vp->val.string ||
                             memchr(vp->val.string, '\0', vp->val_len))) ||
        (vp->next_variable->val.string &&
         vp->next_variable->val_len > 0 &&
         memchr(vp->next_variable->val.string, '\0',
                vp->next_variable->val_len)) ||
        (vp->next_variable->val_len > 0 && !vp->next_variable->val.string)) {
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
traceroute_rowstatus_destroy_pending(const oid * name, size_t name_len)
{
    const size_t    prefix_len =
        OID_LENGTH(traceRouteCtlTable_variables_oid) + 2;
    struct traceroute_rowstatus_op *op;

    if (name_len < prefix_len)
        return 0;
    for (op = traceroute_rowstatus_ops; op != NULL; op = op->next) {
        if (!op->destroy_pending || op->name_len < prefix_len)
            continue;
        if (snmp_oid_compare(&op->name[prefix_len], op->name_len - prefix_len,
                             &name[prefix_len], name_len - prefix_len) == 0)
            return 1;
    }
    return 0;
}

static void
_traceroute_col_op_append(struct traceroute_col_op *op)
{
    struct traceroute_col_op **pp;

    for (pp = &traceroute_col_ops; *pp != NULL; pp = &(*pp)->next)
        ;
    *pp = op;
}

static struct traceroute_col_op *
_traceroute_col_op_take(const oid * name, size_t name_len, int magic,
                        int want_acted, int from_tail)
{
    struct traceroute_col_op **pp, **best = NULL;
    struct traceroute_col_op *res;

    for (pp = &traceroute_col_ops; *pp != NULL; pp = &(*pp)->next) {
        struct traceroute_col_op *cur = *pp;

        if (cur->magic != magic || cur->name_len != name_len)
            continue;
        if (want_acted >= 0 && cur->acted != want_acted)
            continue;
        if (snmp_oid_compare(cur->name, cur->name_len, name, name_len) != 0)
            continue;
        best = pp;
        if (!from_tail)
            break;
    }
    if (!best)
        return NULL;
    res = *best;
    *best = res->next;
    res->next = NULL;
    return res;
}

static struct traceroute_col_op *
_traceroute_col_op_find_unacted(const oid * name, size_t name_len, int magic)
{
    struct traceroute_col_op *cur;

    for (cur = traceroute_col_ops; cur != NULL; cur = cur->next) {
        if (!cur->acted && cur->magic == magic && cur->name_len == name_len &&
            snmp_oid_compare(cur->name, cur->name_len, name, name_len) == 0)
            return cur;
    }
    return NULL;
}

static struct traceroute_col_op *
_traceroute_col_find_row_op(const oid * name, size_t name_len, int magic)
{
    const size_t    prefix_len =
        OID_LENGTH(traceRouteCtlTable_variables_oid) + 2;
    struct traceroute_col_op *cur, *match = NULL;

    if (name_len <= prefix_len)
        return NULL;
    for (cur = traceroute_col_ops; cur != NULL; cur = cur->next) {
        if (!cur->acted && cur->magic == magic &&
            cur->name_len > prefix_len &&
            snmp_oid_compare(&cur->name[prefix_len],
                             cur->name_len - prefix_len,
                             &name[prefix_len],
                             name_len - prefix_len) == 0)
            match = cur;
    }
    return match;
}

static void
_traceroute_cleanup_pending_ops(void)
{
    while (traceroute_rowstatus_ops) {
        struct traceroute_rowstatus_op *op = traceroute_rowstatus_ops;

        traceroute_rowstatus_ops = op->next;
        if (!op->added_to_table && op->storage_new)
            free_traceRouteCtlTable_data(op->storage_new);
        free(op);
    }
    while (traceroute_col_ops) {
        struct traceroute_col_op *cop = traceroute_col_ops;

        traceroute_col_ops = cop->next;
        SNMP_FREE(cop->old_str);
        SNMP_FREE(cop->new_str);
        SNMP_FREE(cop->old_oid);
        SNMP_FREE(cop->new_oid);
        free(cop);
    }
}

static void
_traceroute_sync_row_readiness(struct traceRouteCtlTable_data *row)
{
    if (!row)
        return;
    if (row->traceRouteCtlRowStatus == RS_CREATEANDWAIT ||
        row->traceRouteCtlRowStatus == RS_NOTREADY ||
        row->traceRouteCtlRowStatus == RS_NOTINSERVICE) {
        row->traceRouteCtlRowStatus =
            (row->traceRouteCtlTargetAddressLen > 0 &&
             row->traceRouteCtlTargetAddressType != 0) ?
            RS_NOTINSERVICE : RS_NOTREADY;
    }
}

static int
_traceroute_write_col_handle(int action,
                             u_char * var_val,
                             u_char var_val_type,
                             size_t var_val_len,
                             u_char * statP, oid * name, size_t name_len,
                             int magic)
{
    const size_t    prefix_len =
        OID_LENGTH(traceRouteCtlTable_variables_oid) + 2;
    const struct traceroute_col_def *def = _traceroute_find_col_def(magic);
    struct traceRouteCtlTable_data *StorageTmp = NULL;
    struct traceRouteCtlTable_data *row = NULL;
    struct traceroute_col_op *op = NULL;
    size_t          newlen;

    (void) statP;

    if (!def || name_len <= prefix_len || name_len > MAX_OID_LEN)
        return SNMP_ERR_NOSUCHNAME;

    newlen = name_len - prefix_len;
    StorageTmp = header_complex(traceRouteCtlTableStorage, NULL,
                                &name[prefix_len], &newlen, 1, NULL, NULL);
    row = StorageTmp ? StorageTmp :
        _traceroute_rowstatus_find_storage(name, name_len);

    if (row && (action == RESERVE1 || action == RESERVE2) &&
        row->storageType == ST_READONLY)
        return SNMP_ERR_NOTWRITABLE;
    if (row && action == ACTION && !def->allow_active &&
        row->traceRouteCtlRowStatus == RS_ACTIVE) {
        struct traceroute_rowstatus_op *rsop =
            _traceroute_rowstatus_find_row_op(name, name_len);
        int             allow_in_action = 0;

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
        if (StorageTmp == NULL &&
            _traceroute_parse_row_indexes(name, name_len, NULL, NULL,
                                          NULL, NULL) != SNMP_ERR_NOERROR)
            return SNMP_ERR_NOSUCHNAME;
        if (var_val_type != def->asn_type) {
            snmp_log(LOG_ERR, "write to %s wrong ASN type %u\n",
                     def->name, var_val_type);
            return SNMP_ERR_WRONGTYPE;
        }
        switch (def->kind) {
        case TR_COL_LONG: {
            long            val;

            if (!var_val || var_val_len != sizeof(long))
                return SNMP_ERR_WRONGLENGTH;
            if (def->validate)
                return def->validate(row, var_val, var_val_len);
            memcpy(&val, var_val, sizeof(val));
            if (val < def->min_val || val > (long) def->max_val)
                return SNMP_ERR_WRONGVALUE;
            break;
        }
        case TR_COL_ULONG: {
            unsigned long   uval;

            if (!var_val || var_val_len != sizeof(long))
                return SNMP_ERR_WRONGLENGTH;
            memcpy(&uval, var_val, sizeof(uval));
            if (uval < (unsigned long) def->min_val || uval > def->max_val)
                return SNMP_ERR_WRONGVALUE;
            break;
        }
        case TR_COL_STR:
            if (var_val_len > 0 && !var_val)
                return SNMP_ERR_WRONGLENGTH;
            if (var_val_len > def->max_val)
                return SNMP_ERR_WRONGLENGTH;
            if (def->validate)
                return def->validate(row, var_val, var_val_len);
            if (var_val_len > 0 && memchr(var_val, '\0', var_val_len) != NULL)
                return SNMP_ERR_WRONGVALUE;
            break;
        case TR_COL_OID:
            if (var_val_len == 0 || (var_val_len % sizeof(oid)) != 0 ||
                var_val_len > def->max_val)
                return SNMP_ERR_WRONGLENGTH;
            if (!var_val)
                return SNMP_ERR_WRONGVALUE;
            break;
        }
        break;

    case RESERVE2:
        op = calloc(1, sizeof(*op));
        if (!op)
            return SNMP_ERR_RESOURCEUNAVAILABLE;
        memcpy(op->name, name, name_len * sizeof(oid));
        op->name_len = name_len;
        op->magic = magic;

        switch (def->kind) {
        case TR_COL_LONG:
            memcpy(&op->new_long, var_val, sizeof(op->new_long));
            break;
        case TR_COL_ULONG:
            memcpy(&op->new_ulong, var_val, sizeof(op->new_ulong));
            break;
        case TR_COL_STR:
            op->new_str = malloc(var_val_len + 1);
            if (!op->new_str) {
                free(op);
                return SNMP_ERR_RESOURCEUNAVAILABLE;
            }
            if (var_val_len > 0)
                memcpy(op->new_str, var_val, var_val_len);
            op->new_str[var_val_len] = '\0';
            op->new_str_len = var_val_len;
            break;
        case TR_COL_OID:
            op->new_oid = malloc(var_val_len);
            if (!op->new_oid) {
                free(op);
                return SNMP_ERR_RESOURCEUNAVAILABLE;
            }
            memcpy(op->new_oid, var_val, var_val_len);
            op->new_oid_len = var_val_len / sizeof(oid);
            break;
        }

        _traceroute_col_op_append(op);
        break;

    case FREE:
        op = _traceroute_col_op_take(name, name_len, magic, 0, 1);
        if (op) {
            SNMP_FREE(op->old_str);
            SNMP_FREE(op->new_str);
            SNMP_FREE(op->old_oid);
            SNMP_FREE(op->new_oid);
            free(op);
        }
        break;

    case ACTION:
        if (!row)
            return SNMP_ERR_NOSUCHNAME;
        op = _traceroute_col_op_find_unacted(name, name_len, magic);
        if (!op)
            return SNMP_ERR_GENERR;

        switch (def->kind) {
        case TR_COL_LONG: {
            long           *dst = (long *) ((char *) row + def->offset);

            op->old_long = *dst;
            op->old_storage_type = row->storageType;
            *dst = op->new_long;
            if (magic == COLUMN_TRACEROUTECTLSTORAGETYPE)
                row->storageType = (int) op->new_long;
            break;
        }
        case TR_COL_ULONG: {
            unsigned long  *dst =
                (unsigned long *) ((char *) row + def->offset);

            op->old_ulong = *dst;
            *dst = op->new_ulong;
            break;
        }
        case TR_COL_STR: {
            char          **dst = (char **) ((char *) row + def->offset);
            size_t         *dlen = (size_t *) ((char *) row + def->len_offset);

            op->old_str = *dst;
            op->old_len = *dlen;
            *dst = op->new_str;
            *dlen = op->new_str_len;
            op->new_str = NULL;
            op->new_str_len = 0;
            break;
        }
        case TR_COL_OID: {
            oid           **dst = (oid **) ((char *) row + def->offset);
            size_t         *dlen = (size_t *) ((char *) row + def->len_offset);

            op->old_oid = *dst;
            op->old_oid_len = *dlen;
            *dst = op->new_oid;
            *dlen = op->new_oid_len;
            op->new_oid = NULL;
            op->new_oid_len = 0;
            break;
        }
        }
        op->acted = 1;
        break;

    case UNDO:
        op = _traceroute_col_op_take(name, name_len, magic, -1, 1);
        if (!op)
            break;
        if (row && op->acted) {
            switch (def->kind) {
            case TR_COL_LONG: {
                long           *dst = (long *) ((char *) row + def->offset);

                *dst = op->old_long;
                if (magic == COLUMN_TRACEROUTECTLSTORAGETYPE)
                    row->storageType = op->old_storage_type;
                break;
            }
            case TR_COL_ULONG: {
                unsigned long  *dst =
                    (unsigned long *) ((char *) row + def->offset);

                *dst = op->old_ulong;
                break;
            }
            case TR_COL_STR: {
                char          **dst = (char **) ((char *) row + def->offset);
                size_t         *dlen =
                    (size_t *) ((char *) row + def->len_offset);

                SNMP_FREE(*dst);
                *dst = op->old_str;
                *dlen = op->old_len;
                op->old_str = NULL;
                break;
            }
            case TR_COL_OID: {
                oid           **dst = (oid **) ((char *) row + def->offset);
                size_t         *dlen =
                    (size_t *) ((char *) row + def->len_offset);

                SNMP_FREE(*dst);
                *dst = op->old_oid;
                *dlen = op->old_oid_len;
                op->old_oid = NULL;
                break;
            }
            }
        }
        SNMP_FREE(op->old_str);
        SNMP_FREE(op->new_str);
        SNMP_FREE(op->old_oid);
        SNMP_FREE(op->new_oid);
        free(op);
        break;

    case COMMIT:
        op = _traceroute_col_op_take(name, name_len, magic, 1, 0);
        if (op) {
            SNMP_FREE(op->old_str);
            SNMP_FREE(op->new_str);
            SNMP_FREE(op->old_oid);
            SNMP_FREE(op->new_oid);
            free(op);
        }
        if (StorageTmp &&
            !traceroute_rowstatus_destroy_pending(name, name_len)) {
            if (magic == COLUMN_TRACEROUTECTLTARGETADDRESS ||
                magic == COLUMN_TRACEROUTECTLTARGETADDRESSTYPE)
                _traceroute_sync_row_readiness(StorageTmp);
        }
        if (StorageTmp && magic == COLUMN_TRACEROUTECTLADMINSTATUS &&
            !traceroute_rowstatus_destroy_pending(name, name_len)) {
            netsnmp_variable_list *vars = NULL;
            struct traceRouteResultsTable_data *StorageNew = NULL;

            if (snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                          (char *) StorageTmp->
                                          traceRouteCtlOwnerIndex,
                                          StorageTmp->
                                          traceRouteCtlOwnerIndexLen) &&
                snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                          (char *) StorageTmp->
                                          traceRouteCtlTestName,
                                          StorageTmp->
                                          traceRouteCtlTestNameLen)) {
                StorageNew =
                    header_complex_get(traceRouteResultsTableStorage, vars);
            }
            snmp_free_varbind(vars);

            if (StorageTmp->traceRouteCtlAdminStatus == 1 &&
                StorageTmp->traceRouteCtlRowStatus == RS_ACTIVE) {
                if (StorageNew == NULL)
                    init_trResultsTable(StorageTmp);
                if (StorageTmp->traceRouteResults != NULL) {
                    StorageTmp->traceRouteResults->
                        traceRouteResultsOperStatus = 1;
                    modify_trResultsOper(StorageTmp, 1);
                }
                if (StorageTmp->timer_id) {
                    snmp_alarm_unregister(StorageTmp->timer_id);
                    StorageTmp->timer_id = 0;
                }
                if (StorageTmp->traceRouteCtlFrequency != 0)
                    StorageTmp->timer_id =
                        snmp_alarm_register(StorageTmp->traceRouteCtlFrequency,
                                            SA_REPEAT, run_traceRoute,
                                            StorageTmp);
                else
                    StorageTmp->timer_id =
                        snmp_alarm_register(1, 0, run_traceRoute, StorageTmp);
            } else if (StorageTmp->traceRouteCtlAdminStatus == 2 &&
                       StorageTmp->traceRouteCtlRowStatus == RS_ACTIVE) {
                if (StorageTmp->timer_id) {
                    snmp_alarm_unregister(StorageTmp->timer_id);
                    StorageTmp->timer_id = 0;
                }
                if (StorageNew == NULL)
                    init_trResultsTable(StorageTmp);
                if (StorageTmp->traceRouteResults != NULL) {
                    StorageTmp->traceRouteResults->
                        traceRouteResultsOperStatus = 2;
                    modify_trResultsOper(StorageTmp, 2);
                }
            }
        }
        if (StorageTmp)
            snmp_store_needed(NULL);
        break;
    }

    return SNMP_ERR_NOERROR;
}

#define DEFINE_TRACEROUTE_COL_WRITER(fn, col) \
int \
fn(int action, u_char * var_val, u_char var_val_type, size_t var_val_len, \
   u_char * statP, oid * name, size_t name_len) \
{ \
    return _traceroute_write_col_handle(action, var_val, var_val_type, \
                                        var_val_len, statP, name, \
                                        name_len, (col)); \
}

DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlTargetAddressType,
                             COLUMN_TRACEROUTECTLTARGETADDRESSTYPE)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlTargetAddress,
                             COLUMN_TRACEROUTECTLTARGETADDRESS)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlByPassRouteTable,
                             COLUMN_TRACEROUTECTLBYPASSROUTETABLE)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlDataSize,
                             COLUMN_TRACEROUTECTLDATASIZE)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlTimeOut,
                             COLUMN_TRACEROUTECTLTIMEOUT)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlProbesPerHop,
                             COLUMN_TRACEROUTECTLPROBESPERHOP)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlPort,
                             COLUMN_TRACEROUTECTLPORT)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlMaxTtl,
                             COLUMN_TRACEROUTECTLMAXTTL)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlDSField,
                             COLUMN_TRACEROUTECTLDSFIELD)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlSourceAddressType,
                             COLUMN_TRACEROUTECTLSOURCEADDRESSTYPE)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlSourceAddress,
                             COLUMN_TRACEROUTECTLSOURCEADDRESS)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlIfIndex,
                             COLUMN_TRACEROUTECTLIFINDEX)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlMiscOptions,
                             COLUMN_TRACEROUTECTLMISCOPTIONS)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlMaxFailures,
                             COLUMN_TRACEROUTECTLMAXFAILURES)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlDontFragment,
                             COLUMN_TRACEROUTECTLDONTFRAGMENT)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlInitialTtl,
                             COLUMN_TRACEROUTECTLINITIALTTL)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlFrequency,
                             COLUMN_TRACEROUTECTLFREQUENCY)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlStorageType,
                             COLUMN_TRACEROUTECTLSTORAGETYPE)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlAdminStatus,
                             COLUMN_TRACEROUTECTLADMINSTATUS)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlDescr,
                             COLUMN_TRACEROUTECTLDESCR)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlMaxRows,
                             COLUMN_TRACEROUTECTLMAXROWS)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlTrapGeneration,
                             COLUMN_TRACEROUTECTLTRAPGENERATION)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlCreateHopsEntries,
                             COLUMN_TRACEROUTECTLCREATEHOPSENTRIES)
DEFINE_TRACEROUTE_COL_WRITER(write_traceRouteCtlType,
                             COLUMN_TRACEROUTECTLTYPE)

int
write_traceRouteCtlRowStatus(int action,
                             u_char * var_val,
                             u_char var_val_type,
                             size_t var_val_len,
                             u_char * statP, oid * name, size_t name_len)
{
    const size_t    prefix_len =
        OID_LENGTH(traceRouteCtlTable_variables_oid) + 2;
    struct traceRouteCtlTable_data *StorageTmp = NULL;
    size_t          newlen;
    int             set_value;
    long            lval;
    struct header_complex_index *hciptr = NULL;
    struct traceroute_rowstatus_op *op = NULL;

    (void) statP;

    if (name_len <= prefix_len || name_len > MAX_OID_LEN)
        return SNMP_ERR_NOSUCHNAME;

    if (var_val_type != ASN_INTEGER) {
        snmp_log(LOG_ERR,
                 "write to traceRouteCtlRowStatus not ASN_INTEGER\n");
        return SNMP_ERR_WRONGTYPE;
    }
    if (var_val == NULL || var_val_len != sizeof(long))
        return SNMP_ERR_WRONGLENGTH;

    newlen = name_len - prefix_len;
    StorageTmp = header_complex(traceRouteCtlTableStorage, NULL,
                                &name[prefix_len], &newlen, 1, NULL, NULL);

    if (StorageTmp && (action == RESERVE1 || action == RESERVE2) &&
        StorageTmp->storageType == ST_READONLY)
        return SNMP_ERR_NOTWRITABLE;

    memcpy(&lval, var_val, sizeof(lval));
    if (lval < 1 || lval > 6 || lval == RS_NOTREADY)
        return SNMP_ERR_INCONSISTENTVALUE;
    set_value = (int) lval;

    switch (action) {
    case RESERVE1:
        if (StorageTmp == NULL) {
            if (set_value == RS_ACTIVE || set_value == RS_NOTINSERVICE)
                return SNMP_ERR_INCONSISTENTVALUE;
            if (set_value == RS_DESTROY)
                return SNMP_ERR_NOERROR;

            return _traceroute_parse_row_indexes(name, name_len, NULL, NULL,
                                                 NULL, NULL);
        } else {
            if (set_value == RS_CREATEANDGO || set_value == RS_CREATEANDWAIT)
                return SNMP_ERR_INCONSISTENTVALUE;
            if (StorageTmp->traceRouteCtlRowStatus == RS_ACTIVE) {
                if (set_value == RS_NOTINSERVICE) {
                    if (StorageTmp->in_progress ||
                        (StorageTmp->traceRouteResults != NULL &&
                         StorageTmp->traceRouteResults->
                         traceRouteResultsOperStatus == 1))
                        return SNMP_ERR_INCONSISTENTVALUE;
                } else if (set_value != RS_DESTROY) {
                    return SNMP_ERR_INCONSISTENTVALUE;
                }
            }
            if (StorageTmp->storageType == ST_READONLY ||
                (set_value == RS_DESTROY &&
                 StorageTmp->storageType != ST_NONVOLATILE &&
                 StorageTmp->storageType != ST_VOLATILE))
                return SNMP_ERR_NOTWRITABLE;
        }
        break;

    case RESERVE2:
        if (traceroute_rowstatus_find_op(name, name_len) != NULL)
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
            struct traceRouteCtlTable_data *StorageNew;
            int             rc;

            rc = _traceroute_parse_row_indexes(name, name_len, &owner,
                                               &owner_len, &tname, &tname_len);
            if (rc != SNMP_ERR_NOERROR) {
                free(op);
                return rc;
            }

            StorageNew = create_traceRouteCtlTable_data();
            if (!StorageNew) {
                free(owner);
                free(tname);
                free(op);
                return SNMP_ERR_RESOURCEUNAVAILABLE;
            }

            StorageNew->traceRouteCtlOwnerIndex = owner;
            StorageNew->traceRouteCtlOwnerIndexLen = owner_len;
            StorageNew->traceRouteCtlTestName = tname;
            StorageNew->traceRouteCtlTestNameLen = tname_len;

            StorageNew->traceRouteCtlRowStatus = set_value;
            op->storage_new = StorageNew;
        }

        op->next = traceroute_rowstatus_ops;
        traceroute_rowstatus_ops = op;
        break;

    case FREE:
        op = traceroute_rowstatus_find_op(name, name_len);
        if (op != NULL) {
            if (op->storage_new != NULL) {
                free_traceRouteCtlTable_data(op->storage_new);
                op->storage_new = NULL;
            }
            traceroute_rowstatus_remove_op(op);
        }
        break;

    case ACTION:
        op = traceroute_rowstatus_find_op(name, name_len);
        if (set_value == RS_CREATEANDGO || set_value == RS_ACTIVE ||
            set_value == RS_NOTINSERVICE) {
            struct traceRouteCtlTable_data *target =
                StorageTmp ? StorageTmp : (op ? op->storage_new : NULL);
            struct traceroute_col_op *addr_cop =
                _traceroute_col_find_row_op(name, name_len,
                                            COLUMN_TRACEROUTECTLTARGETADDRESS);
            struct traceroute_col_op *type_cop =
                _traceroute_col_find_row_op(name, name_len,
                                            COLUMN_TRACEROUTECTLTARGETADDRESSTYPE);
            size_t          eff_addr_len =
                addr_cop ? addr_cop->new_str_len :
                (target ? target->traceRouteCtlTargetAddressLen : 0);
            long            eff_type =
                type_cop ? type_cop->new_long :
                (target ? target->traceRouteCtlTargetAddressType : 0);

            if (eff_addr_len == 0 || eff_type == 0)
                return SNMP_ERR_INCONSISTENTVALUE;
        }
        if (StorageTmp == NULL) {
            if (set_value == RS_DESTROY)
                return SNMP_ERR_NOERROR;
            if (op != NULL && op->storage_new != NULL) {
                if (traceRouteCtlTable_add(op->storage_new) !=
                    SNMPERR_SUCCESS)
                    return SNMP_ERR_GENERR;
                op->added_to_table = 1;
            }
        } else if (set_value != RS_DESTROY) {
            if (op != NULL) {
                op->old_value = StorageTmp->traceRouteCtlRowStatus;
                op->modified_existing = 1;
            }
            StorageTmp->traceRouteCtlRowStatus = set_value;
        } else if (op != NULL) {
            op->destroy_pending = 1;
        }
        break;

    case UNDO:
        op = traceroute_rowstatus_find_op(name, name_len);
        if (op == NULL)
            break;
        if (op->storage_new != NULL) {
            if (op->added_to_table) {
                struct traceRouteCtlTable_data *StorageDel = NULL;

                hciptr = header_complex_find_entry(traceRouteCtlTableStorage,
                                                   op->storage_new);
                if (hciptr != NULL) {
                    StorageDel = header_complex_extract_entry(
                        &traceRouteCtlTableStorage, hciptr);
                }
                free_traceRouteCtlTable_data(StorageDel);
            } else {
                free_traceRouteCtlTable_data(op->storage_new);
            }
            op->storage_new = NULL;
        } else if (StorageTmp != NULL && op->modified_existing) {
            StorageTmp->traceRouteCtlRowStatus = op->old_value;
        }
        traceroute_rowstatus_remove_op(op);
        break;

    case COMMIT:
        op = traceroute_rowstatus_find_op(name, name_len);
        if (op != NULL) {
            int             destroy = op->destroy_pending;

            traceroute_rowstatus_remove_op(op);
            if (destroy) {
                if (StorageTmp != NULL) {
                    hciptr = header_complex_find_entry(
                        traceRouteCtlTableStorage, StorageTmp);
                    if (hciptr != NULL) {
                        StorageTmp = header_complex_extract_entry(
                            &traceRouteCtlTableStorage, hciptr);
                    }
                    if (StorageTmp != NULL) {
                        if (StorageTmp->timer_id) {
                            snmp_alarm_unregister(StorageTmp->timer_id);
                            StorageTmp->timer_id = 0;
                        }
                        traceRouteResultsTable_del(StorageTmp);
                        traceRouteProbeHistoryTable_del(StorageTmp);
                        traceRouteHopsTable_del(StorageTmp);
                        free_traceRouteCtlTable_data(StorageTmp);
                    }
                }
                snmp_store_needed(NULL);
                return SNMP_ERR_NOERROR;
            }
        }
        if (StorageTmp != NULL) {
            if (StorageTmp->traceRouteCtlRowStatus == RS_CREATEANDGO)
                StorageTmp->traceRouteCtlRowStatus = RS_ACTIVE;
            else if (StorageTmp->traceRouteCtlRowStatus == RS_CREATEANDWAIT)
                _traceroute_sync_row_readiness(StorageTmp);
            if (StorageTmp->traceRouteCtlRowStatus == RS_NOTINSERVICE) {
                if (StorageTmp->timer_id) {
                    snmp_alarm_unregister(StorageTmp->timer_id);
                    StorageTmp->timer_id = 0;
                }
                if (StorageTmp->traceRouteResults != NULL)
                    modify_trResultsOper(StorageTmp, 2);
            }
        } else if (set_value == RS_DESTROY) {
            return SNMP_ERR_NOERROR;
        }
        if (StorageTmp && StorageTmp->traceRouteCtlRowStatus == RS_ACTIVE) {
            if (StorageTmp->traceRouteCtlAdminStatus == 1) {
                init_trResultsTable(StorageTmp);
                if (StorageTmp->timer_id) {
                    snmp_alarm_unregister(StorageTmp->timer_id);
                    StorageTmp->timer_id = 0;
                }
                if (StorageTmp->traceRouteCtlFrequency != 0)
                    StorageTmp->timer_id =
                        snmp_alarm_register(StorageTmp->traceRouteCtlFrequency,
                                            SA_REPEAT, run_traceRoute,
                                            StorageTmp);
                else
                    StorageTmp->timer_id =
                        snmp_alarm_register(1, 0, run_traceRoute, StorageTmp);
            } else if (StorageTmp->traceRouteCtlAdminStatus == 2) {
                if (StorageTmp->timer_id) {
                    snmp_alarm_unregister(StorageTmp->timer_id);
                    StorageTmp->timer_id = 0;
                }
                if (StorageTmp->traceRouteResults == NULL)
                    init_trResultsTable(StorageTmp);
                modify_trResultsOper(StorageTmp, 2);
            }
        }
        snmp_store_needed(NULL);
        break;
    }
    return SNMP_ERR_NOERROR;
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

static int
_traceRoute_extract_old_hops(struct traceRouteCtlTable_data *item,
                             char **old_HopsAddress, size_t max_hops)
{
    int                         k = 0;
    struct header_complex_index *hciptr2, *nhciptr2;
    netsnmp_variable_list      *vars = NULL;
    oid                         newoid[MAX_OID_LEN];
    size_t                      newoid_len = 0;

    if (!item)
        return 0;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) item->traceRouteCtlOwnerIndex,
                                   item->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) item->traceRouteCtlTestName,
                                   item->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return -1;
    }

    header_complex_generate_oid(newoid, &newoid_len, NULL, 0, vars);
    snmp_free_varbind(vars);
    vars = NULL;
    if (newoid_len == 0)
        return -1;

    item->traceRouteHops = NULL;

    for (hciptr2 = traceRouteHopsTableStorage;
         newoid_len > 0 && hciptr2; hciptr2 = nhciptr2) {
        struct traceRouteHopsTable_data *StorageTmp;

        nhciptr2 = hciptr2->next;
        if (hciptr2->namelen < newoid_len ||
            snmp_oid_compare(newoid, newoid_len, hciptr2->name,
                             newoid_len) != 0)
            continue;

        StorageTmp = header_complex_extract_entry(&traceRouteHopsTableStorage,
                                                  hciptr2);
        if (!StorageTmp)
            continue;
        if ((size_t)k >= max_hops) {
            free_traceRouteHopsTable_data(StorageTmp);
            continue;
        }

        if (StorageTmp->traceRouteHopsIpTgtAddress) {
            old_HopsAddress[k] =
                malloc(StorageTmp->traceRouteHopsIpTgtAddressLen + 1);
            if (old_HopsAddress[k] != NULL) {
                memcpy(old_HopsAddress[k],
                       StorageTmp->traceRouteHopsIpTgtAddress,
                       StorageTmp->traceRouteHopsIpTgtAddressLen);
                old_HopsAddress[k][StorageTmp->traceRouteHopsIpTgtAddressLen] =
                    '\0';
            }
        } else {
            old_HopsAddress[k] = strdup("");
        }
        free_traceRouteHopsTable_data(StorageTmp);
        if (old_HopsAddress[k] == NULL) {
            while (k > 0) {
                free(old_HopsAddress[--k]);
                old_HopsAddress[k] = NULL;
            }
            return -1;
        }
        k++;
    }
    return k;
}

static int
_traceroute_poll_recv(int sock, struct sockaddr *from, socklen_t fromlen,
                      const struct timeval *deadline, u_char * packet)
{
#ifdef MSG_DONTWAIT
    const int       flags = MSG_DONTWAIT;
#elif defined(_AIX) && defined(MSG_NONBLOCK)
    const int       flags = MSG_NONBLOCK;
#else
    const int       flags = 0;
#endif
    struct timeval  now, rem;
    long long       ms;
    int             rc;

    if (sock < 0 || !deadline || !packet)
        return 0;

    for (;;) {
        if (exiting && _traceroute_active > 0)
            return 0;

        netsnmp_get_monotonic_clock(&now);
        rem = *deadline;
        tvsub(&rem, &now);
        if (rem.tv_sec < 0 || (rem.tv_sec == 0 && rem.tv_usec <= 0))
            return 0;

        ms = (long long) rem.tv_sec * 1000LL + (rem.tv_usec + 999LL) / 1000LL;
        if (ms > INT_MAX)
            ms = INT_MAX;

#ifdef HAVE_POLL
        {
            struct pollfd   pfd;

            pfd.fd = sock;
            pfd.events = POLLIN;
            pfd.revents = 0;
            rc = poll(&pfd, 1, (int) ms);
            if (rc > 0 && !(pfd.revents & POLLIN))
                return 0;
        }
#else
        {
            fd_set          rfds;
            struct timeval  tv;

            if (sock >= FD_SETSIZE) {
                errno = EINVAL;
                return 0;
            }
            FD_ZERO(&rfds);
            FD_SET(sock, &rfds);
            tv.tv_sec = (long) (ms / 1000LL);
            tv.tv_usec = (long) ((ms % 1000LL) * 1000LL);
            rc = select(sock + 1, &rfds, NULL, NULL, &tv);
            if (rc > 0 && !FD_ISSET(sock, &rfds))
                return 0;
        }
#endif
        if (rc < 0) {
            if (errno == EINTR && !(exiting && _traceroute_active > 0))
                continue;
            return 0;
        }
        if (rc == 0)
            return 0;

        {
            socklen_t       flen = fromlen;

            rc = recvfrom(sock, (char *) packet, 512, flags, from,
                          from ? &flen : NULL);
        }
        if (rc < 0 && !(exiting && _traceroute_active > 0) &&
            (errno == EINTR || errno == EAGAIN
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
             || errno == EWOULDBLOCK
#endif
            ))
            continue;
        return (rc > 0) ? rc : 0;
    }
}

#ifdef NETSNMP_ENABLE_IPV6
static int
wait_for_reply_v6_until(int sock, struct sockaddr_in6 *from,
                        const struct timeval *deadline, u_char * packet)
{
    return _traceroute_poll_recv(sock, (struct sockaddr *) from,
                                 sizeof(*from), deadline, packet);
}
#endif /* NETSNMP_ENABLE_IPV6 */


static void
run_traceRoute_ipv4(struct traceRouteCtlTable_data *item)
{
    u_short         port = item->traceRouteCtlPort;     /* start udp dest port # for probe packets */
    int             waittime = item->traceRouteCtlTimeOut;      /* time to wait for response (in seconds) */
    int             nprobes = item->traceRouteCtlProbesPerHop;
    char           *old_HopsAddress[255] = { NULL };
    int             count = 0;
    int             flag = 0;

    int    code, n, k;
    const    char  *cp;
    char *err;
    u_char *outp;
    u_int32_t *ap;
    struct sockaddr whereto;        /* Who to try to reach */
    struct sockaddr wherefrom;      /* Who we are */

    struct sockaddr_in *from = (struct sockaddr_in *) &wherefrom;
    struct sockaddr_in *to = (struct sockaddr_in *) &whereto;
    struct hostinfo *hi;
    int             on = 1;
    struct protoent *pe;
    int    ttl, probe, i;
    int    seq = 0;
    int             tos = 0, settos = 0;
    int    lsrr = 0;
    u_short off = 0;
    struct ifaddrlist *al;
    char            errbuf[132];
    int             minpacket = 0;  /* min ip packet size */


    struct ip      *outip = NULL;   /* last output (udp) packet */
    struct udphdr  *outudp;         /* last output (udp) packet */
    int             packlen = 0;    /* total length of packet */
    int             optlen = 0;     /* length of ip options */
    int             options = 0;    /* socket options */
    int             s = -1;         /* receive (icmp) socket file descriptor */
    int             sndsock = -1;   /* send (udp/icmp) socket file descriptor */
    int             fd[3] = { -1, -1, -1 };

    u_short         ident;
    /*
     * loose source route gateway list (including room for final destination) 
     */
    u_int32_t       gwlist[NGATEWAYS + 1];
    static const char devnull[] = "/dev/null";
    char           *device = NULL;
    char           *source = NULL;
    char           *hostname;
    u_int           pausemsecs = 0;
    u_char          packet[512];    /* last inbound (icmp) packet */

    int             pmtu = 0;       /* Path MTU Discovery (RFC1191) */

    struct outdata *outdata;        /* last output (udp) packet */

    minpacket = sizeof(*outip) + sizeof(*outdata) + optlen;
    minpacket += sizeof(*outudp);
    packlen = minpacket;    /* minimum sized packet */

    hostname = malloc(item->traceRouteCtlTargetAddressLen + 1);
    if (hostname == NULL)
        goto out;
    memcpy(hostname, item->traceRouteCtlTargetAddress,
           item->traceRouteCtlTargetAddressLen + 1);
    hostname[item->traceRouteCtlTargetAddressLen] = '\0';

    hi = gethostinfo(hostname);
    setsin(to, hi->addrs[0]);
    if (hi->n > 1)
        DEBUGMSGTL(("traceRouteCtlTable",
                    "Warning: %s has multiple addresses; using %s\n",
                    hostname, inet_ntoa(to->sin_addr)));
    free(hostname);
    hostname = strdup(hi->name);
    freehostinfo(hi);


    netsnmp_set_line_buffering(stdout);

    outip = (struct ip *) malloc(packlen);
    if (outip == NULL) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    "malloc: %s\n", strerror(errno)));
        exit(1);
    }
    memset((char *) outip, 0, packlen);

    outip->ip_v = IPVERSION;
    if (settos)
        outip->ip_tos = tos;
#ifdef BYTESWAP_IP_HDR
    outip->ip_len = htons(packlen);
    outip->ip_off = htons(off);
#else
    outip->ip_len = packlen;
    outip->ip_off = off;
#endif
    outp = (u_char *) (outip + 1);
#ifdef HAVE_RAW_OPTIONS
    if (lsrr > 0) {
        u_char *optlist;

        optlist = outp;
        outp += optlen;

        /*
         * final hop 
         */
        gwlist[lsrr] = to->sin_addr.s_addr;

        outip->ip_dst.s_addr = gwlist[0];

        /*
         * force 4 byte alignment 
         */
        optlist[0] = IPOPT_NOP;
        /*
         * loose source route option 
         */
        optlist[1] = IPOPT_LSRR;
        i = lsrr * sizeof(gwlist[0]);
        optlist[2] = i + 3;
        /*
         * Pointer to LSRR addresses 
         */
        optlist[3] = IPOPT_MINOFF;
        memcpy(optlist + 4, gwlist + 1, i);
    } else
#endif
        outip->ip_dst = to->sin_addr;
    outip->ip_hl = (outp - (u_char *) outip) >> 2;
    ident = (getpid() & 0xffff) | 0x8000;

    outip->ip_p = IPPROTO_UDP;

    outudp = (struct udphdr *) outp;
    outudp->source = htons(ident);
    outudp->len =
        htons((u_short) (packlen - (sizeof(*outip) + optlen)));
    outdata = (struct outdata *) (outudp + 1);

    cp = "icmp";
    if ((pe = getprotobyname(cp)) == NULL) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    "unknown protocol %s\n", cp));
        exit(1);
    }

    /*
     * Insure the socket fds won't be 0, 1 or 2 
     */
    if ((fd[0] = open(devnull, O_RDONLY)) < 0 ||
        (fd[1] = open(devnull, O_RDONLY)) < 0 ||
        (fd[2] = open(devnull, O_RDONLY)) < 0) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    "open \"%s\": %s\n", devnull, strerror(errno)));
        exit(1);
    }
    if ((s = socket(AF_INET, SOCK_RAW, pe->p_proto)) < 0) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    "icmp socket: %s\n", strerror(errno)));
        exit(1);
    }
    if (options & SO_DEBUG)
        (void) setsockopt(s, SOL_SOCKET, SO_DEBUG, (char *) &on,
                          sizeof(on));
    if (options & SO_DONTROUTE)
        (void) setsockopt(s, SOL_SOCKET, SO_DONTROUTE, (char *) &on,
                          sizeof(on));
#ifndef __hpux
    printf("raw\n");
    sndsock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
#else
    printf("udp\n");
    sndsock = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
#endif
    if (sndsock < 0) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    "raw socket: %s\n", strerror(errno)));
        exit(1);
    }
#if defined(IP_OPTIONS) && !defined(HAVE_RAW_OPTIONS)
    if (lsrr > 0) {
        u_char          optlist[MAX_IPOPTLEN];

        cp = "ip";
        if ((pe = getprotobyname(cp)) == NULL) {
            DEBUGMSGTL(("traceRouteCtlTable",
                        "unknown protocol %s\n", cp));
            exit(1);
        }
        /*
         * final hop 
         */
        gwlist[lsrr] = to->sin_addr.s_addr;
        ++lsrr;

        /*
         * force 4 byte alignment 
         */
        optlist[0] = IPOPT_NOP;
        /*
         * loose source route option 
         */
        optlist[1] = IPOPT_LSRR;
        i = lsrr * sizeof(gwlist[0]);
        optlist[2] = i + 3;
        /*
         * Pointer to LSRR addresses 
         */
        optlist[3] = IPOPT_MINOFF;
        memcpy(optlist + 4, gwlist, i);

        if ((setsockopt(sndsock, pe->p_proto, IP_OPTIONS,
                        (char *) optlist,
                        i + sizeof(gwlist[0]))) < 0) {
            DEBUGMSGTL(("traceRouteCtlTable", "IP_OPTIONS: %s\n",
                        strerror(errno)));
            exit(1);
        }
    }
#endif
#ifdef SO_SNDBUF
    if (setsockopt(sndsock, SOL_SOCKET, SO_SNDBUF, (char *) &packlen,
                   sizeof(packlen)) < 0) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    "SO_SNDBUF: %s\n", strerror(errno)));
        exit(1);
    }
#endif
#ifdef IP_HDRINCL
    if (setsockopt(sndsock, IPPROTO_IP, IP_HDRINCL, (char *) &on,
                   sizeof(on)) < 0) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    "IP_HDRINCL: %s\n", strerror(errno)));
        exit(1);
    }
#else
#ifdef IP_TOS
    if (settos && setsockopt(sndsock, IPPROTO_IP, IP_TOS,
                             (char *) &tos, sizeof(tos)) < 0) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    "setsockopt tos %d: %s\n", strerror(errno)));
        exit(1);
    }
#endif
#endif
    if (options & SO_DEBUG)
        (void) setsockopt(sndsock, SOL_SOCKET, SO_DEBUG, (char *) &on,
                          sizeof(on));
    if (options & SO_DONTROUTE)
        (void) setsockopt(sndsock, SOL_SOCKET, SO_DONTROUTE,
                          (char *) &on, sizeof(on));
    /*
     * Get the interface address list 
     */
    n = ifaddrlist(&al, errbuf, sizeof(errbuf));
    if (n < 0) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    " ifaddrlist: %s\n", errbuf));
        exit(1);
    }
    if (n == 0) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    " Can't find any network interfaces\n"));

        exit(1);
    }

    /*
     * Look for a specific device 
     */
    if (device != NULL) {
        for (i = n; i > 0; --i, ++al)
            if (strcmp(device, al->device) == 0)
                break;
        if (i <= 0) {
            DEBUGMSGTL(("traceRouteCtlTable",
                        " Can't find interface %.32s\n", device));

            exit(1);
        }
    }
    /*
     * Determine our source address 
     */
    if (source == NULL) {
        /*
         * If a device was specified, use the interface address.
         * Otherwise, try to determine our source address.
         */
        if (device != NULL)
            setsin(from, al->addr);
        else if ((err = findsaddr(to, from)) != NULL) {
            DEBUGMSGTL(("traceRouteCtlTable",
                        " findsaddr: %s\n", err));
            free(err);
            exit(1);
        }

    } else {
        hi = gethostinfo(source);
        source = hi->name;
        hi->name = NULL;
        /*
         * If the device was specified make sure it
         * corresponds to the source address specified.
         * Otherwise, use the first address (and warn if
         * there are more than one).
         */
        if (device != NULL) {
            for (i = hi->n, ap = hi->addrs; i > 0; --i, ++ap)
                if (*ap == al->addr)
                    break;
            if (i <= 0) {
                DEBUGMSGTL(("traceRouteCtlTable",
                            " %s is not on interface %.32s\n",
                            source, device));

                exit(1);
            }
            setsin(from, *ap);
        } else {
            setsin(from, hi->addrs[0]);
            if (hi->n > 1)
                DEBUGMSGTL(("traceRouteCtlTable",
                            " Warning: %s has multiple addresses; using %s\n",
                            source, inet_ntoa(from->sin_addr)));

        }
        freehostinfo(hi);
    }
    /*
     * Revert to non-privileged user after opening sockets 
     */
    NETSNMP_IGNORE_RESULT(setgid(getgid()));
    NETSNMP_IGNORE_RESULT(setuid(getuid()));

    outip->ip_src = from->sin_addr;
#ifndef IP_HDRINCL
    if (bind(sndsock, (struct sockaddr *) from, sizeof(*from)) < 0) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    " bind: %s\n", strerror(errno)));
        exit(1);
    }
#endif
    DEBUGMSGTL(("traceRouteCtlTable",
                " to %s (%s)", hostname, inet_ntoa(to->sin_addr)));

    if (source)
        DEBUGMSGTL(("traceRouteCtlTable", " from %s", source));

    DEBUGMSGTL(("traceRouteCtlTable",
                ", %lu hops max, %d byte packets\n",
                item->traceRouteCtlMaxTtl, packlen));
    (void) fflush(stderr);

    {
    struct traceRouteResultsTable_data *StorageResults = NULL;
    netsnmp_variable_list *vars_results = NULL;

    struct traceRouteHopsTable_data *temp = NULL;
    struct traceRouteHopsTable_data *current_temp = NULL;
    struct traceRouteHopsTable_data *current = NULL;

    unsigned long   index = 0;

    struct traceRouteProbeHistoryTable_data *temp_his = NULL;
    struct traceRouteProbeHistoryTable_data *current_temp_his = NULL;

    snmp_varlist_add_variable(&vars_results, NULL, 0, ASN_OCTET_STR, (char *) item->traceRouteCtlOwnerIndex, item->traceRouteCtlOwnerIndexLen);     /*  traceRouteCtlOwnerIndex  */
    snmp_varlist_add_variable(&vars_results, NULL, 0, ASN_OCTET_STR, (char *) item->traceRouteCtlTestName, item->traceRouteCtlTestNameLen); /*  traceRouteCtlTestName  */
    if ((StorageResults =
         header_complex_get(traceRouteResultsTableStorage,
                            vars_results)) == NULL) {
        goto out;
    }
    snmp_free_varbind(vars_results);
    vars_results = NULL;


    for (ttl = item->traceRouteCtlInitialTtl;
         ttl <= item->traceRouteCtlMaxTtl; ++ttl) {

        u_int32_t       lastaddr = 0;
        int             gotlastaddr = 0;
        int             got_there = 0;
        int             unreachable = 0;
        int             sentfirst = 0;
        time_t          timep = 0;

        StorageResults->traceRouteResultsCurHopCount = ttl;
        if (item->traceRouteCtlCreateHopsEntries == 1) {
            if (ttl == item->traceRouteCtlInitialTtl) {
                count = _traceRoute_extract_old_hops(
                    item, old_HopsAddress,
                    sizeof(old_HopsAddress) / sizeof(old_HopsAddress[0]));
                if (count < 0) {
                    count = 0;
                    goto out;
                }
                traceRouteHopsTable_del(item);
                index = 0;
            }

            temp = SNMP_MALLOC_STRUCT(traceRouteHopsTable_data);
            temp->traceRouteCtlOwnerIndex =
                (char *) malloc(item->traceRouteCtlOwnerIndexLen + 1);
            memcpy(temp->traceRouteCtlOwnerIndex,
                   item->traceRouteCtlOwnerIndex,
                   item->traceRouteCtlOwnerIndexLen + 1);
            temp->traceRouteCtlOwnerIndex[item->
                                          traceRouteCtlOwnerIndexLen] =
                '\0';
            temp->traceRouteCtlOwnerIndexLen =
                item->traceRouteCtlOwnerIndexLen;

            temp->traceRouteCtlTestName =
                (char *) malloc(item->traceRouteCtlTestNameLen + 1);
            memcpy(temp->traceRouteCtlTestName,
                   item->traceRouteCtlTestName,
                   item->traceRouteCtlTestNameLen + 1);
            temp->traceRouteCtlTestName[item->
                                        traceRouteCtlTestNameLen] =
                '\0';
            temp->traceRouteCtlTestNameLen =
                item->traceRouteCtlTestNameLen;

            {
            /* add lock to protect */
            pthread_mutex_t counter_mutex = PTHREAD_MUTEX_INITIALIZER;
            pthread_mutex_lock(&counter_mutex);
            temp->traceRouteHopsHopIndex = ++index;
            pthread_mutex_unlock(&counter_mutex);
            /* endsadsadsad */
            }

            temp->traceRouteHopsIpTgtAddressType = 0;
            temp->traceRouteHopsIpTgtAddress = strdup("");
            temp->traceRouteHopsIpTgtAddressLen = 0;
            temp->traceRouteHopsMinRtt = 0;
            temp->traceRouteHopsMaxRtt = 0;
            temp->traceRouteHopsAverageRtt = 0;
            temp->traceRouteHopsRttSumOfSquares = 0;
            temp->traceRouteHopsSentProbes = 0;
            temp->traceRouteHopsProbeResponses = 0;

            temp->traceRouteHopsLastGoodProbeLen = 0;
            if (traceRouteHopsTable_add(temp) != SNMPERR_SUCCESS) {
                DEBUGMSGTL(("traceRouteHopsTable", "registered an entry error\n"));
                free(temp->traceRouteCtlOwnerIndex);
                free(temp->traceRouteCtlTestName);
                free(temp->traceRouteHopsIpTgtAddress);
                free(temp->traceRouteHopsLastGoodProbe);
                free(temp);
            } else {
                if (item->traceRouteHops == NULL)
                    item->traceRouteHops = temp;
                else if (current_temp)
                    current_temp->next = temp;

                current_temp = temp;

                if (index + 1 >= item->traceRouteCtlMaxTtl) {
                    current_temp->next = NULL;
                }
            }

        }
        
        {
        unsigned long maxRtt = 0;
        unsigned long minRtt = 0;
        unsigned long averageRtt = 0;
        unsigned long sumRtt = 0;
        unsigned long responseProbe = 0;
        unsigned long sumOfSquare = 0;
        for (probe = 0; probe < nprobes; ++probe) {
            int    cc;
            struct timeval  t1, t2;
            struct ip *ip = NULL;
            unsigned long Rtt = 0;

            if (sentfirst && pausemsecs > 0)
                usleep(pausemsecs * 1000);
            netsnmp_get_monotonic_clock(&t1);
            send_probe(to, ++seq, ttl, &t1, outip, outudp, packlen,
                       optlen, hostname, ident, sndsock, port,
                       outdata);
            ++sentfirst;
            while ((cc =
                    wait_for_reply(s, from, &t1, packet,
                                   waittime)) != 0) {
                netsnmp_get_monotonic_clock(&t2);
                timep = 0;
                time(&timep);
                i = packet_ok(packet, cc, from, seq, ident, pmtu,
                              port);
                /*
                 * Skip short packet 
                 */
                if (i == 0)
                    continue;
                if (!gotlastaddr || from->sin_addr.s_addr != lastaddr) {
                    struct ip *ip;
                    int    hlen;
                    ip = (struct ip *) packet;
                    hlen = ip->ip_hl << 2;
                    cc -= hlen;
                    DEBUGMSGTL(("traceRouteCtlTable",
                                " %s", inet_ntoa(from->sin_addr)));


                    lastaddr = from->sin_addr.s_addr;
                    ++gotlastaddr;
                }
                Rtt = deltaT(&t1, &t2);
                responseProbe = responseProbe + 1;
                if (probe == 0) {
                    minRtt = Rtt;
                    maxRtt = Rtt;
                    averageRtt = Rtt;
                    sumRtt = Rtt;
                    sumOfSquare = Rtt * Rtt;
                } else {
                    if (Rtt < minRtt)
                        minRtt = Rtt;
                    if (Rtt > maxRtt)
                        maxRtt = Rtt;
                    sumRtt = (sumRtt) + Rtt;
                    averageRtt =
                        round((double) (sumRtt) /
                              (double) responseProbe);
                    sumOfSquare = sumOfSquare + Rtt * Rtt;
                }

                StorageResults->traceRouteResultsCurProbeCount =
                    probe + 1;
                if (i == -2) {
#ifndef ARCHAIC
                    ip = (struct ip *) packet;
                    if (ip->ip_ttl <= 1)
                        Printf(" !");
#endif
                    ++got_there;
                    break;
                }
                /*
                 * time exceeded in transit 
                 */
                if (i == -1)
                    break;
                code = i - 1;
                switch (code) {

                case ICMP_UNREACH_PORT:
#ifndef ARCHAIC
                    ip = (struct ip *) packet;
                    if (ip->ip_ttl <= 1)
                        Printf(" !");
#endif
                    ++got_there;
                    break;

                case ICMP_UNREACH_NET:
                    ++unreachable;
                    Printf(" !N");
                    break;

                case ICMP_UNREACH_HOST:
                    ++unreachable;
                    Printf(" !H");
                    break;

                case ICMP_UNREACH_PROTOCOL:
                    ++got_there;
                    Printf(" !P");
                    break;

                case ICMP_UNREACH_NEEDFRAG:
                    ++unreachable;
                    Printf(" !F-%d", pmtu);
                    break;

                case ICMP_UNREACH_SRCFAIL:
                    ++unreachable;
                    Printf(" !S");
                    break;

                case ICMP_UNREACH_FILTER_PROHIB:
                    ++unreachable;
                    Printf(" !X");
                    break;

                case ICMP_UNREACH_HOST_PRECEDENCE:
                    ++unreachable;
                    Printf(" !V");
                    break;

                case ICMP_UNREACH_PRECEDENCE_CUTOFF:
                    ++unreachable;
                    Printf(" !C");
                    break;

                default:
                    ++unreachable;
                    Printf(" !<%d>", code);
                    break;
                }
                break;
            }
            if (cc == 0) {
                timep = 0;
                time(&timep);
                Printf(" *");
                Rtt = (item->traceRouteCtlTimeOut) * 1000;
            }
            if (item->traceRouteCtlMaxRows != 0) {

                temp_his =
                    SNMP_MALLOC_STRUCT
                    (traceRouteProbeHistoryTable_data);
                temp_his->traceRouteCtlOwnerIndex =
                    (char *) malloc(item->traceRouteCtlOwnerIndexLen +
                                    1);
                memcpy(temp_his->traceRouteCtlOwnerIndex,
                       item->traceRouteCtlOwnerIndex,
                       item->traceRouteCtlOwnerIndexLen + 1);
                temp_his->traceRouteCtlOwnerIndex[item->
                                                  traceRouteCtlOwnerIndexLen]
                    = '\0';
                temp_his->traceRouteCtlOwnerIndexLen =
                    item->traceRouteCtlOwnerIndexLen;

                temp_his->traceRouteCtlTestName =
                    (char *) malloc(item->traceRouteCtlTestNameLen +
                                    1);
                memcpy(temp_his->traceRouteCtlTestName,
                       item->traceRouteCtlTestName,
                       item->traceRouteCtlTestNameLen + 1);
                temp_his->traceRouteCtlTestName[item->
                                                traceRouteCtlTestNameLen]
                    = '\0';
                temp_his->traceRouteCtlTestNameLen =
                    item->traceRouteCtlTestNameLen;

                {
                /* add lock to protect */
                pthread_mutex_t counter_mutex =
                    PTHREAD_MUTEX_INITIALIZER;
                pthread_mutex_lock(&counter_mutex);
                if (item->traceRouteProbeHistoryMaxIndex >=
                    (unsigned long) (2147483647))
                    item->traceRouteProbeHistoryMaxIndex = 0;
                temp_his->traceRouteProbeHistoryIndex =
                    ++(item->traceRouteProbeHistoryMaxIndex);
                pthread_mutex_unlock(&counter_mutex);
                /* endsadsadsad */
                }

                temp_his->traceRouteProbeHistoryHopIndex = ttl;
                temp_his->traceRouteProbeHistoryProbeIndex = probe + 1;

                temp_his->traceRouteProbeHistoryHAddrType = 1;
                temp_his->traceRouteProbeHistoryHAddr =
                    (char *) malloc(strlen(inet_ntoa(from->sin_addr)) +
                                    1);
                strcpy(temp_his->traceRouteProbeHistoryHAddr,
                       (inet_ntoa(from->sin_addr)));
                temp_his->
                    traceRouteProbeHistoryHAddr[strlen
                                                (inet_ntoa
                                                 (from->sin_addr))] =
                    '\0';
                temp_his->traceRouteProbeHistoryHAddrLen =
                    strlen(inet_ntoa(from->sin_addr));

                temp_his->traceRouteProbeHistoryResponse = Rtt;
                temp_his->traceRouteProbeHistoryStatus = 1;
                temp_his->traceRouteProbeHistoryLastRC = 0;

                temp_his->traceRouteProbeHistoryTime_time = timep;
                temp_his->traceRouteProbeHistoryTime =
                    netsnmp_memdup(date_n_time(&timep,
                                               &temp_his->traceRouteProbeHistoryTimeLen),
                                   11);
                if (probe == 0)
                    item->traceRouteProbeHis = temp_his;
                else {
                    (current_temp_his)->next = temp_his;
                }

                current_temp_his = temp_his;

                if (probe + 1 >= nprobes) {
                    current_temp_his->next = NULL;

                }

                if (item->traceRouteProbeHis != NULL) {
                    if (traceRouteProbeHistoryTable_count(item) <
                        item->traceRouteCtlMaxRows) {
                        if (traceRouteProbeHistoryTable_add
                            (current_temp_his) != SNMPERR_SUCCESS)
                            DEBUGMSGTL(("traceRouteProbeHistoryTable",
                                        "registered an entry error\n"));
                    } else {
                        traceRouteProbeHistoryTable_delLast(item);
                        if (traceRouteProbeHistoryTable_add
                            (current_temp_his) != SNMPERR_SUCCESS)
                            DEBUGMSGTL(("traceRouteProbeHistoryTable",
                                        "registered an entry error\n"));

                    }
                }

            }

            if (item->traceRouteCtlCreateHopsEntries == 1) {
                netsnmp_variable_list *vars_hops = NULL;
                snmp_varlist_add_variable(&vars_hops, NULL, 0, ASN_OCTET_STR, (char *) item->traceRouteCtlOwnerIndex, item->traceRouteCtlOwnerIndexLen);    /*  traceRouteCtlOwnerIndex  */
                snmp_varlist_add_variable(&vars_hops, NULL, 0, ASN_OCTET_STR, (char *) item->traceRouteCtlTestName, item->traceRouteCtlTestNameLen);        /*  traceRouteCtlTestName  */
                snmp_varlist_add_variable(&vars_hops, NULL, 0, ASN_UNSIGNED, (char *) &index, sizeof(index));       /*  traceRouteHopsIndex  */
                if ((current =
                     header_complex_get(traceRouteHopsTableStorage,
                                        vars_hops)) == NULL) {
                    snmp_free_varbind(vars_hops);
                    goto out;
                }
                snmp_free_varbind(vars_hops);
                vars_hops = NULL;

                current->traceRouteHopsIpTgtAddressType = 1;
                SNMP_FREE(current->traceRouteHopsIpTgtAddress);
                current->traceRouteHopsIpTgtAddress =
                    strdup(inet_ntoa(from->sin_addr));
                if (!current->traceRouteHopsIpTgtAddress) {
                    current->traceRouteHopsIpTgtAddressType = 0;
                    current->traceRouteHopsIpTgtAddressLen = 0;
                    goto out;
                }
                current->traceRouteHopsIpTgtAddressLen =
                    strlen(current->traceRouteHopsIpTgtAddress);
                if (count != 0 && index >= 1 &&
                    ((int)index > count ||
                     (old_HopsAddress[index - 1] &&
                      strcmp(old_HopsAddress[index - 1],
                             current->traceRouteHopsIpTgtAddress) != 0)))
                    flag = 1;

                current->traceRouteHopsMinRtt = minRtt;
                current->traceRouteHopsMaxRtt = maxRtt;
                current->traceRouteHopsAverageRtt = averageRtt;
                current->traceRouteHopsRttSumOfSquares = sumOfSquare;
                current->traceRouteHopsSentProbes = probe + 1;
                current->traceRouteHopsProbeResponses = responseProbe;
                current->traceRouteHopsLastGoodProbe_time = timep;
                SNMP_FREE(current->traceRouteHopsLastGoodProbe);
                current->traceRouteHopsLastGoodProbe =
                    netsnmp_memdup(date_n_time(&timep,
                                               &current->traceRouteHopsLastGoodProbeLen),
                                   11);
            }

            (void) fflush(stdout);
        }
        }
        putchar('\n');


        if (got_there
            || (unreachable > 0 && unreachable >= nprobes - 1)) {

            if (got_there != 0) {
                StorageResults->traceRouteResultsTestAttempts =
                    StorageResults->traceRouteResultsTestAttempts + 1;

                StorageResults->traceRouteResultsTestSuccesses =
                    StorageResults->traceRouteResultsTestSuccesses + 1;

                StorageResults->traceRouteResultsLastGoodPath_time = timep;
                SNMP_FREE(StorageResults->traceRouteResultsLastGoodPath);
                StorageResults->traceRouteResultsLastGoodPath =
                    netsnmp_memdup(date_n_time(&timep,
                                               &StorageResults->
                                               traceRouteResultsLastGoodPathLen),
                                   11);
                if ((item->
                     traceRouteCtlTrapGeneration[0] &
                     TRACEROUTETRAPGENERATION_TESTCOMPLETED) != 0) {
                    DEBUGMSGTL(("traceRouteProbeHistoryTable",
                                "TEST completed!\n"));
                    send_traceRoute_trap(item, traceRouteTestCompleted,
                                         sizeof
                                         (traceRouteTestCompleted) /
                                         sizeof(oid));
                }
            }

            else {
                StorageResults->traceRouteResultsTestAttempts =
                    StorageResults->traceRouteResultsTestAttempts + 1;
                if ((item->
                     traceRouteCtlTrapGeneration[0] &
                     TRACEROUTETRAPGENERATION_TESTFAILED) != 0) {
                    DEBUGMSGTL(("traceRouteProbeHistoryTable",
                                "test Failed!\n"));
                    send_traceRoute_trap(item, traceRouteTestFailed,
                                         sizeof(traceRouteTestFailed) /
                                         sizeof(oid));
                }
            }
            break;

        } else if (ttl == item->traceRouteCtlMaxTtl
                   && (probe + 1) == nprobes) {
            StorageResults->traceRouteResultsTestAttempts =
                StorageResults->traceRouteResultsTestAttempts + 1;

            if ((item->
                 traceRouteCtlTrapGeneration[0] &
                 TRACEROUTETRAPGENERATION_TESTFAILED) != 0) {
                DEBUGMSGTL(("traceRouteProbeHistoryTable",
                            "test Failed!\n"));
                send_traceRoute_trap(item, traceRouteTestFailed,
                                     sizeof(traceRouteTestFailed) /
                                     sizeof(oid));
            }
        }

    }

    if (flag == 1) {
        DEBUGMSGTL(("traceRouteProbeHistoryTable", "path changed!\n"));
        send_traceRoute_trap(item, traceRoutePathChange,
                             sizeof(traceRoutePathChange) /
                             sizeof(oid));
    }

out:
    for (k = 0; k < count; k++)
        free(old_HopsAddress[k]);
    for (k = 0; k < 3; k++)
        if (fd[k] >= 0)
            close(fd[k]);
    if (s >= 0)
        close(s);
    if (sndsock >= 0)
        close(sndsock);
    free(outip);
    free(hostname);
    }
}

static void
run_traceRoute_ipv6(struct traceRouteCtlTable_data *item)
{
    int             nprobes = item->traceRouteCtlProbesPerHop;
    char           *old_HopsAddress[255] = { NULL };
    int             count = 0;
    int             flag = 0;

    int             icmp_sock = -1;  /* receive (icmp) socket file descriptor */
    int             sndsock = -1;    /* send (udp) socket file descriptor */

    struct sockaddr_in6 whereto;    /* Who to try to reach */

    struct sockaddr_in6 saddr;
    struct sockaddr_in6 firsthop;
    char           *source = NULL;
    char           *device = NULL;
    char           *hostname;

    pid_t           ident = 0;
    u_short         port = 32768 + 666;     /* start udp dest port # for probe packets */
    int             options = 0;    /* socket options */
    int             waittime = 5;   /* time to wait for response (in seconds) */

    char           *sendbuff = NULL;
    int             datalen = sizeof(struct pkt_format);

    u_char          packet[512];    /* last inbound (icmp) packet */

    char            pa[64];
    struct hostent *hp = NULL;
    struct sockaddr_in6 from, *to = NULL;
    int             i = 0, k, on = 0, probe = 0, seq = 0, tos = 0, ttl = 0;
    int             socket_errno = 0;

    icmp_sock = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    socket_errno = errno;

    NETSNMP_IGNORE_RESULT(setuid(getuid()));

    on = 1;
    seq = tos = 0;
    to = (struct sockaddr_in6 *) &whereto;

    hostname = malloc(item->traceRouteCtlTargetAddressLen + 1);
    if (!hostname)
        goto out;
    memcpy(hostname, item->traceRouteCtlTargetAddress,
           item->traceRouteCtlTargetAddressLen + 1);
    hostname[item->traceRouteCtlTargetAddressLen] = '\0';

    setlinebuf(stdout);

    memset(&whereto, '\0', sizeof(struct sockaddr_in6));

    to->sin6_family = AF_INET6;
    to->sin6_port = htons(port);

    if (inet_pton(AF_INET6, hostname, &to->sin6_addr) <= 0) {
        hp = gethostbyname2(hostname, AF_INET6);
        if (hp != NULL) {
            memmove((caddr_t) & to->sin6_addr, hp->h_addr, 16);
            free(hostname);
            hostname = strdup((char *) hp->h_name);
        } else {
            fprintf(stderr, "traceroute: unknown host %s\n", hostname);
            free(hostname);
            hostname = NULL;
            goto out;
        }
    }
    firsthop = *to;

    datalen = item->traceRouteCtlDataSize;
    if (datalen < (int) sizeof(struct pkt_format)
        || datalen >= MAXPACKET) {
        Fprintf(stderr,
                "traceroute: packet size must be %d <= s < %d.\n",
                (int) sizeof(struct pkt_format), MAXPACKET);
        datalen = 16;
    }

    ident = getpid();

    sendbuff = malloc(datalen);
    if (sendbuff == NULL) {
        fprintf(stderr, "malloc failed\n");
        goto out;
    }

    if (icmp_sock < 0) {
        errno = socket_errno;
        perror("traceroute6: icmp socket");
        goto out;
    }

    if (options & SO_DEBUG)
        setsockopt(icmp_sock, SOL_SOCKET, SO_DEBUG,
                   (char *) &on, sizeof(on));
    if (options & SO_DONTROUTE)
        setsockopt(icmp_sock, SOL_SOCKET, SO_DONTROUTE,
                   (char *) &on, sizeof(on));

    if ((sndsock = socket(AF_INET6, SOCK_DGRAM, 0)) < 0) {
        perror("traceroute: UDP socket");
        goto out;
    }
#ifdef SO_SNDBUF
    if (setsockopt(sndsock, SOL_SOCKET, SO_SNDBUF, (char *) &datalen,
                   sizeof(datalen)) < 0) {
        perror("traceroute: SO_SNDBUF");
        goto out;
    }
#endif                          /* SO_SNDBUF */

    if (options & SO_DEBUG)
        (void) setsockopt(sndsock, SOL_SOCKET, SO_DEBUG,
                          (char *) &on, sizeof(on));
    if (options & SO_DONTROUTE)
        (void) setsockopt(sndsock, SOL_SOCKET, SO_DONTROUTE,
                          (char *) &on, sizeof(on));

    if (source == NULL) {
        socklen_t       alen;
        int             probe_fd = socket(AF_INET6, SOCK_DGRAM, 0);

        if (probe_fd < 0) {
            perror("socket");
            close(probe_fd);
            goto out;
        }
        if (device) {
            if (setsockopt(probe_fd, SOL_SOCKET, SO_BINDTODEVICE, device,
                           strlen(device) + 1) == -1)
                perror("WARNING: interface is ignored");
        }
        firsthop.sin6_port = htons(1025);
        if (connect(probe_fd, (struct sockaddr *) &firsthop,
                    sizeof(firsthop)) == -1) {
            perror("connect");
            close(probe_fd);
            goto out;
        }
        alen = sizeof(saddr);
        if (getsockname(probe_fd, (struct sockaddr *) &saddr, &alen) == -1) {
            perror("getsockname");
            close(probe_fd);
            goto out;
        }
        saddr.sin6_port = 0;
        close(probe_fd);
    } else {
        memset(&saddr, '\0', sizeof(struct sockaddr_in6));
        saddr.sin6_family = AF_INET6;
        if (inet_pton(AF_INET6, source, &saddr.sin6_addr) <= 0) {
            Printf("traceroute: unknown addr %s\n", source);
            goto out;
        }
    }

    if (bind(sndsock, (struct sockaddr *) &saddr, sizeof(saddr)) < 0) {
        perror("traceroute: bind sending socket");
        goto out;
    }
    if (bind(icmp_sock, (struct sockaddr *) &saddr, sizeof(saddr)) < 0) {
        perror("traceroute: bind icmp6 socket");
        goto out;
    }

    Fprintf(stderr, "traceroute to %s (%s)", hostname,
            inet_ntop(AF_INET6, &to->sin6_addr, pa, 64));

    Fprintf(stderr, " from %s",
            inet_ntop(AF_INET6, &saddr.sin6_addr, pa, 64));
    Fprintf(stderr, ", %lu hops max, %d byte packets\n",
            item->traceRouteCtlMaxTtl, datalen);
    (void) fflush(stderr);

    {
    struct traceRouteResultsTable_data *StorageResults = NULL;
    netsnmp_variable_list *vars_results = NULL;

    struct traceRouteHopsTable_data *temp = NULL;
    struct traceRouteHopsTable_data *current_temp = NULL;
    struct traceRouteHopsTable_data *current = NULL;

    unsigned long   index = 0;

    struct traceRouteProbeHistoryTable_data *temp_his = NULL;
    struct traceRouteProbeHistoryTable_data *current_temp_his = NULL;

    snmp_varlist_add_variable(&vars_results, NULL, 0, ASN_OCTET_STR, (char *) item->traceRouteCtlOwnerIndex, item->traceRouteCtlOwnerIndexLen);     /*  traceRouteCtlOwnerIndex  */
    snmp_varlist_add_variable(&vars_results, NULL, 0, ASN_OCTET_STR, (char *) item->traceRouteCtlTestName, item->traceRouteCtlTestNameLen); /*  traceRouteCtlTestName  */
    if ((StorageResults =
         header_complex_get(traceRouteResultsTableStorage,
                            vars_results)) == NULL) {
        goto out;
    }
    snmp_free_varbind(vars_results);
    vars_results = NULL;

    for (ttl = item->traceRouteCtlInitialTtl;
         ttl <= item->traceRouteCtlMaxTtl; ++ttl) {
        struct in6_addr lastaddr = { {{0,}} };
        int             got_there = 0;
        int             unreachable = 0;
        time_t          timep = 0;
        Printf("%2d ", ttl);


        StorageResults->traceRouteResultsCurHopCount = ttl;
        if (item->traceRouteCtlCreateHopsEntries == 1) {
            if (ttl == item->traceRouteCtlInitialTtl) {
                count = _traceRoute_extract_old_hops(
                    item, old_HopsAddress,
                    sizeof(old_HopsAddress) / sizeof(old_HopsAddress[0]));
                if (count < 0) {
                    count = 0;
                    goto out;
                }
                traceRouteHopsTable_del(item);
                index = 0;
            }

            temp = SNMP_MALLOC_STRUCT(traceRouteHopsTable_data);
            temp->traceRouteCtlOwnerIndex =
                (char *) malloc(item->traceRouteCtlOwnerIndexLen + 1);
            memcpy(temp->traceRouteCtlOwnerIndex,
                   item->traceRouteCtlOwnerIndex,
                   item->traceRouteCtlOwnerIndexLen + 1);
            temp->traceRouteCtlOwnerIndex[item->
                                          traceRouteCtlOwnerIndexLen] =
                '\0';
            temp->traceRouteCtlOwnerIndexLen =
                item->traceRouteCtlOwnerIndexLen;

            temp->traceRouteCtlTestName =
                (char *) malloc(item->traceRouteCtlTestNameLen + 1);
            memcpy(temp->traceRouteCtlTestName,
                   item->traceRouteCtlTestName,
                   item->traceRouteCtlTestNameLen + 1);
            temp->traceRouteCtlTestName[item->
                                        traceRouteCtlTestNameLen] =
                '\0';
            temp->traceRouteCtlTestNameLen =
                item->traceRouteCtlTestNameLen;

            {
            /* add lock to protect */
            pthread_mutex_t counter_mutex = PTHREAD_MUTEX_INITIALIZER;
            pthread_mutex_lock(&counter_mutex);
            temp->traceRouteHopsHopIndex = ++index;
            pthread_mutex_unlock(&counter_mutex);
            /* endsadsadsad */
            }

            temp->traceRouteHopsIpTgtAddressType = 0;
            temp->traceRouteHopsIpTgtAddress = strdup("");
            temp->traceRouteHopsIpTgtAddressLen = 0;
            temp->traceRouteHopsMinRtt = 0;
            temp->traceRouteHopsMaxRtt = 0;
            temp->traceRouteHopsAverageRtt = 0;
            temp->traceRouteHopsRttSumOfSquares = 0;
            temp->traceRouteHopsSentProbes = 0;
            temp->traceRouteHopsProbeResponses = 0;

            temp->traceRouteHopsLastGoodProbeLen = 0;
            if (traceRouteHopsTable_add(temp) != SNMPERR_SUCCESS) {
                DEBUGMSGTL(("traceRouteHopsTable", "registered an entry error\n"));
                free(temp->traceRouteCtlOwnerIndex);
                free(temp->traceRouteCtlTestName);
                free(temp->traceRouteHopsIpTgtAddress);
                free(temp->traceRouteHopsLastGoodProbe);
                free(temp);
            } else {
                if (item->traceRouteHops == NULL)
                    item->traceRouteHops = temp;
                else if (current_temp)
                    current_temp->next = temp;

                current_temp = temp;

                if (index >= item->traceRouteCtlMaxTtl) {
                    current_temp->next = NULL;
                }
            }

        }

        {
        unsigned long maxRtt = 0;
        unsigned long minRtt = 0;
        unsigned long averageRtt = 0;
        unsigned long sumRtt = 0;
        unsigned long responseProbe = 0;
        unsigned long sumOfSquare = 0;
        for (probe = 0; probe < nprobes; ++probe) {
            int             cc = 0, reset_timer = 0;
            struct timeval  t1, t2;
            unsigned long Rtt = 0;

            netsnmp_get_monotonic_clock(&t1);

            send_probe_v6(++seq, ttl, sendbuff, ident, NULL, sndsock,
                          datalen, &whereto, hostname);
            reset_timer = 1;

            while ((cc =
                    wait_for_reply_v6(icmp_sock, &from, reset_timer,
                                      waittime, icmp_sock,
                                      packet)) != 0) {
                netsnmp_get_monotonic_clock(&t2);
                timep = 0;
                time(&timep);
                if ((i =
                     packet_ok_v6(packet, cc, &from, seq, ident,
                                  to))) {
                    reset_timer = 1;
                    if (memcmp
                        (&from.sin6_addr, &lastaddr,
                         sizeof(struct in6_addr))) {

                        memcpy(&lastaddr,
                               &from.sin6_addr,
                               sizeof(struct in6_addr));
                    }

                    Rtt = deltaT(&t1, &t2);
                    responseProbe = responseProbe + 1;
                    if (probe == 0) {
                        minRtt = Rtt;
                        maxRtt = Rtt;
                        averageRtt = Rtt;
                        sumRtt = Rtt;
                        sumOfSquare = Rtt * Rtt;
                    } else {
                        if (Rtt < minRtt)
                            minRtt = Rtt;
                        if (Rtt > maxRtt)
                            maxRtt = Rtt;
                        sumRtt = (sumRtt) + Rtt;
                        averageRtt =
                            round((double) (sumRtt) /
                                  (double) responseProbe);
                        sumOfSquare = sumOfSquare + Rtt * Rtt;
                    }

                    StorageResults->traceRouteResultsCurProbeCount =
                        probe + 1;


                    switch (i - 1) {
                    case ICMP6_DST_UNREACH_NOPORT:
                        ++got_there;
                        break;

                    case ICMP6_DST_UNREACH_NOROUTE:
                        ++unreachable;
                        Printf(" !N");
                        break;
                    case ICMP6_DST_UNREACH_ADDR:
                        ++unreachable;
                        Printf(" !H");
                        break;

                    case ICMP6_DST_UNREACH_ADMIN:
                        ++unreachable;
                        Printf(" !S");
                        break;
                    }
                    break;
                } else
                    reset_timer = 0;
            }
            if (cc == 0) {
                timep = 0;
                time(&timep);
                Printf(" *");
                Rtt = (item->traceRouteCtlTimeOut) * 1000;
            }

            if (item->traceRouteCtlMaxRows != 0) {

                temp_his =
                    SNMP_MALLOC_STRUCT
                    (traceRouteProbeHistoryTable_data);
                temp_his->traceRouteCtlOwnerIndex =
                    (char *) malloc(item->traceRouteCtlOwnerIndexLen +
                                    1);
                memcpy(temp_his->traceRouteCtlOwnerIndex,
                       item->traceRouteCtlOwnerIndex,
                       item->traceRouteCtlOwnerIndexLen + 1);
                temp_his->traceRouteCtlOwnerIndex[item->
                                                  traceRouteCtlOwnerIndexLen]
                    = '\0';
                temp_his->traceRouteCtlOwnerIndexLen =
                    item->traceRouteCtlOwnerIndexLen;

                temp_his->traceRouteCtlTestName =
                    (char *) malloc(item->traceRouteCtlTestNameLen +
                                    1);
                memcpy(temp_his->traceRouteCtlTestName,
                       item->traceRouteCtlTestName,
                       item->traceRouteCtlTestNameLen + 1);
                temp_his->traceRouteCtlTestName[item->
                                                traceRouteCtlTestNameLen]
                    = '\0';
                temp_his->traceRouteCtlTestNameLen =
                    item->traceRouteCtlTestNameLen;

                {
                /* add lock to protect */
                pthread_mutex_t counter_mutex =
                    PTHREAD_MUTEX_INITIALIZER;
                pthread_mutex_lock(&counter_mutex);
                if (item->traceRouteProbeHistoryMaxIndex >=
                    (unsigned long) (2147483647))
                    item->traceRouteProbeHistoryMaxIndex = 0;
                temp_his->traceRouteProbeHistoryIndex =
                    ++(item->traceRouteProbeHistoryMaxIndex);
                pthread_mutex_unlock(&counter_mutex);
                /* endsadsadsad */
                }

                temp_his->traceRouteProbeHistoryHopIndex = ttl;
                temp_his->traceRouteProbeHistoryProbeIndex = probe + 1;

                temp_his->traceRouteProbeHistoryHAddrType = 2;
                temp_his->traceRouteProbeHistoryHAddr =
                    strdup(inet_ntop
                           (AF_INET6, &from.sin6_addr, pa, 64));
                temp_his->traceRouteProbeHistoryHAddrLen =
                    strlen(temp_his->traceRouteProbeHistoryHAddr);

                temp_his->traceRouteProbeHistoryResponse = Rtt;
                temp_his->traceRouteProbeHistoryStatus = 1;
                temp_his->traceRouteProbeHistoryLastRC = 0;

                temp_his->traceRouteProbeHistoryTime_time = timep;
                temp_his->traceRouteProbeHistoryTime = netsnmp_memdup(
                                                                      date_n_time(&timep,
                                                                                  &temp_his->traceRouteProbeHistoryTimeLen), 11);

                if (probe == 0)
                    item->traceRouteProbeHis = temp_his;
                else {
                    (current_temp_his)->next = temp_his;
                }

                current_temp_his = temp_his;

                if (probe + 1 >= nprobes) {
                    current_temp_his->next = NULL;
                }

                if (item->traceRouteProbeHis != NULL) {
                    if (traceRouteProbeHistoryTable_count(item) <
                        item->traceRouteCtlMaxRows) {
                        if (traceRouteProbeHistoryTable_add
                            (current_temp_his) != SNMPERR_SUCCESS)
                            DEBUGMSGTL(("traceRouteProbeHistoryTable",
                                        "registered an entry error\n"));
                    } else {
                        traceRouteProbeHistoryTable_delLast(item);
                        if (traceRouteProbeHistoryTable_add
                            (current_temp_his) != SNMPERR_SUCCESS)
                            DEBUGMSGTL(("traceRouteProbeHistoryTable",
                                        "registered an entry error\n"));

                    }
                }

            }
            if (item->traceRouteCtlCreateHopsEntries == 1) {
                netsnmp_variable_list *vars_hops = NULL;
                snmp_varlist_add_variable(&vars_hops, NULL, 0, ASN_OCTET_STR, (char *) item->traceRouteCtlOwnerIndex, item->traceRouteCtlOwnerIndexLen);    /*  traceRouteCtlOwnerIndex  */
                snmp_varlist_add_variable(&vars_hops, NULL, 0, ASN_OCTET_STR, (char *) item->traceRouteCtlTestName, item->traceRouteCtlTestNameLen);        /*  traceRouteCtlTestName  */
                snmp_varlist_add_variable(&vars_hops, NULL, 0, ASN_UNSIGNED, (char *) &index, sizeof(index));       /*  traceRouteHopsIndex  */
                if ((current =
                     header_complex_get(traceRouteHopsTableStorage,
                                        vars_hops)) == NULL) {
                    snmp_free_varbind(vars_hops);
                    goto out;
                }
                current->traceRouteHopsIpTgtAddressType = 2;
                SNMP_FREE(current->traceRouteHopsIpTgtAddress);
                current->traceRouteHopsIpTgtAddress =
                    inet_ntop(AF_INET6, &from.sin6_addr, pa, sizeof(pa)) ?
                    strdup(pa) : NULL;
                if (!current->traceRouteHopsIpTgtAddress) {
                    current->traceRouteHopsIpTgtAddressType = 0;
                    current->traceRouteHopsIpTgtAddressLen = 0;
                    snmp_free_varbind(vars_hops);
                    goto out;
                }

                if (count != 0 && index >= 1 &&
                    ((int)index > count ||
                     (old_HopsAddress[index - 1] &&
                      strcmp(old_HopsAddress[index - 1],
                             current->traceRouteHopsIpTgtAddress) != 0)))
                    flag = 1;

                current->traceRouteHopsIpTgtAddressLen =
                    strlen(current->traceRouteHopsIpTgtAddress);
                current->traceRouteHopsMinRtt = minRtt;
                current->traceRouteHopsMaxRtt = maxRtt;
                current->traceRouteHopsAverageRtt = averageRtt;
                current->traceRouteHopsRttSumOfSquares = sumOfSquare;
                current->traceRouteHopsSentProbes = probe + 1;
                current->traceRouteHopsProbeResponses = responseProbe;
                current->traceRouteHopsLastGoodProbe_time = timep;
                SNMP_FREE(current->traceRouteHopsLastGoodProbe);
                current->traceRouteHopsLastGoodProbe = 
                    netsnmp_memdup(date_n_time(&timep,
                                               &current->traceRouteHopsLastGoodProbeLen), 11);

                snmp_free_varbind(vars_hops);
                vars_hops = NULL;
            }


            (void) fflush(stdout);
        }
        }
        putchar('\n');


        if (got_there || unreachable >= nprobes - 1) {


            if (got_there != 0) {
                StorageResults->traceRouteResultsTestAttempts =
                    StorageResults->traceRouteResultsTestAttempts + 1;

                StorageResults->traceRouteResultsTestSuccesses =
                    StorageResults->traceRouteResultsTestSuccesses + 1;
                StorageResults->traceRouteResultsLastGoodPath_time = timep;
                SNMP_FREE(StorageResults->traceRouteResultsLastGoodPath);
                StorageResults->traceRouteResultsLastGoodPath =
                    netsnmp_memdup(date_n_time(&timep,
                                               &StorageResults->
                                               traceRouteResultsLastGoodPathLen),
                                   11);
                if ((item->
                     traceRouteCtlTrapGeneration[0] &
                     TRACEROUTETRAPGENERATION_TESTCOMPLETED) != 0) {
                    printf("TEST completed!\n");
                    send_traceRoute_trap(item, traceRouteTestCompleted,
                                         sizeof
                                         (traceRouteTestCompleted) /
                                         sizeof(oid));
                }
            }

            else {
                StorageResults->traceRouteResultsTestAttempts =
                    StorageResults->traceRouteResultsTestAttempts + 1;
                if ((item->
                     traceRouteCtlTrapGeneration[0] &
                     TRACEROUTETRAPGENERATION_TESTFAILED) != 0) {
                    printf("test Failed!\n");
                    send_traceRoute_trap(item, traceRouteTestFailed,
                                         sizeof(traceRouteTestFailed) /
                                         sizeof(oid));
                }
            }
            break;

        } else if (ttl == item->traceRouteCtlMaxTtl
                   && (probe + 1) == nprobes) {
            StorageResults->traceRouteResultsTestAttempts =
                StorageResults->traceRouteResultsTestAttempts + 1;

            if ((item->
                 traceRouteCtlTrapGeneration[0] &
                 TRACEROUTETRAPGENERATION_TESTFAILED) != 0) {
                printf("test Failed!\n");
                send_traceRoute_trap(item, traceRouteTestFailed,
                                     sizeof(traceRouteTestFailed) /
                                     sizeof(oid));
            }
        }

    }
    }

    if (flag == 1) {
        printf("path changed!\n");
        send_traceRoute_trap(item, traceRoutePathChange,
                             sizeof(traceRoutePathChange) /
                             sizeof(oid));
    }

out:
    for (k = 0; k < count; k++)
        free(old_HopsAddress[k]);

    free(sendbuff);
    if (sndsock >= 0)
        close(sndsock);
    if (icmp_sock >= 0)
        close(icmp_sock);
    free(hostname);
}

void
run_traceRoute(unsigned int clientreg, void *clientarg)
{
    struct traceRouteCtlTable_data *item = clientarg;

    if (item->traceRouteCtlInitialTtl > item->traceRouteCtlMaxTtl) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    "first ttl (%lu) may not be greater than max ttl (%lu)\n",
                    item->traceRouteCtlInitialTtl,
                    item->traceRouteCtlMaxTtl));
        return;
    }

    switch (item->traceRouteCtlTargetAddressType) {
    case 1:
    case 16:
        run_traceRoute_ipv4(item);
        break;
    case 2:
        run_traceRoute_ipv6(item);
        break;
    }
}

int
wait_for_reply(int sock, struct sockaddr_in *fromp,
               const struct timeval *tp, u_char * packet, int waittime)
{
    struct timeval  deadline;

    if (!tp)
        return 0;
    deadline.tv_sec = tp->tv_sec + waittime;
    deadline.tv_usec = tp->tv_usec;
    return _traceroute_poll_recv(sock, (struct sockaddr *) fromp,
                                 sizeof(*fromp), &deadline, packet);
}

#ifdef NETSNMP_ENABLE_IPV6
int
wait_for_reply_v6(int sock, struct sockaddr_in6 *from, int reset_timer,
                  int waittime, int icmp_sock, u_char * packet)
{
    struct timeval  deadline;
    int             fd = (icmp_sock >= 0) ? icmp_sock : sock;

    (void) reset_timer;
    netsnmp_get_monotonic_clock(&deadline);
    deadline.tv_sec += waittime;
    return wait_for_reply_v6_until(fd, from, &deadline, packet);
}
#endif /* NETSNMP_ENABLE_IPV6 */

/*
 * send_probe() uses the BSD-ish udpiphdr.
 * Define something that looks enough like it to work.
 */
struct udpiphdr {
   struct iphdr ui_i;
   struct udphdr ui_u;
};
#define ui_src ui_i.saddr
#define ui_dst ui_i.daddr
#define ui_pr ui_i.protocol
#define ui_len ui_i.tot_len

void
send_probe(struct sockaddr_in *whereto, int seq, int ttl,
           struct timeval *tp, struct ip *outip,
           struct udphdr *outudp, int packlen, int optlen,
           char *hostname, u_short ident, int sndsock, u_short port,
           struct outdata *outdata)
{
    int    cc = 0;
    struct udpiphdr *ui = NULL, *oui = NULL;
    struct ip       tip;

    outip->ip_ttl = ttl;
#ifndef __hpux
    outip->ip_id = htons(ident + seq);
#endif

    /*
     * In most cases, the kernel will recalculate the ip checksum.
     * But we must do it anyway so that the udp checksum comes out
     * right.
     */

    outip->ip_sum =
        in_checksum((u_short *) outip, sizeof(*outip) + optlen);
    if (outip->ip_sum == 0)
        outip->ip_sum = 0xffff;


    /*
     * Payload 
     */
    outdata->seq = seq;
    outdata->ttl = ttl;
    outdata->tv = *tp;


    outudp->dest = htons(port + seq);


    /*
     * Checksum (we must save and restore ip header) 
     */
    tip = *outip;
    ui = (struct udpiphdr *) outip;
    oui = (struct udpiphdr *) &tip;
    /*
     * Easier to zero and put back things that are ok 
     */
    memset((char *) ui, 0, sizeof(ui->ui_i));
    ui->ui_src = oui->ui_src;
    ui->ui_dst = oui->ui_dst;
    ui->ui_pr = oui->ui_pr;
    ui->ui_len = outudp->len;
    outudp->check = 0;
    outudp->check = in_checksum((u_short *) ui, packlen);
    if (outudp->check == 0)
        outudp->check = 0xffff;
    *outip = tip;


    /*
     * XXX undocumented debugging hack 
     */


#if !defined(IP_HDRINCL) && defined(IP_TTL)
    printf("ttl\n");
    if (setsockopt(sndsock, IPPROTO_IP, IP_TTL,
                   (char *) &ttl, sizeof(ttl)) < 0) {
        Fprintf(stderr, "%s: setsockopt ttl %d: %s\n",
                "traceroute", ttl, strerror(errno));
        exit(1);
    }
#endif

#ifdef __hpux

    Printf("whereto=%s\n",
           inet_ntoa(((struct sockaddr_in *) whereto)->sin_addr));
    cc = sendto(sndsock, (char *) outudp,
                packlen - (sizeof(*outip) + optlen), 0, whereto,
                sizeof(*whereto));
    if (cc > 0)
        cc += sizeof(*outip) + optlen;
#else

    cc = sendto(sndsock, (char *) outip,
                packlen, 0, (void *)whereto, sizeof(*whereto));
#endif
    if (cc < 0 || cc != packlen) {
        if (cc < 0)
            Fprintf(stderr, "%s: sendto: %s\n", "traceroute", strerror(errno));
        Printf("%s: wrote %s %d chars, ret=%d\n",
               "traceroute", hostname, packlen, cc);
        (void) fflush(stdout);
    }
}



#ifdef NETSNMP_ENABLE_IPV6
void
send_probe_v6(int seq, int ttl, char *sendbuff, pid_t ident,
              struct timezone *tz, int sndsock, int datalen,
              struct sockaddr_in6 *whereto, char *hostname)
{
    struct pkt_format pkt_tmp;
    int             i = 0;

    (void) tz;
    if (!sendbuff || !whereto || sndsock < 0 ||
        datalen < (int) sizeof(struct pkt_format))
        return;

    memset(&pkt_tmp, 0, sizeof(pkt_tmp));
    pkt_tmp.ident = htonl((u_int32_t) ident);
    pkt_tmp.seq = htonl((u_int32_t) seq);
    netsnmp_get_monotonic_clock(&pkt_tmp.tv);
    memcpy(sendbuff, &pkt_tmp, sizeof(pkt_tmp));

    i = setsockopt(sndsock, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl,
                   sizeof(int));
    if (i < 0) {
        snmp_log_perror("traceroute: setsockopt IPV6_UNICAST_HOPS");
        return;
    }

    do {
        i = sendto(sndsock, sendbuff, datalen, 0,
                   (struct sockaddr *) whereto,
                   sizeof(struct sockaddr_in6));
    } while (i < 0 && errno == ECONNREFUSED);

    if (i < 0 || i != datalen) {
        if (i < 0)
            snmp_log_perror("traceroute: sendto");
        DEBUGMSGTL(("traceRouteCtlTable", "wrote %s %d chars, ret=%d\n",
                    hostname ? hostname : "", datalen, i));
    }
}
#endif /* NETSNMP_ENABLE_IPV6 */

unsigned long
deltaT(struct timeval *t1p, struct timeval *t2p)
{
    long long       sec, usec, dt;

    if (!t1p || !t2p)
        return 0;
    sec = (long long) t2p->tv_sec - (long long) t1p->tv_sec;
    usec = (long long) t2p->tv_usec - (long long) t1p->tv_usec;
    if (usec < 0) {
        long long       borrow = (-usec + 999999LL) / 1000000LL;

        sec -= borrow;
        usec += borrow * 1000000LL;
    }
    if (sec < 0)
        return 0;
    dt = sec * 1000LL + usec / 1000LL;
    return (unsigned long) dt;
}

int
packet_ok(u_char * buf, int cc, struct sockaddr_in *from,
          int seq, u_short ident, int pmtu NETSNMP_ATTRIBUTE_UNUSED,
          u_short port)
{
    const u_char   *icp_buf = NULL;
    u_char          type, code;
    int             hlen = 0;
#ifndef ARCHAIC
    struct ip       ip_hdr;

    (void) from;
    if (!buf || cc < (int) sizeof(ip_hdr))
        return (0);
    memcpy(&ip_hdr, buf, sizeof(ip_hdr));
    hlen = ip_hdr.ip_hl << 2;
    if (hlen < (int) sizeof(ip_hdr) || cc < hlen + ICMP_MINLEN)
        return (0);
    cc -= hlen;
    icp_buf = buf + hlen;
#else
    (void) from;
    if (!buf || cc < ICMP_MINLEN)
        return (0);
    icp_buf = buf;
#endif
    type = icp_buf[offsetof(struct icmp, icmp_type)];
    code = icp_buf[offsetof(struct icmp, icmp_code)];
    if ((type == ICMP_TIMXCEED && code == ICMP_TIMXCEED_INTRANS) ||
        type == ICMP_UNREACH || type == ICMP_ECHOREPLY) {
        struct ip       hip;
        struct udphdr   up;
        size_t          ip_off = offsetof(struct icmp, icmp_ip);

        if ((size_t) cc < ip_off + sizeof(hip))
            return (0);

        memcpy(&hip, icp_buf + ip_off, sizeof(hip));
        hlen = hip.ip_hl << 2;
        if (hlen < (int) sizeof(struct ip) ||
            (size_t) cc < ip_off + (size_t) hlen + sizeof(up))
            return (0);

        memcpy(&up, icp_buf + ip_off + hlen, sizeof(up));
        if (hip.ip_p == IPPROTO_UDP &&
            up.uh_sport == htons(ident) && up.uh_dport == htons(port + seq))
            return (type == ICMP_TIMXCEED ? -1 : code + 1);
    }

    return (0);
}

#ifdef NETSNMP_ENABLE_IPV6
int
packet_ok_v6(u_char * buf, int cc, struct sockaddr_in6 *from, int seq,
             pid_t ident, const struct sockaddr_in6 *to)
{
    struct icmp6_hdr icp;
    u_char          type, code;

    (void) from;
    if (!buf || !to || cc < (int) sizeof(icp))
        return 0;

    memcpy(&icp, buf, sizeof(icp));
    type = icp.icmp6_type;
    code = icp.icmp6_code;

    if ((type == ICMP6_TIME_EXCEEDED && code == ICMP6_TIME_EXCEED_TRANSIT) ||
        type == ICMP6_DST_UNREACH) {
        struct ip6_hdr  hip;
        size_t          off = sizeof(icp);
        int             nexthdr;
        int             ext_count;

        if ((size_t) cc < off + sizeof(hip))
            return 0;
        memcpy(&hip, buf + off, sizeof(hip));
        off += sizeof(hip);
        nexthdr = hip.ip6_nxt;

        for (ext_count = 0; ext_count < 8; ext_count++) {
            size_t          ext_len;

            if (nexthdr == IPPROTO_HOPOPTS || nexthdr == IPPROTO_ROUTING ||
                nexthdr == IPPROTO_DSTOPTS) {
                if ((size_t) cc < off + 2)
                    return 0;
                ext_len = ((size_t) buf[off + 1] + 1) * 8;
                if (ext_len > (size_t) cc - off)
                    return 0;
                nexthdr = buf[off];
                off += ext_len;
            } else if (nexthdr == IPPROTO_FRAGMENT) {
                if ((size_t) cc < off + 8)
                    return 0;
                if (((((unsigned) buf[off + 2] << 8) |
                      (unsigned) buf[off + 3]) & 0xfff8U) != 0)
                    return 0;
                nexthdr = buf[off];
                off += 8;
            } else {
                break;
            }
        }
        if (nexthdr == IPPROTO_UDP) {
            struct udphdr   up;
            struct pkt_format pkt;

            if ((size_t) cc < off + sizeof(up) + sizeof(pkt))
                return 0;
            memcpy(&up, buf + off, sizeof(up));
            off += sizeof(up);
            memcpy(&pkt, buf + off, sizeof(pkt));

            if (memcmp(&hip.ip6_dst, &to->sin6_addr,
                       sizeof(hip.ip6_dst)) != 0 ||
                up.uh_dport != to->sin6_port)
                return 0;

            if ((u_int32_t) ntohl(pkt.ident) == (u_int32_t) ident &&
                (int) ntohl(pkt.seq) == seq)
                return (type == ICMP6_TIME_EXCEEDED ? -1 : code + 1);
        }
    }

    return (0);
}
#endif /* NETSNMP_ENABLE_IPV6 */
/*
 * Checksum routine for Internet Protocol family headers (C Version)
 */

u_short
in_checksum(u_short * addr, int len)
{
    int    nleft = len;
    u_short *w = addr;
    u_short answer;
    int    sum = 0;

    /*
     *  Our algorithm is simple, using a 32 bit accumulator (sum),
     *  we add sequential 16 bit words to it, and at the end, fold
     *  back all the carry bits from the top 16 bits into the lower
     *  16 bits.
     */
    while (nleft > 1) {
        sum += *w++;
        nleft -= 2;
    }

    /*
     * mop up an odd byte, if necessary 
     */
    if (nleft == 1)
        sum += *(u_char *) w;

    /*
     * add back carry outs from top 16 bits to low 16 bits
     */
    sum = (sum >> 16) + (sum & 0xffff); /* add hi 16 to low 16 */
    sum += (sum >> 16);         /* add carry */
    answer = (u_short)~sum;     /* truncate to 16 bits */
    return (answer);
}

/*
 * Subtract 2 timeval structs:  out = out - in.
 * Out is assumed to be >= in.
 */
void
tvsub(struct timeval *out, struct timeval *in)
{

    if ((out->tv_usec -= in->tv_usec) < 0) {
        --out->tv_sec;
        out->tv_usec += 1000000;
    }
    out->tv_sec -= in->tv_sec;
}


struct hostinfo *
gethostinfo(char *hostname)
{
    int             n;
    struct hostent *hp = NULL;
    struct hostinfo *hi = NULL;
    char          **p = NULL;
    u_int32_t       addr, *ap = NULL;

    if (!hostname || !*hostname || strlen(hostname) > 64) {
        DEBUGMSGTL(("traceRouteCtlTable", "invalid hostname length\n"));
        return NULL;
    }
    hi = calloc(1, sizeof(*hi));
    if (hi == NULL)
        return NULL;

    addr = inet_addr(hostname);
    if ((int32_t) addr != -1) {
        hi->name = strdup(hostname);
        hi->n = 1;
        hi->addrs = calloc(1, sizeof(hi->addrs[0]));
        if (!hi->name || !hi->addrs) {
            freehostinfo(hi);
            return NULL;
        }
        hi->addrs[0] = addr;
        return (hi);
    }

    hp = netsnmp_gethostbyname(hostname);
    if (hp == NULL || hp->h_addrtype != AF_INET || hp->h_length != 4 ||
        !hp->h_addr_list || !hp->h_addr_list[0]) {
        DEBUGMSGTL(("traceRouteCtlTable", "unknown/bad host %s\n", hostname));
        freehostinfo(hi);
        return NULL;
    }
    hi->name = hp->h_name ? strdup(hp->h_name) : strdup(hostname);
    for (n = 0, p = hp->h_addr_list; *p != NULL; ++n, ++p)
        continue;
    hi->n = n;
    hi->addrs = calloc(n, sizeof(hi->addrs[0]));
    if (!hi->name || !hi->addrs) {
        freehostinfo(hi);
        return NULL;
    }
    for (ap = hi->addrs, p = hp->h_addr_list; *p != NULL; ++ap, ++p)
        memcpy(ap, *p, sizeof(*ap));
    return (hi);
}

void
freehostinfo(struct hostinfo *hi)
{
    if (!hi)
        return;
    free(hi->name);
    hi->name = NULL;
    free(hi->addrs);
    free(hi);
}

void
setsin(struct sockaddr_in *sin, u_int32_t addr)
{
    memset(sin, 0, sizeof(*sin));
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
    sin->sin_len = sizeof(*sin);
#endif
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = addr;
}

struct addrinfo *
host_serv_tr(const char *host, const char *serv, int family, int socktype)
{
    struct addrinfo hints, *res = NULL;

    memset(&hints, '\0', sizeof(struct addrinfo));
    hints.ai_flags = AI_CANONNAME;
    hints.ai_family = family;
    hints.ai_socktype = socktype;

    if (netsnmp_getaddrinfo(host, serv, &hints, &res) != 0)
        return NULL;

    return res;
}

char           *
sock_ntop_host_tr(const struct sockaddr *sa, socklen_t salen)
{
    static char     str[128];

    if (!sa)
        return NULL;

    switch (sa->sa_family) {
    case AF_INET: {
        const struct sockaddr_in *sin = (const struct sockaddr_in *) sa;

        if (salen < (socklen_t) sizeof(*sin))
            return NULL;
        if (inet_ntop(AF_INET, &sin->sin_addr, str, sizeof(str)) == NULL)
            return NULL;
        return str;
    }
#ifdef NETSNMP_ENABLE_IPV6
    case AF_INET6: {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *) sa;

        if (salen < (socklen_t) sizeof(*sin6))
            return NULL;
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, str, sizeof(str)) == NULL)
            return NULL;
        return str;
    }
#endif
    default:
        snprintf(str, sizeof(str),
                 "sock_ntop_host_tr: unknown AF_xxx: %d, len %d",
                 sa->sa_family, (int) salen);
        return str;
    }
}

/*
 * Return the source address for the given destination address
 */
static char *
findsaddr(const struct sockaddr_in *to,
          struct sockaddr_in *from)
{
    int    i, n;
    FILE  *f;
    u_int32_t mask;
    u_int32_t       dest, tmask;
    struct ifaddrlist *al;
    char            buf[256], tdevice[256], device[256];
    char            *errbuf = NULL;
    char            errbuf_arr[132];
    static const char route[] = "/proc/net/route";

    if ((f = fopen(route, "r")) == NULL) {
        if (asprintf(&errbuf, "open %s: %s", route, strerror(errno)) < 0)
            snmp_log(LOG_ERR, "error buffer allocation failed\n");
        return errbuf;
    }

    /*
     * Find the appropriate interface 
     */
    n = 0;
    mask = 0;
    device[0] = '\0';
    while (fgets(buf, sizeof(buf), f) != NULL) {
        ++n;
        if (n == 1 && strncmp(buf, "Iface", 5) == 0)
            continue;
        if ((i = sscanf(buf, "%s %x %*s %*s %*s %*s %*s %x",
                        tdevice, &dest, &tmask)) != 3) {
            fclose(f);
            return strdup("junk in buffer");
        }
        if ((to->sin_addr.s_addr & tmask) == dest &&
            (tmask > mask || mask == 0)) {
            mask = tmask;
            strcpy(device, tdevice);
        }
    }
    fclose(f);

    if (device[0] == '\0')
        return strdup("Can't find interface");

    /*
     * Get the interface address list 
     */
    n = ifaddrlist(&al, errbuf_arr, sizeof(errbuf_arr));
    if (n < 0)
        return strdup(errbuf_arr);

    if (n == 0)
        return strdup("Can't find any network interfaces");

    /*
     * Find our appropriate source address 
     */
    for (i = n; i > 0; --i, ++al)
        if (strcmp(device, al->device) == 0)
            break;
    if (i <= 0) {
        if (asprintf(&errbuf, "Can't find interface \"%.32s\"", device) < 0)
            return NULL;
        return errbuf;
    }

    setsin(from, al->addr);
    return (NULL);
}

#define MAX_IPADDR (32 * 1024 / sizeof(struct ifreq))
static struct ifaddrlist tr_ifaddrlist[MAX_IPADDR];

static void
free_ifaddrlist(void)
{
    size_t          k;

    for (k = 0; k < MAX_IPADDR; k++) {
        free(tr_ifaddrlist[k].device);
        tr_ifaddrlist[k].device = NULL;
        tr_ifaddrlist[k].addr = 0;
    }
}

int
ifaddrlist(struct ifaddrlist **ipaddrp, char *errbuf, u_int errbuf_len)
{
    int    fd, nipaddr;
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
    int    n;
#endif
    struct ifreq *ifrp, *ifend, *ifnext;
    struct sockaddr_in *sin;
    struct ifaddrlist *al;
    struct ifconf   ifc;
    struct ifreq    ibuf[(32 * 1024) / sizeof(struct ifreq)], ifr;
    char            device[sizeof(ifr.ifr_name) + 1];

    free_ifaddrlist();
    if (ipaddrp)
        *ipaddrp = NULL;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        snprintf(errbuf, errbuf_len, "socket: %s", strerror(errno));
        return (-1);
    }
    ifc.ifc_len = sizeof(ibuf);
    ifc.ifc_buf = (caddr_t) ibuf;

    if (ioctl(fd, SIOCGIFCONF, (char *) &ifc) < 0 ||
        ifc.ifc_len < (int) sizeof(struct ifreq)) {
        if (errno == EINVAL)
            snprintf(errbuf, errbuf_len,
                     "SIOCGIFCONF: ifreq struct too small (%d bytes)",
                     (int)sizeof(ibuf));
        else
            snprintf(errbuf, errbuf_len, "SIOCGIFCONF: %s", strerror(errno));
        (void) close(fd);
        return (-1);
    }
    if (ifc.ifc_len > (int) sizeof(ibuf))
        ifc.ifc_len = (int) sizeof(ibuf);
    ifrp = ibuf;
    ifend = (struct ifreq *) ((char *) ibuf + ifc.ifc_len);

    al = tr_ifaddrlist;
    nipaddr = 0;
    for (; (const char *) (ifrp + 1) <= (const char *) ifend; ifrp = ifnext) {
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
        n = ifrp->ifr_addr.sa_len + sizeof(ifrp->ifr_name);
        if (n < (int) sizeof(*ifrp))
            ifnext = ifrp + 1;
        else
            ifnext = (struct ifreq *) ((char *) ifrp + n);
        if (ifrp->ifr_addr.sa_family != AF_INET)
            continue;
#else
        ifnext = ifrp + 1;
#endif
        /*
         * Need a template to preserve address info that is
         * used below to locate the next entry.  (Otherwise,
         * SIOCGIFFLAGS stomps over it because the requests
         * are returned in a union.)
         */
        strlcpy(ifr.ifr_name, ifrp->ifr_name, sizeof(ifr.ifr_name));
        if (ioctl(fd, SIOCGIFFLAGS, (char *) &ifr) < 0) {
            if (errno == ENXIO)
                continue;
            snprintf(errbuf, errbuf_len, "SIOCGIFFLAGS: %.*s: %s",
                     (int) sizeof(ifr.ifr_name), ifr.ifr_name,
                     strerror(errno));
            free_ifaddrlist();
            (void) close(fd);
            return (-1);
        }

        /*
         * Must be up 
         */
        if ((ifr.ifr_flags & IFF_UP) == 0)
            continue;

        snprintf(device, sizeof(device), "%.*s", (int) sizeof(ifr.ifr_name), ifr.ifr_name);
#ifdef sun
        /*
         * Ignore sun virtual interfaces 
         */
        if (strchr(device, ':') != NULL)
            continue;
#endif
        if (ioctl(fd, SIOCGIFADDR, (char *) &ifr) < 0) {
            if (errno == EADDRNOTAVAIL || errno == ENXIO)
                continue;
            snprintf(errbuf, errbuf_len, "SIOCGIFADDR: %s: %s", device,
                     strerror(errno));
            free_ifaddrlist();
            (void) close(fd);
            return (-1);
        }
        if (ifr.ifr_addr.sa_family != AF_INET)
            continue;

        if (nipaddr >= (int) MAX_IPADDR) {
            snprintf(errbuf, errbuf_len, "Too many interfaces (%d)",
                     nipaddr);
            free_ifaddrlist();
            (void) close(fd);
            return (-1);
        }
        sin = (struct sockaddr_in *) &ifr.ifr_addr;
        al->addr = sin->sin_addr.s_addr;
        al->device = strdup(device);
        if (!al->device) {
            snprintf(errbuf, errbuf_len, "strdup: %s", strerror(errno));
            free_ifaddrlist();
            (void) close(fd);
            return (-1);
        }
        ++al;
        ++nipaddr;
    }
    (void) close(fd);

    if (ipaddrp)
        *ipaddrp = tr_ifaddrlist;
    return (nipaddr);
}
