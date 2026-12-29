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
#ifdef HAVE_LIMITS_H
#include <limits.h>
#endif
#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif
#ifndef INT32_MAX
#define INT32_MAX 2147483647
#endif
#ifndef INT32_MIN
#define INT32_MIN (-2147483647 - 1)
#endif
#ifndef UINT32_MAX
#define UINT32_MAX 4294967295U
#endif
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
netsnmp_feature_require(date_n_time);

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

int
findsaddr(const struct sockaddr_in *to, struct sockaddr_in *from,
          int options, char **errbuf);
static void
free_ifaddrlist(void);
static void
free_traceRouteCtlTable_data(struct traceRouteCtlTable_data *StorageDel);
static int
_traceroute_packet_ok(u_char * buf, int cc, struct sockaddr_in *from,
                      int seq, u_short ident, int pmtu,
                      u_short port, const struct sockaddr_in *to);
static struct traceRouteResultsTable_data *
_traceRoute_get_results(struct traceRouteCtlTable_data *item);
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

/*
 * Called before the configuration files are re-read. The rows that already
 * exist are more recent than the rows in the persistent configuration file.
 */
static void
traceRouteCtlTable_mark_reload(void)
{
    struct header_complex_index *hci;

    for (hci = traceRouteCtlTableStorage; hci; hci = hci->next)
        if (hci->data)
            ((struct traceRouteCtlTable_data *) hci->data)->reloading = 1;
}

static int
traceRouteCtlTable_clear_reload(int majorID, int minorID,
                                void *serverarg, void *clientarg)
{
    struct header_complex_index *hci;

    (void) majorID;
    (void) minorID;
    (void) serverarg;
    (void) clientarg;
    for (hci = traceRouteCtlTableStorage; hci; hci = hci->next)
        if (hci->data)
            ((struct traceRouteCtlTable_data *) hci->data)->reloading = 0;
    return 0;
}

/*
 * Whether the control row with the given index existed before the
 * configuration files were re-read.
 */
int
traceRouteCtlTable_reloading(const char *owner, size_t owner_len,
                             const char *name, size_t name_len)
{
    struct header_complex_index *hci;

    for (hci = traceRouteCtlTableStorage; hci; hci = hci->next) {
        const struct traceRouteCtlTable_data *ctl = hci->data;

        if (ctl && ctl->reloading &&
            ctl->traceRouteCtlOwnerIndexLen == owner_len &&
            ctl->traceRouteCtlTestNameLen == name_len &&
            (owner_len == 0 ||
             memcmp(ctl->traceRouteCtlOwnerIndex, owner, owner_len) == 0) &&
            (name_len == 0 ||
             memcmp(ctl->traceRouteCtlTestName, name, name_len) == 0))
            return 1;
    }
    return 0;
}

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
                                  parse_traceRouteCtlTable,
                                  traceRouteCtlTable_mark_reload, NULL);

    /*
     * we need to be called back later to store our data 
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_traceRouteCtlTable, NULL);
    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                           SNMP_CALLBACK_POST_READ_CONFIG,
                           traceRouteCtlTable_clear_reload, NULL);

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
#ifdef HAVE_GETADDRINFO
    struct addrinfo *ai = NULL;
    char            pa[64];

    memset(pa, '\0', sizeof(pa));
#endif
    memset(&whereto, 0, sizeof(whereto));
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
    to->sin6_len = sizeof(*to);
#endif
    to->sin6_family = AF_INET6;
    to->sin6_port = htons(33434);

    if (host && *host && inet_pton(AF_INET6, host, &to->sin6_addr) > 0) {
        if (IN6_IS_ADDR_V4MAPPED(&to->sin6_addr)) {
            StorageTmp->traceRouteResultsIpTgtAddrType = 0;
            StorageTmp->traceRouteResultsIpTgtAddr = strdup("");
            StorageTmp->traceRouteResultsIpTgtAddrLen = 0;
            return;
        }
        StorageTmp->traceRouteResultsIpTgtAddr = strdup(host);
        if (StorageTmp->traceRouteResultsIpTgtAddr == NULL) {
            StorageTmp->traceRouteResultsIpTgtAddrType = 0;
            StorageTmp->traceRouteResultsIpTgtAddrLen = 0;
            return;
        }
        StorageTmp->traceRouteResultsIpTgtAddrType = 2;
        StorageTmp->traceRouteResultsIpTgtAddrLen = strlen(host);
    } else {
#ifdef HAVE_GETADDRINFO
        ai = (host && *host) ? host_serv_tr(host, NULL, AF_INET6, 0) : NULL;
        if (ai != NULL && ai->ai_family == AF_INET6 && ai->ai_addr &&
            ai->ai_addrlen >= (socklen_t) sizeof(struct sockaddr_in6)) {
            const char     *hostname;

            memcpy(&to->sin6_addr,
                   &((const struct sockaddr_in6 *) ai->ai_addr)->sin6_addr,
                   sizeof(to->sin6_addr));
            freeaddrinfo(ai);
            ai = NULL;
            if (!IN6_IS_ADDR_V4MAPPED(&to->sin6_addr)) {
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
        }
        if (ai != NULL)
            freeaddrinfo(ai);
#endif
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
#ifdef HAVE_GETADDRINFO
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
                   || (ai->ai_family == AF_INET6 && ai->ai_addr &&
                       ai->ai_addrlen >= (socklen_t) sizeof(struct sockaddr_in6) &&
                       !IN6_IS_ADDR_V4MAPPED(
                           &((const struct sockaddr_in6 *) ai->ai_addr)->sin6_addr))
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
#else
        StorageTmp->traceRouteResultsIpTgtAddrType = 0;
        StorageTmp->traceRouteResultsIpTgtAddr = strdup("");
        StorageTmp->traceRouteResultsIpTgtAddrLen = 0;
#endif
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

    StorageTmp->traceRouteResultsLastGoodPath = (u_char *) strdup("");
    StorageTmp->traceRouteResultsLastGoodPathLen = 0;

    if (!StorageTmp->traceRouteResultsIpTgtAddr ||
        !StorageTmp->traceRouteResultsLastGoodPath) {
        free_traceRouteResultsTable_data(StorageTmp);
        free(host);
        return;
    }

    StorageTmp->traceRouteResultsCurHopCount = 0;
    StorageTmp->traceRouteResultsCurProbeCount = 0;
    StorageTmp->traceRouteResultsTestAttempts = 0;
    StorageTmp->traceRouteResultsTestSuccesses = 0;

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

    if (header_complex_get(traceRouteCtlTableStorage, vars)) {
        snmp_free_varbind(vars);
        return 1;               /* duplicate index */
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
                 StorageTmp->traceRouteProbeHistoryIndex != last_index &&
                 ((uint32_t) last_index -
                  (uint32_t) StorageTmp->traceRouteProbeHistoryIndex) <
                     0x80000000UL)) {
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
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_POST_READ_CONFIG,
                                 traceRouteCtlTable_clear_reload, NULL, 1);
    }

#ifndef NETSNMP_NO_WRITE_SUPPORT
    _traceroute_cleanup_pending_ops();
#endif /* !NETSNMP_NO_WRITE_SUPPORT */
    traceRouteCtlTable_cleaner(traceRouteCtlTableStorage);
    traceRouteCtlTableStorage = NULL;
    free_ifaddrlist();
}


static int
_traceroute_is_valid_inet_addr_type(long val)
{
    return TRACEROUTE_IS_VALID_INET_ADDR_TYPE(val);
}

static int
_traceroute_is_valid_trap_gen(const char *val, size_t len)
{
    const u_char    valid_bits = TRACEROUTETRAPGENERATION_PATHCHANGE |
                                 TRACEROUTETRAPGENERATION_TESTFAILED |
                                 TRACEROUTETRAPGENERATION_TESTCOMPLETED;

    if (len > 1)
        return 0;
    if (len > 0 && ((unsigned char) val[0] & ~valid_bits) != 0)
        return 0;
    return 1;
}

/*
 * parse_mteObjectsTable():
 *   parses .conf file entries needed to configure the mib.
 */
int
traceroute_read_long(char **linep, long *val)
{
    char           *tok;
    char           *endp = NULL;
    long            parsed;

    if (!linep || !*linep || !val)
        return 0;
    tok = skip_white(*linep);
    if (!tok ||
        !(isdigit((unsigned char) *tok) ||
          (*tok == '-' && isdigit((unsigned char) tok[1]))))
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
traceroute_read_ulong(char **linep, u_long *val)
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
_traceroute_days_in_month(int year, unsigned int month)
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
traceroute_valid_datetime(const u_char *dt, size_t len)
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
        (int) day > _traceroute_days_in_month(year, month) ||
        hour > 23 || min > 59 || sec > 60 || deci > 9)
        return 0;
    if (len == 11) {
        if ((dt[8] != '+' && dt[8] != '-') || dt[9] > 13 || dt[10] > 59)
            return 0;
    }
    return 1;
}

static int64_t
_traceroute_days_from_civil(int y, unsigned int m, unsigned int d)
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
traceroute_decode_datetime(const u_char *dt, size_t len)
{
    int             year;

    if (len == 0 || !traceroute_valid_datetime(dt, len))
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
        int64_t days = _traceroute_days_from_civil(year, dt[2], dt[3]);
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

void
parse_traceRouteCtlTable(const char *token, char *line)
{
    int             rc;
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

    if (!traceroute_read_long(&line,
                              &StorageTmp->traceRouteCtlTargetAddressType) ||
        !_traceroute_is_valid_inet_addr_type(StorageTmp->
                                             traceRouteCtlTargetAddressType)) {
        config_perror
            ("invalid specification for traceRouteCtlTargetAddressType");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlTargetAddress");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlTargetAddress,
                              &StorageTmp->traceRouteCtlTargetAddressLen);
    if (StorageTmp->traceRouteCtlTargetAddress == NULL ||
        StorageTmp->traceRouteCtlTargetAddressLen > 255 ||
        (StorageTmp->traceRouteCtlTargetAddressLen > 0 &&
         memchr(StorageTmp->traceRouteCtlTargetAddress, '\0',
                StorageTmp->traceRouteCtlTargetAddressLen) != NULL)) {
        config_perror
            ("invalid specification for traceRouteCtlTargetAddress");
        goto fail;
    }

    if (!traceroute_read_long(&line,
                              &StorageTmp->traceRouteCtlByPassRouteTable) ||
        StorageTmp->traceRouteCtlByPassRouteTable < 1 ||
        StorageTmp->traceRouteCtlByPassRouteTable > 2) {
        config_perror
            ("invalid specification for traceRouteCtlByPassRouteTable");
        goto fail;
    }

    if (!traceroute_read_ulong(&line, &StorageTmp->traceRouteCtlDataSize) ||
        StorageTmp->traceRouteCtlDataSize > 65507UL) {
        config_perror("invalid specification for traceRouteCtlDataSize");
        goto fail;
    }

    if (!traceroute_read_ulong(&line, &StorageTmp->traceRouteCtlTimeOut) ||
        StorageTmp->traceRouteCtlTimeOut < 1 ||
        StorageTmp->traceRouteCtlTimeOut > 60UL) {
        config_perror("invalid specification for traceRouteCtlTimeOut");
        goto fail;
    }

    if (!traceroute_read_ulong(&line,
                               &StorageTmp->traceRouteCtlProbesPerHop) ||
        StorageTmp->traceRouteCtlProbesPerHop < 1 ||
        StorageTmp->traceRouteCtlProbesPerHop > 10UL) {
        config_perror("invalid specification for traceRouteCtlProbesPerHop");
        goto fail;
    }

    if (!traceroute_read_ulong(&line, &StorageTmp->traceRouteCtlPort) ||
        StorageTmp->traceRouteCtlPort < 1 ||
        StorageTmp->traceRouteCtlPort > 65535UL) {
        config_perror("invalid specification for traceRouteCtlPort");
        goto fail;
    }

    if (!traceroute_read_ulong(&line, &StorageTmp->traceRouteCtlMaxTtl) ||
        StorageTmp->traceRouteCtlMaxTtl < 1 ||
        StorageTmp->traceRouteCtlMaxTtl > 255UL) {
        config_perror("invalid specification for traceRouteCtlMaxTtl");
        goto fail;
    }

    if (!traceroute_read_ulong(&line, &StorageTmp->traceRouteCtlDSField) ||
        StorageTmp->traceRouteCtlDSField > 255UL) {
        config_perror("invalid specification for traceRouteCtlDSField");
        goto fail;
    }

    if (!traceroute_read_long(&line,
                              &StorageTmp->traceRouteCtlSourceAddressType) ||
        !_traceroute_is_valid_inet_addr_type(StorageTmp->
                                             traceRouteCtlSourceAddressType)) {
        config_perror
            ("invalid specification for traceRouteCtlSourceAddressType");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlSourceAddress");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlSourceAddress,
                              &StorageTmp->traceRouteCtlSourceAddressLen);
    if (StorageTmp->traceRouteCtlSourceAddress == NULL ||
        StorageTmp->traceRouteCtlSourceAddressLen > 255 ||
        (StorageTmp->traceRouteCtlSourceAddressLen > 0 &&
         memchr(StorageTmp->traceRouteCtlSourceAddress, '\0',
                StorageTmp->traceRouteCtlSourceAddressLen) != NULL)) {
        config_perror
            ("invalid specification for traceRouteCtlSourceAddress");
        goto fail;
    }

    if (!traceroute_read_long(&line, &StorageTmp->traceRouteCtlIfIndex) ||
        StorageTmp->traceRouteCtlIfIndex < 0 ||
        StorageTmp->traceRouteCtlIfIndex > 2147483647L) {
        config_perror("invalid specification for traceRouteCtlIfIndex");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlMiscOptions");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlMiscOptions,
                              &StorageTmp->traceRouteCtlMiscOptionsLen);
    if (StorageTmp->traceRouteCtlMiscOptions == NULL ||
        StorageTmp->traceRouteCtlMiscOptionsLen > 255 ||
        (StorageTmp->traceRouteCtlMiscOptionsLen > 0 &&
         memchr(StorageTmp->traceRouteCtlMiscOptions, '\0',
                StorageTmp->traceRouteCtlMiscOptionsLen) != NULL)) {
        config_perror
            ("invalid specification for traceRouteCtlMiscOptions");
        goto fail;
    }

    if (!traceroute_read_ulong(&line,
                               &StorageTmp->traceRouteCtlMaxFailures) ||
        StorageTmp->traceRouteCtlMaxFailures > 255UL) {
        config_perror("invalid specification for traceRouteCtlMaxFailures");
        goto fail;
    }

    if (!traceroute_read_long(&line,
                              &StorageTmp->traceRouteCtlDontFragment) ||
        StorageTmp->traceRouteCtlDontFragment < 1 ||
        StorageTmp->traceRouteCtlDontFragment > 2) {
        config_perror
            ("invalid specification for traceRouteCtlDontFragment");
        goto fail;
    }

    if (!traceroute_read_ulong(&line, &StorageTmp->traceRouteCtlInitialTtl) ||
        StorageTmp->traceRouteCtlInitialTtl < 1 ||
        StorageTmp->traceRouteCtlInitialTtl > 255UL) {
        config_perror("invalid specification for traceRouteCtlInitialTtl");
        goto fail;
    }

    if (!traceroute_read_ulong(&line, &StorageTmp->traceRouteCtlFrequency)) {
        config_perror("invalid specification for traceRouteCtlFrequency");
        goto fail;
    }

    if (!traceroute_read_long(&line, &StorageTmp->traceRouteCtlStorageType) ||
        StorageTmp->traceRouteCtlStorageType < ST_OTHER ||
        StorageTmp->traceRouteCtlStorageType > ST_READONLY) {
        config_perror("invalid specification for traceRouteCtlStorageType");
        goto fail;
    }

    if (!traceroute_read_long(&line, &StorageTmp->traceRouteCtlAdminStatus) ||
        StorageTmp->traceRouteCtlAdminStatus < 1 ||
        StorageTmp->traceRouteCtlAdminStatus > 2) {
        config_perror("invalid specification for traceRouteCtlAdminStatus");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlDescr");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlDescr,
                              &StorageTmp->traceRouteCtlDescrLen);
    if (StorageTmp->traceRouteCtlDescr == NULL ||
        StorageTmp->traceRouteCtlDescrLen > 255 ||
        (StorageTmp->traceRouteCtlDescrLen > 0 &&
         memchr(StorageTmp->traceRouteCtlDescr, '\0',
                StorageTmp->traceRouteCtlDescrLen) != NULL)) {
        config_perror("invalid specification for traceRouteCtlTrapDescr");
        goto fail;
    }

    if (!traceroute_read_ulong(&line, &StorageTmp->traceRouteCtlMaxRows)) {
        config_perror("invalid specification for traceRouteCtlMaxRows");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlTrapGeneration");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OCTET_STR, line,
                              &StorageTmp->traceRouteCtlTrapGeneration,
                              &StorageTmp->traceRouteCtlTrapGenerationLen);
    if (StorageTmp->traceRouteCtlTrapGeneration == NULL ||
        !_traceroute_is_valid_trap_gen(StorageTmp->
                                       traceRouteCtlTrapGeneration,
                                       StorageTmp->
                                       traceRouteCtlTrapGenerationLen)) {
        config_perror
            ("invalid specification for traceRouteCtlTrapGeneration");
        goto fail;
    }

    if (!traceroute_read_long(&line,
                              &StorageTmp->traceRouteCtlCreateHopsEntries) ||
        StorageTmp->traceRouteCtlCreateHopsEntries < 1 ||
        StorageTmp->traceRouteCtlCreateHopsEntries > 2) {
        config_perror
            ("invalid specification for traceRouteCtlCreateHopsEntries");
        goto fail;
    }

    if (!line) {
        config_perror("missing traceRouteCtlType");
        goto fail;
    }
    line =
        read_config_read_data(ASN_OBJECT_ID, line,
                              &StorageTmp->traceRouteCtlType,
                              &StorageTmp->traceRouteCtlTypeLen);
    if (StorageTmp->traceRouteCtlType == NULL ||
        StorageTmp->traceRouteCtlTypeLen == 0) {
        config_perror("invalid specification for traceRouteCtlType");
        goto fail;
    }

    if (!traceroute_read_long(&line, &StorageTmp->traceRouteCtlRowStatus) ||
        (StorageTmp->traceRouteCtlRowStatus != RS_ACTIVE &&
         StorageTmp->traceRouteCtlRowStatus != RS_NOTINSERVICE &&
         StorageTmp->traceRouteCtlRowStatus != RS_NOTREADY)) {
        config_perror("invalid specification for traceRouteCtlRowStatus");
        goto fail;
    }
    if (StorageTmp->traceRouteCtlRowStatus == RS_ACTIVE)
        StorageTmp->traceRouteCtlRowStatus = RS_NOTINSERVICE;
    if (StorageTmp->traceRouteCtlRowStatus == RS_NOTINSERVICE ||
        StorageTmp->traceRouteCtlRowStatus == RS_NOTREADY)
        StorageTmp->traceRouteCtlRowStatus =
            (StorageTmp->traceRouteCtlTargetAddressLen > 0 &&
             StorageTmp->traceRouteCtlTargetAddressType != 0) ?
            RS_NOTINSERVICE : RS_NOTREADY;

    line = skip_white(line);
    if (line != NULL && *line != '\0') {
        if (!traceroute_read_ulong(&line,
                                   &StorageTmp->traceRouteProbeHistoryMaxIndex)
            || (line != NULL && *line != '\0')) {
            config_perror
                ("invalid specification for traceRouteProbeHistoryMaxIndex");
            goto fail;
        }
    }
    if (StorageTmp->traceRouteProbeHistoryMaxIndex == 0) {
        struct header_complex_index *hci;

        for (hci = traceRouteProbeHistoryTableStorage; hci; hci = hci->next) {
            const struct traceRouteProbeHistoryTable_data *h = hci->data;

            if (h &&
                h->traceRouteCtlOwnerIndexLen ==
                    StorageTmp->traceRouteCtlOwnerIndexLen &&
                h->traceRouteCtlTestNameLen ==
                    StorageTmp->traceRouteCtlTestNameLen &&
                (h->traceRouteCtlOwnerIndexLen == 0 ||
                 memcmp(h->traceRouteCtlOwnerIndex,
                        StorageTmp->traceRouteCtlOwnerIndex,
                        h->traceRouteCtlOwnerIndexLen) == 0) &&
                (h->traceRouteCtlTestNameLen == 0 ||
                 memcmp(h->traceRouteCtlTestName,
                        StorageTmp->traceRouteCtlTestName,
                        h->traceRouteCtlTestNameLen) == 0) &&
                (StorageTmp->traceRouteProbeHistoryMaxIndex == 0 ||
                 (h->traceRouteProbeHistoryIndex !=
                      StorageTmp->traceRouteProbeHistoryMaxIndex &&
                  ((uint32_t) h->traceRouteProbeHistoryIndex -
                   (uint32_t) StorageTmp->traceRouteProbeHistoryMaxIndex) <
                      0x80000000UL)))
                StorageTmp->traceRouteProbeHistoryMaxIndex =
                    h->traceRouteProbeHistoryIndex;
        }
    }

    if (StorageTmp->traceRouteCtlStorageType == ST_OTHER)
        StorageTmp->traceRouteCtlStorageType = ST_NONVOLATILE;
    StorageTmp->storageType = (int) StorageTmp->traceRouteCtlStorageType;
    rc = traceRouteCtlTable_add(StorageTmp);
    if (rc > 0) {
        DEBUGMSGTL(("traceRouteCtlTable", "ignoring duplicate row\n"));
        goto fail;
    }
    if (rc != SNMPERR_SUCCESS) {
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
                                     (StorageTmp->traceRouteCtlRowStatus ==
                                      RS_ACTIVE) ?
                                     (long) RS_NOTINSERVICE :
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
        if (!StorageTmp->traceRouteCtlTargetAddress) {
            static u_char empty_val[1] = "";

            *var_len = 0;
            return empty_val;
        }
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
        if (!StorageTmp->traceRouteCtlSourceAddress) {
            static u_char empty_val[1];

            *var_len = 0;
            return empty_val;
        }
        *var_len = (StorageTmp->traceRouteCtlSourceAddressLen);

        return (u_char *) StorageTmp->traceRouteCtlSourceAddress;

    case COLUMN_TRACEROUTECTLIFINDEX:
        *var_len = sizeof(StorageTmp->traceRouteCtlIfIndex);

        return (u_char *) & StorageTmp->traceRouteCtlIfIndex;

    case COLUMN_TRACEROUTECTLMISCOPTIONS:
        if (!StorageTmp->traceRouteCtlMiscOptions) {
            static u_char empty_val[1];

            *var_len = 0;
            return empty_val;
        }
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
        if (!StorageTmp->traceRouteCtlDescr) {
            static u_char empty_val[1];

            *var_len = 0;
            return empty_val;
        }
        *var_len = (StorageTmp->traceRouteCtlDescrLen);

        return (u_char *) StorageTmp->traceRouteCtlDescr;

    case COLUMN_TRACEROUTECTLMAXROWS:
        *var_len = sizeof(StorageTmp->traceRouteCtlMaxRows);

        return (u_char *) & StorageTmp->traceRouteCtlMaxRows;

    case COLUMN_TRACEROUTECTLTRAPGENERATION:
        if (!StorageTmp->traceRouteCtlTrapGeneration) {
            static u_char empty_val[1];

            *var_len = 0;
            return empty_val;
        }
        *var_len = (StorageTmp->traceRouteCtlTrapGenerationLen);

        return (u_char *) StorageTmp->traceRouteCtlTrapGeneration;

    case COLUMN_TRACEROUTECTLCREATEHOPSENTRIES:
        *var_len = sizeof(StorageTmp->traceRouteCtlCreateHopsEntries);

        return (u_char *) & StorageTmp->traceRouteCtlCreateHopsEntries;

    case COLUMN_TRACEROUTECTLTYPE:
        if (!StorageTmp->traceRouteCtlType) {
            static u_char empty_val[1];

            *var_len = 0;
            return empty_val;
        }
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

static int
_traceRoute_trap_add_col(netsnmp_variable_list **var_list,
                         oid * col_oid, size_t col_oid_len,
                         netsnmp_variable_list * idx_vars,
                         u_char type, const void *val, size_t val_len)
{
    oid             newoid[MAX_OID_LEN];
    size_t          newoid_len = 0;

    memset(newoid, 0, sizeof(newoid));
    header_complex_generate_oid(newoid, &newoid_len, col_oid, col_oid_len,
                                idx_vars);
    if (newoid_len == 0)
        return SNMPERR_GENERR;
    if (!snmp_varlist_add_variable(var_list, newoid, newoid_len, type,
                                   (const u_char *) val, val_len))
        return SNMPERR_GENERR;
    return SNMPERR_SUCCESS;
}

void
send_traceRoute_trap(struct traceRouteCtlTable_data *item,
                     oid * trap_oid, size_t trap_oid_len)
{
    static oid      objid_snmptrap[] = { 1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0 };
    static oid      ctl_addr_type_oid[] =
        { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 3 };
    static oid      ctl_addr_oid[] =
        { 1, 3, 6, 1, 2, 1, 81, 1, 2, 1, 4 };
    static oid      res_addr_type_oid[] =
        { 1, 3, 6, 1, 2, 1, 81, 1, 3, 1, 4 };
    static oid      res_addr_oid[] =
        { 1, 3, 6, 1, 2, 1, 81, 1, 3, 1, 5 };
    netsnmp_variable_list *var_list = NULL;
    netsnmp_variable_list *vars = NULL;
    struct traceRouteResultsTable_data *res;
    long            res_addr_type = 0;
    const char     *res_addr = "";
    size_t          res_addr_len = 0;

    if (!item || !trap_oid || trap_oid_len == 0)
        return;

    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) item->traceRouteCtlOwnerIndex,
                                   item->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) item->traceRouteCtlTestName,
                                   item->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return;
    }

    if (!snmp_varlist_add_variable(&var_list, objid_snmptrap,
                                   OID_LENGTH(objid_snmptrap),
                                   ASN_OBJECT_ID, (u_char *) trap_oid,
                                   trap_oid_len * sizeof(oid))) {
        snmp_free_varbind(vars);
        snmp_free_varbind(var_list);
        return;
    }

    res = item->traceRouteResults ? item->traceRouteResults :
        header_complex_get(traceRouteResultsTableStorage, vars);
    if (res) {
        res_addr_type = res->traceRouteResultsIpTgtAddrType;
        if (res->traceRouteResultsIpTgtAddr) {
            res_addr = res->traceRouteResultsIpTgtAddr;
            res_addr_len = res->traceRouteResultsIpTgtAddrLen;
        }
    }

    if (_traceRoute_trap_add_col(&var_list, ctl_addr_type_oid,
                                 OID_LENGTH(ctl_addr_type_oid), vars,
                                 ASN_INTEGER,
                                 &item->traceRouteCtlTargetAddressType,
                                 sizeof(item->traceRouteCtlTargetAddressType))
        != SNMPERR_SUCCESS ||
        _traceRoute_trap_add_col(&var_list, ctl_addr_oid,
                                 OID_LENGTH(ctl_addr_oid), vars,
                                 ASN_OCTET_STR,
                                 item->traceRouteCtlTargetAddress ?
                                 item->traceRouteCtlTargetAddress : "",
                                 item->traceRouteCtlTargetAddress ?
                                 item->traceRouteCtlTargetAddressLen : 0)
        != SNMPERR_SUCCESS ||
        _traceRoute_trap_add_col(&var_list, res_addr_type_oid,
                                 OID_LENGTH(res_addr_type_oid), vars,
                                 ASN_INTEGER, &res_addr_type,
                                 sizeof(res_addr_type))
        != SNMPERR_SUCCESS ||
        _traceRoute_trap_add_col(&var_list, res_addr_oid,
                                 OID_LENGTH(res_addr_oid), vars,
                                 ASN_OCTET_STR, res_addr, res_addr_len)
        != SNMPERR_SUCCESS) {
        snmp_free_varbind(vars);
        snmp_free_varbind(var_list);
        return;
    }

    DEBUGMSGTL(("traceRouteCtlTable", "send_traceRoute_trap success!\n"));

    send_v2trap(var_list);
    snmp_free_varbind(vars);
    snmp_free_varbind(var_list);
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
    int             admin_commit_pending;
    int             admin_was_disabled;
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

struct traceroute_child_st_save {
    void                             *row;
    int                               kind;
    int                               old_st;
    struct traceroute_child_st_save  *next;
};

static void
_traceroute_free_child_st_save(struct traceroute_child_st_save **head)
{
    struct traceroute_child_st_save *cur = *head;

    while (cur) {
        struct traceroute_child_st_save *next = cur->next;

        free(cur);
        cur = next;
    }
    *head = NULL;
}

static int
_traceroute_save_child_st(struct traceroute_child_st_save **save_out,
                          void *row, int kind, int old_st)
{
    struct traceroute_child_st_save *s;

    if (!save_out)
        return 0;
    s = malloc(sizeof(*s));
    if (!s)
        return -1;
    s->row = row;
    s->kind = kind;
    s->old_st = old_st;
    s->next = *save_out;
    *save_out = s;
    return 0;
}

static void
_traceroute_restore_child_storage_type(struct traceroute_child_st_save **head)
{
    struct traceroute_child_st_save *s;

    for (s = *head; s; s = s->next) {
        struct header_complex_index *hci =
            s->kind == 0 ? traceRouteResultsTableStorage :
            (s->kind == 1 ? traceRouteProbeHistoryTableStorage :
             traceRouteHopsTableStorage);

        for (; hci; hci = hci->next) {
            if (hci->data == s->row) {
                if (s->kind == 0)
                    ((struct traceRouteResultsTable_data *) s->row)->storageType =
                        s->old_st;
                else if (s->kind == 1)
                    ((struct traceRouteProbeHistoryTable_data *) s->row)->storageType =
                        s->old_st;
                else
                    ((struct traceRouteHopsTable_data *) s->row)->storageType =
                        s->old_st;
                break;
            }
        }
    }
    _traceroute_free_child_st_save(head);
}

static int
_traceroute_sync_child_storage_type(const struct traceRouteCtlTable_data *ctl,
                                    int st,
                                    struct traceroute_child_st_save **save_out)
{
    struct header_complex_index *hci;

    if (!ctl)
        return 0;
    for (hci = traceRouteResultsTableStorage; hci; hci = hci->next) {
        struct traceRouteResultsTable_data *r = hci->data;

        if (r &&
            r->traceRouteCtlOwnerIndexLen == ctl->traceRouteCtlOwnerIndexLen &&
            r->traceRouteCtlTestNameLen == ctl->traceRouteCtlTestNameLen &&
            (ctl->traceRouteCtlOwnerIndexLen == 0 ||
             memcmp(r->traceRouteCtlOwnerIndex, ctl->traceRouteCtlOwnerIndex,
                    ctl->traceRouteCtlOwnerIndexLen) == 0) &&
            (ctl->traceRouteCtlTestNameLen == 0 ||
             memcmp(r->traceRouteCtlTestName, ctl->traceRouteCtlTestName,
                    ctl->traceRouteCtlTestNameLen) == 0)) {
            if (_traceroute_save_child_st(save_out, r, 0, r->storageType) < 0) {
                _traceroute_restore_child_storage_type(save_out);
                return -1;
            }
            r->storageType = st;
        }
    }
    for (hci = traceRouteProbeHistoryTableStorage; hci; hci = hci->next) {
        struct traceRouteProbeHistoryTable_data *h = hci->data;

        if (h &&
            h->traceRouteCtlOwnerIndexLen == ctl->traceRouteCtlOwnerIndexLen &&
            h->traceRouteCtlTestNameLen == ctl->traceRouteCtlTestNameLen &&
            (ctl->traceRouteCtlOwnerIndexLen == 0 ||
             memcmp(h->traceRouteCtlOwnerIndex, ctl->traceRouteCtlOwnerIndex,
                    ctl->traceRouteCtlOwnerIndexLen) == 0) &&
            (ctl->traceRouteCtlTestNameLen == 0 ||
             memcmp(h->traceRouteCtlTestName, ctl->traceRouteCtlTestName,
                    ctl->traceRouteCtlTestNameLen) == 0)) {
            if (_traceroute_save_child_st(save_out, h, 1, h->storageType) < 0) {
                _traceroute_restore_child_storage_type(save_out);
                return -1;
            }
            h->storageType = st;
        }
    }
    for (hci = traceRouteHopsTableStorage; hci; hci = hci->next) {
        struct traceRouteHopsTable_data *hp = hci->data;

        if (hp &&
            hp->traceRouteCtlOwnerIndexLen == ctl->traceRouteCtlOwnerIndexLen &&
            hp->traceRouteCtlTestNameLen == ctl->traceRouteCtlTestNameLen &&
            (ctl->traceRouteCtlOwnerIndexLen == 0 ||
             memcmp(hp->traceRouteCtlOwnerIndex, ctl->traceRouteCtlOwnerIndex,
                    ctl->traceRouteCtlOwnerIndexLen) == 0) &&
            (ctl->traceRouteCtlTestNameLen == 0 ||
             memcmp(hp->traceRouteCtlTestName, ctl->traceRouteCtlTestName,
                    ctl->traceRouteCtlTestNameLen) == 0)) {
            if (_traceroute_save_child_st(save_out, hp, 2,
                                          hp->storageType) < 0) {
                _traceroute_restore_child_storage_type(save_out);
                return -1;
            }
            hp->storageType = st;
        }
    }
    return 0;
}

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
    struct traceroute_child_st_save *saved_child_st;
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
    if (!_traceroute_is_valid_inet_addr_type(val))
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
    if ((cur == ST_OTHER || cur == ST_VOLATILE || cur == ST_NONVOLATILE) &&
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
    (void) row;
    if (!_traceroute_is_valid_trap_gen((const char *) var_val, var_val_len))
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
    size_t          pos, len1, len2, i;

    if (name_len <= prefix_len || name_len > MAX_OID_LEN)
        return SNMP_ERR_NOCREATION;

    pos = prefix_len;
    if (name[pos] > 32)
        return SNMP_ERR_NOCREATION;
    len1 = (size_t) name[pos++];
    if (len1 >= name_len - pos)
        return SNMP_ERR_NOCREATION;
    for (i = 0; i < len1; i++) {
        if (name[pos + i] == 0
#ifndef EIGHTBIT_SUBIDS
            || name[pos + i] > 255
#endif
            )
            return SNMP_ERR_NOCREATION;
    }
    pos += len1;

    if (name[pos] > 32)
        return SNMP_ERR_NOCREATION;
    len2 = (size_t) name[pos++];
    if (len2 != name_len - pos)
        return SNMP_ERR_NOCREATION;
    for (i = 0; i < len2; i++) {
        if (name[pos + i] == 0
#ifndef EIGHTBIT_SUBIDS
            || name[pos + i] > 255
#endif
            )
            return SNMP_ERR_NOCREATION;
    }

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

static struct traceroute_col_op *
_traceroute_col_has_row_op(const oid * name, size_t name_len, int magic)
{
    const size_t    prefix_len =
        OID_LENGTH(traceRouteCtlTable_variables_oid) + 2;
    struct traceroute_col_op *cur;

    if (name_len <= prefix_len)
        return NULL;
    for (cur = traceroute_col_ops; cur != NULL; cur = cur->next) {
        if (cur->magic == magic && cur->name_len > prefix_len &&
            snmp_oid_compare(&cur->name[prefix_len],
                             cur->name_len - prefix_len,
                             &name[prefix_len],
                             name_len - prefix_len) == 0)
            return cur;
    }
    return NULL;
}

static void
_traceroute_commit_active_state(struct traceRouteCtlTable_data *item,
                                int was_disabled)
{
    if (!item || item->traceRouteCtlRowStatus != RS_ACTIVE)
        return;

    if (item->traceRouteCtlAdminStatus == 1) {
        struct traceRouteResultsTable_data *res =
            _traceRoute_get_results(item);
        int             reinit = (res == NULL || was_disabled ||
                                  res->traceRouteResultsOperStatus == 2 ||
                                  res->traceRouteResultsOperStatus == 3);

        if (res == NULL || (reinit && !item->in_progress))
            init_trResultsTable(item);
        modify_trResultsOper(item, 1);
        if ((reinit && !item->in_progress) || !item->timer_id) {
            if (item->timer_id) {
                snmp_alarm_unregister(item->timer_id);
                item->timer_id = 0;
            }
            if (!item->in_progress && !exiting) {
                unsigned int    delay =
                    item->traceRouteCtlFrequency != 0 ?
                    (unsigned int) item->traceRouteCtlFrequency : 1U;

                item->timer_id =
                    snmp_alarm_register(delay, 0, run_traceRoute, item);
            }
        }
    } else if (item->traceRouteCtlAdminStatus == 2) {
        if (item->timer_id) {
            snmp_alarm_unregister(item->timer_id);
            item->timer_id = 0;
        }
        if (_traceRoute_get_results(item) == NULL)
            init_trResultsTable(item);
        modify_trResultsOper(item, 2);
    }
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
        _traceroute_free_child_st_save(&cop->saved_child_st);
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
            if (magic == COLUMN_TRACEROUTECTLSTORAGETYPE) {
                row->storageType = (int) op->new_long;
                if (_traceroute_sync_child_storage_type(row, row->storageType,
                                                        &op->saved_child_st) < 0) {
                    *dst = op->old_long;
                    row->storageType = op->old_storage_type;
                    return SNMP_ERR_RESOURCEUNAVAILABLE;
                }
            }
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
        if (op->acted && magic == COLUMN_TRACEROUTECTLSTORAGETYPE)
            _traceroute_restore_child_storage_type(&op->saved_child_st);
        SNMP_FREE(op->old_str);
        SNMP_FREE(op->new_str);
        SNMP_FREE(op->old_oid);
        SNMP_FREE(op->new_oid);
        _traceroute_free_child_st_save(&op->saved_child_st);
        free(op);
        break;

    case COMMIT: {
        long            old_admin = 0;

        op = _traceroute_col_op_take(name, name_len, magic, 1, 0);
        if (op) {
            if (magic == COLUMN_TRACEROUTECTLADMINSTATUS)
                old_admin = op->old_long;
            SNMP_FREE(op->old_str);
            SNMP_FREE(op->new_str);
            SNMP_FREE(op->old_oid);
            SNMP_FREE(op->new_oid);
            _traceroute_free_child_st_save(&op->saved_child_st);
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
            struct traceroute_rowstatus_op *rsop =
                _traceroute_rowstatus_find_row_op(name, name_len);

            if (rsop && !rsop->destroy_pending) {
                rsop->admin_commit_pending = 1;
                rsop->admin_was_disabled = (old_admin == 2);
            } else {
                _traceroute_commit_active_state(StorageTmp, old_admin == 2);
            }
        }
        if (StorageTmp)
            snmp_store_needed(NULL);
        break;
    }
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
                    struct traceRouteResultsTable_data *res =
                        StorageTmp->traceRouteResults ?
                        StorageTmp->traceRouteResults :
                        _traceRoute_get_results(StorageTmp);

                    if (StorageTmp->in_progress ||
                        (res != NULL &&
                         res->traceRouteResultsOperStatus == 1))
                        return SNMP_ERR_INCONSISTENTVALUE;
                } else if (set_value != RS_DESTROY && set_value != RS_ACTIVE) {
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

    case COMMIT: {
        int             has_admin = 0;
        int             was_disabled = 0;

        op = traceroute_rowstatus_find_op(name, name_len);
        if (op != NULL) {
            int             destroy = op->destroy_pending;
            int             old_value = op->modified_existing ?
                op->old_value : 0;

            has_admin = op->admin_commit_pending;
            was_disabled = op->admin_was_disabled;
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
            if (StorageTmp != NULL &&
                StorageTmp->traceRouteCtlRowStatus == RS_ACTIVE &&
                old_value == RS_ACTIVE && !has_admin) {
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
                if (_traceRoute_get_results(StorageTmp) != NULL)
                    modify_trResultsOper(StorageTmp, 2);
            }
        } else if (set_value == RS_DESTROY) {
            return SNMP_ERR_NOERROR;
        }
        if (StorageTmp && StorageTmp->traceRouteCtlRowStatus == RS_ACTIVE &&
            !_traceroute_col_has_row_op(name, name_len,
                                        COLUMN_TRACEROUTECTLADMINSTATUS)) {
            _traceroute_commit_active_state(StorageTmp, was_disabled);
        }
        snmp_store_needed(NULL);
        break;
    }
    }
    return SNMP_ERR_NOERROR;
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

int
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

static struct traceRouteResultsTable_data *
_traceRoute_get_results(struct traceRouteCtlTable_data *item)
{
    netsnmp_variable_list *vars = NULL;
    struct traceRouteResultsTable_data *res;

    if (!item)
        return NULL;
    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) item->traceRouteCtlOwnerIndex,
                                   item->traceRouteCtlOwnerIndexLen) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   (char *) item->traceRouteCtlTestName,
                                   item->traceRouteCtlTestNameLen)) {
        snmp_free_varbind(vars);
        return NULL;
    }
    res = header_complex_get(traceRouteResultsTableStorage, vars);
    snmp_free_varbind(vars);
    return res;
}

static struct traceRouteHopsTable_data *
_traceRoute_add_hop(struct traceRouteCtlTable_data *item, unsigned long idx,
                    struct traceRouteHopsTable_data **tailp)
{
    struct traceRouteHopsTable_data *hop;

    hop = SNMP_MALLOC_STRUCT(traceRouteHopsTable_data);
    if (!hop)
        return NULL;

    hop->traceRouteCtlOwnerIndex = malloc(item->traceRouteCtlOwnerIndexLen + 1);
    hop->traceRouteCtlTestName = malloc(item->traceRouteCtlTestNameLen + 1);
    hop->traceRouteHopsIpTgtAddress = strdup("");
    hop->traceRouteHopsLastGoodProbe = (u_char *) strdup("");
    if (!hop->traceRouteCtlOwnerIndex || !hop->traceRouteCtlTestName ||
        !hop->traceRouteHopsIpTgtAddress ||
        !hop->traceRouteHopsLastGoodProbe) {
        free_traceRouteHopsTable_data(hop);
        return NULL;
    }
    if (item->traceRouteCtlOwnerIndexLen > 0 && item->traceRouteCtlOwnerIndex)
        memcpy(hop->traceRouteCtlOwnerIndex, item->traceRouteCtlOwnerIndex,
               item->traceRouteCtlOwnerIndexLen);
    hop->traceRouteCtlOwnerIndex[item->traceRouteCtlOwnerIndexLen] = '\0';
    hop->traceRouteCtlOwnerIndexLen = item->traceRouteCtlOwnerIndexLen;

    if (item->traceRouteCtlTestNameLen > 0 && item->traceRouteCtlTestName)
        memcpy(hop->traceRouteCtlTestName, item->traceRouteCtlTestName,
               item->traceRouteCtlTestNameLen);
    hop->traceRouteCtlTestName[item->traceRouteCtlTestNameLen] = '\0';
    hop->traceRouteCtlTestNameLen = item->traceRouteCtlTestNameLen;

    hop->traceRouteHopsHopIndex = idx;
    hop->traceRouteHopsIpTgtAddressType = 0;
    hop->traceRouteHopsIpTgtAddressLen = 0;
    hop->storageType =
        (item->storageType >= ST_OTHER && item->storageType <= ST_READONLY) ?
        item->storageType : ST_NONVOLATILE;

    if (traceRouteHopsTable_add(hop) != SNMPERR_SUCCESS) {
        DEBUGMSGTL(("traceRouteHopsTable", "registered an entry error\n"));
        free_traceRouteHopsTable_data(hop);
        return NULL;
    }

    hop->next = NULL;
    if (item->traceRouteHops == NULL)
        item->traceRouteHops = hop;
    else if (*tailp)
        (*tailp)->next = hop;
    *tailp = hop;
    return hop;
}

static void
_traceRoute_record_probe_history(struct traceRouteCtlTable_data *item,
                                 unsigned long ttl, unsigned long probe_idx,
                                 long addr_type, const char *addr,
                                 unsigned long rtt, long status, long last_rc,
                                 time_t timep)
{
    struct traceRouteProbeHistoryTable_data *temp_his;
    u_char         *dt;

    if (!item || item->traceRouteCtlMaxRows == 0)
        return;

    temp_his = SNMP_MALLOC_STRUCT(traceRouteProbeHistoryTable_data);
    if (!temp_his)
        return;

    temp_his->traceRouteCtlOwnerIndex =
        malloc(item->traceRouteCtlOwnerIndexLen + 1);
    temp_his->traceRouteCtlTestName =
        malloc(item->traceRouteCtlTestNameLen + 1);
    temp_his->traceRouteProbeHistoryHAddr = strdup(addr ? addr : "");
    dt = date_n_time(&timep, &temp_his->traceRouteProbeHistoryTimeLen);
    temp_his->traceRouteProbeHistoryTime =
        (dt && temp_his->traceRouteProbeHistoryTimeLen > 0) ?
        netsnmp_memdup(dt, temp_his->traceRouteProbeHistoryTimeLen) : NULL;
    if (!temp_his->traceRouteProbeHistoryTime)
        temp_his->traceRouteProbeHistoryTimeLen = 0;

    if (!temp_his->traceRouteCtlOwnerIndex ||
        !temp_his->traceRouteCtlTestName ||
        !temp_his->traceRouteProbeHistoryHAddr ||
        !temp_his->traceRouteProbeHistoryTime) {
        free_traceRouteProbeHistoryTable_data(temp_his);
        return;
    }

    if (item->traceRouteCtlOwnerIndexLen > 0 && item->traceRouteCtlOwnerIndex)
        memcpy(temp_his->traceRouteCtlOwnerIndex,
               item->traceRouteCtlOwnerIndex,
               item->traceRouteCtlOwnerIndexLen);
    temp_his->traceRouteCtlOwnerIndex[item->traceRouteCtlOwnerIndexLen] = '\0';
    temp_his->traceRouteCtlOwnerIndexLen = item->traceRouteCtlOwnerIndexLen;

    if (item->traceRouteCtlTestNameLen > 0 && item->traceRouteCtlTestName)
        memcpy(temp_his->traceRouteCtlTestName, item->traceRouteCtlTestName,
               item->traceRouteCtlTestNameLen);
    temp_his->traceRouteCtlTestName[item->traceRouteCtlTestNameLen] = '\0';
    temp_his->traceRouteCtlTestNameLen = item->traceRouteCtlTestNameLen;

    if (item->traceRouteProbeHistoryMaxIndex >= 0xffffffffUL)
        item->traceRouteProbeHistoryMaxIndex = 0;
    temp_his->traceRouteProbeHistoryIndex =
        ++(item->traceRouteProbeHistoryMaxIndex);
    temp_his->traceRouteProbeHistoryHopIndex = ttl;
    temp_his->traceRouteProbeHistoryProbeIndex = probe_idx;
    temp_his->traceRouteProbeHistoryHAddrType = addr ? addr_type : 0;
    temp_his->traceRouteProbeHistoryHAddrLen =
        strlen(temp_his->traceRouteProbeHistoryHAddr);
    temp_his->traceRouteProbeHistoryResponse = rtt;
    temp_his->traceRouteProbeHistoryStatus = status;
    temp_his->traceRouteProbeHistoryLastRC = last_rc;
    temp_his->traceRouteProbeHistoryTime_time = timep;
    temp_his->storageType =
        (item->storageType >= ST_OTHER && item->storageType <= ST_READONLY) ?
        item->storageType : ST_NONVOLATILE;

    while (traceRouteProbeHistoryTable_count(item) >=
           item->traceRouteCtlMaxRows) {
        unsigned long   before = traceRouteProbeHistoryTable_count(item);

        traceRouteProbeHistoryTable_delLast(item);
        if (traceRouteProbeHistoryTable_count(item) >= before)
            break;
    }

    if (traceRouteProbeHistoryTable_add(temp_his) != SNMPERR_SUCCESS) {
        DEBUGMSGTL(("traceRouteProbeHistoryTable",
                    "registered an entry error\n"));
        free_traceRouteProbeHistoryTable_data(temp_his);
        return;
    }

    temp_his->next = item->traceRouteProbeHis;
    item->traceRouteProbeHis = temp_his;
}

static unsigned char
_traceRoute_trap_bits(const struct traceRouteCtlTable_data *item)
{
    if (item && item->traceRouteCtlTrapGeneration &&
        item->traceRouteCtlTrapGenerationLen > 0)
        return (unsigned char) item->traceRouteCtlTrapGeneration[0];
    return 0;
}

static void
_traceRoute_set_datetime(u_char **buf, size_t *len, time_t timep)
{
    size_t          dt_len = 0;
    u_char         *dt = date_n_time(&timep, &dt_len);

    SNMP_FREE(*buf);
    if (dt && dt_len > 0) {
        *buf = netsnmp_memdup(dt, dt_len);
        *len = *buf ? dt_len : 0;
    }
    if (!*buf) {
        *buf = (u_char *) strdup("");
        *len = 0;
    }
}

static void
_traceRoute_record_outcome(struct traceRouteCtlTable_data *item,
                           struct traceRouteResultsTable_data *results,
                           int got_there, time_t timep)
{
    unsigned char   trap_bits = _traceRoute_trap_bits(item);

    if (!item || !results)
        return;

    results->traceRouteResultsTestAttempts++;
    if (got_there != 0) {
        results->traceRouteResultsTestSuccesses++;
        results->traceRouteResultsLastGoodPath_time = timep;
        _traceRoute_set_datetime(&results->traceRouteResultsLastGoodPath,
                                 &results->traceRouteResultsLastGoodPathLen,
                                 timep);

        if ((trap_bits & TRACEROUTETRAPGENERATION_TESTCOMPLETED) != 0) {
            DEBUGMSGTL(("traceRouteCtlTable", "TEST completed!\n"));
            send_traceRoute_trap(item, traceRouteTestCompleted,
                                 OID_LENGTH(traceRouteTestCompleted));
        }
    } else if ((trap_bits & TRACEROUTETRAPGENERATION_TESTFAILED) != 0) {
        DEBUGMSGTL(("traceRouteCtlTable", "test Failed!\n"));
        send_traceRoute_trap(item, traceRouteTestFailed,
                             OID_LENGTH(traceRouteTestFailed));
    }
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

static unsigned long
_traceroute_add_sum_of_squares(unsigned long cur, unsigned long rtt)
{
    uint64_t        sq_sum;

    if (rtt > 0xffffffffULL)
        return 0xffffffffUL;
    sq_sum = (uint64_t) cur + (uint64_t) rtt * (uint64_t) rtt;
    return (unsigned long) (sq_sum > 0xffffffffULL ? 0xffffffffULL : sq_sum);
}

static void
run_traceRoute_ipv4(struct traceRouteCtlTable_data *item)
{
    u_short         port;
    int             waittime;
    int             nprobes;
    char           *old_HopsAddress[255] = { NULL };
    int             count = 0;
    int             flag = 0;

    int             n = 0, k;
    const char     *cp;
    char           *err = NULL;
    u_char         *outp;
    struct sockaddr whereto;
    struct sockaddr wherefrom;

    struct sockaddr_in *from = (struct sockaddr_in *) &wherefrom;
    struct sockaddr_in *to = (struct sockaddr_in *) &whereto;
    struct hostinfo *hi = NULL;
    int             on = 1;
    struct protoent *pe;
    unsigned long   ttl;
    int             probe, i;
    int             seq = 0;
    int             tos = 0, settos = 0;
    int             lsrr = 0;
    u_short         off = 0;
    struct ifaddrlist *al = NULL;
    char            errbuf[132];
    int             minpacket = 0;

    struct ip      *outip = NULL;
    struct udphdr  *outudp;
    int             packlen = 0;
    int             optlen = 0;
    int             options = 0;
    int             s = -1;
    int             sndsock = -1;

    u_short         ident;
    u_int32_t       gwlist[NGATEWAYS + 1];
    char           *device = NULL;
    char           *source = NULL;
    char           *hostname = NULL;
    u_int           pausemsecs = 0;
    u_char          packet[512];
    int             pmtu = 0;
    struct outdata *outdata;
    int             completed = 0;

    if (!item)
        return;
    if (!item->traceRouteCtlTargetAddress ||
        item->traceRouteCtlTargetAddressLen == 0)
        goto out;

    port = (u_short) (item->traceRouteCtlPort ? item->traceRouteCtlPort : 33434);
    waittime = (int) (item->traceRouteCtlTimeOut ?
                      item->traceRouteCtlTimeOut : 3);
    nprobes = (int) item->traceRouteCtlProbesPerHop;
    if (nprobes <= 0)
        goto out;

    tos = (int) item->traceRouteCtlDSField;
    settos = (tos != 0);
    if (item->traceRouteCtlDontFragment == 1)
        off = IP_DF;
    if (item->traceRouteCtlByPassRouteTable == 1)
        options |= SO_DONTROUTE;

    minpacket = (int) (sizeof(*outip) + sizeof(*outudp) + sizeof(*outdata) +
                       optlen);
    if (item->traceRouteCtlDataSize > (unsigned long) (MAXPACKET - minpacket))
        packlen = MAXPACKET;
    else
        packlen = minpacket + (int) item->traceRouteCtlDataSize;

    hostname = malloc(item->traceRouteCtlTargetAddressLen + 1);
    if (hostname == NULL)
        goto out;
    memcpy(hostname, item->traceRouteCtlTargetAddress,
           item->traceRouteCtlTargetAddressLen);
    hostname[item->traceRouteCtlTargetAddressLen] = '\0';

    hi = gethostinfo(hostname);
    if (hi == NULL || hi->n <= 0)
        goto out;
    setsin(to, hi->addrs[0]);
    if (hi->n > 1)
        DEBUGMSGTL(("traceRouteCtlTable",
                    "Warning: %s has multiple addresses; using %s\n",
                    hostname, inet_ntoa(to->sin_addr)));
    free(hostname);
    hostname = hi->name ? strdup(hi->name) : NULL;
    freehostinfo(hi);
    hi = NULL;
    if (!hostname)
        goto out;

    outip = malloc(packlen);
    if (outip == NULL) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    "malloc: %s\n", strerror(errno)));
        goto out;
    }
    memset(outip, 0, packlen);

    outip->ip_v = IPVERSION;
    if (settos)
        outip->ip_tos = tos;
#if defined(BYTESWAP_IP_HDR) || defined(__linux__) || defined(__OpenBSD__) || defined(__sun)
    outip->ip_len = htons((u_short) packlen);
    outip->ip_off = htons(off);
#elif defined(__FreeBSD__)
#if !defined(__FreeBSD_version) || __FreeBSD_version >= 1100030
    outip->ip_len = htons((u_short) packlen);
    outip->ip_off = htons(off);
#else
    outip->ip_len = (u_short) packlen;
    outip->ip_off = off;
#endif
#else
    outip->ip_len = (u_short) packlen;
    outip->ip_off = off;
#endif
    outp = (u_char *) (outip + 1);
#ifdef HAVE_RAW_OPTIONS
    if (lsrr > 0) {
        u_char         *optlist = outp;

        outp += optlen;
        gwlist[lsrr] = to->sin_addr.s_addr;
        outip->ip_dst.s_addr = gwlist[0];
        optlist[0] = IPOPT_NOP;
        optlist[1] = IPOPT_LSRR;
        i = lsrr * sizeof(gwlist[0]);
        optlist[2] = i + 3;
        optlist[3] = IPOPT_MINOFF;
        memcpy(optlist + 4, gwlist + 1, i);
    } else
#endif
        outip->ip_dst = to->sin_addr;
    outip->ip_hl = (outp - (u_char *) outip) >> 2;
    ident = (getpid() & 0xffff) | 0x8000;
    outip->ip_p = IPPROTO_UDP;

    outudp = (struct udphdr *) outp;
    outudp->uh_sport = htons(ident);
    outudp->uh_ulen = htons((u_short) (packlen - (sizeof(*outip) + optlen)));
    outdata = (struct outdata *) (outudp + 1);

    cp = "icmp";
    if ((pe = getprotobyname(cp)) == NULL) {
        DEBUGMSGTL(("traceRouteCtlTable", "unknown protocol %s\n", cp));
        goto out;
    }

    if ((s = socket(AF_INET, SOCK_RAW, pe->p_proto)) < 0) {
        DEBUGMSGTL(("traceRouteCtlTable", "icmp socket: %s\n",
                    strerror(errno)));
        goto out;
    }
    if (options & SO_DEBUG)
        NETSNMP_IGNORE_RESULT(setsockopt(s, SOL_SOCKET, SO_DEBUG,
                                         (char *) &on, sizeof(on)));
    if (options & SO_DONTROUTE)
        NETSNMP_IGNORE_RESULT(setsockopt(s, SOL_SOCKET, SO_DONTROUTE,
                                         (char *) &on, sizeof(on)));
#ifndef __hpux
    sndsock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
#else
    sndsock = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
#endif
    if (sndsock < 0) {
        DEBUGMSGTL(("traceRouteCtlTable", "raw socket: %s\n",
                    strerror(errno)));
        goto out;
    }
#if defined(IP_OPTIONS) && !defined(HAVE_RAW_OPTIONS)
    if (lsrr > 0) {
        u_char          optlist[MAX_IPOPTLEN];

        cp = "ip";
        if ((pe = getprotobyname(cp)) == NULL) {
            DEBUGMSGTL(("traceRouteCtlTable", "unknown protocol %s\n", cp));
            goto out;
        }
        gwlist[lsrr] = to->sin_addr.s_addr;
        ++lsrr;
        optlist[0] = IPOPT_NOP;
        optlist[1] = IPOPT_LSRR;
        i = lsrr * sizeof(gwlist[0]);
        optlist[2] = i + 3;
        optlist[3] = IPOPT_MINOFF;
        memcpy(optlist + 4, gwlist, i);
        if (setsockopt(sndsock, pe->p_proto, IP_OPTIONS, (char *) optlist,
                       i + sizeof(gwlist[0])) < 0) {
            DEBUGMSGTL(("traceRouteCtlTable", "IP_OPTIONS: %s\n",
                        strerror(errno)));
            goto out;
        }
    }
#endif
#ifdef SO_SNDBUF
    if (setsockopt(sndsock, SOL_SOCKET, SO_SNDBUF, (char *) &packlen,
                   sizeof(packlen)) < 0) {
        DEBUGMSGTL(("traceRouteCtlTable", "SO_SNDBUF: %s\n",
                    strerror(errno)));
        goto out;
    }
#endif
#if defined(IP_HDRINCL) && !defined(__hpux)
    if (setsockopt(sndsock, IPPROTO_IP, IP_HDRINCL, (char *) &on,
                   sizeof(on)) < 0) {
        DEBUGMSGTL(("traceRouteCtlTable", "IP_HDRINCL: %s\n",
                    strerror(errno)));
        goto out;
    }
#elif defined(IP_TOS)
    if (settos && setsockopt(sndsock, IPPROTO_IP, IP_TOS,
                             (char *) &tos, sizeof(tos)) < 0) {
        DEBUGMSGTL(("traceRouteCtlTable", "setsockopt tos %d: %s\n", tos,
                    strerror(errno)));
        goto out;
    }
#endif
    if (options & SO_DEBUG)
        NETSNMP_IGNORE_RESULT(setsockopt(sndsock, SOL_SOCKET, SO_DEBUG,
                                         (char *) &on, sizeof(on)));
    if (options & SO_DONTROUTE)
        NETSNMP_IGNORE_RESULT(setsockopt(sndsock, SOL_SOCKET, SO_DONTROUTE,
                                         (char *) &on, sizeof(on)));

    if (device != NULL) {
        n = ifaddrlist(&al, errbuf, sizeof(errbuf));
        if (n < 0) {
            DEBUGMSGTL(("traceRouteCtlTable", "ifaddrlist: %s\n", errbuf));
            goto out;
        }
        if (n == 0) {
            DEBUGMSGTL(("traceRouteCtlTable",
                        "Can't find any network interfaces\n"));
            goto out;
        }
        for (i = n; i > 0; --i, ++al)
            if (strcmp(device, al->device) == 0)
                break;
        if (i <= 0) {
            DEBUGMSGTL(("traceRouteCtlTable",
                        "Can't find interface %.32s\n", device));
            goto out;
        }
    }

    if (item->traceRouteCtlSourceAddressType == 1 &&
        item->traceRouteCtlSourceAddress &&
        item->traceRouteCtlSourceAddressLen > 0) {
        source = malloc(item->traceRouteCtlSourceAddressLen + 1);
        if (!source)
            goto out;
        memcpy(source, item->traceRouteCtlSourceAddress,
               item->traceRouteCtlSourceAddressLen);
        source[item->traceRouteCtlSourceAddressLen] = '\0';
    }

    if (source == NULL) {
        if (device != NULL) {
            setsin(from, al->addr);
        } else if (findsaddr(to, from, options, &err) < 0) {
            DEBUGMSGTL(("traceRouteCtlTable", "findsaddr: %s\n",
                        err ? err : "unknown error"));
            free(err);
            err = NULL;
            goto out;
        }
    } else {
        struct in_addr  saddr;

        if (traceRoute_check_source(source, &saddr) < 0) {
            snmp_log(LOG_ERR, "traceroute: %s is not a local address\n",
                     source);
            goto out;
        }
        if (device != NULL && saddr.s_addr != al->addr) {
            DEBUGMSGTL(("traceRouteCtlTable",
                        "%s is not on interface %.32s\n", source, device));
            goto out;
        }
        setsin(from, saddr.s_addr);
    }
    free_ifaddrlist();

    outip->ip_src = from->sin_addr;
#if !defined(IP_HDRINCL) || defined(__hpux)
    if (bind(sndsock, (struct sockaddr *) from, sizeof(*from)) < 0) {
        DEBUGMSGTL(("traceRouteCtlTable", "bind: %s\n", strerror(errno)));
        goto out;
    }
#endif
    DEBUGMSGTL(("traceRouteCtlTable", "to %s (%s), %lu hops max, %d bytes\n",
                hostname, inet_ntoa(to->sin_addr),
                item->traceRouteCtlMaxTtl, packlen));

    {
        struct traceRouteResultsTable_data *StorageResults;
        struct traceRouteHopsTable_data *current_temp = NULL;
        struct traceRouteHopsTable_data *current = NULL;
        unsigned long   index = 0;
        unsigned long   consecutive_failures = 0;
        int             max_failures_hit = 0;

        StorageResults = _traceRoute_get_results(item);
        if (StorageResults == NULL)
            goto out;

        for (ttl = item->traceRouteCtlInitialTtl;
             ttl <= item->traceRouteCtlMaxTtl; ++ttl) {
            u_int32_t       lastaddr = 0;
            int             gotlastaddr = 0;
            int             got_there = 0;
            int             unreachable = 0;
            int             sentfirst = 0;
            int             hop_replied = 0;
            char            hop_addr[INET_ADDRSTRLEN] = "";
            time_t          timep = 0;
            unsigned long   maxRtt = 0, minRtt = 0, averageRtt = 0, sumRtt = 0;
            unsigned long   responseProbe = 0, sumOfSquare = 0;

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
                current = _traceRoute_add_hop(item, ++index, &current_temp);
            } else {
                current = NULL;
            }

            for (probe = 0; probe < nprobes; ++probe) {
                int             cc;
                struct timeval  t1, t2;
                unsigned long   Rtt = 0;
                int             probe_replied = 0;
                int             send_err = 0;
                char            probe_addr[INET_ADDRSTRLEN] = "";

                if (sentfirst && pausemsecs > 0)
                    usleep(pausemsecs * 1000);
                memset(&wherefrom, 0, sizeof(wherefrom));
                netsnmp_get_monotonic_clock(&t1);
                StorageResults->traceRouteResultsCurProbeCount = probe + 1;
                errno = 0;
                if (send_probe(to, ++seq, (int) ttl, &t1, outip, outudp,
                               packlen, optlen, hostname, ident, sndsock, port,
                               outdata) < 0)
                    send_err = errno ? errno : EIO;
                ++sentfirst;
                while (!send_err &&
                       (cc = wait_for_reply(s, from, &t1, packet, waittime))
                       != 0) {
                    netsnmp_get_monotonic_clock(&t2);
                    timep = time(NULL);
                    i = _traceroute_packet_ok(packet, cc, from, seq, ident,
                                              pmtu, port, to);
                    if (i == 0)
                        continue;

                    probe_replied = 1;
                    hop_replied = 1;
                    consecutive_failures = 0;
                    if (!inet_ntop(AF_INET, &from->sin_addr, probe_addr,
                                   sizeof(probe_addr)))
                        probe_addr[0] = '\0';
                    strlcpy(hop_addr, probe_addr, sizeof(hop_addr));

                    if (!gotlastaddr || from->sin_addr.s_addr != lastaddr) {
                        DEBUGMSGTL(("traceRouteCtlTable", " %s", probe_addr));
                        lastaddr = from->sin_addr.s_addr;
                        ++gotlastaddr;
                    }
                    Rtt = deltaT(&t1, &t2);
                    responseProbe++;
                    if (responseProbe == 1) {
                        minRtt = Rtt;
                        maxRtt = Rtt;
                    } else {
                        if (Rtt < minRtt)
                            minRtt = Rtt;
                        if (Rtt > maxRtt)
                            maxRtt = Rtt;
                    }
                    sumRtt += Rtt;
                    averageRtt = (sumRtt + (responseProbe / 2)) /
                        responseProbe;
                    sumOfSquare =
                        _traceroute_add_sum_of_squares(sumOfSquare, Rtt);

                    if (i - 1 == ICMP_UNREACH_PORT ||
                        i - 1 == ICMP_UNREACH_PROTOCOL) {
                        ++got_there;
                    } else if (i != -1) {
                        ++unreachable;
                    }
                    break;
                }
                if (!probe_replied && exiting)
                    break;
                if (!probe_replied) {
                    timep = time(NULL);
                    /* Do not wait for a reply if nothing has been sent. */
                    Rtt = send_err ? 0 : item->traceRouteCtlTimeOut * 1000UL;
                    consecutive_failures++;
                    _traceRoute_record_probe_history(item, ttl,
                                                     (unsigned long) (probe + 1),
                                                     0, NULL, Rtt,
                                                     send_err ? 3 : 4,
                                                     send_err ? send_err : 1,
                                                     timep);
                    if (item->traceRouteCtlMaxFailures > 0 &&
                        item->traceRouteCtlMaxFailures < 255 &&
                        consecutive_failures >=
                        item->traceRouteCtlMaxFailures) {
                        max_failures_hit = 1;
                    }
                } else {
                    _traceRoute_record_probe_history(item, ttl,
                                                     (unsigned long) (probe + 1),
                                                     1, probe_addr, Rtt, 1, 0,
                                                     timep);
                }

                if (current != NULL) {
                    SNMP_FREE(current->traceRouteHopsIpTgtAddress);
                    current->traceRouteHopsIpTgtAddress = strdup(hop_addr);
                    current->traceRouteHopsIpTgtAddressType =
                        (hop_replied && current->traceRouteHopsIpTgtAddress) ?
                        1 : 0;
                    current->traceRouteHopsIpTgtAddressLen =
                        current->traceRouteHopsIpTgtAddress ?
                        strlen(current->traceRouteHopsIpTgtAddress) : 0;
                    current->traceRouteHopsMinRtt = minRtt;
                    current->traceRouteHopsMaxRtt = maxRtt;
                    current->traceRouteHopsAverageRtt = averageRtt;
                    current->traceRouteHopsRttSumOfSquares = sumOfSquare;
                    current->traceRouteHopsSentProbes = probe + 1;
                    current->traceRouteHopsProbeResponses = responseProbe;
                    if (probe_replied) {
                        current->traceRouteHopsLastGoodProbe_time = timep;
                        _traceRoute_set_datetime(
                            &current->traceRouteHopsLastGoodProbe,
                            &current->traceRouteHopsLastGoodProbeLen, timep);
                    }
                }
                if (max_failures_hit || exiting)
                    break;
            }

            if (exiting)
                break;

            if (current != NULL && count != 0 && index >= 1 &&
                ((int) index > count ||
                 (old_HopsAddress[index - 1] &&
                  current->traceRouteHopsIpTgtAddress &&
                  strcmp(old_HopsAddress[index - 1],
                         current->traceRouteHopsIpTgtAddress) != 0))) {
                flag = 1;
            }

            if (got_there || (unreachable > 0 && unreachable >= nprobes - 1) ||
                max_failures_hit || ttl == item->traceRouteCtlMaxTtl) {
                if (current != NULL && count != 0 && (int) index < count)
                    flag = 1;
                if (!exiting) {
                    completed = 1;
                    _traceRoute_record_outcome(item, StorageResults, got_there,
                                               timep);
                }
                break;
            }
        }

        if (!exiting && flag == 1 &&
            (_traceRoute_trap_bits(item) &
             TRACEROUTETRAPGENERATION_PATHCHANGE) != 0) {
            DEBUGMSGTL(("traceRouteCtlTable", "path changed!\n"));
            send_traceRoute_trap(item, traceRoutePathChange,
                                 OID_LENGTH(traceRoutePathChange));
        }
    }

out:
    if (!completed && !exiting)
        _traceRoute_record_outcome(item, _traceRoute_get_results(item), 0,
                                   time(NULL));
    if (hi)
        freehostinfo(hi);
    free(err);
    free(source);
    free_ifaddrlist();
    for (k = 0; k < count; k++)
        free(old_HopsAddress[k]);
    if (s >= 0)
        close(s);
    if (sndsock >= 0)
        close(sndsock);
    free(outip);
    free(hostname);
}

#ifdef NETSNMP_ENABLE_IPV6
static void
run_traceRoute_ipv6(struct traceRouteCtlTable_data *item)
{
    int             nprobes;
    char           *old_HopsAddress[255] = { NULL };
    int             count = 0;
    int             flag = 0;

    int             icmp_sock = -1;
    int             sndsock = -1;

    struct sockaddr_in6 whereto;
    struct sockaddr_in6 saddr;
    struct sockaddr_in6 firsthop;
    char           *source = NULL;
    char           *device = NULL;
    char           *hostname = NULL;

    pid_t           ident = 0;
    u_short         port;
    int             options = 0;
    int             waittime;

    char           *sendbuff = NULL;
    int             datalen;

    u_char          packet[512];
    char            pa[INET6_ADDRSTRLEN];
    struct sockaddr_in6 from, *to = &whereto;
    int             i = 0, k, on = 1, probe = 0, seq = 0;
    unsigned long   ttl = 0;
    int             completed = 0;

    if (!item)
        return;
    if (!item->traceRouteCtlTargetAddress ||
        item->traceRouteCtlTargetAddressLen == 0)
        goto out;

    port = (u_short) (item->traceRouteCtlPort ? item->traceRouteCtlPort :
                      (32768 + 666));
    waittime = (int) (item->traceRouteCtlTimeOut ?
                      item->traceRouteCtlTimeOut : 5);
    nprobes = (int) item->traceRouteCtlProbesPerHop;
    if (nprobes <= 0)
        goto out;
    if (item->traceRouteCtlByPassRouteTable == 1)
        options |= SO_DONTROUTE;

    hostname = malloc(item->traceRouteCtlTargetAddressLen + 1);
    if (!hostname)
        goto out;
    memcpy(hostname, item->traceRouteCtlTargetAddress,
           item->traceRouteCtlTargetAddressLen);
    hostname[item->traceRouteCtlTargetAddressLen] = '\0';

    memset(&whereto, '\0', sizeof(whereto));
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
    to->sin6_len = sizeof(*to);
#endif
    to->sin6_family = AF_INET6;
    to->sin6_port = htons(port);

    if (inet_pton(AF_INET6, hostname, &to->sin6_addr) <= 0) {
#ifdef HAVE_GETADDRINFO
        struct addrinfo *ai =
            (hostname && *hostname) ?
            host_serv_tr(hostname, NULL, AF_INET6, 0) : NULL;

        if (ai != NULL && ai->ai_family == AF_INET6 && ai->ai_addr &&
            ai->ai_addrlen >= (socklen_t) sizeof(struct sockaddr_in6)) {
            const struct sockaddr_in6 *sa6 =
                (const struct sockaddr_in6 *) ai->ai_addr;

            memcpy(&to->sin6_addr, &sa6->sin6_addr, sizeof(to->sin6_addr));
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
            to->sin6_scope_id = sa6->sin6_scope_id;
#endif
            if (ai->ai_canonname) {
                char           *canon = strdup(ai->ai_canonname);

                if (!canon) {
                    freeaddrinfo(ai);
                    goto out;
                }
                free(hostname);
                hostname = canon;
            }
            freeaddrinfo(ai);
        } else {
            if (ai)
                freeaddrinfo(ai);
            snmp_log(LOG_ERR, "traceroute: unknown host %s\n", hostname);
            goto out;
        }
#else
        snmp_log(LOG_ERR, "traceroute: unknown host %s\n", hostname);
        goto out;
#endif
    }
    if (IN6_IS_ADDR_V4MAPPED(&to->sin6_addr)) {
        snmp_log(LOG_ERR, "traceroute: IPv4-mapped target %s not supported\n",
                 hostname);
        goto out;
    }
    firsthop = *to;

    datalen = (int) item->traceRouteCtlDataSize;
    if (datalen < (int) sizeof(struct pkt_format))
        datalen = (int) sizeof(struct pkt_format);
    else if (datalen >= MAXPACKET)
        datalen = MAXPACKET - 1;

    ident = getpid();

    sendbuff = calloc(1, datalen);
    if (sendbuff == NULL) {
        snmp_log(LOG_ERR, "traceroute6: out of memory\n");
        goto out;
    }

    icmp_sock = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (icmp_sock < 0) {
        snmp_log_perror("traceroute6: icmp socket");
        goto out;
    }

    if (options & SO_DEBUG)
        NETSNMP_IGNORE_RESULT(setsockopt(icmp_sock, SOL_SOCKET, SO_DEBUG,
                                         (char *) &on, sizeof(on)));
    if (options & SO_DONTROUTE)
        NETSNMP_IGNORE_RESULT(setsockopt(icmp_sock, SOL_SOCKET, SO_DONTROUTE,
                                         (char *) &on, sizeof(on)));

    if ((sndsock = socket(AF_INET6, SOCK_DGRAM, 0)) < 0) {
        snmp_log_perror("traceroute: UDP socket");
        goto out;
    }
#ifdef SO_SNDBUF
    if (setsockopt(sndsock, SOL_SOCKET, SO_SNDBUF, (char *) &datalen,
                   sizeof(datalen)) < 0) {
        snmp_log_perror("traceroute: SO_SNDBUF");
        goto out;
    }
#endif
#ifdef IPV6_TCLASS
    if (item->traceRouteCtlDSField > 0) {
        int             tclass = (int) item->traceRouteCtlDSField;

        NETSNMP_IGNORE_RESULT(setsockopt(sndsock, IPPROTO_IPV6, IPV6_TCLASS,
                                         &tclass, sizeof(tclass)));
    }
#endif

    if (options & SO_DEBUG)
        NETSNMP_IGNORE_RESULT(setsockopt(sndsock, SOL_SOCKET, SO_DEBUG,
                                         (char *) &on, sizeof(on)));
    if (options & SO_DONTROUTE)
        NETSNMP_IGNORE_RESULT(setsockopt(sndsock, SOL_SOCKET, SO_DONTROUTE,
                                         (char *) &on, sizeof(on)));

    if (item->traceRouteCtlSourceAddressType == 2 &&
        item->traceRouteCtlSourceAddress &&
        item->traceRouteCtlSourceAddressLen > 0) {
        source = malloc(item->traceRouteCtlSourceAddressLen + 1);
        if (!source)
            goto out;
        memcpy(source, item->traceRouteCtlSourceAddress,
               item->traceRouteCtlSourceAddressLen);
        source[item->traceRouteCtlSourceAddressLen] = '\0';
    }

    if (source == NULL) {
        socklen_t       alen;
        int             probe_fd = socket(AF_INET6, SOCK_DGRAM, 0);

        if (probe_fd < 0) {
            snmp_log_perror("socket");
            goto out;
        }
        if ((options & SO_DONTROUTE) &&
            setsockopt(probe_fd, SOL_SOCKET, SO_DONTROUTE,
                       (char *) &on, sizeof(on)) < 0) {
            snmp_log_perror("SO_DONTROUTE");
            close(probe_fd);
            goto out;
        }
#ifdef SO_BINDTODEVICE
        if (device) {
            if (setsockopt(probe_fd, SOL_SOCKET, SO_BINDTODEVICE, device,
                           strlen(device) + 1) == -1)
                snmp_log_perror("WARNING: interface is ignored");
        }
#endif
        firsthop.sin6_port = htons(1025);
        if (connect(probe_fd, (struct sockaddr *) &firsthop,
                    sizeof(firsthop)) == -1) {
            snmp_log_perror("connect");
            close(probe_fd);
            goto out;
        }
        alen = sizeof(saddr);
        memset(&saddr, '\0', sizeof(saddr));
        if (getsockname(probe_fd, (struct sockaddr *) &saddr, &alen) == -1) {
            snmp_log_perror("getsockname");
            close(probe_fd);
            goto out;
        }
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
        saddr.sin6_len = sizeof(saddr);
#endif
        saddr.sin6_port = 0;
        close(probe_fd);
    } else {
        memset(&saddr, '\0', sizeof(struct sockaddr_in6));
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
        saddr.sin6_len = sizeof(saddr);
#endif
        saddr.sin6_family = AF_INET6;
#ifdef HAVE_GETADDRINFO
        {
            struct addrinfo hints, *sai = NULL;

            memset(&hints, 0, sizeof(hints));
            hints.ai_family = AF_INET6;
            hints.ai_flags = AI_NUMERICHOST;
            if (getaddrinfo(source, NULL, &hints, &sai) != 0 || !sai ||
                sai->ai_family != AF_INET6 || !sai->ai_addr ||
                sai->ai_addrlen < (socklen_t) sizeof(struct sockaddr_in6)) {
                if (sai)
                    freeaddrinfo(sai);
                snmp_log(LOG_ERR, "traceroute: unknown addr %s\n", source);
                goto out;
            }
            memcpy(&saddr.sin6_addr,
                   &((const struct sockaddr_in6 *) sai->ai_addr)->sin6_addr,
                   sizeof(saddr.sin6_addr));
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
            saddr.sin6_scope_id =
                ((const struct sockaddr_in6 *) sai->ai_addr)->sin6_scope_id;
#endif
            freeaddrinfo(sai);
        }
#else
        if (inet_pton(AF_INET6, source, &saddr.sin6_addr) <= 0) {
            snmp_log(LOG_ERR, "traceroute: unknown addr %s\n", source);
            goto out;
        }
#endif
        if (IN6_IS_ADDR_UNSPECIFIED(&saddr.sin6_addr) ||
            IN6_IS_ADDR_V4MAPPED(&saddr.sin6_addr)) {
            snmp_log(LOG_ERR, "traceroute: unknown addr %s\n", source);
            goto out;
        }
    }

    if (bind(sndsock, (struct sockaddr *) &saddr, sizeof(saddr)) < 0) {
        snmp_log_perror("traceroute: bind sending socket");
        goto out;
    }
    if (bind(icmp_sock, (struct sockaddr *) &saddr, sizeof(saddr)) < 0) {
        snmp_log_perror("traceroute: bind icmp6 socket");
        goto out;
    }

    DEBUGMSGTL(("traceRouteCtlTable",
                "traceroute6 to %s (%s), %lu hops max, %d byte packets\n",
                hostname,
                inet_ntop(AF_INET6, &to->sin6_addr, pa, sizeof(pa)) ? pa : "",
                item->traceRouteCtlMaxTtl, datalen));

    {
        struct traceRouteResultsTable_data *StorageResults;
        struct traceRouteHopsTable_data *current_temp = NULL;
        struct traceRouteHopsTable_data *current = NULL;
        unsigned long   index = 0;
        unsigned long   consecutive_failures = 0;
        int             max_failures_hit = 0;

        StorageResults = _traceRoute_get_results(item);
        if (StorageResults == NULL)
            goto out;

        for (ttl = item->traceRouteCtlInitialTtl;
             ttl <= item->traceRouteCtlMaxTtl; ++ttl) {
            struct in6_addr lastaddr;
            int             got_there = 0;
            int             unreachable = 0;
            int             hop_replied = 0;
            char            hop_addr[INET6_ADDRSTRLEN] = "";
            time_t          timep = 0;
            unsigned long   maxRtt = 0, minRtt = 0, averageRtt = 0, sumRtt = 0;
            unsigned long   responseProbe = 0, sumOfSquare = 0;

            memset(&lastaddr, 0, sizeof(lastaddr));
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
                current = _traceRoute_add_hop(item, ++index, &current_temp);
            } else {
                current = NULL;
            }

            for (probe = 0; probe < nprobes; ++probe) {
                int             cc = 0;
                struct timeval  t1, t2, deadline;
                unsigned long   Rtt = 0;
                int             probe_replied = 0;
                int             send_err = 0;
                char            probe_addr[INET6_ADDRSTRLEN] = "";

                memset(&from, 0, sizeof(from));
                netsnmp_get_monotonic_clock(&t1);
                deadline.tv_sec = t1.tv_sec + waittime;
                deadline.tv_usec = t1.tv_usec;
                StorageResults->traceRouteResultsCurProbeCount = probe + 1;
                errno = 0;
                if (send_probe_v6(++seq, (int) ttl, sendbuff, ident, NULL,
                                  sndsock, datalen, &whereto, hostname) < 0)
                    send_err = errno ? errno : EIO;

                while (!send_err &&
                       (cc = wait_for_reply_v6_until(icmp_sock, &from,
                                                     &deadline, packet)) != 0) {
                    netsnmp_get_monotonic_clock(&t2);
                    timep = time(NULL);
                    i = packet_ok_v6(packet, cc, &from, seq, ident, &whereto);
                    if (!i)
                        continue;

                    probe_replied = 1;
                    hop_replied = 1;
                    consecutive_failures = 0;
                    if (!inet_ntop(AF_INET6, &from.sin6_addr, probe_addr,
                                   sizeof(probe_addr)))
                        probe_addr[0] = '\0';
                    strlcpy(hop_addr, probe_addr, sizeof(hop_addr));

                    if (memcmp(&from.sin6_addr, &lastaddr,
                               sizeof(struct in6_addr))) {
                        memcpy(&lastaddr, &from.sin6_addr,
                               sizeof(struct in6_addr));
                    }

                    Rtt = deltaT(&t1, &t2);
                    responseProbe++;
                    if (responseProbe == 1) {
                        minRtt = Rtt;
                        maxRtt = Rtt;
                    } else {
                        if (Rtt < minRtt)
                            minRtt = Rtt;
                        if (Rtt > maxRtt)
                            maxRtt = Rtt;
                    }
                    sumRtt += Rtt;
                    averageRtt = (sumRtt + (responseProbe / 2)) /
                        responseProbe;
                    sumOfSquare =
                        _traceroute_add_sum_of_squares(sumOfSquare, Rtt);

                    if (i - 1 == ICMP6_DST_UNREACH_NOPORT) {
                        ++got_there;
                    } else if (i != -1) {
                        switch (i - 1) {
                        case ICMP6_DST_UNREACH_NOROUTE:
                        case ICMP6_DST_UNREACH_ADDR:
                        case ICMP6_DST_UNREACH_ADMIN:
                            ++unreachable;
                            break;
                        default:
                            break;
                        }
                    }
                    break;
                }
                if (!probe_replied && exiting)
                    break;
                if (!probe_replied) {
                    timep = time(NULL);
                    /* Do not wait for a reply if nothing has been sent. */
                    Rtt = send_err ? 0 : item->traceRouteCtlTimeOut * 1000UL;
                    consecutive_failures++;
                    _traceRoute_record_probe_history(item, ttl,
                                                     (unsigned long) (probe + 1),
                                                     0, NULL, Rtt,
                                                     send_err ? 3 : 4,
                                                     send_err ? send_err : 1,
                                                     timep);
                    if (item->traceRouteCtlMaxFailures > 0 &&
                        item->traceRouteCtlMaxFailures < 255 &&
                        consecutive_failures >=
                        item->traceRouteCtlMaxFailures) {
                        max_failures_hit = 1;
                    }
                } else {
                    _traceRoute_record_probe_history(item, ttl,
                                                     (unsigned long) (probe + 1),
                                                     2, probe_addr, Rtt, 1, 0,
                                                     timep);
                }

                if (current != NULL) {
                    SNMP_FREE(current->traceRouteHopsIpTgtAddress);
                    current->traceRouteHopsIpTgtAddress = strdup(hop_addr);
                    current->traceRouteHopsIpTgtAddressType =
                        (hop_replied && current->traceRouteHopsIpTgtAddress) ?
                        2 : 0;
                    current->traceRouteHopsIpTgtAddressLen =
                        current->traceRouteHopsIpTgtAddress ?
                        strlen(current->traceRouteHopsIpTgtAddress) : 0;
                    current->traceRouteHopsMinRtt = minRtt;
                    current->traceRouteHopsMaxRtt = maxRtt;
                    current->traceRouteHopsAverageRtt = averageRtt;
                    current->traceRouteHopsRttSumOfSquares = sumOfSquare;
                    current->traceRouteHopsSentProbes = probe + 1;
                    current->traceRouteHopsProbeResponses = responseProbe;
                    if (probe_replied) {
                        current->traceRouteHopsLastGoodProbe_time = timep;
                        _traceRoute_set_datetime(
                            &current->traceRouteHopsLastGoodProbe,
                            &current->traceRouteHopsLastGoodProbeLen, timep);
                    }
                }
                if (max_failures_hit || exiting)
                    break;
            }
            if (exiting)
                break;

            if (current != NULL && count != 0 && index >= 1 &&
                ((int) index > count ||
                 (old_HopsAddress[index - 1] &&
                  current->traceRouteHopsIpTgtAddress &&
                  strcmp(old_HopsAddress[index - 1],
                         current->traceRouteHopsIpTgtAddress) != 0))) {
                flag = 1;
            }

            if (got_there || (unreachable > 0 && unreachable >= nprobes - 1) ||
                max_failures_hit || ttl == item->traceRouteCtlMaxTtl) {
                if (current != NULL && count != 0 && (int) index < count)
                    flag = 1;
                if (!exiting) {
                    completed = 1;
                    _traceRoute_record_outcome(item, StorageResults, got_there,
                                               timep);
                }
                break;
            }
        }

        if (!exiting && flag == 1 &&
            (_traceRoute_trap_bits(item) &
             TRACEROUTETRAPGENERATION_PATHCHANGE) != 0) {
            DEBUGMSGTL(("traceRouteCtlTable", "path changed!\n"));
            send_traceRoute_trap(item, traceRoutePathChange,
                                 OID_LENGTH(traceRoutePathChange));
        }
    }

out:
    if (!completed && !exiting)
        _traceRoute_record_outcome(item, _traceRoute_get_results(item), 0,
                                   time(NULL));
    free(source);
    for (k = 0; k < count; k++)
        free(old_HopsAddress[k]);
    free(sendbuff);
    if (sndsock >= 0)
        close(sndsock);
    if (icmp_sock >= 0)
        close(icmp_sock);
    free(hostname);
}
#endif /* NETSNMP_ENABLE_IPV6 */

void
run_traceRoute(unsigned int clientreg, void *clientarg)
{
    struct traceRouteCtlTable_data *item = clientarg;
    int             stop_rearm = 0;

    if (!item || exiting || item->in_progress)
        return;

    if (clientreg != 0 && item->timer_id == clientreg)
        item->timer_id = 0;
    else if (item->traceRouteCtlFrequency == 0)
        item->timer_id = 0;

    if (clientreg != 0 &&
        (item->traceRouteCtlRowStatus != RS_ACTIVE ||
         item->traceRouteCtlAdminStatus != 1))
        return;

    item->in_progress = 1;
    _traceroute_active++;

    if (item->traceRouteCtlInitialTtl > item->traceRouteCtlMaxTtl) {
        DEBUGMSGTL(("traceRouteCtlTable",
                    "first ttl (%lu) may not be greater than max ttl (%lu)\n",
                    item->traceRouteCtlInitialTtl,
                    item->traceRouteCtlMaxTtl));
        _traceRoute_record_outcome(item, _traceRoute_get_results(item), 0,
                                   time(NULL));
        modify_trResultsOper(item, 3);
        _traceroute_active--;
        item->in_progress = 0;
        return;
    }

    switch (item->traceRouteCtlTargetAddressType) {
    case 1:
        run_traceRoute_ipv4(item);
        break;
    case 16: {
#ifdef HAVE_GETADDRINFO
        struct addrinfo *ai;
        int             family;

#ifdef NETSNMP_ENABLE_IPV6
        family = AF_UNSPEC;
#else
        family = AF_INET;
#endif
        ai = (item->traceRouteCtlTargetAddress &&
              item->traceRouteCtlTargetAddress[0] != '\0') ?
            host_serv_tr(item->traceRouteCtlTargetAddress, NULL, family, 0) :
            NULL;
        if (ai && ai->ai_family == AF_INET) {
            freeaddrinfo(ai);
            run_traceRoute_ipv4(item);
        }
#ifdef NETSNMP_ENABLE_IPV6
        else if (ai && ai->ai_family == AF_INET6) {
            freeaddrinfo(ai);
            run_traceRoute_ipv6(item);
        }
#endif
        else {
            if (ai)
                freeaddrinfo(ai);
            DEBUGMSGTL(("traceRouteCtlTable", "unknown host %s\n",
                        item->traceRouteCtlTargetAddress ?
                        item->traceRouteCtlTargetAddress : ""));
            _traceRoute_record_outcome(item, _traceRoute_get_results(item), 0,
                                       time(NULL));
        }
#else
        DEBUGMSGTL(("traceRouteCtlTable", "unknown host %s\n",
                    item->traceRouteCtlTargetAddress ?
                    item->traceRouteCtlTargetAddress : ""));
        _traceRoute_record_outcome(item, _traceRoute_get_results(item), 0,
                                   time(NULL));
#endif
        break;
    }
#ifdef NETSNMP_ENABLE_IPV6
    case 2:
        run_traceRoute_ipv6(item);
        break;
#endif
    default:
        _traceRoute_record_outcome(item, _traceRoute_get_results(item), 0,
                                   time(NULL));
        modify_trResultsOper(item, 3);
        stop_rearm = 1;
        break;
    }

    if (item->traceRouteCtlFrequency == 0)
        modify_trResultsOper(item, 3);
    _traceroute_active--;
    item->in_progress = 0;
    if (!stop_rearm && clientreg != 0 && !exiting &&
        item->traceRouteCtlFrequency != 0 &&
        item->traceRouteCtlRowStatus == RS_ACTIVE &&
        item->traceRouteCtlAdminStatus == 1 && item->timer_id == 0) {
        item->timer_id =
            snmp_alarm_register(item->traceRouteCtlFrequency, 0,
                                run_traceRoute, item);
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

static u_int32_t
_traceroute_checksum_accum(u_int32_t sum, const void *addr, int len)
{
    const u_char   *p = (const u_char *) addr;

    while (len > 1) {
        u_short         word;

        memcpy(&word, p, sizeof(word));
        sum += word;
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        u_short         last = 0;

        memcpy(&last, p, 1);
        sum += last;
    }
    return sum;
}

static u_short
_traceroute_checksum_fold(u_int32_t sum)
{
    sum = (sum >> 16) + (sum & 0xffffU);
    sum += (sum >> 16);
    return (u_short) ~sum;
}

#ifdef __linux__
/*
 * Linux does not fragment packets that include an IP header.
 */
static int
_traceroute_send_fragments(int sndsock, const struct ip *outip, int ip_len,
                           int packlen, const struct sockaddr_in *whereto)
{
    int             data_len = packlen - ip_len;
    int             mtu = 0, max_len, off, frag_len, fd, ret = -1;
    int             dontroute = 0, save_errno = 0;
    socklen_t       len = sizeof(mtu), optlen = sizeof(dontroute);
    struct sockaddr_in src, dst;
    u_char         *buf;
    struct ip      *ip;

    if (ip_len != (int) sizeof(*outip) || (outip->ip_hl << 2) != ip_len ||
        data_len <= 0) {
        errno = EINVAL;
        return -1;
    }

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    if (getsockopt(sndsock, SOL_SOCKET, SO_DONTROUTE,
                   &dontroute, &optlen) == 0 && dontroute) {
        int one = 1;

        NETSNMP_IGNORE_RESULT(setsockopt(fd, SOL_SOCKET, SO_DONTROUTE,
                                         &one, sizeof(one)));
    }
    memset(&src, 0, sizeof(src));
    setsin(&src, outip->ip_src.s_addr);
    dst = *whereto;
    if (dst.sin_port == 0)
        dst.sin_port = htons(33434);
    if ((outip->ip_src.s_addr != htonl(INADDR_ANY) &&
         bind(fd, (struct sockaddr *) &src, sizeof(src)) < 0) ||
        connect(fd, (const struct sockaddr *) &dst, sizeof(dst)) < 0 ||
        getsockopt(fd, IPPROTO_IP, IP_MTU, &mtu, &len) < 0)
        mtu = 0;
    close(fd);
    /* The length of all fragments but the last must be a multiple of 8. */
    if (mtu > MAXPACKET)
        mtu = MAXPACKET;
    max_len = (mtu - ip_len) & ~7;
    if (max_len < 8) {
        errno = EMSGSIZE;
        return -1;
    }
    buf = malloc(ip_len + max_len);
    if (!buf)
        return -1;
    ip = (struct ip *) buf;
    memcpy(buf, outip, ip_len);
    if (ip->ip_id == 0)
        ip->ip_id = htons(1);
    for (off = 0; off < data_len; off += frag_len) {
        ssize_t n;

        frag_len = data_len - off;
        if (frag_len > max_len)
            frag_len = max_len;
        memcpy(buf + ip_len, (const u_char *) outip + ip_len + off, frag_len);
        ip->ip_len = htons((u_short) (ip_len + frag_len));
        ip->ip_off = htons((u_short) ((off >> 3) |
                                      (off + frag_len < data_len ? IP_MF : 0)));
        /* The kernel calculates the header checksum. */
        n = sendto(sndsock, buf, ip_len + frag_len, 0,
                   (const struct sockaddr *) whereto, sizeof(*whereto));
        if (n < 0 || n != ip_len + frag_len) {
            save_errno = n < 0 ? errno : EMSGSIZE;
            goto out;
        }
    }
    ret = packlen;

out:
    free(buf);
    if (ret < 0)
        errno = save_errno;
    return ret;
}
#endif /* __linux__ */

int
send_probe(struct sockaddr_in *whereto, int seq, int ttl,
           struct timeval *tp, struct ip *outip,
           struct udphdr *outudp, int packlen, int optlen,
           char *hostname, u_short ident, int sndsock, u_short port,
           struct outdata *outdata)
{
    u_char          pseudo[12];
    struct outdata  tmp_od;
    int             cc = 0;
    int             ip_len;
    int             udp_len;
    u_int32_t       sum;

    if (!whereto || !tp || !outip || !outudp || !outdata ||
        sndsock < 0 || optlen < 0 ||
        optlen > INT_MAX - (int) sizeof(*outip)) {
        errno = EINVAL;
        return -1;
    }

    ip_len = (int) sizeof(*outip) + optlen;
    if (packlen <= ip_len || packlen > MAXPACKET ||
        packlen - ip_len < (int) sizeof(*outudp) + (int) sizeof(*outdata)) {
        errno = EINVAL;
        return -1;
    }
    udp_len = packlen - ip_len;

    outip->ip_ttl = ttl;
#ifndef __hpux
    outip->ip_id = htons((u_short) (1U + (((unsigned) ident +
                                           (unsigned) seq) % 65535U)));
#endif
    outip->ip_sum = 0;
    outip->ip_sum = in_checksum((u_short *) outip, ip_len);
    if (outip->ip_sum == 0)
        outip->ip_sum = 0xffff;

    memset(&tmp_od, 0, sizeof(tmp_od));
    tmp_od.seq = (u_char) seq;
    tmp_od.ttl = (u_char) ttl;
    tmp_od.tv = *tp;
    memcpy(outdata, &tmp_od, sizeof(tmp_od));

    outudp->uh_dport = htons((u_short) ((unsigned) port + (unsigned) seq));
    outudp->uh_sum = 0;

    memcpy(&pseudo[0], &outip->ip_src, 4);
    memcpy(&pseudo[4], &outip->ip_dst, 4);
    pseudo[8] = 0;
    pseudo[9] = outip->ip_p;
    memcpy(&pseudo[10], &outudp->uh_ulen, 2);
    sum = _traceroute_checksum_accum(0, pseudo, sizeof(pseudo));
    sum = _traceroute_checksum_accum(sum, outudp, udp_len);
    outudp->uh_sum = _traceroute_checksum_fold(sum);
    if (outudp->uh_sum == 0)
        outudp->uh_sum = 0xffff;

#if (!defined(IP_HDRINCL) || defined(__hpux)) && defined(IP_TTL)
    if (setsockopt(sndsock, IPPROTO_IP, IP_TTL,
                   (char *) &ttl, sizeof(ttl)) < 0) {
        int save_errno = errno;

        snmp_log_perror("traceroute: setsockopt IP_TTL");
        errno = save_errno;
        return -1;
    }
#endif

#ifdef __hpux
    cc = sendto(sndsock, (char *) outudp,
                packlen - (sizeof(*outip) + optlen), 0,
                (struct sockaddr *) whereto, sizeof(*whereto));
    if (cc > 0)
        cc += sizeof(*outip) + optlen;
#else
    cc = sendto(sndsock, (char *) outip,
                packlen, 0, (struct sockaddr *) whereto, sizeof(*whereto));
#ifdef __linux__
    if (cc < 0 && errno == EMSGSIZE && !(ntohs(outip->ip_off) & IP_DF))
        cc = _traceroute_send_fragments(sndsock, outip, ip_len, packlen,
                                        whereto);
#endif
#endif
    if (cc < 0 || cc != packlen) {
        int             save_errno = cc < 0 ? errno : EMSGSIZE;

        if (cc < 0)
            snmp_log_perror("traceroute: sendto");
        DEBUGMSGTL(("traceRouteCtlTable", "wrote %s %d chars, ret=%d\n",
                    hostname ? hostname : "", packlen, cc));
        errno = save_errno;
        return -1;
    }
    return 0;
}

#ifdef NETSNMP_ENABLE_IPV6
int
send_probe_v6(int seq, int ttl, char *sendbuff, pid_t ident,
              struct timezone *tz, int sndsock, int datalen,
              struct sockaddr_in6 *whereto, char *hostname)
{
    struct pkt_format pkt_tmp;
    int             i = 0;
    int             tries = 0;

    (void) tz;
    if (!sendbuff || !whereto || sndsock < 0 ||
        datalen < (int) sizeof(struct pkt_format)) {
        errno = EINVAL;
        return -1;
    }

    memset(&pkt_tmp, 0, sizeof(pkt_tmp));
    pkt_tmp.ident = htonl((u_int32_t) ident);
    pkt_tmp.seq = htonl((u_int32_t) seq);
    netsnmp_get_monotonic_clock(&pkt_tmp.tv);
    memcpy(sendbuff, &pkt_tmp, sizeof(pkt_tmp));

    i = setsockopt(sndsock, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl,
                   sizeof(int));
    if (i < 0) {
        int save_errno = errno;

        snmp_log_perror("traceroute: setsockopt IPV6_UNICAST_HOPS");
        errno = save_errno;
        return -1;
    }

    do {
        i = sendto(sndsock, sendbuff, datalen, 0,
                   (struct sockaddr *) whereto,
                   sizeof(struct sockaddr_in6));
    } while (i < 0 && errno == ECONNREFUSED && ++tries < 5);

    if (i < 0 || i != datalen) {
        int             save_errno = i < 0 ? errno : EMSGSIZE;

        if (i < 0)
            snmp_log_perror("traceroute: sendto");
        DEBUGMSGTL(("traceRouteCtlTable", "wrote %s %d chars, ret=%d\n",
                    hostname ? hostname : "", datalen, i));
        errno = save_errno;
        return -1;
    }
    return 0;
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

static int
_traceroute_packet_ok(u_char * buf, int cc, struct sockaddr_in *from,
                      int seq, u_short ident, int pmtu NETSNMP_ATTRIBUTE_UNUSED,
                      u_short port, const struct sockaddr_in *to)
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
        type == ICMP_UNREACH) {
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
            (!to || hip.ip_dst.s_addr == to->sin_addr.s_addr) &&
            up.uh_sport == htons(ident) &&
            up.uh_dport == htons((u_short) ((unsigned) port + (unsigned) seq)))
            return (type == ICMP_TIMXCEED ? -1 : code + 1);
    }

    return (0);
}

int
packet_ok(u_char * buf, int cc, struct sockaddr_in *from,
          int seq, u_short ident, int pmtu NETSNMP_ATTRIBUTE_UNUSED,
          u_short port)
{
    return _traceroute_packet_ok(buf, cc, from, seq, ident, pmtu, port, NULL);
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
    return _traceroute_checksum_fold(
        _traceroute_checksum_accum(0, addr, len));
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


/*
 * Converts a source address into binary format. The probes are sent through
 * a raw socket and hence the kernel does not verify the source address. Only
 * accept addresses that have been assigned to this host.
 */
int
traceRoute_check_source(const char *source, struct in_addr *addr)
{
    struct sockaddr_in sin;
    socklen_t       len = sizeof(sin);
    int             fd, ret = -1;

    if (!source || !addr)
        return -1;
    memset(&sin, 0, sizeof(sin));
    if (inet_pton(AF_INET, source, addr) <= 0 ||
        addr->s_addr == htonl(INADDR_ANY) ||
        IN_MULTICAST(ntohl(addr->s_addr)))
        return -1;
    setsin(&sin, addr->s_addr);
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    /* bind() accepts broadcast addresses but connect() does not. */
    if (bind(fd, (struct sockaddr *) &sin, sizeof(sin)) == 0 &&
        getsockname(fd, (struct sockaddr *) &sin, &len) == 0 &&
        connect(fd, (struct sockaddr *) &sin, sizeof(sin)) == 0)
        ret = 0;
    close(fd);
    return ret;
}

struct hostinfo *
gethostinfo(char *hostname)
{
    int             n;
    struct hostent *hp = NULL;
    struct hostinfo *hi = NULL;
    char          **p = NULL;
    u_int32_t       addr, *ap = NULL;

    if (!hostname || !*hostname || strlen(hostname) > 255) {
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
#ifdef HAVE_GETADDRINFO
    struct addrinfo hints, *res = NULL;

    memset(&hints, '\0', sizeof(struct addrinfo));
    hints.ai_flags = AI_CANONNAME;
    hints.ai_family = family;
    hints.ai_socktype = socktype;

    if (netsnmp_getaddrinfo(host, serv, &hints, &res) != 0)
        return NULL;

    return res;
#else
    (void) host;
    (void) serv;
    (void) family;
    (void) socktype;
    return NULL;
#endif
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
int
findsaddr(const struct sockaddr_in *to, struct sockaddr_in *from,
          int options, char **errbuf)
{
    int             fd;
    socklen_t       alen;
    struct sockaddr_in dst, local;

    if (errbuf)
        *errbuf = NULL;
    if (!to || !from) {
        if (errbuf)
            *errbuf = strdup("invalid arguments");
        return -1;
    }

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        if (errbuf)
            *errbuf = strdup(strerror(errno));
        return -1;
    }

    if (options & SO_DONTROUTE) {
        int             on = 1;

        if (setsockopt(fd, SOL_SOCKET, SO_DONTROUTE,
                       (char *) &on, sizeof(on)) < 0) {
            if (errbuf)
                *errbuf = strdup(strerror(errno));
            close(fd);
            return -1;
        }
    }

    dst = *to;
    dst.sin_family = AF_INET;
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
    dst.sin_len = sizeof(dst);
#endif
    if (dst.sin_port == 0)
        dst.sin_port = htons(33434);
    if (connect(fd, (const struct sockaddr *) &dst, sizeof(dst)) < 0) {
        if (errbuf)
            *errbuf = strdup(strerror(errno));
        close(fd);
        return -1;
    }

    alen = sizeof(local);
    memset(&local, 0, sizeof(local));
    if (getsockname(fd, (struct sockaddr *) &local, &alen) < 0) {
        if (errbuf)
            *errbuf = strdup(strerror(errno));
        close(fd);
        return -1;
    }
    close(fd);
    setsin(from, local.sin_addr.s_addr);
    return 0;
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
    const char *ptr, *ifend;
    size_t step;
    struct sockaddr_in sin;
    struct ifaddrlist *al;
    struct ifconf   ifc;
    struct ifreq    ibuf[(32 * 1024) / sizeof(struct ifreq)], cur_ifr, ifr;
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

    {
        int ioctl_rc = ioctl(fd, SIOCGIFCONF, (char *) &ifc);

        if (ioctl_rc < 0 || ifc.ifc_len < (int) sizeof(struct ifreq)) {
            if (ioctl_rc < 0 && errno == EINVAL)
                snprintf(errbuf, errbuf_len,
                         "SIOCGIFCONF: ifreq struct too small (%d bytes)",
                         (int)sizeof(ibuf));
            else if (ioctl_rc < 0)
                snprintf(errbuf, errbuf_len, "SIOCGIFCONF: %s",
                         strerror(errno));
            else
                snprintf(errbuf, errbuf_len,
                         "SIOCGIFCONF: response too small (%d bytes)",
                         ifc.ifc_len);
            (void) close(fd);
            return (-1);
        }
    }
    if (ifc.ifc_len > (int) sizeof(ibuf))
        ifc.ifc_len = (int) sizeof(ibuf);
    ptr = (const char *) ibuf;
    ifend = ptr + ifc.ifc_len;

    al = tr_ifaddrlist;
    nipaddr = 0;
    for (; (size_t) (ifend - ptr) >= sizeof(cur_ifr); ptr += step) {
        memcpy(&cur_ifr, ptr, sizeof(cur_ifr));
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
        {
            size_t slen = cur_ifr.ifr_addr.sa_len;

            step = sizeof(cur_ifr.ifr_name) + slen;
            if (step < sizeof(cur_ifr))
                step = sizeof(cur_ifr);
            if ((size_t) (ifend - ptr) < step)
                break;
            if (cur_ifr.ifr_addr.sa_family != AF_INET)
                continue;
        }
#else
        step = sizeof(cur_ifr);
#endif
        /*
         * Need a template to preserve address info that is
         * used below to locate the next entry.  (Otherwise,
         * SIOCGIFFLAGS stomps over it because the requests
         * are returned in a union.)
         */
        memset(&ifr, 0, sizeof(ifr));
        memcpy(ifr.ifr_name, cur_ifr.ifr_name, sizeof(ifr.ifr_name));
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
        memcpy(&sin, &ifr.ifr_addr, sizeof(sin));
        al->addr = sin.sin_addr.s_addr;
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
