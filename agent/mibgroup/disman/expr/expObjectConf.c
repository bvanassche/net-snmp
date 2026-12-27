/*
 * DisMan Expression MIB:
 *    Implementation of the object table configuration handling.
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include "utilities/iquery.h"
#include "disman/expr/expObject.h"
#include "disman/expr/expObjectConf.h"

#include <limits.h>

netsnmp_feature_require(iquery);
netsnmp_feature_require(snmpd_unregister_config_handler);

static int _expObjectConf_init;
/* Initializes the expObjectConf module */
void
init_expObjectConf(void)
{
    init_expObject_table_data();
    if (_expObjectConf_init)
        return;
    _expObjectConf_init = 1;

    /*
     * Register config handler for persistent storage
     *     of dynamically configured entries.
     */
    snmpd_register_config_handler("_expOTable", parse_expOTable, NULL, NULL);

    /*
     * Register to save (non-fixed) entries when the agent shuts down
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_expOTable, NULL);
}

void
shutdown_expObjectConf(void)
{
    if (!_expObjectConf_init)
        return;
    _expObjectConf_init = 0;
    snmpd_unregister_config_handler("_expOTable");
    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                             store_expOTable, NULL, 1);
    expObject_cleanup_table();
}



/* ================================================
 *
 *  Handlers for loading/storing persistent expression entries
 *
 * ================================================ */

char *
_parse_expOCols( char *line, struct expObject *entry )
{
    void  *vp;
    unsigned int tmp = 0;

    if (line) {
        vp   = entry->expObjectID;
        entry->expObjectID_len = MAX_OID_LEN;
        line = read_config_read_data(ASN_OBJECT_ID, line, &vp,
                                    &entry->expObjectID_len);
    }

    if (line) {
        tmp = 0;
        line = read_config_read_data(ASN_UNSIGNED, line, &tmp, NULL);
        if (tmp >= EXPSAMPLETYPE_ABSOLUTE && tmp <= EXPSAMPLETYPE_CHANGED)
            entry->expObjectSampleType = tmp;
        else
            entry->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;
    }

    if (line) {
        vp   = entry->expObjDeltaD;
        entry->expObjDeltaD_len = MAX_OID_LEN;
        line = read_config_read_data(ASN_OBJECT_ID, line, &vp,
                                    &entry->expObjDeltaD_len);
    }

    if (line) {
        tmp = 0;
        line = read_config_read_data(ASN_UNSIGNED, line, &tmp, NULL);
        if (tmp >= EXPDISCID_TIMETICKS && tmp <= EXPDISCID_DATETIME)
            entry->expObjDiscontinuityType = tmp;
        else
            entry->expObjDiscontinuityType = EXPDISCID_TIMETICKS;
    }

    if (line) {
        vp   = entry->expObjCond;
        entry->expObjCond_len = MAX_OID_LEN;
        line = read_config_read_data(ASN_OBJECT_ID, line, &vp,
                                    &entry->expObjCond_len);
    }

    if (line) {
        tmp = 0;
        line = read_config_read_data(ASN_UNSIGNED, line, &tmp, NULL);
        entry->flags |= (tmp & (EXP_OBJ_FLAG_OWILD | EXP_OBJ_FLAG_DWILD |
                                EXP_OBJ_FLAG_CWILD | EXP_OBJ_FLAG_PREFIX |
                                EXP_OBJ_FLAG_ACTIVE));
    }
    expObject_update_ddisc_flag(entry);

    return line;
}


void
parse_expOTable(const char *token, char *line)
{
    char   owner[EXP_STR1_LEN+1];
    char   oname[EXP_STR1_LEN+1];
    u_long idx = 0;
    void  *vp;
    size_t len;
    struct expObject *entry;

    DEBUGMSGTL(("disman:expr:conf", "Parsing mteObjectTable config...  "));

    if (!line)
        return;

    /*
     * Read in the index information for this entry
     *  and create a (non-fixed) data structure for it.
     */
    memset( owner, 0, sizeof(owner));
    memset( oname, 0, sizeof(oname));
    len   = sizeof(owner); vp = owner;
    line  = read_config_read_data(ASN_OCTET_STR, line, &vp,  &len);
    len   = sizeof(oname); vp = oname;
    line  = read_config_read_data(ASN_OCTET_STR, line, &vp,  &len);
    line  = read_config_read_data_ulong(ASN_UNSIGNED, line, &idx);
    if (!line || oname[0] == '\0' || idx < 1
#if ULONG_MAX > 0xffffffffUL
        || idx > 0xffffffffUL
#endif
        )
        return;
    entry = expObject_createEntry( owner, oname, idx, 0 );
    if (!entry)
        return;

    DEBUGMSG(("disman:expr:conf", "(%s, %s, %lu) ", owner, oname, idx));
    
    /*
     * Read in the accessible column values.
     */
    line = _parse_expOCols( line, entry );
    /*
     * XXX - Will need to read in the 'iquery' access information
     */
    entry->flags |= EXP_OBJ_FLAG_VALID;

    DEBUGMSG(("disman:expr:conf", "\n"));
}


static char *
_format_expOTable(void *ctx, char *buf, size_t len)
{
    struct expObject *entry = ctx;
    const char       *const end = buf + len;
    char             *cptr, *cp;
    void             *vp;
    size_t            tint;
    int               n;

    n = snprintf(buf, len, "_expOTable ");
    if (n < 0 || (size_t) n >= len)
        return NULL;
    cptr = buf + n;

    cp   = entry->expOwner;          tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr, end - cptr,
                                   &cp, &tint);
    cp   = entry->expName;           tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         entry->expObjectIndex);

    /*
     * ... and column values.
     */
    vp   = entry->expObjectID;
    tint = entry->expObjectID_len;
    cptr = read_config_store_data2(ASN_OBJECT_ID, cptr,
                                   cptr ? end - cptr : 0, &vp, &tint);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)entry->expObjectSampleType);

    vp   = entry->expObjDeltaD;
    tint = entry->expObjDeltaD_len;
    cptr = read_config_store_data2(ASN_OBJECT_ID, cptr,
                                   cptr ? end - cptr : 0, &vp, &tint);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)entry->expObjDiscontinuityType);

    vp   = entry->expObjCond;
    tint = entry->expObjCond_len;
    cptr = read_config_store_data2(ASN_OBJECT_ID, cptr,
                                   cptr ? end - cptr : 0, &vp, &tint);

    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)entry->flags);

    return cptr;
}

int
store_expOTable(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_tdata_row    *row;
    struct expObject *entry;


    DEBUGMSGTL(("disman:expr:conf", "Storing expObjectTable config:\n"));

    if (!expObject_table_data)
        return SNMPERR_SUCCESS;

    for (row = netsnmp_tdata_row_first( expObject_table_data );
         row;
         row = netsnmp_tdata_row_next( expObject_table_data, row )) {

        /*
         * Skip entries that were set up via static config directives
         */
        entry = (struct expObject *)netsnmp_tdata_row_entry( row );
        if (!entry || (entry->flags & EXP_OBJ_FLAG_FIXED) ||
            !(entry->flags & EXP_OBJ_FLAG_VALID))
            continue;

        DEBUGMSGTL(("disman:expr:conf", "  Storing (%s %s %lu)\n",
                    entry->expOwner, entry->expName, entry->expObjectIndex));

        /*
         * Save the basic expObject entry
         */
        snmpd_store_config_formatted("store_expOTable",
                                     _format_expOTable, entry);
    }

    DEBUGMSGTL(("disman:expr:conf", "  done.\n"));
    return SNMPERR_SUCCESS;
}
