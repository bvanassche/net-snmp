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

#include <ctype.h>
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

static char *
_expOConf_read_oid(char *line, oid *buf, size_t *len, int *errp)
{
    char *tok;
    void *vp = buf;

    if (!line) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    tok = skip_white(line);
    if (!tok || !*tok) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    memset(buf, 0, MAX_OID_LEN * sizeof(oid));
    *len = MAX_OID_LEN;
    line = read_config_read_data(ASN_OBJECT_ID, tok, &vp, len);
    if (*len == 0 &&
        !(strncmp(tok, "NULL", 4) == 0 &&
          (tok[4] == '\0' || isspace((unsigned char)tok[4])))) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    return line;
}

static char *
_parse_expOCols_checked(char *line, struct expObject *entry, int *errp)
{
    unsigned int tmp = 0;
    int          local_err = 0;

    if (!errp)
        errp = &local_err;
    *errp = 0;
    line = _expOConf_read_oid(line, entry->expObjectID,
                              &entry->expObjectID_len, errp);
    if (*errp)
        return NULL;

    line = expObject_read_uint(line, &tmp, errp);
    if (*errp)
        return NULL;
    if (tmp >= EXPSAMPLETYPE_ABSOLUTE && tmp <= EXPSAMPLETYPE_CHANGED)
        entry->expObjectSampleType = tmp;
    else
        entry->expObjectSampleType = EXPSAMPLETYPE_ABSOLUTE;

    line = _expOConf_read_oid(line, entry->expObjDeltaD,
                              &entry->expObjDeltaD_len, errp);
    if (*errp)
        return NULL;

    line = expObject_read_uint(line, &tmp, errp);
    if (*errp)
        return NULL;
    if (tmp >= EXPDISCID_TIMETICKS && tmp <= EXPDISCID_DATETIME)
        entry->expObjDiscontinuityType = tmp;
    else
        entry->expObjDiscontinuityType = EXPDISCID_TIMETICKS;

    line = _expOConf_read_oid(line, entry->expObjCond,
                              &entry->expObjCond_len, errp);
    if (*errp)
        return NULL;

    line = expObject_read_uint(line, &tmp, errp);
    if (*errp)
        return NULL;
    entry->flags |= (tmp & (EXP_OBJ_FLAG_OWILD | EXP_OBJ_FLAG_DWILD |
                            EXP_OBJ_FLAG_CWILD | EXP_OBJ_FLAG_PREFIX |
                            EXP_OBJ_FLAG_ACTIVE));
    expObject_update_ddisc_flag(entry);

    return line;
}

char *
_parse_expOCols( char *line, struct expObject *entry )
{
    return _parse_expOCols_checked(line, entry, NULL);
}


void
parse_expOTable(const char *token, char *line)
{
    char         owner[EXP_STR1_LEN+1];
    char         oname[EXP_STR1_LEN+1];
    unsigned int idx = 0;
    netsnmp_tdata_row *row;
    struct expObject *entry;
    int          err = 0;

    DEBUGMSGTL(("disman:expr:conf", "Parsing mteObjectTable config...  "));

    if (!line)
        return;

    /*
     * Read in the index information for this entry
     *  and create a (non-fixed) data structure for it.
     */
    memset( owner, 0, sizeof(owner));
    memset( oname, 0, sizeof(oname));
    if (expObject_read_str(&line, owner, sizeof(owner)) <= 0 ||
        expObject_read_str(&line, oname, sizeof(oname)) <= 0 ||
        !line || oname[0] == '\0')
        return;
    if (strcmp(owner, "snmpd.conf") == 0 || strcmp(owner, "_snmpd") == 0) {
        config_perror("reserved expExpressionOwner");
        return;
    }
    line = expObject_read_uint(line, &idx, &err);
    if (err || !line || idx < 1)
        return;
    row = expObject_createRow(owner, oname, idx, 0);
    if (!row || !row->data)
        return;
    entry = (struct expObject *)row->data;

    DEBUGMSG(("disman:expr:conf", "(%s, %s, %u) ", owner, oname, idx));
    
    /*
     * Read in the accessible column values.
     */
    line = _parse_expOCols_checked(line, entry, &err);
    if (err || (line && (line = skip_white(line)) != NULL && *line != '\0')) {
        config_perror("invalid _expOTable entry");
        expObject_removeEntry(row);
        return;
    }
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
