/*
 * DisMan Event MIB:
 *     Implementation of the object table configure handling
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/agent_callbacks.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include "utilities/iquery.h"
#include "disman/event/mteObjects.h"
#include "disman/event/mteObjectsConf.h"

netsnmp_feature_require(iquery);
netsnmp_feature_require(snmpd_unregister_config_handler);

static int _mteObjectsConf_init;

/** Initializes the mteObjectsConf module */
void
init_mteObjectsConf(void)
{
    init_objects_table_data();
    if (_mteObjectsConf_init)
        return;
    _mteObjectsConf_init = 1;

    /*
     * Register config handlers for current and previous style
     *   persistent configuration directives
     */
    snmpd_register_config_handler("_mteOTable",
                                   parse_mteOTable, NULL, NULL);
    snmpd_register_config_handler("mteObjectsTable",
                                   parse_mteOTable, NULL, NULL);
    /*
     * Register to save (non-fixed) entries when the agent shuts down
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_mteOTable, NULL);
    snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                           SNMPD_CALLBACK_PRE_UPDATE_CONFIG,
                           clear_mteOTable, NULL);
}

void
shutdown_mteObjectsConf(void)
{
    if (!_mteObjectsConf_init)
        return;
    _mteObjectsConf_init = 0;

    snmpd_unregister_config_handler("_mteOTable");
    snmpd_unregister_config_handler("mteObjectsTable");

    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                             store_mteOTable, NULL, 1);
    snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                             SNMPD_CALLBACK_PRE_UPDATE_CONFIG,
                             clear_mteOTable, NULL, 1);
    mteObjects_cleanup_table();
}


void
parse_mteOTable(const char *token, char *line)
{
    char              owner[MTE_STR1_LEN+1];
    char              oname[MTE_STR1_LEN+1];
    unsigned int      index = 0;
    unsigned int      tmpint = 0;
    struct mteObject  tmp;
    netsnmp_tdata_row *row;
    struct mteObject  *entry;
    int               is_legacy = (strcasecmp(token, "mteObjectsTable") == 0);

    DEBUGMSGTL(("disman:event:conf", "Parsing mteObjectTable config...  "));

    /*
     * Read in the index information for this entry.
     */
    memset(owner, 0, sizeof(owner));
    memset(oname, 0, sizeof(oname));
    if (mteObjects_read_str(&line, owner, sizeof(owner)) <= 0 ||
        mteObjects_read_str(&line, oname, sizeof(oname)) <= 0 ||
        !mteObjects_read_uint(&line, &index) || oname[0] == '\0' ||
        index == 0) {
        config_perror("invalid mteObjectsTable index");
        return;
    }

    DEBUGMSG(("disman:event:conf", "(%s, %s, %u) ", owner, oname, index));

    memset(&tmp, 0, sizeof(tmp));
    if (!mteObjects_read_oid(&line, tmp.mteObjectID, &tmp.mteObjectID_len, 0)) {
        config_perror("invalid mteObjectsID");
        return;
    }

    if (is_legacy) {
        /*
         * The previous Event-MIB implementation saved
         *   these fields as separate (integer) values
         * Accept this (for backwards compatibility)
         */
        if (!mteObjects_read_uint(&line, &tmpint)) {
            config_perror("invalid mteObjectsIDWildcard");
            return;
        }
        if (tmpint == TV_TRUE)
            tmp.flags |= MTE_OBJECT_FLAG_WILD;
        if (!mteObjects_read_uint(&line, &tmpint)) {
            config_perror("invalid mteObjectsEntryStatus");
            return;
        }
        if (tmpint == RS_ACTIVE)
            tmp.flags |= MTE_OBJECT_FLAG_ACTIVE;
        if (line && (line = skip_white(line)) != NULL && *line != '\0') {
            config_perror("invalid trailing data in mteObjectsTable");
            return;
        }
        tmp.flags |= MTE_OBJECT_FLAG_DEF_SESSION;
    } else {
        /*
         * This implementation saves the (relevant) flag bits directly
         */
        if (!mteObjects_read_uint(&line, &tmpint)) {
            config_perror("invalid mteObjects flags");
            return;
        }
        if (tmpint & MTE_OBJECT_FLAG_WILD)
            tmp.flags |= MTE_OBJECT_FLAG_WILD;
        if (tmpint & MTE_OBJECT_FLAG_ACTIVE)
            tmp.flags |= MTE_OBJECT_FLAG_ACTIVE;
        if (!line || !*line)
            tmp.flags |= MTE_OBJECT_FLAG_DEF_SESSION;
        else {
            line = netsnmp_iquery_parse_session(line, &tmp.session, &tmp.flags,
                                                MTE_OBJECT_FLAG_OWN_SESSION,
                                                MTE_OBJECT_FLAG_NO_OWNER);
            if (line)
                line = skip_white(line);
            if (line && *line) {
                if (tmp.flags & MTE_OBJECT_FLAG_OWN_SESSION)
                    netsnmp_iquery_close_session(&tmp.session);
                config_perror("invalid trailing data in _mteOTable");
                return;
            }
        }
    }

    row = NULL;
    if (objects_table_data) {
        netsnmp_variable_list owner_var, oname_var, idx_var;
        u_long                idx_ul = index;

        memset(&owner_var, 0, sizeof(owner_var));
        memset(&oname_var, 0, sizeof(oname_var));
        memset(&idx_var, 0, sizeof(idx_var));
        snmp_set_var_typed_value(&owner_var, ASN_OCTET_STR, owner, strlen(owner));
        snmp_set_var_typed_value(&oname_var, ASN_OCTET_STR, oname, strlen(oname));
        snmp_set_var_typed_value(&idx_var, ASN_UNSIGNED, &idx_ul, sizeof(idx_ul));
        owner_var.next_variable = &oname_var;
        oname_var.next_variable = &idx_var;
        row = netsnmp_tdata_row_get_byidx(objects_table_data, &owner_var);
        snmp_reset_var_buffers(&owner_var);
        snmp_reset_var_buffers(&oname_var);
        snmp_reset_var_buffers(&idx_var);
    }
    if (row && row->data) {
        entry = (struct mteObject *)row->data;
        if (entry->flags & MTE_OBJECT_FLAG_FIXED) {
            if (tmp.flags & MTE_OBJECT_FLAG_OWN_SESSION)
                netsnmp_iquery_close_session(&tmp.session);
            config_perror("cannot overwrite fixed mteObjects entry");
            return;
        }
        if (entry->flags & MTE_OBJECT_FLAG_OWN_SESSION)
            netsnmp_iquery_close_session(&entry->session);
        else
            entry->session = NULL;
        entry->flags &= ~(MTE_OBJECT_FLAG_WILD | MTE_OBJECT_FLAG_ACTIVE |
                          MTE_OBJECT_FLAG_VALID |
                          MTE_OBJECT_FLAG_OWN_SESSION |
                          MTE_OBJECT_FLAG_DEF_SESSION |
                          MTE_OBJECT_FLAG_NO_OWNER);
    } else {
        row = mteObjects_createEntry(owner, oname, index, 0);
        if (!row || !row->data) {
            if (tmp.flags & MTE_OBJECT_FLAG_OWN_SESSION)
                netsnmp_iquery_close_session(&tmp.session);
            config_perror("create mteObjects entry failure");
            return;
        }
        entry = (struct mteObject *)row->data;
    }

    memcpy(entry->mteObjectID, tmp.mteObjectID, sizeof(entry->mteObjectID));
    entry->mteObjectID_len = tmp.mteObjectID_len;
    entry->session = tmp.session;
    entry->flags |= tmp.flags | MTE_OBJECT_FLAG_VALID;
    if (entry->flags & MTE_OBJECT_FLAG_NO_OWNER)
        config_perror("invalid owner; this object entry cannot be modified");

    DEBUGMSG(("disman:event:conf", "\n"));
}



static char *
_format_mteOTable(void *ctx, char *buf, size_t len)
{
    struct mteObject *entry = ctx;
    const char     *const end = buf + len;
    char           *cptr, *cp;
    void           *vp;
    size_t          tint;
    int             n;

    n = snprintf(buf, len, "_mteOTable ");
    if (n < 0 || (size_t)n >= len)
        return NULL;
    cptr = buf + n;

    cp = entry->mteOwner; tint = strlen(cp);
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr, end - cptr,
                                   &cp, &tint);
    cp = entry->mteOName; tint = strlen(cp);
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)entry->mteOIndex);
    vp   = entry->mteObjectID;
    cptr = read_config_store_data2(ASN_OBJECT_ID, cptr,
                                   cptr ? end - cptr : 0, &vp,
                                   &entry->mteObjectID_len);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         entry->flags &
                                         (MTE_OBJECT_FLAG_WILD |
                                          MTE_OBJECT_FLAG_ACTIVE));
    if (cptr && entry->session)
        cptr = netsnmp_iquery_store_session(cptr, end, entry->session);
    else if (cptr && !(entry->flags & MTE_OBJECT_FLAG_DEF_SESSION))
        /* An invalid version. Prevents that the default session is used. */
        cptr = read_config_store_data2_long(cptr, end - cptr, -1);
    return cptr;
}

int
store_mteOTable(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_tdata_row *row;
    struct mteObject  *entry;


    DEBUGMSGTL(("disman:event:conf", "Storing mteObjectTable config:\n"));
    if (!objects_table_data)
        return SNMPERR_SUCCESS;

    for (row = netsnmp_tdata_row_first( objects_table_data );
         row;
         row = netsnmp_tdata_row_next( objects_table_data, row )) {

        /*
         * Skip NULL, static config, or unvalidated entries
         */
        entry = (struct mteObject *)netsnmp_tdata_row_entry( row );
        if ( !entry || (entry->flags & MTE_OBJECT_FLAG_FIXED) ||
             !(entry->flags & MTE_OBJECT_FLAG_VALID) )
            continue;

        DEBUGMSGTL(("disman:event:conf", "  Storing (%s %s %lu)\n",
                         entry->mteOwner, entry->mteOName, entry->mteOIndex));
        snmpd_store_config_formatted("store_mteOTable",
                                     _format_mteOTable, entry);
    }

    DEBUGMSGTL(("disman:event:conf", "  done.\n"));
    return SNMPERR_SUCCESS;
}

int
clear_mteOTable(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_tdata_row    *row;
    netsnmp_variable_list owner_var;

    if (!objects_table_data)
        return SNMPERR_SUCCESS;

    /*
     * We're only interested in entries set up via the config files
     */
    memset( &owner_var, 0, sizeof(netsnmp_variable_list));
    snmp_set_var_typed_value( &owner_var,  ASN_OCTET_STR,
                             "snmpd.conf", strlen("snmpd.conf"));
    while (( row = netsnmp_tdata_row_next_byidx( objects_table_data,
                                                &owner_var ))) {
        struct mteObject *entry = (struct mteObject *)row->data;

        if (!entry || strcmp(entry->mteOwner, "snmpd.conf") != 0)
            break;
        mteObjects_removeEntry(row);
    }
    return SNMPERR_SUCCESS;
}
