/*
 * DisMan Event MIB:
 *     Implementation of the event table configure handling
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/agent_callbacks.h>
#include "utilities/iquery.h"
#include "disman/event/mteObjects.h"
#include "disman/event/mteEvent.h"
#include "disman/event/mteEventConf.h"
#include <ctype.h>
#include <errno.h>
#include <limits.h>

netsnmp_feature_require(iquery);
netsnmp_feature_require(mteevent_removeentry);
netsnmp_feature_require(snmpd_unregister_config_handler);

static int _mteEventConf_init;

/** Initializes the mteEventsConf module */
void
init_mteEventConf(void)
{
    init_event_table_data();
    if (_mteEventConf_init)
        return;
    _mteEventConf_init = 1;

    /*
     * Register config handlers for user-level (fixed) events....
     */
    snmpd_register_config_handler("notificationEvent",
                                   parse_notificationEvent, NULL,
                                   "eventname notifyOID [-m] [-i OID|-o OID]*");
    snmpd_register_config_handler("setEvent",
                                   parse_setEvent,          NULL,
                                   "eventname [-I] OID = value");

    netsnmp_ds_register_config(ASN_BOOLEAN,
                   netsnmp_ds_get_string(NETSNMP_DS_LIBRARY_ID,
                                         NETSNMP_DS_LIB_APPTYPE),
                   "strictDisman", NETSNMP_DS_APPLICATION_ID,
                                   NETSNMP_DS_AGENT_STRICT_DISMAN);

    /*
     * ... and for persistent storage of dynamic event table entries.
     *
     * (The previous implementation didn't store these entries,
     *  so we don't need to worry about backwards compatibility)
     */
    snmpd_register_config_handler("_mteETable",
                                   parse_mteETable, NULL, NULL);
    snmpd_register_config_handler("_mteENotTable",
                                   parse_mteENotTable, NULL, NULL);
    snmpd_register_config_handler("_mteESetTable",
                                   parse_mteESetTable, NULL, NULL);

    /*
     * Register to save (non-fixed) entries when the agent shuts down
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_mteETable, NULL);
    snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                           SNMPD_CALLBACK_PRE_UPDATE_CONFIG,
                           clear_mteETable, NULL);
}

void
shutdown_mteEventConf(void)
{
    if (!_mteEventConf_init)
        return;
    _mteEventConf_init = 0;

    snmpd_unregister_config_handler("notificationEvent");
    snmpd_unregister_config_handler("setEvent");
    snmpd_unregister_config_handler("_mteETable");
    snmpd_unregister_config_handler("_mteENotTable");
    snmpd_unregister_config_handler("_mteESetTable");

    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                             store_mteETable, NULL, 1);
    snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                             SNMPD_CALLBACK_PRE_UPDATE_CONFIG,
                             clear_mteETable, NULL, 1);
    mteEvent_cleanup_table();
}


/* ==============================
 *
 *       utility routines
 *
 * ============================== */

    /*
     * Find or create the specified event entry
     */
static netsnmp_tdata_row *
_find_or_create_mteEvent_row(const char *owner, const char *ename,
                             int *created_out)
{
    netsnmp_variable_list owner_var, ename_var;
    netsnmp_tdata_row    *row;

    *created_out = 0;
    if (!event_table_data)
        return NULL;
    memset(&owner_var, 0, sizeof(netsnmp_variable_list));
    memset(&ename_var, 0, sizeof(netsnmp_variable_list));
    snmp_set_var_typed_value(&owner_var, ASN_OCTET_STR, owner, strlen(owner));
    snmp_set_var_typed_value(&ename_var, ASN_PRIV_IMPLIED_OCTET_STR,
                             ename, strlen(ename));
    owner_var.next_variable = &ename_var;
    row = netsnmp_tdata_row_get_byidx(event_table_data, &owner_var);
    if (!row) {
        row = mteEvent_createEntry(owner, ename, 0);
        if (row)
            *created_out = 1;
    }
    return row;
}

static struct mteEvent *
_find_mteEvent_entry( const char *owner, const char *ename )
{
    int created = 0;
    netsnmp_tdata_row *row = _find_or_create_mteEvent_row(owner, ename, &created);

    return row ? (struct mteEvent *)row->data : NULL;
}

static struct mteEvent *
_find_typed_mteEvent_entry( const char *owner, const char *ename, int type )
{
    struct mteEvent *entry = _find_mteEvent_entry( owner, ename );
    if (!entry)
        return NULL;

    /*
     *  If this is an existing (i.e. valid) entry of the
     *    same type, then throw an error and discard it.
     *  But allow combined Set/Notification events.
     */
    if ((entry->flags & MTE_EVENT_FLAG_VALID) &&
        (entry->mteEventActions & type )) {
        config_perror("error: duplicate event name");
        return NULL;
    }
    return entry;
}


/* ==============================
 *
 *  User-configured (static) events
 *
 * ============================== */

void
parse_notificationEvent( const char *token, char *line )
{
    char   ename[MTE_STR1_LEN+1];
    char   buf[SPRINT_MAX_LEN];
    oid    name_buf[MAX_OID_LEN];
    size_t name_buf_len;
    struct mteEvent  *entry;
    struct mteObject *object;
    int    wild = 1;
    int    idx  = 0;
    char  *cp;
#ifndef NETSNMP_DISABLE_MIB_LOADING
    struct tree         *tp;
#endif

    DEBUGMSGTL(("disman:event:conf", "Parsing notificationEvent config\n"));

    /*
     * The event name could be used directly to index the mteObjectsTable.
     * But it's quite possible that the same name could also be used to
     * set up a mteTriggerTable entry (with trigger-specific objects).
     *
     * To avoid such a clash, we'll add a prefix ("_E").
     */
    memset(ename, 0, sizeof(ename));
    ename[0] = '_';
    ename[1] = 'E';
    cp = copy_nword(line, ename+2, sizeof(ename) - 2);
    if (!cp || ename[2] == '\0') {
        config_perror("syntax error: no event name");
        return;
    }
    
    /*
     *  Parse the notification OID field ...
     */
    cp = copy_nword(cp, buf,  SPRINT_MAX_LEN);
    if ( buf[0] == '\0' ) {
        config_perror("syntax error: no notification OID");
        return;
    }
    name_buf_len = MAX_OID_LEN;
    if (!snmp_parse_oid(buf, name_buf, &name_buf_len)) {
        snmp_log(LOG_ERR, "notificationEvent OID: %s\n", buf);
        config_perror("unknown notification OID");
        return;
    }

    /*
     * Reject duplicate notification events before registering
     * any payload objects under ("snmpd.conf", ename).
     */
    if (event_table_data) {
        netsnmp_variable_list owner_var, ename_var;
        netsnmp_tdata_row    *dup_row;

        memset(&owner_var, 0, sizeof(owner_var));
        memset(&ename_var, 0, sizeof(ename_var));
        snmp_set_var_typed_value(&owner_var, ASN_OCTET_STR,
                                 "snmpd.conf", 10);
        snmp_set_var_typed_value(&ename_var, ASN_PRIV_IMPLIED_OCTET_STR,
                                 ename + 2, strlen(ename + 2));
        owner_var.next_variable = &ename_var;
        dup_row = netsnmp_tdata_row_get_byidx(event_table_data, &owner_var);
        if (dup_row && dup_row->data &&
            (((struct mteEvent *)dup_row->data)->flags & MTE_EVENT_FLAG_VALID) &&
            (((struct mteEvent *)dup_row->data)->mteEventActions &
             MTE_EVENT_NOTIFICATION)) {
            config_perror("error: duplicate event name");
            return;
        }
    }

    /*
     *  ... and the relevant object/instances.
     */
    if ( cp && *cp=='-' && *(cp+1)=='m' &&
         (cp[2] == '\0' || isspace((unsigned char)cp[2])) ) {
#ifdef NETSNMP_DISABLE_MIB_LOADING
        config_perror("Can't use -m if MIB loading is disabled");
        return;
#else
        struct varbind_list *var;

        /*
         * Use the MIB definition to add the standard
         *   notification payload to the mteObjectsTable.
         */
        cp = skip_token( cp );
        tp = get_tree( name_buf, name_buf_len, get_tree_head());
        if (!tp) {
            config_perror("Can't locate notification payload info");
            return;
        }
        for (var = tp->varbinds; var; var=var->next) {
            idx++;
            object = mteObjects_addOID( "snmpd.conf", ename, idx,
                                         var->vblabel, wild );
            if (!object) {
                config_perror("invalid object in notificationEvent");
                mteObjects_removeEntries("snmpd.conf", ename);
                return;
            }
            idx    = object->mteOIndex;
        }
#endif
    }
    while (cp) {
        if ( *cp == '-' ) {
            switch (*(cp+1)) {
            case 'm':
                config_perror("-m option must come first");
                mteObjects_removeEntries("snmpd.conf", ename);
                return;
            case 'i':   /* exact instance */
            case 'w':   /* "not-wild" (backward compatibility) */
                wild = 0;
                break;
            case 'o':   /* wildcarded object  */
                wild = 1;
                break;
            default:
                config_perror("unrecognised option");
                mteObjects_removeEntries("snmpd.conf", ename);
                return;
            }
            cp = skip_token( cp );
            if (!cp) {
                config_perror("missing parameter");
                mteObjects_removeEntries("snmpd.conf", ename);
                return;
            }
        }
        idx++;
        buf[0] = '\0';
        cp     = copy_nword(cp, buf,  SPRINT_MAX_LEN);
        object = buf[0] ?
            mteObjects_addOID( "snmpd.conf", ename, idx, buf, wild ) : NULL;
        if (!object) {
            config_perror("invalid object in notificationEvent");
            mteObjects_removeEntries("snmpd.conf", ename);
            return;
        }
        idx    = object->mteOIndex;
        wild   = 1;    /* default to wildcarded objects */
    }

    /*
     *  If the entry has parsed successfully, then create,
     *     populate and activate the new event entry.
     */
    entry = _find_typed_mteEvent_entry("snmpd.conf", ename+2,
                                       MTE_EVENT_NOTIFICATION);
    if (!entry) {
        mteObjects_removeEntries( "snmpd.conf", ename );
        return;
    }
    entry->mteNotification_len = name_buf_len;
    memcpy( entry->mteNotification, name_buf, name_buf_len*sizeof(oid));
    memcpy( entry->mteNotifyOwner,  "snmpd.conf",  10 );
    strlcpy(entry->mteNotifyObjects, ename, sizeof(entry->mteNotifyObjects));
    entry->mteEventActions |= MTE_EVENT_NOTIFICATION;
    entry->flags           |= MTE_EVENT_FLAG_ENABLED |
                              MTE_EVENT_FLAG_ACTIVE  |
                              MTE_EVENT_FLAG_FIXED   |
                              MTE_EVENT_FLAG_VALID;
    return;
}

void
parse_setEvent( const char *token, char *line )
{
    char   ename[MTE_STR1_LEN+1];
    char   buf[SPRINT_MAX_LEN];
    oid    name_buf[MAX_OID_LEN];
    size_t name_buf_len;
    long   value;
    int    wild = 1;
    struct mteEvent  *entry;
    char  *cp;

    DEBUGMSGTL(("disman:event:conf", "Parsing setEvent config...  "));

    memset( ename, 0, sizeof(ename));
    cp = copy_nword(line, ename, sizeof(ename));
    if (!cp || ename[0] == '\0') {
        config_perror("syntax error: no event name");
        return;
    }

    if (cp && cp[0] == '-' && cp[1] == 'I' &&
        (cp[2] == '\0' || isspace((unsigned char)cp[2]))) {
        wild = 0;               /* an instance assignment */
        cp = skip_token( cp );
    }

    /*
     *  Parse the SET assignment in the form "OID = value"
     */
    buf[0] = '\0';
    cp = cp ? copy_nword(cp, buf, sizeof(buf)) : NULL;
    if ( buf[0] == '\0' ) {
        config_perror("syntax error: no set OID");
        return;
    }
    name_buf_len = MAX_OID_LEN;
    if (!snmp_parse_oid(buf, name_buf, &name_buf_len)) {
        snmp_log(LOG_ERR, "setEvent OID: %s\n", buf);
        config_perror("unknown set OID");
        return;
    }
    if (cp && *cp == '=') {
        cp = skip_token( cp );   /* skip the '=' assignment character */
    }
    if (!cp) {
        config_perror("syntax error: missing set value");
        return;
    }

    buf[0] = '\0';
    cp = copy_nword(cp, buf, sizeof(buf));
    if (cp)
        cp = skip_white(cp);
    if (!mteObjects_parse_long(buf, &value) || (cp && *cp != '\0')) {
        config_perror("invalid set value");
        return;
    }

    /*
     *  If the entry has parsed successfully, then create,
     *     populate and activate the new event entry.
     */
    entry = _find_typed_mteEvent_entry("snmpd.conf", ename, MTE_EVENT_SET);
    if (!entry) {
        return;
    }
    memcpy( entry->mteSetOID, name_buf, name_buf_len*sizeof(oid));
    entry->mteSetOID_len = name_buf_len;
    entry->mteSetValue   = value;
    if (wild)
        entry->flags       |= MTE_SET_FLAG_OBJWILD;
    entry->mteEventActions |= MTE_EVENT_SET;
    entry->flags           |= MTE_EVENT_FLAG_ENABLED |
                              MTE_EVENT_FLAG_ACTIVE  |
                              MTE_EVENT_FLAG_FIXED   |
                              MTE_EVENT_FLAG_VALID;
    return;
}


/* ==============================
 *
 *  Persistent (dynamic) configuration
 *
 * ============================== */

void
parse_mteETable(const char *token, char *line )
{
    char              owner[MTE_STR1_LEN+1];
    char              ename[MTE_STR1_LEN+1];
    char              comment[MTE_STR2_LEN+1];
    unsigned int      tmp = 0;
    long              tmp_flags = 0;
    netsnmp_session  *tmp_sess = NULL;
    netsnmp_tdata_row *row;
    struct mteEvent  *entry;
    int               created = 0;

    DEBUGMSGTL(("disman:event:conf", "Parsing mteEventTable config...  "));

    /*
     * Read in the index information for this entry.
     */
    memset(owner, 0, sizeof(owner));
    memset(ename, 0, sizeof(ename));
    memset(comment, 0, sizeof(comment));
    if (mteObjects_read_str(&line, owner, sizeof(owner)) <= 0 ||
        mteObjects_read_str(&line, ename, sizeof(ename)) <= 0 ||
        ename[0] == '\0') {
        config_perror("missing event name");
        return;
    }
    if (!line) {
        config_perror("invalid specification for mteEventTable");
        return;
    }
    line = skip_white(line);
    if (!line ||
        mteObjects_read_str(&line, comment, sizeof(comment)) <= 0) {
        config_perror("invalid specification for mteEventComment");
        return;
    }
    if (!mteObjects_read_uint(&line, &tmp)) {
        config_perror("invalid specification for mteEventTable");
        return;
    }
    tmp_flags |= (tmp & (MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE));
    /*
     * Rows without session information have been saved by an older Net-SNMP
     * version. Use the session of the trigger or the default session.
     */
    if (!line || !*line)
        tmp_flags |= MTE_EVENT_FLAG_DEF_SESSION;
    else {
        line = netsnmp_iquery_parse_session(line, &tmp_sess, &tmp_flags,
                                            MTE_EVENT_FLAG_OWN_SESSION,
                                            MTE_EVENT_FLAG_NO_OWNER);
        if (line)
            line = skip_white(line);
        if (line && *line) {
            if (tmp_flags & MTE_EVENT_FLAG_OWN_SESSION)
                netsnmp_iquery_close_session(&tmp_sess);
            config_perror("invalid trailing data in _mteETable");
            return;
        }
    }

    row = _find_or_create_mteEvent_row(owner, ename, &created);
    if (!row || !row->data) {
        if (tmp_flags & MTE_EVENT_FLAG_OWN_SESSION)
            netsnmp_iquery_close_session(&tmp_sess);
        return;
    }
    entry = (struct mteEvent *)row->data;
    if (entry->flags & MTE_EVENT_FLAG_FIXED) {
        if (tmp_flags & MTE_EVENT_FLAG_OWN_SESSION)
            netsnmp_iquery_close_session(&tmp_sess);
        config_perror("cannot overwrite fixed event entry");
        return;
    }
    if (entry->in_use > 0) {
        if (tmp_flags & MTE_EVENT_FLAG_OWN_SESSION)
            netsnmp_iquery_close_session(&tmp_sess);
        config_perror("cannot reload busy event entry");
        return;
    }

    DEBUGMSG(("disman:event:conf", "(%s, %s) ", owner, ename));

    if (entry->flags & MTE_EVENT_FLAG_OWN_SESSION)
        netsnmp_iquery_close_session(&entry->session);
    else
        entry->session = NULL;
    entry->mteEventActions = 0;
    entry->flags &= ~(MTE_EVENT_FLAG_ENABLED | MTE_EVENT_FLAG_ACTIVE |
                      MTE_EVENT_FLAG_OWN_SESSION | MTE_EVENT_FLAG_NO_OWNER |
                      MTE_EVENT_FLAG_DEF_SESSION |
                      MTE_SET_FLAG_OBJWILD | MTE_SET_FLAG_CTXWILD |
                      MTE_EVENT_FLAG_VALID);
    memcpy(entry->mteEventComment, comment, sizeof(entry->mteEventComment));
    entry->session = tmp_sess;
    entry->flags |= tmp_flags | MTE_EVENT_FLAG_VALID;
    if (entry->flags & MTE_EVENT_FLAG_NO_OWNER)
        config_perror("invalid owner; this event will not be fired");

    DEBUGMSG(("disman:event:conf", "\n"));
}


void
parse_mteENotTable(const char *token, char *line)
{
    char              owner[MTE_STR1_LEN+1];
    char              ename[MTE_STR1_LEN+1];
    oid               not_oid[MAX_OID_LEN];
    size_t            not_oid_len = 0;
    char              not_owner[MTE_STR1_LEN+1];
    char              not_objects[MTE_STR1_LEN+1];
    netsnmp_tdata_row *row;
    struct mteEvent  *entry;
    int               created = 0;

    DEBUGMSGTL(("disman:event:conf", "Parsing mteENotifyTable config...  "));

    /*
     * Read in the index information for this entry.
     */
    memset(owner, 0, sizeof(owner));
    memset(ename, 0, sizeof(ename));
    if (mteObjects_read_str(&line, owner, sizeof(owner)) <= 0 ||
        mteObjects_read_str(&line, ename, sizeof(ename)) <= 0 ||
        ename[0] == '\0') {
        config_perror("missing event name");
        return;
    }
    if (!line) {
        config_perror("invalid specification for mteEventNotificationTable");
        return;
    }

    memset(not_owner, 0, sizeof(not_owner));
    memset(not_objects, 0, sizeof(not_objects));
    if (!mteObjects_read_oid(&line, not_oid, &not_oid_len, 1) ||
        mteObjects_read_str(&line, not_owner, sizeof(not_owner)) <= 0 ||
        mteObjects_read_str(&line, not_objects, sizeof(not_objects)) <= 0 ||
        (line && (line = skip_white(line)) != NULL && *line != '\0')) {
        config_perror("invalid specification for mteEventNotificationTable");
        return;
    }

    row = _find_or_create_mteEvent_row(owner, ename, &created);
    if (!row || !row->data)
        return;
    entry = (struct mteEvent *)row->data;
    if (entry->flags & MTE_EVENT_FLAG_FIXED) {
        config_perror("cannot overwrite fixed event entry");
        return;
    }
    if (entry->in_use > 0) {
        config_perror("cannot reload busy event entry");
        return;
    }

    DEBUGMSG(("disman:event:conf", "(%s, %s) ", owner, ename));

    memcpy(entry->mteNotification, not_oid, sizeof(entry->mteNotification));
    entry->mteNotification_len = not_oid_len;
    memcpy(entry->mteNotifyOwner, not_owner, sizeof(entry->mteNotifyOwner));
    memcpy(entry->mteNotifyObjects, not_objects, sizeof(entry->mteNotifyObjects));
    entry->mteEventActions |= MTE_EVENT_NOTIFICATION;
    entry->flags           |= MTE_EVENT_FLAG_VALID;
    if (!entry->session && !(entry->flags & MTE_EVENT_FLAG_DEF_SESSION))
        entry->flags       |= MTE_EVENT_FLAG_NO_OWNER;

    DEBUGMSG(("disman:event:conf", "\n"));
}


void
parse_mteESetTable(const char *token, char *line)
{
    char              owner[MTE_STR1_LEN+1];
    char              ename[MTE_STR1_LEN+1];
    oid               set_oid[MAX_OID_LEN];
    size_t            set_oid_len = 0;
    long              set_val = 0;
    char              set_target[MTE_STR2_LEN+1];
    char              set_ctx[MTE_STR2_LEN+1];
    unsigned int      tmp = 0;
    netsnmp_tdata_row *row;
    struct mteEvent  *entry;
    int               created = 0;

    DEBUGMSGTL(("disman:event:conf", "Parsing mteESetTable config...  "));

    /*
     * Read in the index information for this entry.
     */
    memset(owner, 0, sizeof(owner));
    memset(ename, 0, sizeof(ename));
    if (mteObjects_read_str(&line, owner, sizeof(owner)) <= 0 ||
        mteObjects_read_str(&line, ename, sizeof(ename)) <= 0 ||
        ename[0] == '\0') {
        config_perror("missing event name");
        return;
    }
    if (!line) {
        config_perror("invalid specification for mteEventSetTable");
        return;
    }

    memset(set_target, 0, sizeof(set_target));
    memset(set_ctx, 0, sizeof(set_ctx));
    if (!mteObjects_read_oid(&line, set_oid, &set_oid_len, 1) ||
        !mteObjects_read_long(&line, &set_val) ||
        mteObjects_read_str(&line, set_target, sizeof(set_target)) <= 0 ||
        mteObjects_read_str(&line, set_ctx, sizeof(set_ctx)) <= 0 ||
        !mteObjects_read_uint(&line, &tmp) ||
        (line && (line = skip_white(line)) != NULL && *line != '\0')) {
        config_perror("invalid specification for mteEventSetTable");
        return;
    }

    row = _find_or_create_mteEvent_row(owner, ename, &created);
    if (!row || !row->data)
        return;
    entry = (struct mteEvent *)row->data;
    if (entry->flags & MTE_EVENT_FLAG_FIXED) {
        config_perror("cannot overwrite fixed event entry");
        return;
    }
    if (entry->in_use > 0) {
        config_perror("cannot reload busy event entry");
        return;
    }

    DEBUGMSG(("disman:event:conf", "(%s, %s) ", owner, ename));

    memcpy(entry->mteSetOID, set_oid, sizeof(entry->mteSetOID));
    entry->mteSetOID_len = set_oid_len;
    entry->mteSetValue = set_val;
    memcpy(entry->mteSetTarget, set_target, sizeof(entry->mteSetTarget));
    memcpy(entry->mteSetContext, set_ctx, sizeof(entry->mteSetContext));
    entry->flags &= ~(MTE_SET_FLAG_OBJWILD | MTE_SET_FLAG_CTXWILD);
    entry->flags |= (tmp & (MTE_SET_FLAG_OBJWILD | MTE_SET_FLAG_CTXWILD));
    entry->mteEventActions |= MTE_EVENT_SET;
    entry->flags           |= MTE_EVENT_FLAG_VALID;
    if (!entry->session && !(entry->flags & MTE_EVENT_FLAG_DEF_SESSION))
        entry->flags       |= MTE_EVENT_FLAG_NO_OWNER;

    DEBUGMSG(("disman:event:conf", "\n"));
}



static const char *
_format_mteEHeader(char *buf, size_t len, const char *tok,
                   struct mteEvent *entry, char **cptr_out)
{
    const char     *const end = buf + len;
    char           *cptr, *cp;
    size_t          tint;
    int             n;

    n = snprintf(buf, len, "%s ", tok);
    if (n < 0 || (size_t)n >= len) {
        *cptr_out = NULL;
        return end;
    }
    cptr = buf + n;
    cp   = entry->mteOwner;          tint = strlen(cp);
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr, end - cptr,
                                   &cp, &tint);
    cp   = entry->mteEName;          tint = strlen(cp);
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    *cptr_out = cptr;
    return end;
}

static char *
_format_mteETable(void *ctx, char *buf, size_t len)
{
    struct mteEvent *entry = ctx;
    const char     *end;
    char           *cptr, *cp;
    size_t          tint;

    end = _format_mteEHeader(buf, len, "_mteETable", entry, &cptr);

    cp   = entry->mteEventComment; tint = strlen(cp);
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    /* ... (but skip the mteEventAction field)... */
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         entry->flags &
                                         (MTE_EVENT_FLAG_ENABLED |
                                          MTE_EVENT_FLAG_ACTIVE));
    if (cptr && entry->session)
        cptr = netsnmp_iquery_store_session(cptr, buf + len, entry->session);
    else if (cptr && !(entry->flags & MTE_EVENT_FLAG_DEF_SESSION))
        /* An invalid version. Prevents that the default session is used. */
        cptr = read_config_store_data2_long(cptr, buf + len - cptr, -1);
    return cptr;
}

static char *
_format_mteENotTable(void *ctx, char *buf, size_t len)
{
    struct mteEvent *entry = ctx;
    const char     *end;
    char           *cptr, *cp;
    void           *vp;
    size_t          tint;

    end = _format_mteEHeader(buf, len, "_mteENotTable", entry, &cptr);

    vp   = entry->mteNotification;
    cptr = read_config_store_data2(ASN_OBJECT_ID, cptr,
                                   cptr ? end - cptr : 0, &vp,
                                   &entry->mteNotification_len);
    cp   = entry->mteNotifyOwner;   tint = strlen(cp);
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteNotifyObjects; tint = strlen(cp);
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    return cptr;
}

static char *
_format_mteESetTable(void *ctx, char *buf, size_t len)
{
    struct mteEvent *entry = ctx;
    const char     *end;
    char           *cptr, *cp;
    void           *vp;
    size_t          tint;

    end = _format_mteEHeader(buf, len, "_mteESetTable", entry, &cptr);

    vp   = entry->mteSetOID;
    cptr = read_config_store_data2(ASN_OBJECT_ID, cptr,
                                   cptr ? end - cptr : 0, &vp,
                                   &entry->mteSetOID_len);
    cptr = read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                        entry->mteSetValue);
    cp   = entry->mteSetTarget;     tint = strlen(cp);
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteSetContext;    tint = strlen(cp);
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         entry->flags &
                                         (MTE_SET_FLAG_OBJWILD |
                                          MTE_SET_FLAG_CTXWILD));
    return cptr;
}

int
store_mteETable(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_tdata_row *row;
    struct mteEvent  *entry;


    DEBUGMSGTL(("disman:event:conf", "Storing mteEventTable config:\n"));
    if (!event_table_data)
        return SNMPERR_SUCCESS;

    for (row = netsnmp_tdata_row_first( event_table_data );
         row;
         row = netsnmp_tdata_row_next( event_table_data, row )) {

        /*
         * Skip NULL, static config, or unvalidated entries
         */
        entry = (struct mteEvent *)netsnmp_tdata_row_entry( row );
        if ( !entry || (entry->flags & MTE_EVENT_FLAG_FIXED) ||
             !(entry->flags & MTE_EVENT_FLAG_VALID) )
            continue;

        DEBUGMSGTL(("disman:event:conf", "  Storing (%s %s)\n",
                         entry->mteOwner, entry->mteEName));

        /*
         * Save the basic mteEventTable entry...
         */
        snmpd_store_config_formatted("store_mteETable",
                                     _format_mteETable, entry);

        /*
         * ... then save Notify and/or Set entries separately
         *   (The mteEventAction bits will be set when these are read in).
         */
        if ( entry->mteEventActions & MTE_EVENT_NOTIFICATION )
            snmpd_store_config_formatted("store_mteETable",
                                         _format_mteENotTable, entry);

        if ( entry->mteEventActions & MTE_EVENT_SET )
            snmpd_store_config_formatted("store_mteETable",
                                         _format_mteESetTable, entry);
    }

    DEBUGMSGTL(("disman:event:conf", "  done.\n"));
    return SNMPERR_SUCCESS;
}

int
clear_mteETable(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_tdata_row    *row;
    netsnmp_variable_list owner_var;

    if (!event_table_data)
        return SNMPERR_SUCCESS;

    /*
     * We're only interested in entries set up via the config files
     */
    memset( &owner_var, 0, sizeof(netsnmp_variable_list));
    snmp_set_var_typed_value( &owner_var,  ASN_OCTET_STR,
                             "snmpd.conf", strlen("snmpd.conf"));
    while (( row = netsnmp_tdata_row_next_byidx( event_table_data,
                                                &owner_var ))) {
        struct mteEvent *entry = (struct mteEvent *)row->data;

        if (!entry || strcmp(entry->mteOwner, "snmpd.conf") != 0)
            break;
        mteEvent_removeEntry(row);
    }
    return SNMPERR_SUCCESS;
}
