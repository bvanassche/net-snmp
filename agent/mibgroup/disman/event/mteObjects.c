/*
 * DisMan Event MIB:
 *     Core implementation of the object handling behaviour
 */

#include <net-snmp/net-snmp-config.h>
#include <errno.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <ctype.h>
#include <limits.h>
#include "utilities/iquery.h"
#include "disman/event/mteObjects.h"

netsnmp_feature_require(iquery);
netsnmp_feature_require(table_tdata_delete_table);

netsnmp_tdata *objects_table_data;
static int     _objects_table_refs;

    /*
     * Initialize the container for the object table
     * regardless of which initialisation routine is called first.
     */

void
init_objects_table_data(void)
{
    if (!objects_table_data)
        objects_table_data = netsnmp_tdata_create_table("mteObjectsTable", 0);
}



static int _defaults_init = 0;
static int _callbacks_init = 0;

SNMPCallback _init_default_mteObject_lists;

/** Initializes the mteObjects module */
void
init_mteObjects(void)
{
    init_objects_table_data();

    /*
     * Insert fixed object lists for the default trigger
     * notifications, once the MIB files have been read in.
     */
    if (!_callbacks_init) {
        snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                               SNMP_CALLBACK_POST_READ_CONFIG,
                               _init_default_mteObject_lists, NULL);
        _callbacks_init = 1;
    }
}

void
mteObjects_register_table(void)
{
    _objects_table_refs++;
}

void
mteObjects_cleanup_table(void)
{
    if (_objects_table_refs == 0) {
        if (_callbacks_init) {
            snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                     SNMP_CALLBACK_POST_READ_CONFIG,
                                     _init_default_mteObject_lists, NULL, 0);
            _callbacks_init = 0;
        }
        _defaults_init = 0;
        if (objects_table_data) {
            netsnmp_tdata_row *row;

            while ((row = netsnmp_tdata_row_first(objects_table_data)) != NULL)
                mteObjects_removeEntry(row);
            netsnmp_tdata_delete_table(objects_table_data);
            objects_table_data = NULL;
        }
    }
}

void
mteObjects_unregister_table(void)
{
    if (_objects_table_refs > 0)
        _objects_table_refs--;
    mteObjects_cleanup_table();
}

void
shutdown_mteObjects(void)
{
    mteObjects_cleanup_table();
}


void
_init_default_mteObject( const char *oname, const char *object, u_long index, int wcard)
{
    struct mteObject *entry;

    entry = mteObjects_addOID( "_snmpd", oname, index, object, 0 );
    if (entry) {
        entry->flags |= MTE_OBJECT_FLAG_ACTIVE|
                        MTE_OBJECT_FLAG_FIXED |
                        MTE_OBJECT_FLAG_VALID;
        if (wcard)
            entry->flags |= MTE_OBJECT_FLAG_WILD;
    }
}

int
_init_default_mteObject_lists( int majorID, int minorID,
                               void *serverargs, void *clientarg)
{
    if (_defaults_init)
        return 0;
                                                   /* mteHotTrigger     */
    _init_default_mteObject( "_triggerFire", ".1.3.6.1.2.1.88.2.1.1", 1, 0);
                                                   /* mteHotTargetName  */
    _init_default_mteObject( "_triggerFire", ".1.3.6.1.2.1.88.2.1.2", 2, 0);
                                                   /* mteHotContextName */
    _init_default_mteObject( "_triggerFire", ".1.3.6.1.2.1.88.2.1.3", 3, 0);
                                                   /* mteHotOID         */
    _init_default_mteObject( "_triggerFire", ".1.3.6.1.2.1.88.2.1.4", 4, 0);
                                                   /* mteHotValue       */
    _init_default_mteObject( "_triggerFire", ".1.3.6.1.2.1.88.2.1.5", 5, 0);


                                                   /* mteHotTrigger     */
    _init_default_mteObject( "_triggerFail", ".1.3.6.1.2.1.88.2.1.1", 1, 0);
                                                   /* mteHotTargetName  */
    _init_default_mteObject( "_triggerFail", ".1.3.6.1.2.1.88.2.1.2", 2, 0);
                                                   /* mteHotContextName */
    _init_default_mteObject( "_triggerFail", ".1.3.6.1.2.1.88.2.1.3", 3, 0);
                                                   /* mteHotOID         */
    _init_default_mteObject( "_triggerFail", ".1.3.6.1.2.1.88.2.1.4", 4, 0);
                                                   /* mteFailedReason   */
    _init_default_mteObject( "_triggerFail", ".1.3.6.1.2.1.88.2.1.6", 5, 0);

                                                   /* ifIndex       */
    _init_default_mteObject( "_linkUpDown", ".1.3.6.1.2.1.2.2.1.1", 1, 1);
                                                   /* ifAdminStatus */
    _init_default_mteObject( "_linkUpDown", ".1.3.6.1.2.1.2.2.1.7", 2, 1);
                                                   /* ifOperStatus  */
    _init_default_mteObject( "_linkUpDown", ".1.3.6.1.2.1.2.2.1.8", 3, 1);

    _defaults_init = 1;
    return 0;
}

    /* ===================================================
     *
     * APIs for maintaining the contents of the mteObjectsTable container.
     *
     * =================================================== */

/*
 * Create a new row in the object table 
 */
netsnmp_tdata_row      *
mteObjects_createEntry(const char *owner, const char *oname, u_long index, int flags)
{
    struct mteObject   *entry;
    netsnmp_tdata_row  *row, *row2;
    size_t owner_len = (owner) ? strlen(owner) : 0;
    size_t oname_len = (oname) ? strlen(oname) : 0;

    if (!objects_table_data || index < 1
#if ULONG_MAX > 0xffffffffUL
        || index > 0xffffffffUL
#endif
       )
        return NULL;

    /*
     * Create the mteObjects entry, and the
     * (table-independent) row wrapper structure...
     */
    entry = SNMP_MALLOC_TYPEDEF(struct mteObject);
    if (!entry)
        return NULL;


    row = netsnmp_tdata_create_row();
    if (!row) {
        SNMP_FREE(entry);
        return NULL;
    }
    row->data = entry;

    /*
     * ... initialize this row with the indexes supplied
     *     and the default values for the row...
     */
    if (owner) {
        if (owner_len >= sizeof(entry->mteOwner))
            owner_len = sizeof(entry->mteOwner) - 1;
        memcpy(entry->mteOwner, owner, owner_len);
    }
    netsnmp_tdata_row_add_index(row,         ASN_OCTET_STR,
                                entry->mteOwner, owner_len);
    if (oname) {
        if (oname_len >= sizeof(entry->mteOName))
            oname_len = sizeof(entry->mteOName) - 1;
        memcpy(entry->mteOName, oname, oname_len);
    }
    netsnmp_tdata_row_add_index(row,         ASN_OCTET_STR,
                                entry->mteOName, oname_len);
    entry->mteOIndex = index;
    netsnmp_tdata_row_add_index(row, ASN_UNSIGNED,
                                &entry->mteOIndex, sizeof(u_long));

    entry->mteObjectID_len = 2;  /* .0.0 */
    if (flags & MTE_OBJECT_FLAG_FIXED)
        entry->flags |= MTE_OBJECT_FLAG_FIXED;

    /*
     * Check whether there's already a row with the same indexes.
     */
    row2 = netsnmp_tdata_row_get_byidx(objects_table_data, row->indexes);
    if (row2) {
        if (flags & MTE_OBJECT_FLAG_NEXT) {
            netsnmp_variable_list *idx_var =
                row->indexes->next_variable->next_variable;

            /*
             * If appropriate, keep incrementing the final
             * index value until we find a free slot...
             */
            while (row2) {
                if (entry->mteOIndex == 0xffffffffUL) {
                    netsnmp_tdata_delete_row(row);
                    SNMP_FREE(entry);
                    return NULL;
                }
                entry->mteOIndex++;
                *idx_var->val.integer = entry->mteOIndex;
                row2 = netsnmp_tdata_row_get_byidx(objects_table_data,
                                                   row->indexes);
            }
        } else {
            /*
             * ... otherwise, this is an error.
             *     Tidy up, and return failure.
             */
            netsnmp_tdata_delete_row(row);
            SNMP_FREE(entry);
            return NULL;
        }
    }

    /*
     * ... finally, insert the row into the (common) table container
     */
    if (netsnmp_tdata_add_row(objects_table_data, row) != SNMPERR_SUCCESS) {
        netsnmp_tdata_delete_row(row);
        SNMP_FREE(entry);
        return NULL;
    }
    return row;
}


/*
 * Add a row to the object table 
 */
struct mteObject *
mteObjects_addOID(const char *owner, const char *oname, u_long index,
                  const char *oid_name_buf, int wild )
{
    netsnmp_tdata_row *row;
    struct mteObject  *entry;
    oid    name_buf[ MAX_OID_LEN ];
    size_t name_buf_len;

    name_buf_len = MAX_OID_LEN;
    if (!snmp_parse_oid(oid_name_buf, name_buf, &name_buf_len)) {
        snmp_log(LOG_ERR, "payload OID: %s\n", oid_name_buf);
        config_perror("unknown payload OID");
        return NULL;
    }

    row = mteObjects_createEntry(owner, oname, index,
                           MTE_OBJECT_FLAG_FIXED|MTE_OBJECT_FLAG_NEXT);
    if (!row || !row->data)
        return NULL;
    entry = (struct mteObject *)row->data;

    entry->mteObjectID_len = name_buf_len;
    memcpy(entry->mteObjectID, name_buf, name_buf_len*sizeof(oid));
    if (wild)
        entry->flags |= MTE_OBJECT_FLAG_WILD;
    entry->flags     |= MTE_OBJECT_FLAG_VALID|
                        MTE_OBJECT_FLAG_ACTIVE;

    return entry;
}


/*
 * Remove a row from the event table 
 */
void
mteObjects_removeEntry(netsnmp_tdata_row *row)
{
    struct mteObject *entry;

    if (!row)
        return;                 /* Nothing to remove */
    entry = (struct mteObject *)
        netsnmp_tdata_remove_and_delete_row(objects_table_data, row);
    if (entry && (entry->flags & MTE_OBJECT_FLAG_OWN_SESSION))
        netsnmp_iquery_close_session(&entry->session);
    SNMP_FREE(entry);
}


/*
 * Remove all matching rows from the event table 
 */
void
mteObjects_removeEntries( const char *owner, char *oname )
{
    netsnmp_tdata_row     *row;
    netsnmp_variable_list  owner_var, oname_var;

    if (!objects_table_data || !owner || !oname)
        return;

    memset(&owner_var, 0, sizeof(owner_var));
    memset(&oname_var, 0, sizeof(oname_var));
    snmp_set_var_typed_value( &owner_var, ASN_OCTET_STR,
                               owner,     strlen(owner));
    snmp_set_var_typed_value( &oname_var, ASN_OCTET_STR,
                               oname,     strlen(oname));
    owner_var.next_variable = &oname_var;

    row = netsnmp_tdata_row_next_byidx( objects_table_data, &owner_var );

    while (row && !netsnmp_tdata_compare_subtree_idx( row, &owner_var )) {
        mteObjects_removeEntry(row);
        row = netsnmp_tdata_row_next_byidx( objects_table_data, &owner_var );
    }
    return;
}


    /* ===================================================
     *
     * API for retrieving a list of matching objects
     *
     * =================================================== */

int
mteObjects_vblist( netsnmp_variable_list *vblist,
               char *owner,  char   *oname,
               oid  *suffix, size_t sfx_len )
{
    netsnmp_tdata_row     *row;
    struct mteObject      *entry;
    netsnmp_variable_list  owner_var, oname_var;
    netsnmp_variable_list *var = vblist;
    oid    name[MAX_OID_LEN];
    size_t name_len;

    if (!objects_table_data || !owner || !oname || !*oname) {
        DEBUGMSGTL(("disman:event:objects", "No objects to add (%s)\n",
                                         owner ? owner : ""));
        return 1;   /* Empty object name means nothing to add */
    }

    DEBUGMSGTL(("disman:event:objects", "Objects add (%s, %s)\n",
                                         owner, oname ));

    /*
     * Retrieve any matching entries from the mteObjectTable
     *  and add them to the specified varbind list.
     */
    memset(&owner_var, 0, sizeof(owner_var));
    memset(&oname_var, 0, sizeof(oname_var));
    snmp_set_var_typed_value( &owner_var, ASN_OCTET_STR,
                               owner,      strlen(owner));
    snmp_set_var_typed_value( &oname_var, ASN_OCTET_STR,
                               oname,      strlen(oname));
    owner_var.next_variable = &oname_var;

    row = netsnmp_tdata_row_next_byidx( objects_table_data, &owner_var );

    while (row && !netsnmp_tdata_compare_subtree_idx( row, &owner_var )) {
        entry = (struct mteObject *)netsnmp_tdata_row_entry(row);

        if (!entry ||
            (entry->flags & (MTE_OBJECT_FLAG_VALID | MTE_OBJECT_FLAG_ACTIVE)) !=
            (MTE_OBJECT_FLAG_VALID | MTE_OBJECT_FLAG_ACTIVE) ||
            entry->mteObjectID_len == 0 ||
            entry->mteObjectID_len > MAX_OID_LEN) {
            row = netsnmp_tdata_row_next( objects_table_data, row );
            continue;
        }
        memset(name, 0, sizeof(name));
        memcpy(name, entry->mteObjectID,
                     entry->mteObjectID_len*sizeof(oid));
        name_len = entry->mteObjectID_len;

        /*
         * If the trigger value is wildcarded (sfx_len > 0),
         *    *and* this object entry is wildcarded,
         *    then add the supplied instance suffix.
         * Otherwise use the Object OID as it stands.
         */
        if (sfx_len &&
            entry->flags & MTE_OBJECT_FLAG_WILD) {
            if (sfx_len > MAX_OID_LEN - name_len) {
                row = netsnmp_tdata_row_next( objects_table_data, row );
                continue;
            }
            memcpy(&name[name_len], suffix, sfx_len*sizeof(oid));
            name_len += sfx_len;
        }
        snmp_varlist_add_variable( &var, name, name_len, ASN_NULL, NULL, 0);

        row = netsnmp_tdata_row_next( objects_table_data, row );
    }
    return 0;
}


int
mteObjects_internal_vblist( netsnmp_variable_list *vblist,
                            char   *oname,
                            struct mteTrigger *trigger,
                            netsnmp_session   *sess)
{
    netsnmp_variable_list *var = NULL, *vp;
    oid mteHotTrigger[] = {1, 3, 6, 1, 2, 1, 88, 2, 1, 1, 0};
    oid mteHotTarget[]  = {1, 3, 6, 1, 2, 1, 88, 2, 1, 2, 0};
    oid mteHotContext[] = {1, 3, 6, 1, 2, 1, 88, 2, 1, 3, 0};
    oid mteHotOID[]     = {1, 3, 6, 1, 2, 1, 88, 2, 1, 4, 0};
    oid mteHotValue[]   = {1, 3, 6, 1, 2, 1, 88, 2, 1, 5, 0};

    oid ifIndexOid[]    = {1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 0};
    oid ifAdminStatus[] = {1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 0};
    oid ifOperStatus[]  = {1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 0};

    oid if_index;

    /*
     * Construct the varbinds for this (internal) event...
     */
    if (!vblist || !oname || !trigger || !trigger->mteTriggerFired)
        return 1;
    if (!strcmp(oname, "_triggerFire")) {

        if (!snmp_varlist_add_variable(&var,
                mteHotTrigger, OID_LENGTH(mteHotTrigger),
                ASN_OCTET_STR, trigger->mteTName,
                strlen(trigger->mteTName)) ||
            !snmp_varlist_add_variable(&var,
                mteHotTarget, OID_LENGTH(mteHotTarget),
                ASN_OCTET_STR, trigger->mteTriggerTarget,
                strlen(trigger->mteTriggerTarget)) ||
            !snmp_varlist_add_variable(&var,
                mteHotContext, OID_LENGTH(mteHotContext),
                ASN_OCTET_STR, trigger->mteTriggerContext,
                strlen(trigger->mteTriggerContext)) ||
            !snmp_varlist_add_variable(&var,
                mteHotOID, OID_LENGTH(mteHotOID),
                ASN_OBJECT_ID, trigger->mteTriggerFired->name,
                trigger->mteTriggerFired->name_length * sizeof(oid)) ||
            !snmp_varlist_add_variable(&var,
                mteHotValue, OID_LENGTH(mteHotValue),
                trigger->mteTriggerFired->type,
                trigger->mteTriggerFired->val.string,
                trigger->mteTriggerFired->val_len))
            goto err;
    } else if ((!strcmp(oname, "_linkUpDown"  ))) {
        netsnmp_variable_list *admin_vp;
        const netsnmp_variable_list *fired = trigger->mteTriggerFired;
        long if_idx;
        long oper_val = 0;
        int  have_oper;
        int  fixed_flag;

        if (fired->name_length <= 10)
            return 1;
        /*
         * The ifOperStatus varbind that triggered this entry
         *  is held in the trigger->mteTriggerFired field
         *
         * We can retrieve the ifIndex and ifOperStatus values
         *  from this varbind.  But first we need to tweak the
         *  static ifXXX OID arrays to include the correct index.
         *  (or this could be passed in from the calling routine?)
         *
         * Unfortunately we don't have the current AdminStatus value,
         *  so we'll need to make another query to retrieve that.
         */
        if_index = fired->name[10];
        if_idx   = (long)if_index;
        have_oper = fired->type == ASN_INTEGER && fired->val.integer &&
            fired->val_len >= sizeof(long);
        if (have_oper)
            oper_val = *fired->val.integer;
        fixed_flag = (trigger->flags & (MTE_TRIGGER_FLAG_FIXED |
                                        MTE_TRIGGER_FLAG_DEF_SESSION));
        ifIndexOid[    10 ] = if_index;
        ifAdminStatus[ 10 ] = if_index;
        ifOperStatus[  10 ] = if_index;
        if (!snmp_varlist_add_variable(&var,
                ifIndexOid, OID_LENGTH(ifIndexOid),
                ASN_INTEGER, &if_idx, sizeof(if_idx)))
            goto err;

        /* Set up a dummy varbind for ifAdminStatus... */
        admin_vp = snmp_varlist_add_variable(&var,
                ifAdminStatus, OID_LENGTH(ifAdminStatus), ASN_NULL, NULL, 0);
        if (!admin_vp)
            goto err;
        /* ... then retrieve the actual value */
        if (sess || fixed_flag)
            netsnmp_query_get(admin_vp, sess);

        if (!snmp_varlist_add_variable(&var,
                ifOperStatus, OID_LENGTH(ifOperStatus),
                have_oper ? ASN_INTEGER : ASN_NULL,
                have_oper ? &oper_val : NULL,
                have_oper ? sizeof(oper_val) : 0))
            goto err;
    } else {
        DEBUGMSGTL(("disman:event:objects",
                    "Unknown internal objects tag (%s)\n", oname));
        return 1;
    }

    if (!var)
        return 1;

    /*
     * ... and insert them into the main varbind list
     *     (at the point specified)
     */
    for (vp = var; vp && vp->next_variable; vp=vp->next_variable)
        ;
    vp->next_variable     = vblist->next_variable;
    vblist->next_variable = var;
    return 0;

err:
    snmp_free_varbind(var);
    return 1;
}

int
mteObjects_read_str(char **linep, char *buf, size_t buf_size)
{
    const char *tok;
    u_char     *str = NULL;
    size_t      len = 0;
    int         ret = -1;

    if (!buf || buf_size == 0)
        return -1;
    if (!linep || !*linep)
        return 0;
    tok = skip_white_const(*linep);
    if (!tok || !*tok)
        return 0;
    *linep = read_config_read_octet_string(tok, &str, &len);
    if (str && len < buf_size && !memchr(str, '\0', len)) {
        memcpy(buf, str, len);
        buf[len] = '\0';
        ret = 1;
    }
    free(str);
    return ret;
}

int
mteObjects_read_uint(char **linep, unsigned int *valp)
{
    char         *tok, *endp = NULL;
    unsigned long parsed;

    *valp = 0;
    if (!linep || !*linep)
        return 0;
    tok = skip_white(*linep);
    if (!tok || !isdigit((unsigned char)*tok)) {
        *linep = NULL;
        return 0;
    }
    errno = 0;
    parsed = strtoul(tok, &endp, 10);
    if (errno != 0 || endp == tok ||
        (*endp != '\0' && !isspace((unsigned char)*endp)) ||
        parsed > UINT_MAX) {
        *linep = NULL;
        return 0;
    }
    *valp = (unsigned int)parsed;
    *linep = skip_white(endp);
    return 1;
}

int
mteObjects_read_long(char **linep, long *valp)
{
    char *tok, *endp = NULL;
    long  parsed;

    *valp = 0;
    if (!linep || !*linep)
        return 0;
    tok = skip_white(*linep);
    if (!tok ||
        !(isdigit((unsigned char)*tok) ||
          (*tok == '-' && isdigit((unsigned char)tok[1])))) {
        *linep = NULL;
        return 0;
    }
    errno = 0;
    parsed = strtol(tok, &endp, 10);
    if (errno != 0 || endp == tok ||
        (*endp != '\0' && !isspace((unsigned char)*endp))) {
        *linep = NULL;
        return 0;
    }
    *valp = parsed;
    *linep = skip_white(endp);
    return 1;
}

int
mteObjects_read_oid(char **linep, oid *buf, size_t *len, int allow_null)
{
    char *tok;
    void *vp = buf;

    if (!linep || !*linep)
        return 0;
    tok = skip_white(*linep);
    if (!tok || !*tok) {
        *linep = NULL;
        return 0;
    }
    memset(buf, 0, MAX_OID_LEN * sizeof(oid));
    *len = MAX_OID_LEN;
    *linep = read_config_read_data(ASN_OBJECT_ID, tok, &vp, len);
    if (*len == 0 &&
        !(allow_null && strncmp(tok, "NULL", 4) == 0 &&
          (tok[4] == '\0' || isspace((unsigned char)tok[4])))) {
        *linep = NULL;
        return 0;
    }
    return 1;
}

/*
 * Converts a configuration token into an integer. Returns 1 upon success and
 * 0 if the token is empty, out of range or has trailing characters.
 */
int
mteObjects_parse_long(const char *arg, long *val)
{
    char *endp;
    long  res;

    if (!arg || !*arg)
        return 0;
    errno = 0;
    res = strtol(arg, &endp, 0);
    if (errno == ERANGE || endp == arg || *endp != '\0')
        return 0;
    *val = res;
    return 1;
}
