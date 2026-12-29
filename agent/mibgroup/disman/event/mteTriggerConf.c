/*
 * DisMan Event MIB:
 *     Implementation of the trigger table configure handling
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/agent_callbacks.h>
#include "utilities/iquery.h"
#include "disman/event/mteObjects.h"
#include "disman/event/mteTrigger.h"
#include "disman/event/mteTriggerConf.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>

netsnmp_feature_require(iquery);
netsnmp_feature_require(mtetrigger_removeentry);
netsnmp_feature_require(snmpd_unregister_config_handler);

static int _mteTriggerConf_init;

/** Initializes the mteTriggerConf module */
void
init_mteTriggerConf(void)
{
    init_trigger_table_data();
    if (_mteTriggerConf_init)
        return;
    _mteTriggerConf_init = 1;

    /*
     * Register config handler for user-level (fixed) triggers ...
     */
    snmpd_register_const_config_handler("monitor",
                                        parse_mteMonitor,
                                        NULL,
                                        "triggername [-I] [-i OID | -o OID]* [-e event] expression ");
    snmpd_register_const_config_handler("defaultMonitors",
                                        parse_default_mteMonitors,
                                        NULL, "yes|no");
    snmpd_register_const_config_handler("linkUpDownNotifications",
                                        parse_linkUpDown_traps,
                                        NULL, "yes|no");

    /*
     * ... for persistent storage of various event table entries ...
     */
    snmpd_register_config_handler("_mteTTable",
                                   parse_mteTTable,   NULL, NULL);
    snmpd_register_config_handler("_mteTDTable",
                                   parse_mteTDTable,  NULL, NULL);
    snmpd_register_config_handler("_mteTExTable",
                                   parse_mteTExTable, NULL, NULL);
    snmpd_register_config_handler("_mteTBlTable",
                                   parse_mteTBlTable, NULL, NULL);
    snmpd_register_config_handler("_mteTThTable",
                                   parse_mteTThTable, NULL, NULL);

    /*
     * ... and backwards compatibility with the previous implementation.
     */
    snmpd_register_config_handler("mteTriggerTable",
                                   parse_mteTriggerTable, NULL, NULL);

    /*
     * Register to save (non-fixed) entries when the agent shuts down
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_mteTTable, NULL);
    snmp_register_callback(SNMP_CALLBACK_APPLICATION,
                           SNMPD_CALLBACK_PRE_UPDATE_CONFIG,
                           clear_mteTTable, NULL);
}

void
shutdown_mteTriggerConf(void)
{
    if (!_mteTriggerConf_init)
        return;
    _mteTriggerConf_init = 0;

    snmpd_unregister_config_handler("monitor");
    snmpd_unregister_config_handler("defaultMonitors");
    snmpd_unregister_config_handler("linkUpDownNotifications");
    snmpd_unregister_config_handler("_mteTTable");
    snmpd_unregister_config_handler("_mteTDTable");
    snmpd_unregister_config_handler("_mteTExTable");
    snmpd_unregister_config_handler("_mteTBlTable");
    snmpd_unregister_config_handler("_mteTThTable");
    snmpd_unregister_config_handler("mteTriggerTable");

    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                             store_mteTTable, NULL, 1);
    snmp_unregister_callback(SNMP_CALLBACK_APPLICATION,
                             SNMPD_CALLBACK_PRE_UPDATE_CONFIG,
                             clear_mteTTable, NULL, 1);
    mteTrigger_cleanup_table();
}

/* ==============================
 *
 *       utility routines
 *
 * ============================== */

    /*
     * Find or create the specified trigger entry
     */
static netsnmp_tdata_row *
_find_or_create_mteTrigger_row(const char *owner, const char *tname,
                               int *created_out)
{
    netsnmp_variable_list owner_var, tname_var;
    netsnmp_tdata_row    *row;

    *created_out = 0;
    if (!trigger_table_data)
        return NULL;
    memset(&owner_var, 0, sizeof(netsnmp_variable_list));
    memset(&tname_var, 0, sizeof(netsnmp_variable_list));
    snmp_set_var_typed_value(&owner_var, ASN_OCTET_STR, owner, strlen(owner));
    snmp_set_var_typed_value(&tname_var, ASN_PRIV_IMPLIED_OCTET_STR,
                             tname, strlen(tname));
    owner_var.next_variable = &tname_var;
    row = netsnmp_tdata_row_get_byidx(trigger_table_data, &owner_var);
    if (!row) {
        row = mteTrigger_createEntry(owner, tname, 0);
        if (row)
            *created_out = 1;
    }
    return row;
}

struct mteTrigger *
_find_mteTrigger_entry( const char *owner, char *tname )
{
    int created = 0;
    netsnmp_tdata_row *row =
        _find_or_create_mteTrigger_row(owner, tname, &created);

    return row ? (struct mteTrigger *)row->data : NULL;
}

static void
_mteTConf_read_col_str(char **linep, char *buf, size_t size, int *errp)
{
    memset(buf, 0, size);
    if (!linep || !*linep || mteObjects_read_str(linep, buf, size) <= 0) {
        if (errp)
            *errp = 1;
    }
}

static void
_mteTConf_read_uint(char **linep, unsigned int *valp, int *errp)
{
    if (!mteObjects_read_uint(linep, valp) && errp)
        *errp = 1;
}

static void
_mteTConf_read_long(char **linep, long *valp, int *errp)
{
    if (!mteObjects_read_long(linep, valp) && errp)
        *errp = 1;
}

static void
_mteTConf_read_oid(char **linep, oid *buf, size_t *len, int *errp)
{
    if (!mteObjects_read_oid(linep, buf, len, 1) && errp)
        *errp = 1;
}

static int
_mteTConf_parse_next_long(const char **cpp, long *val)
{
    const char *tok;
    char       *buf;
    size_t      len;
    int         ok;

    if (!cpp || !*cpp)
        return 0;
    tok = skip_white_const(*cpp);
    if (!tok || !*tok)
        return 0;
    len = strlen(tok) + 1;
    buf = malloc(len);
    if (!buf)
        return 0;
    buf[0] = '\0';
    tok = copy_nword_const(tok, buf, len);
    ok = mteObjects_parse_long(buf, val);
    free(buf);
    if (!ok)
        return 0;
    *cpp = tok ? skip_white_const(tok) : NULL;
    return 1;
}

struct mteTrigger *
_find_typed_mteTrigger_entry( const char *owner, char *tname, int type )
{
    struct mteTrigger *entry = _find_mteTrigger_entry( owner, tname );
    if (!entry)
        return NULL;

    /*
     *  If this is an existing (i.e. valid) entry of the
     *    same type, then throw an error and discard it.
     *  But allow combined Existence/Boolean/Threshold trigger.
     */
    if ((entry->flags & MTE_TRIGGER_FLAG_VALID) &&
        (entry->mteTriggerTest & type )) {
        config_perror("duplicate trigger name");
        return NULL;
    }
    return entry;
}


/* ================================================
 *
 *  Handlers for user-configured (static) triggers
 *
 * ================================================ */

int
_mteTrigger_callback_enable( int   majorID,    int   minorID,
                             void *serverargs, void *clientarg)
{
    struct mteTrigger *entry = (struct mteTrigger *)clientarg;
    mteTrigger_enable( entry );

    return 0;
}


/*
 * Parses the argument of the -r option: a number of seconds, or a decimal or
 * octal number followed by one of the suffixes s, m, h, d or w.
 */
static int
_parse_mte_frequency(const char *arg, u_long *out)
{
    char         *endp;
    unsigned long val, mult;

    if (!isdigit((unsigned char)arg[0]))
        return -1;
    errno = 0;
    val = strtoul(arg, &endp, 0);
    if (errno != 0 || endp == arg)
        return -1;
    switch (*endp) {
    case '\0':
    case 's':
    case 'S':
        mult = 1;
        break;
    case 'm':
    case 'M':
        mult = 60;
        break;
    case 'h':
    case 'H':
        mult = 60 * 60;
        break;
    case 'd':
    case 'D':
        mult = 24 * 60 * 60;
        break;
    case 'w':
    case 'W':
        mult = 7 * 24 * 60 * 60;
        break;
    default:
        return -1;
    }
    if (*endp != '\0' &&
        (endp[1] != '\0' ||
         (arg[0] == '0' && (arg[1] == 'x' || arg[1] == 'X'))))
        return -1;
    if (val > 0xffffffffUL / mult)
        return -1;
    *out = val * mult;
    return 0;
}

void
parse_mteMonitor(const char *token, const char *line)
{
    char   buf[  SPRINT_MAX_LEN];
    char   tname[MTE_STR1_LEN+1];
    const char  *cp;
    long   test = 0;

    char   ename[MTE_STR1_LEN+1];
    long   flags = MTE_TRIGGER_FLAG_ENABLED |
                   MTE_TRIGGER_FLAG_ACTIVE  |
                   MTE_TRIGGER_FLAG_FIXED   |
                   MTE_TRIGGER_FLAG_VWILD   |
                   MTE_TRIGGER_FLAG_SYSUPT  |
                   MTE_TRIGGER_FLAG_VALID;
    long   idx     = 0;
    long   startup = 1;    /* ??? or 0 */
    u_long repeat  = 600;
    netsnmp_session *sess = NULL;

    int    seen_name = 0;
    int    seen_discont = 0;
    int    have_expr = 0;
    int    dthresh_err = 0;
    char   oid_name_buf[SPRINT_MAX_LEN];
    char   skipbuf[SPRINT_MAX_LEN];
    oid    name_buf[MAX_OID_LEN];
    oid    doid[MAX_OID_LEN];
    size_t name_buf_len = 0;
    size_t doid_len = 0;
    u_char op    = 0;
    long   value = 0;
    long   rise  = 0, dfall = 0, drise = 0;
    int    has_delta_thresh = 0;
    const char *thresh_rest = NULL;

    struct mteObject  *object;
    struct mteTrigger *entry;

    if (!line) {
        config_perror("missing monitor specification");
        return;
    }

    DEBUGMSGTL(("disman:event:conf", "Parsing disman monitor config (%s)\n", line));

    /*
     * Before parsing the configuration fully, first
     * skim through the config line in order to:
     *   a) locate the name for the trigger, and
     *   b) identify the type of trigger test
     *
     * This information will be used both for creating the trigger
     *  entry, and registering any additional payload objects.
     */
    memset( buf,          0, sizeof(buf));
    memset( oid_name_buf, 0, sizeof(oid_name_buf));
    memset( skipbuf,      0, sizeof(skipbuf));
    memset( tname,        0, sizeof(tname));
    memset( ename,        0, sizeof(ename));
    memset( name_buf,     0, sizeof(name_buf));
    memset( doid,         0, sizeof(doid));
    for (cp = copy_nword_const(line, buf, SPRINT_MAX_LEN);
         ;
         cp = copy_nword_const(cp,   buf, SPRINT_MAX_LEN)) {

        if ( buf[0] == '-' ) {
            switch (buf[1]) {
            case 't':
                /* No longer necessary */
                break;
            case 'd':
            case 'e':
            case 'o':
            case 'r':
            case 'u':
                /* skip option parameter (respecting quotes) */
                cp = copy_nword_const(cp, skipbuf, sizeof(skipbuf));
                break;
            case 'D':
            case 'I':
            case 's':
            case 'S':
                /* flag options */
                break;
            case 'i':
                /*
                 * '-i' can act as a flag or take a parameter.
                 *      Handle either case.
                 */
                if (cp && *cp != '-')
                    cp = copy_nword_const(cp, skipbuf, sizeof(skipbuf));
                break;
            case '\0':
                /* '-' placeholder value */
                break;
            default:
                config_perror("unrecognised option");
                return;
            }
        } else {
            /*
             * Save the first non-option parameter as the trigger name.
             *
             * This name will also be used to register entries in the
             *    mteObjectsTable, so insert a distinguishing prefix.
             * This will ensure combined trigger entries don't clash with
             *    each other, or with a similarly-named notification event.
             */
            if ( !tname[0] ) {
                tname[0] = '_';
                tname[1] = '_';   /* Placeholder */
                strlcpy(tname + 2, buf, sizeof(tname) - 2);
            } else {
                /*
                 * This marks the beginning of the monitor expression,
                 *   so we don't need to scan any further
                 */
                have_expr = 1;
                break;
            }
        }
        if (!cp)
            break;
    }

    if (!tname[2] || !have_expr) {
        config_perror("missing monitor expression");
        return;
    }

    /*
     * Now let's examine the expression to determine the type of
     *   monitor being configured.  There are four possible forms:
     *     != OID  (or ! OID)     (existence test)
     *        OID                 (existence test)
     *        OID  op  VALUE      (boolean   test)
     *        OID  MIN MAX        (threshold test)
     */
    if ( *buf == '!' ) {
       /*
        * If the expression starts with '!=' or '!', then
        *  it must be the first style of existence test.
        */
       test = MTE_TRIGGER_EXISTENCE;
    } else if (cp) {
       /*
        * Otherwise the first token is the OID to be monitored.
        *   Skip it and look at the next token (if any).
        */
        cp = copy_nword_const(cp,   buf, SPRINT_MAX_LEN);
        if (buf[0] != '\0') {
            /*
             * If this is a numeric value, then it'll be the MIN
             *   field of a threshold test (the fourth form)
             * Otherwise it'll be the operation field of a
             *   boolean test (the third form)
             */
            if ( isdigit((unsigned char)(buf[0])) || buf[0] == '-' )
                test = MTE_TRIGGER_THRESHOLD;
            else
                test = MTE_TRIGGER_BOOLEAN;
        } else {
            /*
             * If there isn't a "next token", then this
             *   must be the second style of existence test.
             */
            test = MTE_TRIGGER_EXISTENCE;
        }
    } else {
        test = MTE_TRIGGER_EXISTENCE;
    }

    /*
     * Use the type of trigger test to update the trigger name buffer
     */
    switch (test) {
    case MTE_TRIGGER_BOOLEAN:
        tname[1] = 'B'; break;
    case MTE_TRIGGER_THRESHOLD:
        tname[1] = 'T'; break;
    case MTE_TRIGGER_EXISTENCE:
        tname[1] = 'X'; break;
    }

    /*
     * Reject duplicate (name, test) definitions before registering
     * any payload objects under ("snmpd.conf", tname).
     */
    if (trigger_table_data) {
        netsnmp_variable_list owner_var, tname_var;
        netsnmp_tdata_row    *dup_row;

        memset(&owner_var, 0, sizeof(owner_var));
        memset(&tname_var, 0, sizeof(tname_var));
        snmp_set_var_typed_value(&owner_var, ASN_OCTET_STR,
                                 "snmpd.conf", 10);
        snmp_set_var_typed_value(&tname_var, ASN_PRIV_IMPLIED_OCTET_STR,
                                 tname + 2, strlen(tname + 2));
        owner_var.next_variable = &tname_var;
        dup_row = netsnmp_tdata_row_get_byidx(trigger_table_data, &owner_var);
        if (dup_row && dup_row->data &&
            (((struct mteTrigger *)dup_row->data)->flags &
             MTE_TRIGGER_FLAG_VALID) &&
            (((struct mteTrigger *)dup_row->data)->mteTriggerTest & test)) {
            config_perror("duplicate trigger name");
            return;
        }
    }

    /*
     * Now start parsing again at the beginning of the directive,
     *   extracting the various options...
     */
    for (cp = copy_nword_const(line, buf, SPRINT_MAX_LEN);
         ;
         cp = copy_nword_const(cp,   buf, SPRINT_MAX_LEN)) {

        if (buf[0] == '-' ) {
            switch (buf[1]) {
            case 'D':   /* delta sample value */
                flags |= MTE_TRIGGER_FLAG_DELTA;
                break;

            case 'd':   /* discontinuity OID (implies delta sample) */
                flags |= MTE_TRIGGER_FLAG_DELTA;
                seen_discont = 1;
                if (buf[2] == 'i')
                    flags &= ~MTE_TRIGGER_FLAG_DWILD;
                else
                    flags |= MTE_TRIGGER_FLAG_DWILD;
                memset( oid_name_buf, 0, sizeof(oid_name_buf));
                memset( doid,         0, sizeof(doid));
                doid_len = MAX_OID_LEN;
                cp = copy_nword_const(cp, oid_name_buf, sizeof(oid_name_buf));
                if (!oid_name_buf[0] ||
                    !snmp_parse_oid(oid_name_buf, doid, &doid_len)) {
                    snmp_log(LOG_ERR, "discontinuity OID: %s\n", oid_name_buf);
                    config_perror("unknown discontinuity OID");
                    goto err;
                }
                if ( snmp_oid_compare( doid, doid_len,
                                       _sysUpTime_instance,
                                       _sysUpTime_inst_len) != 0 )
                    flags &= ~MTE_TRIGGER_FLAG_SYSUPT;
                else
                    flags |= MTE_TRIGGER_FLAG_SYSUPT;
                oid_name_buf[0] = '\0';
                break;
    
            case 'e':   /*  event */
                cp     = copy_nword_const(cp, ename, sizeof(ename));
                break;
    
            case 'I':   /* value instance */
                flags &= ~MTE_TRIGGER_FLAG_VWILD;
                break;
    
                        /*
                         * "instance" flag:
                         *     either non-wildcarded mteTriggerValueID
                         *       (backwards compatibility - see '-I')
                         *     or exact payload OID
                         *       (c.f. notificationEvent config)
                         */
            case 'i':
                if ( cp && *cp == '-' ) {
                    /* Backwards compatibility - now '-I' */
                    flags &= ~MTE_TRIGGER_FLAG_VWILD;
                    continue;
                }
                idx++;
                cp     = copy_nword_const(cp, buf, SPRINT_MAX_LEN);
                object = buf[0] ?
                    mteObjects_addOID("snmpd.conf", tname, idx, buf, 0) : NULL;
                if (!object) {
                    snmp_log(LOG_ERR, "Unknown payload OID: %s\n", buf);
                    config_perror("Unknown payload OID");
                    goto err;
                }
                idx = object->mteOIndex;
                break;
    
            case 'o':   /*  object  */
                idx++;
                cp     = copy_nword_const(cp, buf, SPRINT_MAX_LEN);
                object = buf[0] ?
                    mteObjects_addOID("snmpd.conf", tname, idx, buf, 1) : NULL;
                if (!object) {
                    snmp_log(LOG_ERR, "Unknown payload OID: %s\n", buf);
                    config_perror("Unknown payload OID");
                    goto err;
                }
                idx = object->mteOIndex;
                break;
    
            case 'r':   /*  repeat frequency */
                cp = copy_nword_const(cp, buf, SPRINT_MAX_LEN);
                if (_parse_mte_frequency(buf, &repeat) < 0) {
                    config_perror("invalid frequency");
                    goto err;
                }
                break;
    
            case 'S':   /* disable startup tests */
                startup = 0;
                break;

            case 's':   /* enable startup tests (default?) */
                startup = 1;
                break;

            case 't':   /* threshold test - already handled */
                break;
    
            case 'u':   /*  user */
                cp     = copy_nword_const(cp, buf, SPRINT_MAX_LEN);
                if (!buf[0]) {
                    config_perror("missing -u user name");
                    goto err;
                }
                if (flags & MTE_TRIGGER_FLAG_OWN_SESSION) {
                    netsnmp_iquery_close_session(&sess);
                    flags &= ~MTE_TRIGGER_FLAG_OWN_SESSION;
                }
                sess   = netsnmp_iquery_user_session(buf);
                if (NULL == sess) {
                    snmp_log(LOG_ERR, "user name %s not found\n", buf);
                    config_perror("Unknown user name\n");
                    goto err;
                }
                flags |= MTE_TRIGGER_FLAG_OWN_SESSION;
                break;
            }
        } else {
            /*
             * Skip the first non-option token - the trigger
             *  name (which has already been processed earlier).
             */
            if ( !seen_name ) {
                seen_name = 1;
            } else {
                /*
                 * But the next non-option token encountered will
                 *  mark the start of the expression to be monitored.
                 *
                 * There are three possible expression formats:
                 *      [op] OID               (existence tests)
                 *      OID op value           (boolean tests)
                 *      OID val val [val val]  (threshold tests)
                 * 
                 * Extract the OID, operation and (first) value.
                 */
                switch ( test ) {
                case MTE_TRIGGER_EXISTENCE:
                    /*
                     * Identify the existence operator (if any)...
                     */
                    op = MTE_EXIST_PRESENT;
                    if (buf[0] == '!') {
                       if (buf[1] == '=') {
                           op = MTE_EXIST_CHANGED;
                       } else {
                           op = MTE_EXIST_ABSENT;
                       }
                       if (!cp) {
                           config_perror("missing existence monitor OID");
                           goto err;
                       }
                       cp = copy_nword_const(cp, buf, SPRINT_MAX_LEN);
                    }
                    if (!buf[0]) {
                        config_perror("missing existence monitor OID");
                        goto err;
                    }
                    /*
                     * ... then extract the monitored OID.
                     *     (ignoring anything that remains)
                     */
                    strlcpy(oid_name_buf, buf, sizeof(oid_name_buf));
                    cp = NULL;  /* To terminate the processing loop */
                    DEBUGMSGTL(("disman:event:conf", "%s: Exist (%s, %d)\n",
                                                     tname, oid_name_buf, op));
                    break;
    
                case MTE_TRIGGER_BOOLEAN:
                    /*
                     * Extract the monitored OID, and 
                     *   identify the boolean operator ...
                     */
                    strlcpy(oid_name_buf, buf, sizeof(oid_name_buf));
                    if (!cp) {
                        config_perror("missing boolean operator");
                        goto err;
                    }
                    cp = copy_nword_const(cp, buf, SPRINT_MAX_LEN);
                    if (strcmp(buf, "!=") == 0) {
                       op = MTE_BOOL_UNEQUAL;
                    } else if (strcmp(buf, "==") == 0 ||
                               strcmp(buf, "=") == 0) {
                       op = MTE_BOOL_EQUAL;
                    } else if (strcmp(buf, "<=") == 0) {
                       op = MTE_BOOL_LESSEQUAL;
                    } else if (strcmp(buf, "<") == 0) {
                       op = MTE_BOOL_LESS;
                    } else if (strcmp(buf, ">=") == 0) {
                       op = MTE_BOOL_GREATEREQUAL;
                    } else if (strcmp(buf, ">") == 0) {
                       op = MTE_BOOL_GREATER;
                    } else {
                        config_perror("unknown boolean operator");
                        goto err;
                    }
                    if (!cp) {
                        config_perror("missing boolean comparison value");
                        goto err;
                    }
                    /*
                     * ... then extract the comparison value.
                     *     (ignoring anything that remains)
                     */
                    cp    = copy_nword_const(cp, buf, SPRINT_MAX_LEN);
                    if (!mteObjects_parse_long(buf, &value)) {
                        config_perror("invalid boolean comparison value");
                        goto err;
                    }
                    cp = NULL;  /* To terminate the processing loop */
                    DEBUGMSGTL(("disman:event:conf", "%s: Bool (%s, %d, %ld)\n",
                                              tname, oid_name_buf, op, value));
                    break;
    
                case MTE_TRIGGER_THRESHOLD:
                    /*
                     * Extract the monitored OID, and 
                     *   the first comparison value...
                     */
                    strlcpy(oid_name_buf, buf, sizeof(oid_name_buf));
                    memset(buf, 0, SPRINT_MAX_LEN);
                    if (!cp) {
                        config_perror("missing threshold fall value");
                        goto err;
                    }
                    cp  = copy_nword_const(cp, buf, SPRINT_MAX_LEN);
                    if (!mteObjects_parse_long(buf, &value)) {
                        config_perror("invalid threshold fall value");
                        goto err;
                    }
    
                    /*
                     * ... then save the rest of the line for later.
                     */
                    if (!cp) {
                        config_perror("missing threshold rise value");
                        goto err;
                    }
                    thresh_rest = cp;
                    cp = NULL;  /* To terminate the processing loop */
                    DEBUGMSGTL(("disman:event:conf", "%s: Thresh (%s, %ld, %s)\n",
                                              tname, oid_name_buf, value,
                                              thresh_rest));
                    break;
                }
            }
        }
        if (!cp)
            break;
    }

    if (!oid_name_buf[0]) {
        config_perror("missing monitor OID");
        goto err;
    }
    name_buf_len = MAX_OID_LEN;
    if (!snmp_parse_oid(oid_name_buf, name_buf, &name_buf_len)) {
        snmp_log(LOG_ERR, "trigger OID: %s\n", oid_name_buf);
        config_perror("unknown monitor OID");
        goto err;
    }
    if (test == MTE_TRIGGER_THRESHOLD) {
        const char *dcp = thresh_rest;

        if (!_mteTConf_parse_next_long(&dcp, &rise)) {
            config_perror("invalid threshold rise value");
            goto err;
        }
        if (dcp && *dcp != '\0') {
            has_delta_thresh = 1;
            if (flags & MTE_TRIGGER_FLAG_DELTA) {
                dthresh_err = 1;
            } else {
                if (!_mteTConf_parse_next_long(&dcp, &dfall)) {
                    config_perror("invalid delta fall threshold");
                    goto err;
                }
                if (!dcp || *dcp == '\0') {
                    dthresh_err = 2;
                } else if (!_mteTConf_parse_next_long(&dcp, &drise) ||
                           (dcp && *dcp != '\0')) {
                    config_perror("invalid delta rise threshold");
                    goto err;
                }
            }
        }
    }
    if (dthresh_err) {
        config_perror(dthresh_err == 1 ?
                      "Delta-threshold on delta-samples not supported" :
                      "missing delta rise threshold");
        goto err;
    }

    if (NULL == sess) {
        sess = netsnmp_query_get_default_session();
        if (NULL == sess) {
            config_perror
                ("You must specify a default user name using the agentSecName token\n");
            goto err;
        }
    }

    /*
     *  ... and then create the new trigger entry...
     */
    entry = _find_typed_mteTrigger_entry( "snmpd.conf", tname+2, test );
    if (!entry)
        goto err;
    if ((has_delta_thresh && (entry->flags & MTE_TRIGGER_FLAG_DELTA)) ||
        ((flags & MTE_TRIGGER_FLAG_DELTA) &&
         (entry->mteTThDRiseEvent[0] != '\0' ||
          entry->mteTThDFallEvent[0] != '\0'))) {
        /* Reject combining delta sampling with delta thresholds. */
        config_perror("Delta-threshold on delta-samples not supported");
        goto err;
    }

    /*
     *  ... populate the type-independent fields...
     *     (setting the delta discontinuity OID first)
     */
    if (entry->session && (entry->flags & MTE_TRIGGER_FLAG_OWN_SESSION) &&
        entry->session != sess) {
        netsnmp_iquery_close_session(&entry->session);
        entry->flags &= ~MTE_TRIGGER_FLAG_OWN_SESSION;
    }
    entry->session               = sess;
    if (entry->flags & MTE_TRIGGER_FLAG_VALID) {
        if ((flags & MTE_TRIGGER_FLAG_DELTA) &&
            !(entry->flags & MTE_TRIGGER_FLAG_DELTA) && !seen_discont)
            entry->flags = (entry->flags & ~MTE_TRIGGER_FLAG_DWILD) |
                           MTE_TRIGGER_FLAG_SYSUPT;
        if (seen_discont) {
            entry->flags &= ~(MTE_TRIGGER_FLAG_SYSUPT |
                              MTE_TRIGGER_FLAG_DWILD);
            entry->flags |= flags & (MTE_TRIGGER_FLAG_SYSUPT |
                                     MTE_TRIGGER_FLAG_DWILD);
            if (!(flags & MTE_TRIGGER_FLAG_SYSUPT)) {
                memset(entry->mteDeltaDiscontID, 0,
                       sizeof(entry->mteDeltaDiscontID));
                memcpy(entry->mteDeltaDiscontID, doid,
                       doid_len * sizeof(oid));
                entry->mteDeltaDiscontID_len = doid_len;
            } else {
                memset(entry->mteDeltaDiscontID, 0,
                       sizeof(entry->mteDeltaDiscontID));
                memcpy(entry->mteDeltaDiscontID, _sysUpTime_instance,
                       _sysUpTime_inst_len * sizeof(oid));
                entry->mteDeltaDiscontID_len = _sysUpTime_inst_len;
            }
        }
        entry->flags &= ~MTE_TRIGGER_FLAG_VWILD;
        entry->flags |= flags & ~(MTE_TRIGGER_FLAG_SYSUPT |
                                  MTE_TRIGGER_FLAG_DWILD);
    } else {
        if ((flags & MTE_TRIGGER_FLAG_DELTA) &&
            !(flags & MTE_TRIGGER_FLAG_SYSUPT)) {
            memset(entry->mteDeltaDiscontID, 0,
                   sizeof(entry->mteDeltaDiscontID));
            memcpy(entry->mteDeltaDiscontID, doid, doid_len * sizeof(oid));
            entry->mteDeltaDiscontID_len = doid_len;
        }
        entry->flags |= flags;
    }
    entry->mteTriggerTest       |= test;
    entry->mteTriggerFrequency   = repeat;
    entry->mteTriggerValueID_len = name_buf_len;
    memcpy(entry->mteTriggerValueID, name_buf, name_buf_len*sizeof(oid));

    /*
     * ... and the relevant test-specific fields.
     */
    switch (test) {
    case MTE_TRIGGER_EXISTENCE:
        entry->mteTExTest = op;
        if (!startup)
            entry->mteTExStartup = 0;
        else if (op != MTE_EXIST_CHANGED)
            entry->mteTExStartup = op;
        if ( idx > 0 ) {
            /*
             * Refer to the objects for this trigger (if any)...
             */
            memset(entry->mteTExObjOwner, 0,     MTE_STR1_LEN+1);
            memcpy(entry->mteTExObjOwner, "snmpd.conf",      10);
            memcpy(entry->mteTExObjects,  tname, MTE_STR1_LEN+1);
        }
        if ( ename[0] ) {
            /*
             * ... and the specified event...
             */
            memset(entry->mteTExEvOwner,  0,     MTE_STR1_LEN+1);
            if ( ename[0] == '_' )
                memcpy(entry->mteTExEvOwner,  "_snmpd",       6);
            else
                memcpy(entry->mteTExEvOwner,  "snmpd.conf",  10);
            memcpy(entry->mteTExEvent,    ename, MTE_STR1_LEN+1);
        } else {
            /*
             * ... or the hardcoded default event.
             */
            memset(entry->mteTExEvOwner,  0,     MTE_STR1_LEN+1);
            memset(entry->mteTExEvent,    0,     MTE_STR1_LEN+1);
            memcpy(entry->mteTExEvOwner,  "_snmpd",           6);
            memcpy(entry->mteTExEvent,    "_mteTriggerFired", 16);
        }
        break;
    case MTE_TRIGGER_BOOLEAN:
        entry->mteTBoolComparison = op;
        entry->mteTBoolValue      = value;
        if (!startup)
            entry->flags &= ~MTE_TRIGGER_FLAG_BSTART;
        if ( idx > 0 ) {
            /*
             * Refer to the objects for this trigger (if any)...
             */
            memset(entry->mteTBoolObjOwner, 0,     MTE_STR1_LEN+1);
            memcpy(entry->mteTBoolObjOwner, "snmpd.conf",      10);
            memcpy(entry->mteTBoolObjects,  tname, MTE_STR1_LEN+1);
        }
        if ( ename[0] ) {
            /*
             * ... and the specified event...
             */
            memset(entry->mteTBoolEvOwner,  0,     MTE_STR1_LEN+1);
            if ( ename[0] == '_' )
                memcpy(entry->mteTBoolEvOwner,  "_snmpd",       6);
            else
                memcpy(entry->mteTBoolEvOwner,  "snmpd.conf",  10);
            memcpy(entry->mteTBoolEvent,    ename, MTE_STR1_LEN+1);
        } else {
            /*
             * ... or the hardcoded default event.
             */
            memset(entry->mteTBoolEvOwner,  0,     MTE_STR1_LEN+1);
            memset(entry->mteTBoolEvent,    0,     MTE_STR1_LEN+1);
            memcpy(entry->mteTBoolEvOwner,  "_snmpd",           6);
            memcpy(entry->mteTBoolEvent,    "_mteTriggerFired", 16);
        }
        break;
    case MTE_TRIGGER_THRESHOLD:
            entry->mteTThFallValue  = value;
            entry->mteTThRiseValue  = rise;
            if (!startup)
                entry->mteTThStartup = 0;
            if ( idx > 0 ) {
                /*
                 * Refer to the objects for this trigger (if any)...
                 */
                memset(entry->mteTThObjOwner,   0,     MTE_STR1_LEN+1);
                memcpy(entry->mteTThObjOwner,   "snmpd.conf",      10);
                memcpy(entry->mteTThObjects,    tname, MTE_STR1_LEN+1);
            }
            if ( ename[0] ) {
                /*
                 * ... and the specified event...
                 *  (using the same event for all triggers)
                 */
                memset(entry->mteTThRiseOwner,  0,     MTE_STR1_LEN+1);
                if ( ename[0] == '_' )
                    memcpy(entry->mteTThRiseOwner,  "_snmpd",       6);
                else
                    memcpy(entry->mteTThRiseOwner,  "snmpd.conf",  10);
                memcpy(entry->mteTThRiseEvent,  ename, MTE_STR1_LEN+1);
                memset(entry->mteTThFallOwner,  0,     MTE_STR1_LEN+1);
                if ( ename[0] == '_' )
                    memcpy(entry->mteTThFallOwner,  "_snmpd",       6);
                else
                    memcpy(entry->mteTThFallOwner,  "snmpd.conf",  10);
                memcpy(entry->mteTThFallEvent,  ename, MTE_STR1_LEN+1);
            } else {
                /*
                 * ... or the hardcoded default events.
                 */
                memset(entry->mteTThRiseOwner,  0,     MTE_STR1_LEN+1);
                memset(entry->mteTThFallOwner,  0,     MTE_STR1_LEN+1);
                memset(entry->mteTThRiseEvent,  0,     MTE_STR1_LEN+1);
                memset(entry->mteTThFallEvent,  0,     MTE_STR1_LEN+1);
                memcpy(entry->mteTThRiseOwner,  "_snmpd",           6);
                memcpy(entry->mteTThFallOwner,  "_snmpd",           6);
                memcpy(entry->mteTThRiseEvent,  "_mteTriggerRising", 17);
                memcpy(entry->mteTThFallEvent,  "_mteTriggerFalling", 18);
            }

        /*
         * Set (optional) Delta thresholds & events
         */
        if (has_delta_thresh) {
            entry->mteTThDFallValue  = dfall;
            entry->mteTThDRiseValue  = drise;
            /*
             * Set the events in the same way as before
             */
            if ( ename[0] ) {
                memset(entry->mteTThDRiseOwner,  0,     MTE_STR1_LEN+1);
                if ( ename[0] == '_' )
                    memcpy(entry->mteTThDRiseOwner,  "_snmpd",       6);
                else
                    memcpy(entry->mteTThDRiseOwner,  "snmpd.conf",  10);
                memcpy(entry->mteTThDRiseEvent,  ename, MTE_STR1_LEN+1);
                memset(entry->mteTThDFallOwner,  0,     MTE_STR1_LEN+1);
                if ( ename[0] == '_' )
                    memcpy(entry->mteTThDFallOwner,  "_snmpd",       6);
                else
                    memcpy(entry->mteTThDFallOwner,  "snmpd.conf",  10);
                memcpy(entry->mteTThDFallEvent,  ename, MTE_STR1_LEN+1);
            } else {
                memset(entry->mteTThDRiseOwner,  0,     MTE_STR1_LEN+1);
                memset(entry->mteTThDFallOwner,  0,     MTE_STR1_LEN+1);
                memset(entry->mteTThDRiseEvent,  0,     MTE_STR1_LEN+1);
                memset(entry->mteTThDFallEvent,  0,     MTE_STR1_LEN+1);
                memcpy(entry->mteTThDRiseOwner,  "_snmpd",           6);
                memcpy(entry->mteTThDFallOwner,  "_snmpd",           6);
                memcpy(entry->mteTThDRiseEvent,  "_mteTriggerRising", 17);
                memcpy(entry->mteTThDFallEvent,  "_mteTriggerFalling", 18);
            }
        }
 
        break;
    }
    if (!entry->enable_cb) {
        entry->enable_cb = _mteTrigger_callback_enable;
        snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                               SNMP_CALLBACK_POST_READ_CONFIG,
                               _mteTrigger_callback_enable, entry);
    }
    return;

err:
    mteObjects_removeEntries("snmpd.conf", tname);
    if (flags & MTE_TRIGGER_FLAG_OWN_SESSION)
        netsnmp_iquery_close_session(&sess);
}

void
parse_linkUpDown_traps(const char *token, const char *line)
{
    /*
     * XXX - This isn't strictly correct according to the
     *       definitions in IF-MIB, but will do for now.
     */
    if (strncmp( line, "yes", 3) == 0) {
        DEBUGMSGTL(("disman:event:conf", "Registering linkUpDown traps\n"));

        /* ifOperStatus */
        parse_mteMonitor("monitor",
            "-r 60 -S -e _linkUp   \"linkUp\"   .1.3.6.1.2.1.2.2.1.8 != 2");
        parse_mteMonitor("monitor",
            "-r 60 -S -e _linkDown \"linkDown\" .1.3.6.1.2.1.2.2.1.8 == 2");
    }
}


void
parse_default_mteMonitors(const char *token, const char *line)
{
    if (strncmp( line, "yes", 3) == 0) {
        DEBUGMSGTL(("disman:event:conf", "Registering default monitors\n"));

        parse_mteMonitor("monitor",
            "-o prNames -o prErrMessage   \"process table\" prErrorFlag  != 0");
        parse_mteMonitor("monitor",
            "-o memErrorName -o memSwapErrorMsg \"memory\"  memSwapError != 0");
        parse_mteMonitor("monitor",
            "-o extNames -o extOutput     \"extTable\"      extResult    != 0");
        parse_mteMonitor("monitor",
            "-o dskPath -o dskErrorMsg    \"dskTable\"      dskErrorFlag != 0");
        parse_mteMonitor("monitor",
            "-o laNames -o laErrMessage   \"laTable\"       laErrorFlag  != 0");
        parse_mteMonitor("monitor",
            "-o fileName -o fileErrorMsg  \"fileTable\"    fileErrorFlag != 0");
        parse_mteMonitor("monitor",
            "-o snmperrErrMessage         \"snmperrs\"  snmperrErrorFlag != 0");
    }
    return;
}

/* ================================================
 *
 *  Handlers for loading persistent trigger entries
 *
 * ================================================ */



/* 
 *  Entries for the main mteTriggerTable
 */

static int
_mteTConf_read_bitmask_byte(char **linep, u_char *out, int *errp)
{
    u_char *tmp = NULL;
    size_t  len = 0;

    *out = 0;
    if (!linep || !*linep) {
        if (errp)
            *errp = 1;
        return 0;
    }
    *linep = read_config_read_octet_string(*linep, &tmp, &len);
    if (!tmp || len > 1) {
        free(tmp);
        if (errp)
            *errp = 1;
        *linep = NULL;
        return 0;
    }
    if (len == 1)
        *out = tmp[0];
    free(tmp);
    return 1;
}

static char *
_parse_mteTCols_checked(char *line, struct mteTrigger *entry, int bcomp,
                        int *errp)
{
    unsigned int tmp = 0;

    if (errp)
        *errp = 0;
    if (!bcomp && (!line || !*line)) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    _mteTConf_read_col_str(&line, entry->mteTriggerComment,
                           sizeof(entry->mteTriggerComment), errp);
    if ( bcomp ) {
        /*
         * The newer style of config directive skips the
         *   mteTriggerTest and mteTriggerSampleType values,
         *   as these are set implicitly from the relevant
         *   config directives.
         * Backwards compatability with the previous (combined) 
         *   style reads these in explicitly.
         */
        {
            u_char bitval = 0;

            if (_mteTConf_read_bitmask_byte(&line, &bitval, errp))
                entry->mteTriggerTest = bitval;
        }
        tmp = 0;
        _mteTConf_read_uint(&line, &tmp, errp);
        if (tmp == 2)
            entry->flags |= MTE_TRIGGER_FLAG_DELTA;
    }
    _mteTConf_read_oid(&line, entry->mteTriggerValueID,
                       &entry->mteTriggerValueID_len, errp);
    if (bcomp) {
        /*
         * The newer style combines the various boolean values
         *   into a single field (which comes later).
         * Backwards compatability means reading these individually. 
         */
        tmp = 0;
        _mteTConf_read_uint(&line, &tmp, errp);
        if (tmp == TV_TRUE)
            entry->flags |= MTE_TRIGGER_FLAG_VWILD;
    }
    _mteTConf_read_col_str(&line, entry->mteTriggerTarget,
                           sizeof(entry->mteTriggerTarget), errp);
    _mteTConf_read_col_str(&line, entry->mteTriggerContext,
                           sizeof(entry->mteTriggerContext), errp);
    if (bcomp) {
        tmp = 0;
        _mteTConf_read_uint(&line, &tmp, errp);
        if (tmp == TV_TRUE)
            entry->flags |= MTE_TRIGGER_FLAG_CWILD;
    }

    _mteTConf_read_uint(&line, &tmp, errp);
    entry->mteTriggerFrequency = tmp;

    _mteTConf_read_col_str(&line, entry->mteTriggerOOwner,
                           sizeof(entry->mteTriggerOOwner), errp);
    _mteTConf_read_col_str(&line, entry->mteTriggerObjects,
                           sizeof(entry->mteTriggerObjects), errp);

    /*
     * Assorted boolean flag values, combined into a single field
     */
    if (bcomp) {
        /*
         * Backwards compatability stores the mteTriggerEnabled
         *   and mteTriggerEntryStatus values separately...
         */
        tmp = 0;
        _mteTConf_read_uint(&line, &tmp, errp);
        if (tmp == TV_TRUE)
            entry->flags |= MTE_TRIGGER_FLAG_ENABLED;
        tmp = 0;
        _mteTConf_read_uint(&line, &tmp, errp);
        if (tmp == RS_ACTIVE)
            entry->flags |= MTE_TRIGGER_FLAG_ACTIVE;
    } else {
        /*
         * ... while the newer style combines all the assorted
         *       boolean values into this single field.
         */
        _mteTConf_read_uint(&line, &tmp, errp);
        if (!errp || !*errp)
            entry->flags |= ( tmp &
                (MTE_TRIGGER_FLAG_VWILD  |MTE_TRIGGER_FLAG_CWILD|
                 MTE_TRIGGER_FLAG_ENABLED|MTE_TRIGGER_FLAG_ACTIVE));
    }

    return line;
}

char *
_parse_mteTCols( char *line, struct mteTrigger *entry, int bcomp )
{
    return _parse_mteTCols_checked(line, entry, bcomp, NULL);
}

void
parse_mteTTable(const char *token, char *line)
{
    char               owner[MTE_STR1_LEN+1];
    char               tname[MTE_STR1_LEN+1];
    netsnmp_tdata_row *row;
    struct mteTrigger *entry, *tmp;
    int                created = 0, err = 0;

    DEBUGMSGTL(("disman:event:conf", "Parsing mteTriggerTable config...\n"));

    if (!line) {
        config_perror("invalid specification for mteTriggerTable");
        return;
    }

    /*
     * Read in the index information for this entry.
     */
    memset(owner, 0, sizeof(owner));
    memset(tname, 0, sizeof(tname));
    if (mteObjects_read_str(&line, owner, sizeof(owner)) <= 0 ||
        mteObjects_read_str(&line, tname, sizeof(tname)) <= 0 ||
        !line || tname[0] == '\0') {
        config_perror("invalid specification for mteTriggerTable");
        return;
    }

    tmp = calloc(1, sizeof(*tmp));
    if (!tmp)
        return;
    /*
     * Read in the accessible (trigger-independent) column values before
     * modifying an existing entry.
     */
    line = _parse_mteTCols_checked(line, tmp, 0, &err);
    if (err) {
        config_perror("invalid specification for mteTriggerTable");
        free(tmp);
        return;
    }
    /*
     * Rows without session information have been saved by an older Net-SNMP
     * version. Use the default session for these rows. Do not start these
     * triggers automatically because older versions didn't do that either.
     */
    if (line)
        line = skip_white(line);
    if (!line || !*line)
        tmp->flags |= MTE_TRIGGER_FLAG_DEF_SESSION;
    else {
        line = netsnmp_iquery_parse_session(line, &tmp->session, &tmp->flags,
                                            MTE_TRIGGER_FLAG_OWN_SESSION,
                                            MTE_TRIGGER_FLAG_NO_OWNER);
        if (line)
            line = skip_white(line);
        if (line && *line) {
            if (tmp->flags & MTE_TRIGGER_FLAG_OWN_SESSION)
                netsnmp_iquery_close_session(&tmp->session);
            config_perror("invalid trailing data in _mteTTable");
            free(tmp);
            return;
        }
    }

    row = _find_or_create_mteTrigger_row(owner, tname, &created);
    if (!row || !row->data) {
        if (tmp->flags & MTE_TRIGGER_FLAG_OWN_SESSION)
            netsnmp_iquery_close_session(&tmp->session);
        free(tmp);
        return;
    }
    entry = (struct mteTrigger *)row->data;
    if (entry->flags & MTE_TRIGGER_FLAG_FIXED) {
        if (tmp->flags & MTE_TRIGGER_FLAG_OWN_SESSION)
            netsnmp_iquery_close_session(&tmp->session);
        free(tmp);
        config_perror("cannot overwrite fixed trigger entry");
        return;
    }
    if (entry->in_use > 0) {
        if (tmp->flags & MTE_TRIGGER_FLAG_OWN_SESSION)
            netsnmp_iquery_close_session(&tmp->session);
        free(tmp);
        config_perror("cannot reload busy trigger entry");
        return;
    }

    DEBUGMSG(("disman:event:conf", "(%s, %s) ", owner, tname));

    if (entry->enable_cb) {
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_POST_READ_CONFIG,
                                 entry->enable_cb, entry, 1);
        entry->enable_cb = NULL;
    }
    mteTrigger_disable(entry);
    if (entry->flags & MTE_TRIGGER_FLAG_OWN_SESSION)
        netsnmp_iquery_close_session(&entry->session);
    else
        entry->session = NULL;
    entry->mteTriggerTest = 0;
    entry->flags &= ~(MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_VWILD |
                      MTE_TRIGGER_FLAG_CWILD | MTE_TRIGGER_FLAG_DWILD |
                      MTE_TRIGGER_FLAG_BSTART |
                      MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                      MTE_TRIGGER_FLAG_OWN_SESSION |
                      MTE_TRIGGER_FLAG_DEF_SESSION |
                      MTE_TRIGGER_FLAG_NO_OWNER | MTE_TRIGGER_FLAG_VALID);
    memcpy(entry->mteTriggerComment, tmp->mteTriggerComment,
           sizeof(entry->mteTriggerComment));
    memcpy(entry->mteTriggerValueID, tmp->mteTriggerValueID,
           sizeof(entry->mteTriggerValueID));
    entry->mteTriggerValueID_len = tmp->mteTriggerValueID_len;
    memcpy(entry->mteTriggerTarget, tmp->mteTriggerTarget,
           sizeof(entry->mteTriggerTarget));
    memcpy(entry->mteTriggerContext, tmp->mteTriggerContext,
           sizeof(entry->mteTriggerContext));
    entry->mteTriggerFrequency = tmp->mteTriggerFrequency;
    memcpy(entry->mteTriggerOOwner, tmp->mteTriggerOOwner,
           sizeof(entry->mteTriggerOOwner));
    memcpy(entry->mteTriggerObjects, tmp->mteTriggerObjects,
           sizeof(entry->mteTriggerObjects));
    entry->session = tmp->session;
    entry->flags |= tmp->flags | MTE_TRIGGER_FLAG_VALID;
    free(tmp);

    if (entry->flags & MTE_TRIGGER_FLAG_NO_OWNER)
        config_perror("invalid owner; this trigger will not be evaluated");
    if (!(entry->flags & (MTE_TRIGGER_FLAG_NO_OWNER |
                          MTE_TRIGGER_FLAG_DEF_SESSION)) &&
        (entry->flags & MTE_TRIGGER_FLAG_ENABLED) &&
        (entry->flags & MTE_TRIGGER_FLAG_ACTIVE)) {
        entry->enable_cb = _mteTrigger_callback_enable;
        snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                               SNMP_CALLBACK_POST_READ_CONFIG,
                               _mteTrigger_callback_enable, entry);
    }

    DEBUGMSG(("disman:event:conf", "\n"));
}


/* 
 *  Entries from the mteTriggerDeltaTable
 */

static char *
_parse_mteTDCols_checked(char *line, struct mteTrigger *entry, int bcomp,
                         int *errp)
{
    unsigned int tmp = 0;

    if (errp)
        *errp = 0;
    _mteTConf_read_oid(&line, entry->mteDeltaDiscontID,
                       &entry->mteDeltaDiscontID_len, errp);
    if (snmp_oid_compare(entry->mteDeltaDiscontID,
                         entry->mteDeltaDiscontID_len,
                         _sysUpTime_instance, _sysUpTime_inst_len) != 0)
        entry->flags &= ~MTE_TRIGGER_FLAG_SYSUPT;
    else
        entry->flags |= MTE_TRIGGER_FLAG_SYSUPT;
    entry->flags &= ~MTE_TRIGGER_FLAG_DWILD;
    _mteTConf_read_uint(&line, &tmp, errp);
    if (bcomp) {
        if (tmp == TV_TRUE)
            entry->flags |= MTE_TRIGGER_FLAG_DWILD;
    } else {
        if (tmp & MTE_TRIGGER_FLAG_DWILD)
            entry->flags |= MTE_TRIGGER_FLAG_DWILD;
    }
    _mteTConf_read_uint(&line, &tmp, errp);
    if ((!errp || !*errp) &&
        (tmp < MTE_DELTAD_TTICKS || tmp > MTE_DELTAD_DATETIME)) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    entry->mteDeltaDiscontIDType = tmp;

    return line;
}

char *
_parse_mteTDCols( char *line, struct mteTrigger *entry, int bcomp )
{
    return _parse_mteTDCols_checked(line, entry, bcomp, NULL);
}

void
parse_mteTDTable(const char *token, char *line)
{
    char               owner[MTE_STR1_LEN+1];
    char               tname[MTE_STR1_LEN+1];
    struct mteTrigger *entry, *tmp;
    int                err = 0;

    DEBUGMSGTL(("disman:event:conf", "Parsing mteTriggerDeltaTable config... "));

    if (!line) {
        config_perror("invalid specification for mteTriggerDeltaTable");
        return;
    }

    /*
     * Read in the index information for this entry.
     */
    memset(owner, 0, sizeof(owner));
    memset(tname, 0, sizeof(tname));
    if (mteObjects_read_str(&line, owner, sizeof(owner)) <= 0 ||
        mteObjects_read_str(&line, tname, sizeof(tname)) <= 0 ||
        !line || tname[0] == '\0') {
        config_perror("invalid specification for mteTriggerDeltaTable");
        return;
    }

    tmp = calloc(1, sizeof(*tmp));
    if (!tmp)
        return;
    line = _parse_mteTDCols_checked(line, tmp, 0, &err);
    if (err || (line && (line = skip_white(line)) != NULL && *line != '\0')) {
        config_perror("invalid specification for mteTriggerDeltaTable");
        free(tmp);
        return;
    }

    entry = _find_mteTrigger_entry(owner, tname);
    if (!entry) {
        free(tmp);
        return;
    }
    if (entry->flags & MTE_TRIGGER_FLAG_FIXED) {
        config_perror("cannot overwrite fixed trigger entry");
        free(tmp);
        return;
    }
    if (entry->in_use > 0) {
        config_perror("cannot reload busy trigger entry");
        free(tmp);
        return;
    }

    DEBUGMSG(("disman:event:conf", "(%s, %s) ", owner, tname));

    memcpy(entry->mteDeltaDiscontID, tmp->mteDeltaDiscontID,
           sizeof(entry->mteDeltaDiscontID));
    entry->mteDeltaDiscontID_len = tmp->mteDeltaDiscontID_len;
    entry->mteDeltaDiscontIDType = tmp->mteDeltaDiscontIDType;
    entry->flags &= ~(MTE_TRIGGER_FLAG_SYSUPT | MTE_TRIGGER_FLAG_DWILD);
    entry->flags |= tmp->flags & (MTE_TRIGGER_FLAG_SYSUPT |
                                  MTE_TRIGGER_FLAG_DWILD);
    free(tmp);

    entry->flags |= (MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_VALID);
    if (!entry->session && !(entry->flags & MTE_TRIGGER_FLAG_DEF_SESSION))
        entry->flags |= MTE_TRIGGER_FLAG_NO_OWNER;

    DEBUGMSG(("disman:event:conf", "\n"));
}


/* 
 *  Entries from the mteTriggerExistenceTable
 */

static char *
_parse_mteTExCols_checked(char *line, struct mteTrigger *entry, int bcomp,
                          int *errp)
{
    unsigned int tmp = 0;

    if (errp)
        *errp = 0;
    if (bcomp) {
        u_char bitval = 0;

        if (_mteTConf_read_bitmask_byte(&line, &bitval, errp))
            entry->mteTExTest = bitval;
        if (_mteTConf_read_bitmask_byte(&line, &bitval, errp))
            entry->mteTExStartup = bitval;
    } else {
        _mteTConf_read_uint(&line, &tmp, errp);
        entry->mteTExStartup = ( tmp & 0xff ); tmp >>= 8;
        entry->mteTExTest    = ( tmp & 0xff );
    }

    _mteTConf_read_col_str(&line, entry->mteTExObjOwner,
                           sizeof(entry->mteTExObjOwner), errp);
    _mteTConf_read_col_str(&line, entry->mteTExObjects,
                           sizeof(entry->mteTExObjects), errp);

    _mteTConf_read_col_str(&line, entry->mteTExEvOwner,
                           sizeof(entry->mteTExEvOwner), errp);
    _mteTConf_read_col_str(&line, entry->mteTExEvent,
                           sizeof(entry->mteTExEvent), errp);

    return line;
}

char *
_parse_mteTExCols( char *line, struct mteTrigger *entry, int bcomp )
{
    return _parse_mteTExCols_checked(line, entry, bcomp, NULL);
}

void
parse_mteTExTable(const char *token, char *line)
{
    char               owner[MTE_STR1_LEN+1];
    char               tname[MTE_STR1_LEN+1];
    netsnmp_tdata_row *row;
    struct mteTrigger *entry, *tmp;
    int                created = 0, err = 0;

    DEBUGMSGTL(("disman:event:conf", "Parsing mteTriggerExistenceTable config...  "));

    if (!line) {
        config_perror("invalid specification for mteTriggerExistenceTable");
        return;
    }

    memset(owner, 0, sizeof(owner));
    memset(tname, 0, sizeof(tname));
    if (mteObjects_read_str(&line, owner, sizeof(owner)) <= 0 ||
        mteObjects_read_str(&line, tname, sizeof(tname)) <= 0 ||
        !line || tname[0] == '\0') {
        config_perror("invalid specification for mteTriggerExistenceTable");
        return;
    }

    tmp = calloc(1, sizeof(*tmp));
    if (!tmp)
        return;
    line = _parse_mteTExCols_checked(line, tmp, 0, &err);
    if (err || (line && (line = skip_white(line)) != NULL && *line != '\0')) {
        config_perror("invalid specification for mteTriggerExistenceTable");
        free(tmp);
        return;
    }

    row = _find_or_create_mteTrigger_row(owner, tname, &created);
    if (!row || !row->data) {
        free(tmp);
        return;
    }
    entry = (struct mteTrigger *)row->data;
    if (entry->flags & MTE_TRIGGER_FLAG_FIXED) {
        config_perror("cannot overwrite fixed trigger entry");
        free(tmp);
        return;
    }
    if (entry->in_use > 0) {
        config_perror("cannot reload busy trigger entry");
        free(tmp);
        return;
    }

    DEBUGMSG(("disman:event:conf", "(%s, %s) ", owner, tname));

    entry->mteTExTest = tmp->mteTExTest;
    entry->mteTExStartup = tmp->mteTExStartup;
    memcpy(entry->mteTExObjOwner, tmp->mteTExObjOwner,
           sizeof(entry->mteTExObjOwner));
    memcpy(entry->mteTExObjects, tmp->mteTExObjects,
           sizeof(entry->mteTExObjects));
    memcpy(entry->mteTExEvOwner, tmp->mteTExEvOwner,
           sizeof(entry->mteTExEvOwner));
    memcpy(entry->mteTExEvent, tmp->mteTExEvent,
           sizeof(entry->mteTExEvent));
    free(tmp);

    entry->mteTriggerTest |= MTE_TRIGGER_EXISTENCE;
    entry->flags          |= MTE_TRIGGER_FLAG_VALID;
    if (!entry->session && !(entry->flags & MTE_TRIGGER_FLAG_DEF_SESSION))
        entry->flags      |= MTE_TRIGGER_FLAG_NO_OWNER;

    DEBUGMSG(("disman:event:conf", "\n"));
}


/* 
 *  Entries from the mteTriggerBooleanTable
 */

static char *
_parse_mteTBlCols_checked(char *line, struct mteTrigger *entry, int bcomp,
                          int *errp)
{
    unsigned int tmp = 0;

    if (errp)
        *errp = 0;
    if (bcomp) {
        _mteTConf_read_uint(&line, &tmp, errp);
        if ((!errp || !*errp) &&
            (tmp < MTE_BOOL_UNEQUAL || tmp > MTE_BOOL_GREATEREQUAL)) {
            config_perror("invalid mteTriggerBooleanComparison");
            tmp = MTE_BOOL_UNEQUAL;
        }
        entry->mteTBoolComparison = tmp;
        _mteTConf_read_long(&line, &entry->mteTBoolValue, errp);
        _mteTConf_read_uint(&line, &tmp, errp);
        entry->flags &= ~MTE_TRIGGER_FLAG_BSTART;
        if (tmp == TV_TRUE)
            entry->flags |= MTE_TRIGGER_FLAG_BSTART;
    } else {
        unsigned int op;

        _mteTConf_read_uint(&line, &tmp, errp);
        op = (tmp & 0x0f);
        if ((!errp || !*errp) &&
            (op < MTE_BOOL_UNEQUAL || op > MTE_BOOL_GREATEREQUAL)) {
            config_perror("invalid mteTriggerBooleanComparison");
            op = MTE_BOOL_UNEQUAL;
        }
        entry->mteTBoolComparison = op;
        entry->flags             &= ~MTE_TRIGGER_FLAG_BSTART;
        entry->flags             |= ( tmp & MTE_TRIGGER_FLAG_BSTART );
        _mteTConf_read_long(&line, &entry->mteTBoolValue, errp);
    }

    _mteTConf_read_col_str(&line, entry->mteTBoolObjOwner,
                           sizeof(entry->mteTBoolObjOwner), errp);
    _mteTConf_read_col_str(&line, entry->mteTBoolObjects,
                           sizeof(entry->mteTBoolObjects), errp);

    _mteTConf_read_col_str(&line, entry->mteTBoolEvOwner,
                           sizeof(entry->mteTBoolEvOwner), errp);
    _mteTConf_read_col_str(&line, entry->mteTBoolEvent,
                           sizeof(entry->mteTBoolEvent), errp);

    return line;
}

char *
_parse_mteTBlCols( char *line, struct mteTrigger *entry, int bcomp )
{
    return _parse_mteTBlCols_checked(line, entry, bcomp, NULL);
}

void
parse_mteTBlTable(const char *token, char *line)
{
    char               owner[MTE_STR1_LEN+1];
    char               tname[MTE_STR1_LEN+1];
    netsnmp_tdata_row *row;
    struct mteTrigger *entry, *tmp;
    int                created = 0, err = 0;

    DEBUGMSGTL(("disman:event:conf", "Parsing mteTriggerBooleanTable config...  "));

    if (!line) {
        config_perror("invalid specification for mteTriggerBooleanTable");
        return;
    }

    memset(owner, 0, sizeof(owner));
    memset(tname, 0, sizeof(tname));
    if (mteObjects_read_str(&line, owner, sizeof(owner)) <= 0 ||
        mteObjects_read_str(&line, tname, sizeof(tname)) <= 0 ||
        !line || tname[0] == '\0') {
        config_perror("invalid specification for mteTriggerBooleanTable");
        return;
    }

    tmp = calloc(1, sizeof(*tmp));
    if (!tmp)
        return;
    line = _parse_mteTBlCols_checked(line, tmp, 0, &err);
    if (err || (line && (line = skip_white(line)) != NULL && *line != '\0')) {
        config_perror("invalid specification for mteTriggerBooleanTable");
        free(tmp);
        return;
    }

    row = _find_or_create_mteTrigger_row(owner, tname, &created);
    if (!row || !row->data) {
        free(tmp);
        return;
    }
    entry = (struct mteTrigger *)row->data;
    if (entry->flags & MTE_TRIGGER_FLAG_FIXED) {
        config_perror("cannot overwrite fixed trigger entry");
        free(tmp);
        return;
    }
    if (entry->in_use > 0) {
        config_perror("cannot reload busy trigger entry");
        free(tmp);
        return;
    }

    DEBUGMSG(("disman:event:conf", "(%s, %s) ", owner, tname));

    entry->mteTBoolComparison = tmp->mteTBoolComparison;
    entry->mteTBoolValue = tmp->mteTBoolValue;
    entry->flags &= ~MTE_TRIGGER_FLAG_BSTART;
    entry->flags |= tmp->flags & MTE_TRIGGER_FLAG_BSTART;
    memcpy(entry->mteTBoolObjOwner, tmp->mteTBoolObjOwner,
           sizeof(entry->mteTBoolObjOwner));
    memcpy(entry->mteTBoolObjects, tmp->mteTBoolObjects,
           sizeof(entry->mteTBoolObjects));
    memcpy(entry->mteTBoolEvOwner, tmp->mteTBoolEvOwner,
           sizeof(entry->mteTBoolEvOwner));
    memcpy(entry->mteTBoolEvent, tmp->mteTBoolEvent,
           sizeof(entry->mteTBoolEvent));
    free(tmp);

    entry->mteTriggerTest |= MTE_TRIGGER_BOOLEAN;
    entry->flags          |= MTE_TRIGGER_FLAG_VALID;
    if (!entry->session && !(entry->flags & MTE_TRIGGER_FLAG_DEF_SESSION))
        entry->flags      |= MTE_TRIGGER_FLAG_NO_OWNER;

    DEBUGMSG(("disman:event:conf", "\n"));
}


/* 
 *  Entries from the mteTriggerThresholdTable
 */

static char *
_parse_mteTThCols_checked(char *line, struct mteTrigger *entry, int bcomp,
                          int *errp)
{
    unsigned int tmp = 0;

    if (errp)
        *errp = 0;
    _mteTConf_read_uint(&line, &tmp, errp);
    if ((!errp || !*errp) &&
        (tmp < MTE_THRESH_START_RISE || tmp > MTE_THRESH_START_RISEFALL)) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    entry->mteTThStartup = tmp;
    _mteTConf_read_long(&line, &entry->mteTThRiseValue, errp);
    _mteTConf_read_long(&line, &entry->mteTThFallValue, errp);
    _mteTConf_read_long(&line, &entry->mteTThDRiseValue, errp);
    _mteTConf_read_long(&line, &entry->mteTThDFallValue, errp);

    _mteTConf_read_col_str(&line, entry->mteTThObjOwner,
                           sizeof(entry->mteTThObjOwner), errp);
    _mteTConf_read_col_str(&line, entry->mteTThObjects,
                           sizeof(entry->mteTThObjects), errp);

    _mteTConf_read_col_str(&line, entry->mteTThRiseOwner,
                           sizeof(entry->mteTThRiseOwner), errp);
    _mteTConf_read_col_str(&line, entry->mteTThRiseEvent,
                           sizeof(entry->mteTThRiseEvent), errp);
    _mteTConf_read_col_str(&line, entry->mteTThFallOwner,
                           sizeof(entry->mteTThFallOwner), errp);
    _mteTConf_read_col_str(&line, entry->mteTThFallEvent,
                           sizeof(entry->mteTThFallEvent), errp);

    _mteTConf_read_col_str(&line, entry->mteTThDRiseOwner,
                           sizeof(entry->mteTThDRiseOwner), errp);
    _mteTConf_read_col_str(&line, entry->mteTThDRiseEvent,
                           sizeof(entry->mteTThDRiseEvent), errp);
    _mteTConf_read_col_str(&line, entry->mteTThDFallOwner,
                           sizeof(entry->mteTThDFallOwner), errp);
    _mteTConf_read_col_str(&line, entry->mteTThDFallEvent,
                           sizeof(entry->mteTThDFallEvent), errp);

    return line;
}

char *
_parse_mteTThCols( char *line, struct mteTrigger *entry, int bcomp )
{
    return _parse_mteTThCols_checked(line, entry, bcomp, NULL);
}

void
parse_mteTThTable(const char *token, char *line)
{
    char               owner[MTE_STR1_LEN+1];
    char               tname[MTE_STR1_LEN+1];
    netsnmp_tdata_row *row;
    struct mteTrigger *entry, *tmp;
    int                created = 0, err = 0;

    DEBUGMSGTL(("disman:event:conf", "Parsing mteTriggerThresholdTable config...  "));

    if (!line) {
        config_perror("invalid specification for mteTriggerThresholdTable");
        return;
    }

    memset(owner, 0, sizeof(owner));
    memset(tname, 0, sizeof(tname));
    if (mteObjects_read_str(&line, owner, sizeof(owner)) <= 0 ||
        mteObjects_read_str(&line, tname, sizeof(tname)) <= 0 ||
        !line || tname[0] == '\0') {
        config_perror("invalid specification for mteTriggerThresholdTable");
        return;
    }

    tmp = calloc(1, sizeof(*tmp));
    if (!tmp)
        return;
    line = _parse_mteTThCols_checked(line, tmp, 0, &err);
    if (err || (line && (line = skip_white(line)) != NULL && *line != '\0')) {
        config_perror("invalid specification for mteTriggerThresholdTable");
        free(tmp);
        return;
    }

    row = _find_or_create_mteTrigger_row(owner, tname, &created);
    if (!row || !row->data) {
        free(tmp);
        return;
    }
    entry = (struct mteTrigger *)row->data;
    if (entry->flags & MTE_TRIGGER_FLAG_FIXED) {
        config_perror("cannot overwrite fixed trigger entry");
        free(tmp);
        return;
    }
    if (entry->in_use > 0) {
        config_perror("cannot reload busy trigger entry");
        free(tmp);
        return;
    }

    DEBUGMSG(("disman:event:conf", "(%s, %s) ", owner, tname));

    entry->mteTThStartup = tmp->mteTThStartup;
    entry->mteTThRiseValue = tmp->mteTThRiseValue;
    entry->mteTThFallValue = tmp->mteTThFallValue;
    entry->mteTThDRiseValue = tmp->mteTThDRiseValue;
    entry->mteTThDFallValue = tmp->mteTThDFallValue;
    memcpy(entry->mteTThObjOwner, tmp->mteTThObjOwner,
           sizeof(entry->mteTThObjOwner));
    memcpy(entry->mteTThObjects, tmp->mteTThObjects,
           sizeof(entry->mteTThObjects));
    memcpy(entry->mteTThRiseOwner, tmp->mteTThRiseOwner,
           sizeof(entry->mteTThRiseOwner));
    memcpy(entry->mteTThRiseEvent, tmp->mteTThRiseEvent,
           sizeof(entry->mteTThRiseEvent));
    memcpy(entry->mteTThFallOwner, tmp->mteTThFallOwner,
           sizeof(entry->mteTThFallOwner));
    memcpy(entry->mteTThFallEvent, tmp->mteTThFallEvent,
           sizeof(entry->mteTThFallEvent));
    memcpy(entry->mteTThDRiseOwner, tmp->mteTThDRiseOwner,
           sizeof(entry->mteTThDRiseOwner));
    memcpy(entry->mteTThDRiseEvent, tmp->mteTThDRiseEvent,
           sizeof(entry->mteTThDRiseEvent));
    memcpy(entry->mteTThDFallOwner, tmp->mteTThDFallOwner,
           sizeof(entry->mteTThDFallOwner));
    memcpy(entry->mteTThDFallEvent, tmp->mteTThDFallEvent,
           sizeof(entry->mteTThDFallEvent));
    free(tmp);

    entry->mteTriggerTest |= MTE_TRIGGER_THRESHOLD;
    entry->flags          |= MTE_TRIGGER_FLAG_VALID;
    if (!entry->session && !(entry->flags & MTE_TRIGGER_FLAG_DEF_SESSION))
        entry->flags      |= MTE_TRIGGER_FLAG_NO_OWNER;

    DEBUGMSG(("disman:event:conf", "\n"));
}


/* 
 *  Backwards Compatability with the previous implementation
 */

void
parse_mteTriggerTable(const char *token, char *line)
{
    char               owner[MTE_STR1_LEN+1];
    char               tname[MTE_STR1_LEN+1];
    netsnmp_tdata_row *row;
    struct mteTrigger *entry, *tmp;
    int                created = 0, err = 0;

    DEBUGMSGTL(("disman:event:conf", "Parsing previous mteTriggerTable config...  "));

    if (!line) {
        config_perror("invalid specification for mteTriggerTable");
        return;
    }

    memset(owner, 0, sizeof(owner));
    memset(tname, 0, sizeof(tname));
    if (mteObjects_read_str(&line, owner, sizeof(owner)) <= 0 ||
        mteObjects_read_str(&line, tname, sizeof(tname)) <= 0 ||
        !line || tname[0] == '\0') {
        config_perror("invalid specification for mteTriggerTable");
        return;
    }

    tmp = calloc(1, sizeof(*tmp));
    if (!tmp)
        return;
    /*
     * Read in the accessible column values for each table in turn...
     *   (similar, though not identical to the newer style).
     */
    line = _parse_mteTCols_checked(line, tmp, 1, &err);
    if (!err)
        line = _parse_mteTDCols_checked(line, tmp, 1, &err);
    if (!err)
        line = _parse_mteTExCols_checked(line, tmp, 1, &err);
    if (!err)
        line = _parse_mteTBlCols_checked(line, tmp, 1, &err);
    if (!err)
        line = _parse_mteTThCols_checked(line, tmp, 1, &err);
    if (err || (line && (line = skip_white(line)) != NULL && *line != '\0')) {
        config_perror("invalid specification for mteTriggerTable");
        free(tmp);
        return;
    }

    row = _find_or_create_mteTrigger_row(owner, tname, &created);
    if (!row || !row->data) {
        free(tmp);
        return;
    }
    entry = (struct mteTrigger *)row->data;
    if (entry->flags & MTE_TRIGGER_FLAG_FIXED) {
        config_perror("cannot overwrite fixed trigger entry");
        free(tmp);
        return;
    }
    if (entry->in_use > 0) {
        config_perror("cannot reload busy trigger entry");
        free(tmp);
        return;
    }

    DEBUGMSG(("disman:event:conf", "(%s, %s) ", owner, tname));

    if (entry->enable_cb) {
        snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_POST_READ_CONFIG,
                                 entry->enable_cb, entry, 1);
        entry->enable_cb = NULL;
    }
    mteTrigger_disable(entry);
    if (entry->flags & MTE_TRIGGER_FLAG_OWN_SESSION)
        netsnmp_iquery_close_session(&entry->session);
    else
        entry->session = NULL;
    entry->flags &= ~(MTE_TRIGGER_FLAG_DELTA | MTE_TRIGGER_FLAG_VWILD |
                      MTE_TRIGGER_FLAG_CWILD | MTE_TRIGGER_FLAG_DWILD |
                      MTE_TRIGGER_FLAG_BSTART | MTE_TRIGGER_FLAG_SYSUPT |
                      MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE |
                      MTE_TRIGGER_FLAG_OWN_SESSION |
                      MTE_TRIGGER_FLAG_DEF_SESSION |
                      MTE_TRIGGER_FLAG_NO_OWNER | MTE_TRIGGER_FLAG_VALID);
    entry->mteTriggerTest = tmp->mteTriggerTest;
    memcpy(entry->mteTriggerComment, tmp->mteTriggerComment,
           sizeof(entry->mteTriggerComment));
    memcpy(entry->mteTriggerValueID, tmp->mteTriggerValueID,
           sizeof(entry->mteTriggerValueID));
    entry->mteTriggerValueID_len = tmp->mteTriggerValueID_len;
    memcpy(entry->mteTriggerTarget, tmp->mteTriggerTarget,
           sizeof(entry->mteTriggerTarget));
    memcpy(entry->mteTriggerContext, tmp->mteTriggerContext,
           sizeof(entry->mteTriggerContext));
    entry->mteTriggerFrequency = tmp->mteTriggerFrequency;
    memcpy(entry->mteTriggerOOwner, tmp->mteTriggerOOwner,
           sizeof(entry->mteTriggerOOwner));
    memcpy(entry->mteTriggerObjects, tmp->mteTriggerObjects,
           sizeof(entry->mteTriggerObjects));
    memcpy(entry->mteDeltaDiscontID, tmp->mteDeltaDiscontID,
           sizeof(entry->mteDeltaDiscontID));
    entry->mteDeltaDiscontID_len = tmp->mteDeltaDiscontID_len;
    entry->mteDeltaDiscontIDType = tmp->mteDeltaDiscontIDType;
    entry->mteTExTest = tmp->mteTExTest;
    entry->mteTExStartup = tmp->mteTExStartup;
    memcpy(entry->mteTExObjOwner, tmp->mteTExObjOwner,
           sizeof(entry->mteTExObjOwner));
    memcpy(entry->mteTExObjects, tmp->mteTExObjects,
           sizeof(entry->mteTExObjects));
    memcpy(entry->mteTExEvOwner, tmp->mteTExEvOwner,
           sizeof(entry->mteTExEvOwner));
    memcpy(entry->mteTExEvent, tmp->mteTExEvent,
           sizeof(entry->mteTExEvent));
    entry->mteTBoolComparison = tmp->mteTBoolComparison;
    entry->mteTBoolValue = tmp->mteTBoolValue;
    memcpy(entry->mteTBoolObjOwner, tmp->mteTBoolObjOwner,
           sizeof(entry->mteTBoolObjOwner));
    memcpy(entry->mteTBoolObjects, tmp->mteTBoolObjects,
           sizeof(entry->mteTBoolObjects));
    memcpy(entry->mteTBoolEvOwner, tmp->mteTBoolEvOwner,
           sizeof(entry->mteTBoolEvOwner));
    memcpy(entry->mteTBoolEvent, tmp->mteTBoolEvent,
           sizeof(entry->mteTBoolEvent));
    entry->mteTThStartup = tmp->mteTThStartup;
    entry->mteTThRiseValue = tmp->mteTThRiseValue;
    entry->mteTThFallValue = tmp->mteTThFallValue;
    entry->mteTThDRiseValue = tmp->mteTThDRiseValue;
    entry->mteTThDFallValue = tmp->mteTThDFallValue;
    memcpy(entry->mteTThObjOwner, tmp->mteTThObjOwner,
           sizeof(entry->mteTThObjOwner));
    memcpy(entry->mteTThObjects, tmp->mteTThObjects,
           sizeof(entry->mteTThObjects));
    memcpy(entry->mteTThRiseOwner, tmp->mteTThRiseOwner,
           sizeof(entry->mteTThRiseOwner));
    memcpy(entry->mteTThRiseEvent, tmp->mteTThRiseEvent,
           sizeof(entry->mteTThRiseEvent));
    memcpy(entry->mteTThFallOwner, tmp->mteTThFallOwner,
           sizeof(entry->mteTThFallOwner));
    memcpy(entry->mteTThFallEvent, tmp->mteTThFallEvent,
           sizeof(entry->mteTThFallEvent));
    memcpy(entry->mteTThDRiseOwner, tmp->mteTThDRiseOwner,
           sizeof(entry->mteTThDRiseOwner));
    memcpy(entry->mteTThDRiseEvent, tmp->mteTThDRiseEvent,
           sizeof(entry->mteTThDRiseEvent));
    memcpy(entry->mteTThDFallOwner, tmp->mteTThDFallOwner,
           sizeof(entry->mteTThDFallOwner));
    memcpy(entry->mteTThDFallEvent, tmp->mteTThDFallEvent,
           sizeof(entry->mteTThDFallEvent));
    entry->flags |= tmp->flags | MTE_TRIGGER_FLAG_VALID |
                    MTE_TRIGGER_FLAG_DEF_SESSION;
    free(tmp);

    /* XXX - mte_enable_trigger();  ??? */
    DEBUGMSG(("disman:event:conf", "\n"));
}

/* ===============================================
 *
 *  Handler for storing persistent trigger entries
 *
 * =============================================== */

static const char *
_format_mteTHeader(char *buf, size_t len, const char *tok,
                   struct mteTrigger *entry, char **cptr_out)
{
    const char     *const end = buf + len;
    char           *cptr, *cp;
    size_t          tint;
    int             n;

    n = snprintf(buf, len, "%s ", tok);
    if (n < 0 || (size_t) n >= len) {
        *cptr_out = NULL;
        return end;
    }
    cptr = buf + n;
    cp   = entry->mteOwner;          tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr, end - cptr,
                                   &cp, &tint);
    cp   = entry->mteTName;          tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    *cptr_out = cptr;
    return end;
}

static char *
_format_mteTTable(void *ctx, char *buf, size_t len)
{
    struct mteTrigger *entry = ctx;
    const char     *end;
    char           *cptr, *cp;
    void           *vp;
    size_t          tint;

    end = _format_mteTHeader(buf, len, "_mteTTable", entry, &cptr);

    cp   = entry->mteTriggerComment; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    /*
     * ... (but skip the mteTriggerTest and
     *      assorted boolean flag fields)...
     */
    vp   = entry->mteTriggerValueID;
    tint = entry->mteTriggerValueID_len;
    cptr = read_config_store_data2(ASN_OBJECT_ID, cptr,
                                   cptr ? end - cptr : 0, &vp, &tint);
    cp   = entry->mteTriggerTarget;  tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTriggerContext; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         entry->mteTriggerFrequency);
    cp   = entry->mteTriggerOOwner;  tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTriggerObjects; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         entry->flags &
                                         (MTE_TRIGGER_FLAG_VWILD |
                                          MTE_TRIGGER_FLAG_CWILD |
                                          MTE_TRIGGER_FLAG_ENABLED |
                                          MTE_TRIGGER_FLAG_ACTIVE));
    if (cptr && entry->session)
        cptr = netsnmp_iquery_store_session(cptr, buf + len, entry->session);
    else if (cptr && !(entry->flags & MTE_TRIGGER_FLAG_DEF_SESSION))
        /* An invalid version. Prevents that the default session is used. */
        cptr = read_config_store_data2_long(cptr, buf + len - cptr, -1);
    return cptr;
}

static char *
_format_mteTDTable(void *ctx, char *buf, size_t len)
{
    struct mteTrigger *entry = ctx;
    const char     *end;
    char           *cptr;
    void           *vp;
    size_t          tint;

    end = _format_mteTHeader(buf, len, "_mteTDTable", entry, &cptr);

    vp   = entry->mteDeltaDiscontID;
    tint = entry->mteDeltaDiscontID_len;
    cptr = read_config_store_data2(ASN_OBJECT_ID, cptr,
                                   cptr ? end - cptr : 0, &vp, &tint);

    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         entry->flags &
                                         MTE_TRIGGER_FLAG_DWILD);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)entry->mteDeltaDiscontIDType);
    return cptr;
}

static char *
_format_mteTExTable(void *ctx, char *buf, size_t len)
{
    struct mteTrigger *entry = ctx;
    const char     *end;
    char           *cptr, *cp;
    size_t          tint;

    end = _format_mteTHeader(buf, len, "_mteTExTable", entry, &cptr);

    cptr = read_config_store_data2_ulong(
        ASN_UNSIGNED, cptr, cptr ? end - cptr : 0,
        ((entry->mteTExTest & 0xff) << 8) |
        (entry->mteTExStartup & 0xff));

    cp   = entry->mteTExObjOwner;  tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTExObjects;   tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);

    cp   = entry->mteTExEvOwner;   tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTExEvent;     tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    return cptr;
}

static char *
_format_mteTBlTable(void *ctx, char *buf, size_t len)
{
    struct mteTrigger *entry = ctx;
    const char     *end;
    char           *cptr, *cp;
    size_t          tint;

    end = _format_mteTHeader(buf, len, "_mteTBlTable", entry, &cptr);

    cptr = read_config_store_data2_ulong(
        ASN_UNSIGNED, cptr, cptr ? end - cptr : 0,
        (u_long)(entry->mteTBoolComparison |
                 (entry->flags & MTE_TRIGGER_FLAG_BSTART)));
    cptr = read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                        entry->mteTBoolValue);

    cp   = entry->mteTBoolObjOwner; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTBoolObjects; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);

    cp   = entry->mteTBoolEvOwner; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTBoolEvent;   tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    return cptr;
}

static char *
_format_mteTThTable(void *ctx, char *buf, size_t len)
{
    struct mteTrigger *entry = ctx;
    const char     *end;
    char           *cptr, *cp;
    size_t          tint;

    end = _format_mteTHeader(buf, len, "_mteTThTable", entry, &cptr);

    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)entry->mteTThStartup);
    cptr = read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                        entry->mteTThRiseValue);
    cptr = read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                        entry->mteTThFallValue);
    cptr = read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                        entry->mteTThDRiseValue);
    cptr = read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                        entry->mteTThDFallValue);

    cp   = entry->mteTThObjOwner; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTThObjects; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);

    cp   = entry->mteTThRiseOwner; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTThRiseEvent; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTThFallOwner; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTThFallEvent; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);

    cp   = entry->mteTThDRiseOwner; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTThDRiseEvent; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTThDFallOwner; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->mteTThDFallEvent; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    return cptr;
}

int
store_mteTTable(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_tdata_row *row;
    struct mteTrigger  *entry;


    DEBUGMSGTL(("disman:event:conf", "Storing mteTriggerTable config:\n"));
    if (!trigger_table_data)
        return SNMPERR_SUCCESS;

    for (row = netsnmp_tdata_row_first( trigger_table_data );
         row;
         row = netsnmp_tdata_row_next( trigger_table_data, row )) {

        /*
         * Skip NULL, static config, or unvalidated entries
         */
        entry = (struct mteTrigger *)netsnmp_tdata_row_entry( row );
        if ( !entry || (entry->flags & MTE_TRIGGER_FLAG_FIXED) ||
             !(entry->flags & MTE_TRIGGER_FLAG_VALID) )
            continue;

        DEBUGMSGTL(("disman:event:conf", "  Storing (%s %s)\n",
                         entry->mteOwner, entry->mteTName));

        /*
         * Save the basic mteTriggerTable entry...
         */
        /* XXX - Need to store the 'iquery' access information */
        snmpd_store_config_formatted("store_mteTTable",
                                     _format_mteTTable, entry);

        /*
         * ... then save the other (relevant) table entries separately,
         *       starting with mteDeltaDiscontinuityTable...
         */
        if ( entry->flags & MTE_TRIGGER_FLAG_DELTA )
            snmpd_store_config_formatted("store_mteTTable",
                                         _format_mteTDTable, entry);

        /*
         * ... and the three type-specific trigger tables.
         */
        if ( entry->mteTriggerTest & MTE_TRIGGER_EXISTENCE )
            snmpd_store_config_formatted("store_mteTTable",
                                         _format_mteTExTable, entry);
        if ( entry->mteTriggerTest & MTE_TRIGGER_BOOLEAN )
            snmpd_store_config_formatted("store_mteTTable",
                                         _format_mteTBlTable, entry);
        if ( entry->mteTriggerTest & MTE_TRIGGER_THRESHOLD )
            snmpd_store_config_formatted("store_mteTTable",
                                         _format_mteTThTable, entry);
    }

    DEBUGMSGTL(("disman:event:conf", "  done.\n"));
    return SNMPERR_SUCCESS;
}

int
clear_mteTTable(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_tdata_row    *row;
    netsnmp_variable_list owner_var;

    if (!trigger_table_data)
        return SNMPERR_SUCCESS;

    /*
     * We're only interested in entries set up via the config files
     */
    memset(&owner_var, 0, sizeof(netsnmp_variable_list));
    snmp_set_var_typed_value(&owner_var, ASN_OCTET_STR,
                             "snmpd.conf", strlen("snmpd.conf"));
    while ((row = netsnmp_tdata_row_next_byidx(trigger_table_data,
                                               &owner_var))) {
        struct mteTrigger *entry = (struct mteTrigger *)row->data;

        if (!entry || strcmp(entry->mteOwner, "snmpd.conf") != 0)
            break;
        mteTrigger_removeEntry(row);
    }
    return SNMPERR_SUCCESS;
}
