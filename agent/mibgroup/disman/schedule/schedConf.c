/*
 * DisMan Schedule MIB:
 *     Implementation of the schedule MIB config handling
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include "disman/schedule/schedCore.h"
#include "disman/schedule/schedConf.h"
#include "utilities/iquery.h"

netsnmp_feature_require(iquery);
netsnmp_feature_require(snmpd_unregister_config_handler);
netsnmp_feature_require(string_time_to_secs);
netsnmp_feature_require(table_tdata);
netsnmp_feature_require(table_tdata_delete_table);

static int schedEntries;
static int _schedConf_init;

/*
 * State of the snmpd.conf schedules, kept while the configuration files are
 * being re-read.
 */
struct sched_saved {
    struct sched_saved     *next;
    struct schedTable_entry entry;
};
static struct sched_saved *saved_scheds;

static void
_sched_save_state(const struct schedTable_entry *entry)
{
    struct sched_saved **pp, *saved = calloc(1, sizeof(*saved));

    if (!saved)
        return;
    saved->entry = *entry;
    for (pp = &saved_scheds; *pp; pp = &(*pp)->next)
        ;
    *pp = saved;
}

/*
 * If the same schedule was present before the configuration files were
 * re-read, continue where that schedule left off.
 */
static void
_sched_restore_state(struct schedTable_entry *entry)
{
    struct sched_saved **pp, *saved;

    for (pp = &saved_scheds; (saved = *pp) != NULL; pp = &saved->next) {
        const struct schedTable_entry *old = &saved->entry;

        if (old->schedType != entry->schedType ||
            old->schedInterval != entry->schedInterval ||
            old->schedValue != entry->schedValue ||
            memcmp(old->schedWeekDay, entry->schedWeekDay,
                   sizeof(entry->schedWeekDay)) != 0 ||
            memcmp(old->schedMonth, entry->schedMonth,
                   sizeof(entry->schedMonth)) != 0 ||
            memcmp(old->schedDay, entry->schedDay,
                   sizeof(entry->schedDay)) != 0 ||
            memcmp(old->schedHour, entry->schedHour,
                   sizeof(entry->schedHour)) != 0 ||
            memcmp(old->schedMinute, entry->schedMinute,
                   sizeof(entry->schedMinute)) != 0 ||
            snmp_oid_compare(old->schedVariable, old->schedVariable_len,
                             entry->schedVariable,
                             entry->schedVariable_len) != 0)
            continue;
        entry->schedFailures     = old->schedFailures;
        entry->schedLastFailure  = old->schedLastFailure;
        entry->schedLastFailed   = old->schedLastFailed;
        entry->schedTriggers     = old->schedTriggers;
        entry->schedLastRun      = old->schedLastRun;
        entry->schedNextRun      = old->schedNextRun;
        entry->schedLastRunMono  = old->schedLastRunMono;
        entry->has_last_run_mono = old->has_last_run_mono;
        entry->flags            |= old->flags & SCHEDULE_FLAG_DONE;
        *pp = saved->next;
        free(saved);
        return;
    }
}

static int
_sched_free_saved(int majorID, int minorID, void *serverarg, void *clientarg)
{
    struct sched_saved *saved;

    while ((saved = saved_scheds) != NULL) {
        saved_scheds = saved->next;
        free(saved);
    }
    return SNMPERR_SUCCESS;
}

static void
free_sched(void)
{
    netsnmp_tdata_row       *row, *next;
    struct schedTable_entry *entry;

    if (!schedule_table || !schedule_table->container) {
        schedEntries = 0;
        return;
    }

    for (row = netsnmp_tdata_row_first(schedule_table); row; row = next) {
        next = netsnmp_tdata_row_next(schedule_table, row);
        entry = (struct schedTable_entry *)row->data;
        if (entry && entry->schedStorageType == ST_READONLY) {
            _sched_save_state(entry);
            schedTable_removeEntry(row);
        }
    }
    schedEntries = 0;
}

/** Initializes the schedConf module */
void
init_schedConf(void)
{
    DEBUGMSGTL(("disman:schedule:init", "Initializing config module\n"));
    if (_schedConf_init)
        return;
    sched_acquire_container();
    if (!schedule_table || !schedule_table->container) {
        if (schedule_table)
            sched_release_container();
        return;
    }
    _schedConf_init = 1;

    /*
     * Register public configuration directives
     */
    snmpd_register_config_handler("repeat", parse_sched_periodic, free_sched,
                                  "repeat period  OID = value");
    snmpd_register_config_handler("cron",   parse_sched_timed,    NULL,
                                  "cron * * * * * OID = value");
    snmpd_register_config_handler("at",     parse_sched_timed,    NULL,
                                  "at   * * * * * OID = value");

    /*
     * Register internal configuration directive,
     *   and arrange for dynamically configured entries to be saved
     */
    snmpd_register_config_handler("_schedTable", parse_schedTable, NULL, NULL);
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                                     store_schedTable, NULL);
    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                           SNMP_CALLBACK_POST_READ_CONFIG,
                           _sched_free_saved, NULL);
    schedEntries = 0;
}

/** Shuts down the schedConf module */
void
shutdown_schedConf(void)
{
    if (!_schedConf_init)
        return;
    _schedConf_init = 0;
    snmpd_unregister_config_handler("repeat");
    snmpd_unregister_config_handler("cron");
    snmpd_unregister_config_handler("at");
    snmpd_unregister_config_handler("_schedTable");
    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                             store_schedTable, NULL, 1);
    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                             SNMP_CALLBACK_POST_READ_CONFIG,
                             _sched_free_saved, NULL, 1);
    _sched_free_saved(0, 0, NULL, NULL);
    schedEntries = 0;
    sched_release_container();
}


/* =======================================================
 *
 * Handlers for user-configured (static) scheduled actions
 *
 * ======================================================= */
 
static int
_sched_parse_opt_value(char *line, long *val_out)
{
    char  tok[64];
    char *endp = NULL;
    char *rest;
    long  v;

    *val_out = 0;
    while (line && isspace((unsigned char)(*line)))
        line++;
    if (!line || !*line)
        return 0;
    if (*line == '=') {
        line++;
        while (line && isspace((unsigned char)(*line)))
            line++;
        if (!*line) {
            config_perror("missing value after '='");
            return -1;
        }
    }
    tok[0] = '\0';
    rest = copy_nword(line, tok, sizeof(tok));
    if (tok[0] == '\0') {
        config_perror("missing value specification");
        return -1;
    }
    errno = 0;
    v = strtol(tok, &endp, 0);
    if (errno != 0 || endp == tok || *endp != '\0' ||
        v < INT_MIN || v > INT_MAX ||
        (rest != NULL && *rest != '\0')) {
        config_perror("invalid integer value specification");
        return -1;
    }
    *val_out = v;
    return 0;
}

void
parse_sched_periodic( const char *token, char *line )
{
    netsnmp_tdata_row       *row;
    struct schedTable_entry *entry;
    char   buf[24], tmpbuf[SPRINT_MAX_LEN];
    long   frequency;
    long   value = 0;
    oid    variable[ MAX_OID_LEN], *var_ptr = variable;
    size_t var_len = MAX_OID_LEN;

    if (!line) {
        config_perror("missing schedule specification");
        return;
    }
    memset(variable, 0, sizeof(variable));
    tmpbuf[0] = '\0';

    DEBUGMSGTL(( "disman:schedule:conf", "periodic: %s %s\n", token, line));
    /*
     *  Parse the configure directive line
     */
    line = copy_nword(line, tmpbuf, sizeof(tmpbuf));
    frequency = netsnmp_string_time_to_secs(tmpbuf);
    if (frequency <= 0) {
        config_perror("Illegal frequency specified");
        return;
    }
    if (!line) {
        config_perror("missing specification for schedVariable");
        return;
    }

    line = read_config_read_data(ASN_OBJECT_ID, line, &var_ptr,   &var_len);
    if (var_len == 0) {
        config_perror("invalid specification for schedVariable");
        return;
    }
    if (_sched_parse_opt_value(line, &value) < 0)
        return;
    
    /*
     * Create an entry in the schedTable
     */
    snprintf(buf, sizeof(buf), "_conf%03d", schedEntries + 1);
    row   = schedTable_createEntry( "snmpd.conf", buf );
    if (!row || !row->data) {
        config_perror("create schedule entry failure");
        return;
    }
    schedEntries++;
    entry = (struct schedTable_entry *)row->data;

    entry->schedInterval     = frequency;
    entry->schedValue        = value;
    entry->schedVariable_len = var_len;
    memcpy(entry->schedVariable, variable, var_len*sizeof(oid));

    entry->schedType         = SCHED_TYPE_PERIODIC;
    entry->schedStorageType  = ST_READONLY;  /* or PERMANENT */
    entry->flags             = SCHEDULE_FLAG_ENABLED |
                               SCHEDULE_FLAG_ACTIVE  |
                               SCHEDULE_FLAG_VALID;
    entry->session           = netsnmp_query_get_default_session();
    /* The first interval starts now */
    netsnmp_get_monotonic_clock(&entry->schedLastRunMono);
    entry->has_last_run_mono = 1;
    _sched_restore_state( entry );
    sched_nextTime( entry );
}


/*
 * Timed-schedule utility:
 *     Convert from a cron-style specification to the equivalent set
 *     of bits. Note that minute, hour and weekday crontab fields are
 *     0-based, while day and month more naturally start from 1.
 */
static int
_sched_convert_bits(const char *cron_spec, char *bit_buf,
                    int bit_buf_len, int max_val, int startAt1, int allow_rev)
{
    const char *cp = cron_spec;
    u_char      b[] = {0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01};
    int         val, bit, major, minor;
    int         overshoot;

    if (!cron_spec || !bit_buf || bit_buf_len <= 0)
        return -1;
 
    /*
     * Wildcard field - set forward bits [0 .. max_val - 1].
     */
    if (*cp == '*') {
        int fwd_bytes = (max_val + 7) / 8;

        if (cp[1] != '\0' || fwd_bytes <= 0 || fwd_bytes > bit_buf_len) {
            config_perror("Bad wildcard spec");
            return -1;
        }
        memset(bit_buf, 0, bit_buf_len);
        memset(bit_buf, 0xff, fwd_bytes);

        /*
         * An "all-bits" specification may not be an exact multiple of 8.
         * Work out how far we've overshot things, and tidy up the excess.
         */
        overshoot = 8 * fwd_bytes - max_val;
        while (overshoot > 0) {
            bit_buf[fwd_bytes - 1] ^= b[8 - overshoot];
            overshoot--;
        }
        return 0;
    }

    /*
     * Otherwise, clear the bit string buffer,
     * and start calculating which bits to set
     */
    memset(bit_buf, 0, bit_buf_len);

    while (1) {
        char *endp;
        long parsed;

        if (*cp == '\0' || isspace((unsigned char)*cp)) {
            config_perror("Bad number format");
            return -1;
        }
        errno = 0;
        parsed = strtol(cp, &endp, 10);
        if (endp == cp || errno == ERANGE || parsed < INT_MIN || parsed > INT_MAX) {
            config_perror("Bad number format");
            return -1;
        }
        if (*endp != '\0' && *endp != ',') {
            config_perror("Bad number format");
            return -1;
        }
        val = (int)parsed;
        if (val < 0) {
            /* Negative day specs (-1..-31) map to reverse bits 31..61. */
            if (!allow_rev || val < -max_val) {
                config_perror("Bad negative time spec");
                return -1;
            }
            bit = 30 - val;
        } else {
            bit = startAt1 ? val - 1 : val;
            if (bit < 0 || bit >= max_val) {
                config_perror("Bad time spec");
                return -1;
            }
        }
        major = bit / 8;
        minor = bit % 8;
        if (major < 0 || major >= bit_buf_len) {
            config_perror("Bad time spec");
            return -1;
        }
        bit_buf[major] |= b[minor];

        if (*endp == '\0')
            break;
        cp = endp + 1;
    }
    return 0;
}

void
parse_sched_timed( const char *token, char *line )
{
    netsnmp_tdata_row       *row;
    struct schedTable_entry *entry;
    char   buf[24], *cp;

    char  minConf[512];  size_t  min_len = sizeof(minConf);  char  minVal[8];
    char hourConf[512];  size_t hour_len = sizeof(hourConf); char hourVal[3];
    char dateConf[512];  size_t date_len = sizeof(dateConf); char dateVal[8];
    char  monConf[512];  size_t  mon_len = sizeof(monConf);  char  monVal[2];
    char  dayConf[512];  size_t  day_len = sizeof(dayConf);  char  dayVal;

    long   value = 0;
    oid    variable[ MAX_OID_LEN], *var_ptr = variable;
    size_t var_len = MAX_OID_LEN;

    if (!line) {
        config_perror("missing schedule specification");
        return;
    }
    DEBUGMSGTL(( "sched", "config: %s %s\n", token, line));
    minConf[0] = hourConf[0] = dateConf[0] = monConf[0] = dayConf[0] = '\0';

    /*
     *  Parse the configure directive line
     */
    cp       = minConf;
    line = read_config_read_data(ASN_OCTET_STR, line, &cp,   &min_len);
    cp       = hourConf;
    line = read_config_read_data(ASN_OCTET_STR, line, &cp,  &hour_len);
    cp       = dateConf;
    line = read_config_read_data(ASN_OCTET_STR, line, &cp,  &date_len);
    cp       = monConf;
    line = read_config_read_data(ASN_OCTET_STR, line, &cp,   &mon_len);
    cp       = dayConf;
    line = read_config_read_data(ASN_OCTET_STR, line, &cp,   &day_len);
    if (!line || min_len == 0 || hour_len == 0 || date_len == 0 ||
        mon_len == 0 || day_len == 0) {
        config_perror("invalid schedule time specification");
        return;
    }

    line = read_config_read_data(ASN_OBJECT_ID, line, &var_ptr,   &var_len);
    if (var_len == 0) {
        config_perror("invalid specification for schedVariable");
        return;
    }
    if (_sched_parse_opt_value(line, &value) < 0)
        return;

    /*
     * Convert from cron-style specifications into bits
     */
    memset(minVal, 0, sizeof(minVal));
    memset(hourVal, 0, sizeof(hourVal));
    memset(dateVal, 0, sizeof(dateVal));
    memset(monVal, 0, sizeof(monVal));
    dayVal = 0;
    if (_sched_convert_bits(minConf, minVal, sizeof(minVal), 60, 0, 0) < 0 ||
        _sched_convert_bits(hourConf, hourVal, sizeof(hourVal), 24, 0, 0) < 0 ||
        _sched_convert_bits(dateConf, dateVal, sizeof(dateVal), 31, 1, 1) < 0 ||
        _sched_convert_bits(monConf, monVal, sizeof(monVal), 12, 1, 0) < 0 ||
        _sched_convert_bits(dayConf, &dayVal, 1, 8, 0, 0) < 0)
        return;
    if ( dayVal & 0x01 ) {  /* sunday(7) = sunday(0) */
         dayVal |= 0x80;
         dayVal &= 0xfe;
    }
    
    /*
     * Create an entry in the schedTable
     */
    snprintf(buf, sizeof(buf), "_conf%03d", schedEntries + 1);
    row   = schedTable_createEntry("snmpd.conf", buf);
    if (!row || !row->data) {
        config_perror("create schedule entry failure");
        return;
    }
    schedEntries++;
    entry = (struct schedTable_entry *)row->data;

    entry->schedWeekDay[0] = dayVal;
    memcpy(entry->schedMonth,  monVal,  2);
    memcpy(entry->schedDay,    dateVal, 4+4);
    memcpy(entry->schedHour,   hourVal, 3);
    memcpy(entry->schedMinute, minVal,  8);
    
    memcpy(entry->schedVariable, variable, var_len*sizeof(oid));
    entry->schedVariable_len = var_len;
    entry->schedValue        = value;

    if ( !strcmp( token, "at" ))
        entry->schedType     = SCHED_TYPE_ONESHOT;
    else
        entry->schedType     = SCHED_TYPE_CALENDAR;
    entry->schedStorageType  = ST_READONLY;  /* or PERMANENT */
    entry->flags             = SCHEDULE_FLAG_ENABLED |
                               SCHEDULE_FLAG_ACTIVE  |
                               SCHEDULE_FLAG_VALID;
    entry->session           = netsnmp_query_get_default_session();
    _sched_restore_state( entry );
    sched_nextTime( entry );
}


/* ========================================
 *
 * Handlers for persistent schedule entries
 *
 * ======================================== */
 
static int
_sched_read_str(char **linep, char *buf, size_t buf_size, size_t *out_len,
                int allow_nul)
{
    const char *tok = (linep && *linep) ? skip_white_const(*linep) : NULL;
    char       *next;
    u_char     *tmp = NULL;
    size_t      len = 0;

    if (!tok || !*tok)
        return 0;
    next = read_config_read_data(ASN_OCTET_STR,
                                 NETSNMP_REMOVE_CONST(char *, tok),
                                 &tmp, &len);
    if (!tmp)
        return -1;
    if (buf_size == 0 || len >= buf_size ||
        (!allow_nul && len > 0 && memchr(tmp, '\0', len) != NULL)) {
        free(tmp);
        return -1;
    }
    memcpy(buf, tmp, len);
    buf[len] = '\0';
    free(tmp);
    *linep = next;
    if (out_len)
        *out_len = len;
    return 1;
}

static int
_sched_read_long(char **linep, long *val)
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

static int
_sched_read_ulong(char **linep, u_long *val)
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

void
parse_schedTable( const char *token, char *line )
{
    char   owner[SCHED_STR1_LEN+1];
    char   name[ SCHED_STR1_LEN+1];
    char   time_bits[23] = {0};  /* schedWeekDay..schedMinute + NUL */
    void  *vp;
    size_t len = 0;
    u_long utmp = 0;
    netsnmp_tdata_row       *row;
    struct schedTable_entry *entry;
    int    rc;

    DEBUGMSGTL(("disman:schedule:conf", "Parsing schedTable config...  "));

    /*
     * Read in the index information for this entry
     *  and create a (non-fixed) data structure for it.
     */
    memset( owner, 0, sizeof(owner));
    memset( name,  0, sizeof(name));
    rc = _sched_read_str(&line, owner, sizeof(owner), &len, 0);
    if (rc < 0) {
        config_perror("invalid specification for schedOwner");
        return;
    }
    if (!line) {
        config_perror("missing schedule name");
        return;
    }
    rc = _sched_read_str(&line, name, sizeof(name), &len, 0);
    if (rc < 0 || name[0] == '\0') {
        config_perror("missing schedule name");
        return;
    }
    if (strcmp(owner, "snmpd.conf") == 0 || strcmp(owner, "_snmpd") == 0) {
        config_perror("reserved schedOwner");
        return;
    }
    if (schedTable_isDestroyed(owner, name)) {
        DEBUGMSGTL(("disman:schedule:conf",
                    "skipping destroyed entry (%s, %s)\n", owner, name));
        return;
    }
    if (schedTable_findEntry(owner, name) != NULL) {
        DEBUGMSGTL(("disman:schedule:conf",
                    "preserving existing entry (%s, %s)\n", owner, name));
        return;
    }
    row  = schedTable_createEntry(owner, name);
    if (!row || !row->data) {
        config_perror("create schedule entry failure");
        return;
    }
    entry = (struct schedTable_entry *)row->data;
    DEBUGMSG(("disman:schedule:conf", "(%s, %s) ", owner, name));
    
    /*
     * Read in the column values.
     */
    if (_sched_read_str(&line, entry->schedDescr, sizeof(entry->schedDescr),
                        &len, 0) < 0) {
        config_perror("invalid specification for schedDescr");
        schedTable_removeEntry(row);
        return;
    }
    line = skip_white(line);
    if (line && !_sched_read_ulong(&line, &entry->schedInterval)) {
        config_perror("invalid specification for schedInterval");
        schedTable_removeEntry(row);
        return;
    }
        /* Unpick the various timed bits */
    if (line) {
        rc = _sched_read_str(&line, time_bits, sizeof(time_bits), &len, 1);
        if (rc < 0 || (len > 0 && len != 22)) {
            config_perror("invalid specification for schedule time bits");
            schedTable_removeEntry(row);
            return;
        }
        if (len == 22) {
            if ((time_bits[0] & 0x01) || (time_bits[2] & 0x0f) ||
                (time_bits[10] & 0x03) || (time_bits[21] & 0x0f)) {
                config_perror("invalid unused bits in schedule time bits");
                schedTable_removeEntry(row);
                return;
            }
            entry->schedWeekDay[0] = time_bits[0];
            entry->schedMonth[0] = time_bits[1];
            entry->schedMonth[1] = time_bits[2];
            entry->schedHour[0]  = time_bits[11];
            entry->schedHour[1]  = time_bits[12];
            entry->schedHour[2]  = time_bits[13];
            memcpy(entry->schedDay,    time_bits+3,  8);
            memcpy(entry->schedMinute, time_bits+14, 8);
        }
    }

    if (line && _sched_read_str(&line, entry->schedContextName,
                                sizeof(entry->schedContextName),
                                &len, 0) < 0) {
        config_perror("invalid specification for schedContextName");
        schedTable_removeEntry(row);
        return;
    }
    if (line) {
        len  = MAX_OID_LEN;    vp = entry->schedVariable;
        line = read_config_read_data(ASN_OBJECT_ID, line, &vp,  &len);
        if (len == 0 || len > MAX_OID_LEN) {
            config_perror("invalid specification for schedVariable");
            schedTable_removeEntry(row);
            return;
        }
        entry->schedVariable_len = len;
    }
    line = skip_white(line);
    if (line && !_sched_read_long(&line, &entry->schedValue)) {
        config_perror("invalid specification for schedValue");
        schedTable_removeEntry(row);
        return;
    }
    line = skip_white(line);
    if (line) {
        utmp = 0;
        if (!_sched_read_ulong(&line, &utmp) ||
            utmp < SCHED_TYPE_PERIODIC || utmp > SCHED_TYPE_ONESHOT) {
            config_perror("invalid specification for schedType");
            schedTable_removeEntry(row);
            return;
        }
        entry->schedType = (long) utmp;
    }
    line = skip_white(line);
    if (line) {
        utmp = 0;
        if (!_sched_read_ulong(&line, &utmp)) {
            config_perror("invalid specification for schedFlags");
            schedTable_removeEntry(row);
            return;
        }
        entry->flags |= (utmp & (SCHEDULE_FLAG_ENABLED |
                                 SCHEDULE_FLAG_ACTIVE  |
                                 ((entry->schedType == SCHED_TYPE_ONESHOT) ?
                                  SCHEDULE_FLAG_DONE : 0)));
    }
    entry->schedStorageType = ST_NONVOLATILE;
    entry->flags |= SCHEDULE_FLAG_WAS_NONVOLATILE;
    netsnmp_iquery_parse_session(line, &entry->session, &entry->flags,
                                 SCHEDULE_FLAG_OWN_SESSION,
                                 SCHEDULE_FLAG_NO_OWNER);
    entry->flags |= SCHEDULE_FLAG_VALID;
    sched_nextTime(entry);

    DEBUGMSG(("disman:schedule:conf", "\n"));
}

static char *
_format_schedTable(void *ctx, char *buf, size_t len)
{
    struct schedTable_entry *entry = ctx;
    const char       *const end = buf + len;
    char              time_bits[22];  /* schedWeekDay..schedMinute */
    char             *cptr, *cp;
    void             *vp;
    size_t            tint;
    int               n;

    n = snprintf(buf, len, "_schedTable ");
    if (n < 0 || (size_t) n >= len)
        return NULL;
    cptr = buf + n;

    cp   = entry->schedOwner;     tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->schedName;      tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cp   = entry->schedDescr;     tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         entry->schedInterval);

    /* Combine all the timed bits into a single field */
    time_bits[0]  = entry->schedWeekDay[0];
    time_bits[1]  = entry->schedMonth[0];
    time_bits[2]  = entry->schedMonth[1];
    time_bits[11] = entry->schedHour[0];
    time_bits[12] = entry->schedHour[1];
    time_bits[13] = entry->schedHour[2];
    memcpy(time_bits+3,  entry->schedDay,    8);
    memcpy(time_bits+14, entry->schedMinute, 8);
    vp   = time_bits;    tint = 22;
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &vp, &tint);

    cp   = entry->schedContextName; tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    vp   = entry->schedVariable;
    tint = entry->schedVariable_len;
    cptr = read_config_store_data2(ASN_OBJECT_ID, cptr,
                                   cptr ? end - cptr : 0, &vp, &tint);
    cptr = read_config_store_data2_long(cptr, cptr ? end - cptr : 0,
                                        entry->schedValue);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)entry->schedType);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)(entry->flags &
                                                  (SCHEDULE_FLAG_ENABLED |
                                                   SCHEDULE_FLAG_ACTIVE  |
                                                   ((entry->schedType ==
                                                     SCHED_TYPE_ONESHOT) ?
                                                    SCHEDULE_FLAG_DONE : 0))));
    if (cptr && entry->session)
        cptr = netsnmp_iquery_store_session(cptr, end, entry->session);
    return cptr;
}

/*
 * Save dynamically-configured schedTable entries into persistent storage
 */
int
store_schedTable(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_tdata_row *row;
    struct schedTable_entry *entry;


    DEBUGMSGTL(( "disman:schedule:conf", "Storing schedTable:\n"));
    if (!schedule_table || !schedule_table->container)
        return SNMPERR_SUCCESS;

    {
        int ok = !netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                         NETSNMP_DS_LIB_DONT_PERSIST_STATE) &&
            !netsnmp_ds_get_boolean(NETSNMP_DS_LIBRARY_ID,
                                    NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD);

        for (row = netsnmp_tdata_row_first(schedule_table);
             row;
             row = netsnmp_tdata_row_next(schedule_table, row)) {

            if (!row->data)
                continue;
            entry = (struct schedTable_entry *)row->data;

            /*
             * Only save (dynamically-created) validated 'nonVolatile' entries
             *    (XXX - what about dynamic 'permanent' entries ??)
             */
            if (entry->schedStorageType != ST_NONVOLATILE ||
                !(entry->flags & SCHEDULE_FLAG_VALID))
                continue;
            DEBUGMSGTL(("disman:schedule:conf", "  Storing (%s, %s)\n",
                        entry->schedOwner, entry->schedName));

            if (snmpd_store_config_formatted("store_schedTable",
                                             _format_schedTable, entry) !=
                SNMPERR_SUCCESS)
                ok = 0;
        }
        if (ok)
            schedTable_clearDestroyed();
    }
    DEBUGMSGTL(( "disman:schedule:conf", "  done.\n"));
    return SNMPERR_SUCCESS;
}
