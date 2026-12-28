/*
 * DisMan Schedule MIB:
 *     Core implementation of the schedule handling behaviour
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <limits.h>
#include "agent_global_vars.h"
#include "disman/schedule/schedCore.h"
#include "utilities/iquery.h"

netsnmp_feature_require(iquery);
netsnmp_feature_require(table_tdata);
netsnmp_feature_require(table_tdata_delete_table);

netsnmp_feature_child_of(sched_nextrowtime, netsnmp_unused);

/* Maximum time in seconds between two evaluations of a calendar schedule */
#define SCHED_MAX_CALENDAR_DELAY 60
/* Skip a calendar action if it is more than this number of seconds late */
#define SCHED_MAX_LATE           (3 * 3600)

netsnmp_tdata *schedule_table;
static int     _sched_container_refs;


#if !defined(HAVE_LOCALTIME_R) && !defined(localtime_r)
/*
 * localtime_r() replacement for older MinGW versions.
 * Note: this implementation is not thread-safe, while it should.
 */
struct tm      *
localtime_r(const time_t * timer, struct tm *result)
{
    struct tm      *result_p;

    result_p = localtime(timer);
    if (result && result_p)
        *result = *result_p;
    return result_p;
}
#endif


    /*
     * Initialize the container for the schedule table,
     * regardless of which initialisation routine is called first.
     */
void
init_schedule_container(void)
{
    DEBUGMSGTL(("disman:schedule:init", "init schedule container\n"));
    if (!schedule_table) {
        schedule_table = netsnmp_tdata_create_table("schedTable", 0);
        DEBUGMSGTL(("disman:schedule:init",
                        "create schedule container(%p)\n", schedule_table));
    }
}

void
sched_acquire_container(void)
{
    init_schedule_container();
    if (schedule_table && !schedule_table->container) {
        schedule_table->container = netsnmp_container_find("schedTable");
        if (!schedule_table->container)
            schedule_table->container =
                netsnmp_container_find("table_container");
        if (schedule_table->container && schedule_table->name)
            schedule_table->container->container_name =
                strdup(schedule_table->name);
    }
    if (schedule_table)
        _sched_container_refs++;
}

static uint64_t
_sched_time_diff_u64(time_t a, time_t b)
{
    if ((a >= 0) == (b >= 0))
        return (uint64_t)(a - b);
    /* a >= 0 > b: avoid signed subtraction overflow and -INT64_MIN. */
    return (uint64_t)a + (uint64_t)(-(b + 1)) + 1ULL;
}

void
sched_release_container(void)
{
    netsnmp_tdata_row *row;

    if (_sched_container_refs > 0)
        _sched_container_refs--;
    if (_sched_container_refs > 0)
        return;
    if (schedule_table) {
        if (schedule_table->container) {
            while ((row = netsnmp_tdata_row_first(schedule_table)) != NULL)
                schedTable_removeEntry(row);
        }
        netsnmp_tdata_delete_table(schedule_table);
        schedule_table = NULL;
    }
    schedTable_clearDestroyed();
}

/** Initializes the schedCore module */
void
init_schedCore(void)
{
    /*
     * Create a table structure for the schedule table
     * This will typically be registered by the schedTable module
     */
    DEBUGMSGTL(("disman:schedule:init", "Initializing core module\n"));
    init_schedule_container();
}


static void
_schedTable_freeEntry(struct schedTable_entry *entry)
{
    netsnmp_assert(entry->in_use == 0);
    if (entry->schedCallbackID) {
        snmp_alarm_unregister(entry->schedCallbackID);
        entry->schedCallbackID = 0;
    }
    if (entry->flags & SCHEDULE_FLAG_OWN_SESSION)
        netsnmp_iquery_close_session(&entry->session);
    else
        entry->session = NULL;
    SNMP_FREE(entry);
}

/*
 * Callback to invoke a scheduled action
 */
void
sched_callback( unsigned int reg, void *magic )
{
    struct schedTable_entry *entry = (struct schedTable_entry *)magic;
    int ret;

    if ( !entry ) {
        DEBUGMSGTL(("disman:schedule:callback", "missing entry\n"));
        return;
    }
    if (entry->deleted || (entry->flags & SCHEDULE_FLAG_NO_OWNER) ||
        !(entry->flags & SCHEDULE_FLAG_ENABLED) ||
        !(entry->flags & SCHEDULE_FLAG_ACTIVE) ||
        (entry->schedType == SCHED_TYPE_ONESHOT &&
         (entry->flags & SCHEDULE_FLAG_DONE)) ||
        (entry->schedStorageType != ST_READONLY && !entry->session))
        return;
    if (netsnmp_processing_set) {
        DEBUGMSGTL(("disman:schedule:callback",
                    "Deferring schedule (%s, %s) while netsnmp_processing_set\n",
                    entry->schedOwner, entry->schedName));
        if (entry->schedCallbackID)
            snmp_alarm_unregister(entry->schedCallbackID);
        entry->schedCallbackID =
            snmp_alarm_register(1, 0, sched_callback, entry);
        if (!entry->schedCallbackID)
            DEBUGMSGTL(("disman:schedule:callback",
                        "Failed to defer schedule (%s, %s)\n",
                        entry->schedOwner, entry->schedName));
        return;
    }

    if (reg && reg == entry->schedCallbackID &&
        entry->schedType != SCHED_TYPE_PERIODIC) {
        time_t now = time(NULL);

        /*
         * Either the action is not yet due or the wall clock has been changed.
         */
        if (now < entry->schedNextRun ||
            _sched_time_diff_u64(now, entry->schedNextRun) > SCHED_MAX_LATE) {
            sched_nextTime(entry);
            return;
        }
    }

    netsnmp_get_monotonic_clock(&entry->schedLastRunMono);
    entry->has_last_run_mono = 1;
    entry->in_use++;
    entry->schedLastRun = time(NULL);
    if (entry->schedType == SCHED_TYPE_ONESHOT) {
        entry->flags |= SCHEDULE_FLAG_DONE;
        if (entry->schedStorageType == ST_NONVOLATILE)
            snmp_store_needed(NULL);
    }
    entry->schedTriggers++;

    DEBUGMSGTL(( "disman:schedule:callback", "assignment "));
    DEBUGMSGOID(("disman:schedule:callback", entry->schedVariable,
                                             entry->schedVariable_len));
    DEBUGMSG((   "disman:schedule:callback", " = %ld\n", entry->schedValue));

#ifdef NETSNMP_NO_WRITE_SUPPORT
    ret = SNMP_ERR_NOTWRITABLE;
#else /* NETSNMP_NO_WRITE_SUPPORT */
    {
        netsnmp_session *sess;
        netsnmp_pdu     *pdu, *response = NULL;

        sess = entry->session ? entry->session :
            netsnmp_query_get_default_session_unchecked();
        pdu = sess ? snmp_pdu_create(SNMP_MSG_SET) : NULL;
        if (!pdu) {
            ret = SNMP_ERR_GENERR;
        } else {
            pdu->contextName = strdup(entry->schedContextName);
            if (!pdu->contextName) {
                snmp_free_pdu(pdu);
                ret = SNMP_ERR_GENERR;
            } else {
                pdu->contextNameLen = strlen(entry->schedContextName);
                if (!snmp_varlist_add_variable(&pdu->variables,
                                               entry->schedVariable,
                                               entry->schedVariable_len,
                                               ASN_INTEGER,
                                               &entry->schedValue,
                                               sizeof(entry->schedValue))) {
                    snmp_free_pdu(pdu);
                    ret = SNMP_ERR_GENERR;
                } else {
                    ret = snmp_synch_response(sess, pdu, &response);
                    if (ret == STAT_SUCCESS)
                        ret = response ? response->errstat : SNMP_ERR_GENERR;
                    else if (ret == STAT_TIMEOUT)
                        ret = -1;       /* SnmpPduErrorStatus noResponse(-1) */
                    else
                        ret = SNMP_ERR_GENERR;
                    snmp_free_pdu(response);
                }
            }
        }
    }
#endif /* NETSNMP_NO_WRITE_SUPPORT */
    if (!entry->deleted) {
        if ( ret != SNMP_ERR_NOERROR ) {
            DEBUGMSGTL(( "disman:schedule:callback",
                         "assignment failed (%d)\n", ret));
            entry->schedFailures++;
            entry->schedLastFailure = ret;
            time ( &entry->schedLastFailed );
        }

        sched_nextTime( entry );
    }

    netsnmp_assert(entry->in_use > 0);
    if (--entry->in_use == 0 && entry->deleted)
        _schedTable_freeEntry(entry);
}


    /*
     * Internal utility routines to help interpret
     *  calendar-based schedule bit strings
     */
static u_char _masks[] = { /* 0xff, */ 0x7f, 0x3f, 0x1f,
                           0x0f, 0x07, 0x03, 0x01, 0x00 };
static u_char _bits[]  = { 0x80, 0x40, 0x20, 0x10,
                           0x08, 0x04, 0x02, 0x01 };

/*
 * Are any of the bits set?
 */
static int
_bit_allClear(const u_char *pattern, int len) {
    int i;

    for (i=0; i<len; i++) {
        if ( pattern[i] != 0 )
            return 0;    /* At least one bit set */
    }
    return 1;  /* All bits clear */ 
}

/*
 * Is a particular bit set?
 */
static int
_bit_set(const u_char *pattern, int bit) {
    int major, minor;

    major = bit/8;
    minor = bit%8;
    if ( pattern[major] & _bits[minor] ) {
        return 1; /* Specified bit is set */
    }
    return 0;     /* Bit not set */
}

/*
 * What is the next bit set?
 *   (after a specified point)
 */
static int
_bit_next(const u_char *pattern, int current, size_t len) {
    char buf[ 8 ];
    int major, minor, i, j;

        /* Make a working copy of the bit pattern */
    memset( buf, 0, 8 );
    memcpy( buf, pattern, len );

        /*
         * If we're looking for the first bit after some point,
         * then clear all earlier bits from the working copy.
         */
    if ( current > -1 ) {
        major = current/8;
        minor = current%8;
        for ( i=0; i<major; i++ )
            buf[i]=0;
        buf[major] &= _masks[minor];
    }

        /*
         * Look for the first bit that's set
         */
    for ( i=0; i<(int)len; i++ ) {
        if ( buf[i] != 0 ) {
            major = i*8;
            for ( j=0; j<8; j++ ) {
                if ( buf[i] & _bits[j] ) {
                    return major+j;
                }
            }
        }
    }
    return -1;     /* No next bit */
}


static int _daysPerMonth[] = { 31, 28, 31, 30,
                               31, 30, 31, 31,
                               30, 31, 30, 31, 29 };

static int
_is_leap_year(int tm_year)
{
    int year = tm_year + 1900;

    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

/*
 * What is the next day with a relevant bit set?
 *
 * Check forward (d1..d31) and reverse (r1..r31) day bits for this month
 * and match against the allowed day-of-week bits.
 */
static int
_bit_next_day(const u_char *day_pattern, const u_char *weekday_pattern,
              int day, int month, int year)
{
    int       mdays, d, next_day;
    struct tm tm_val;

    if (month < 0 ||
        month >= (int)(sizeof(_daysPerMonth) / sizeof(_daysPerMonth[0])))
        return -1;

    mdays = _daysPerMonth[month];
    next_day = (day < 0) ? 0 : day; /* day is 1-based; start after it */
    for (d = next_day; d < mdays; d++) {
        int rev_bit = 31 + mdays - 1 - d;

        if (!_bit_set(day_pattern, d) && !_bit_set(day_pattern, rev_bit))
            continue;

        /*
         * Calculate the day of the week and check it against weekday_pattern.
         */
        memset(&tm_val, 0, sizeof(struct tm));
        tm_val.tm_mday = d + 1;
        tm_val.tm_mon = (month == 12) ? 1 : month;
        tm_val.tm_year = year;
        tm_val.tm_hour = 12;
        tm_val.tm_isdst = -1;
        if (mktime(&tm_val) == (time_t)-1)
            return -1;
        if (_bit_set(weekday_pattern, tm_val.tm_wday))
            return d + 1; /* Convert back to 1-based day */
    }
    return -1;
}


static const char *
_sched_ctime_str(const time_t *tp)
{
    const char *s = ctime(tp);

    return s ? s : "(unrepresentable)\n";
}

/*
 * Return a safe non-overflowing signed integer representation for a wall-clock
 * display timestamp offset by `delay` seconds from `now`.
 */
static time_t
_sched_add_display_delay(time_t now, unsigned int delay)
{
    uint64_t max_t;

    if (sizeof(time_t) >= 8)
        max_t = (uint64_t)INT64_MAX;
    else
        max_t = (uint64_t)0x7fffffffU;

    if ((uint64_t)delay > max_t || now > (time_t)(max_t - delay))
        return (time_t)max_t;
    return now + (time_t)delay;
}

static unsigned int
_sched_clamp_alarm_delay(unsigned int delay, time_t mono_now)
{
    uint64_t max_t = (sizeof(time_t) >= 8) ?
        (uint64_t)INT64_MAX : (uint64_t)0x7fffffffU;
    uint64_t room;

    if (mono_now <= 0)
        room = max_t - 1;
    else if ((uint64_t)mono_now + 1 >= max_t)
        room = 1;
    else
        room = max_t - (uint64_t)mono_now - 1;
    if (room > UINT_MAX)
        room = UINT_MAX;
    if (delay > (unsigned int)room)
        delay = (unsigned int)room;
    return delay ? delay : 1U;
}

/*
 * Determine the UTC/zone context for cand_year/cand_mon/cand_mday at noon
 * (never skipped by DST gaps) and reset base_tm to the candidate hour/minute.
 */
static int
_sched_advance_dst_base(struct tm *base_tm, int year, int mon, int mday,
                        int hour, int min)
{
    struct tm noon_tm;

    memset(&noon_tm, 0, sizeof(noon_tm));
    noon_tm.tm_year  = year;
    noon_tm.tm_mon   = mon;
    noon_tm.tm_mday  = mday;
    noon_tm.tm_hour  = 12;
    noon_tm.tm_isdst = -1;
    if (mktime(&noon_tm) == (time_t)-1)
        return -1;
    *base_tm = noon_tm;
    base_tm->tm_hour = hour;
    base_tm->tm_min  = min;
    base_tm->tm_sec  = 0;
    return 0;
}

/*
 * Convert a local time into the first corresponding time after `now`. A local
 * time occurs twice if the clock is set back because daylight saving time
 * ends. Returns -1 if there is no such time.
 */
static time_t
_sched_first_after(const struct tm *cand, time_t now)
{
    static const int isdst[] = { 1, 0, -1 };
    time_t           t, best = (time_t)-1;
    size_t           i;

    for (i = 0; i < sizeof(isdst) / sizeof(isdst[0]); i++) {
        struct tm tm;

        /* Only let mktime() choose if the two other attempts failed. */
        if (isdst[i] < 0 && best != (time_t)-1)
            break;
        memset(&tm, 0, sizeof(tm));
        tm.tm_year  = cand->tm_year;
        tm.tm_mon   = cand->tm_mon;
        tm.tm_mday  = cand->tm_mday;
        tm.tm_hour  = cand->tm_hour;
        tm.tm_min   = cand->tm_min;
        tm.tm_isdst = isdst[i];
        t = mktime(&tm);
        /*
         * Reject nonexistent local times (tzcode mktime() returns -1 while
         * glibc shifts the hour and minute).
         */
        if (t == (time_t)-1 || t <= now ||
            tm.tm_year != cand->tm_year || tm.tm_mon != cand->tm_mon ||
            tm.tm_mday != cand->tm_mday || tm.tm_hour != cand->tm_hour ||
            tm.tm_min != cand->tm_min ||
            (isdst[i] >= 0 && (tm.tm_isdst > 0) != isdst[i]))
            continue;
        if (best == (time_t)-1 || t < best)
            best = t;
    }
    return best;
}

/*
 * determine the time for the next scheduled action of a given entry
 */
void
_sched_nextTime_at_tv( struct schedTable_entry *entry,
                       time_t now, const struct timeval *mono_now )
{
    struct tm now_tm, base_tm, next_tm;
    int rev_day, mon;
    unsigned int delay = 0;

    if ( !entry || entry->deleted ) {
        DEBUGMSGTL(("disman:schedule:time", "missing entry\n"));
        return;
    }

    if ( entry->schedCallbackID ) {
        snmp_alarm_unregister( entry->schedCallbackID );
        entry->schedCallbackID = 0;
    }

    if (!(entry->flags & SCHEDULE_FLAG_ENABLED) ||
        !(entry->flags & SCHEDULE_FLAG_ACTIVE)  ||
         (entry->flags & SCHEDULE_FLAG_NO_OWNER) ||
         (entry->schedStorageType != ST_READONLY && !entry->session)) {
        DEBUGMSGTL(("disman:schedule:time", "inactive entry\n"));
        return;
    }

    switch ( entry->schedType ) {
    case SCHED_TYPE_PERIODIC:
        if ( !entry->schedInterval ) {
            DEBUGMSGTL(("disman:schedule:time", "periodic: no interval\n"));
            return;
        }
        if (entry->has_last_run_mono && mono_now != NULL) {
            uint64_t elapsed = 0;
            uint64_t rem;

            if (mono_now->tv_sec > entry->schedLastRunMono.tv_sec ||
                (mono_now->tv_sec == entry->schedLastRunMono.tv_sec &&
                 mono_now->tv_usec >= entry->schedLastRunMono.tv_usec)) {
                int64_t sec_diff = (int64_t)mono_now->tv_sec -
                                   (int64_t)entry->schedLastRunMono.tv_sec;

                if (mono_now->tv_usec < entry->schedLastRunMono.tv_usec)
                    sec_diff--;
                elapsed = (sec_diff > 0) ? (uint64_t)sec_diff : 0;
            }
            rem = ((uint64_t)entry->schedInterval > elapsed)
                ? ((uint64_t)entry->schedInterval - elapsed) : 1ULL;

            delay = (rem > UINT_MAX) ? UINT_MAX : (unsigned int)rem;
            entry->schedNextRun = _sched_add_display_delay(now, delay);
        } else if (entry->schedLastRun) {
            uint64_t interval = (uint64_t)entry->schedInterval;
            uint64_t rem;

            if (now <= entry->schedLastRun) {
                uint64_t diff = _sched_time_diff_u64(entry->schedLastRun, now);
                rem = (diff >= UINT_MAX ||
                       interval > (uint64_t)UINT_MAX - diff)
                    ? UINT_MAX : interval + diff;
            } else {
                uint64_t elapsed = _sched_time_diff_u64(now, entry->schedLastRun);
                rem = (interval > elapsed) ? (interval - elapsed) : 1ULL;
            }
            delay = (rem > UINT_MAX) ? UINT_MAX : (unsigned int)rem;
            entry->schedNextRun = _sched_add_display_delay(now, delay);
        } else {
            delay = (entry->schedInterval > UINT_MAX)
                ? UINT_MAX : (unsigned int)entry->schedInterval;
            entry->schedNextRun = _sched_add_display_delay(now, delay);
        }
        if (delay == 0)
            delay = 1;
        DEBUGMSGTL(("disman:schedule:time", "periodic: (%ld) %s",
                    (long) entry->schedNextRun,
                    _sched_ctime_str(&entry->schedNextRun)));
        break;

    case SCHED_TYPE_ONESHOT:
        if ( entry->flags & SCHEDULE_FLAG_DONE ) {
            DEBUGMSGTL(("disman:schedule:time", "one-shot: expired (%ld) %s",
                        (long) entry->schedNextRun,
                        _sched_ctime_str(&entry->schedNextRun)));
            return;
        }
        DEBUGMSGTL(("disman:schedule:time", "one-shot: fallthrough\n"));
        NETSNMP_FALLTHROUGH;
    case SCHED_TYPE_CALENDAR: {
        int attempt;

        /*
         *  Check for complete time specification
         *  If any of the five fields have no bits set,
         *    the entry can't possibly match any time.
         */
        /*
         * Reject specs with no valid bits set (including specs that set only
         * trailing unused bits beyond the MIB BITS definitions).
         */
        if (_bit_allClear(entry->schedMinute, 8) ||
            _bit_allClear(entry->schedHour, 3) ||
            (_bit_allClear(entry->schedDay, 7) &&
             (entry->schedDay[7] & 0xfc) == 0) ||
            (entry->schedMonth[0] == 0 && (entry->schedMonth[1] & 0xf0) == 0) ||
            (entry->schedWeekDay[0] & 0xfe) == 0) {
            DEBUGMSGTL(("disman:schedule:time", "calendar: incomplete spec\n"));
            return;
        }
        {
            int first_min = _bit_next(entry->schedMinute, -1, 8);

            if (first_min < 0 || first_min >= 60) {
                DEBUGMSGTL(("disman:schedule:time",
                            "calendar: no valid minute bit set\n"));
                return;
            }
        }

        if (!localtime_r(&now, &now_tm)) {
            DEBUGMSGTL(("disman:schedule:time", "calendar: localtime failed\n"));
            return;
        }
        base_tm = now_tm;

        for (attempt = 0; attempt < 512; attempt++) {
            int cand_year, cand_mon, cand_mday, cand_hour, cand_min;
            time_t cand_t;

            next_tm = base_tm;
            next_tm.tm_mon  = -1;
            next_tm.tm_mday = -1;
            next_tm.tm_hour = -1;
            next_tm.tm_min  = -1;
            next_tm.tm_sec  = 0;
            if (_bit_set(entry->schedMonth, base_tm.tm_mon)) {
                int mdays;

                next_tm.tm_mon = base_tm.tm_mon;
                mon = (base_tm.tm_mon == 1 && _is_leap_year(base_tm.tm_year))
                    ? 12 : base_tm.tm_mon;
                mdays = _daysPerMonth[mon];
                rev_day = mdays - base_tm.tm_mday;
                if (_bit_set(entry->schedWeekDay, base_tm.tm_wday) &&
                    ((base_tm.tm_mday >= 1 && base_tm.tm_mday <= mdays &&
                      _bit_set(entry->schedDay, base_tm.tm_mday - 1)) ||
                     (rev_day >= 0 && rev_day < 31 &&
                      _bit_set(entry->schedDay, 31 + rev_day)))) {
                    next_tm.tm_mday = base_tm.tm_mday;

                    if (_bit_set(entry->schedHour, base_tm.tm_hour)) {
                        next_tm.tm_hour = base_tm.tm_hour;
                        next_tm.tm_min = _bit_next(entry->schedMinute,
                                                   base_tm.tm_min, 8);
                        if (next_tm.tm_min >= 60)
                            next_tm.tm_min = -1;
                    } else {
                        next_tm.tm_min = -1;
                    }

                    if (next_tm.tm_min == -1) {
                        int repeated_std = 0;

                        next_tm.tm_min  = _bit_next(entry->schedMinute, -1, 8);
                        if (_bit_set(entry->schedHour, base_tm.tm_hour) &&
                            base_tm.tm_year == now_tm.tm_year &&
                            base_tm.tm_mon  == now_tm.tm_mon  &&
                            base_tm.tm_mday == now_tm.tm_mday &&
                            base_tm.tm_hour == now_tm.tm_hour &&
                            now_tm.tm_isdst >= 0 && attempt == 0) {
                            int alt_isdst = now_tm.tm_isdst ? 0 : 1;
                            int cand_m;

                            for (cand_m = _bit_next(entry->schedMinute, -1, 8);
                                 cand_m >= 0 && cand_m < 60;
                                 cand_m = _bit_next(entry->schedMinute,
                                                    cand_m, 8)) {
                                struct tm std_tm;
                                time_t    std_t;

                                memset(&std_tm, 0, sizeof(std_tm));
                                std_tm.tm_year  = base_tm.tm_year;
                                std_tm.tm_mon   = base_tm.tm_mon;
                                std_tm.tm_mday  = base_tm.tm_mday;
                                std_tm.tm_hour  = base_tm.tm_hour;
                                std_tm.tm_min   = cand_m;
                                std_tm.tm_sec   = 0;
                                std_tm.tm_isdst = alt_isdst;
                                std_t = mktime(&std_tm);
                                if (std_t != (time_t)-1 &&
                                    std_tm.tm_year  == base_tm.tm_year &&
                                    std_tm.tm_mon   == base_tm.tm_mon  &&
                                    std_tm.tm_mday  == base_tm.tm_mday &&
                                    std_tm.tm_hour  == base_tm.tm_hour &&
                                    std_tm.tm_min   == cand_m &&
                                    (std_tm.tm_isdst > 0) == alt_isdst &&
                                    std_t > now) {
                                    repeated_std = 1;
                                    next_tm.tm_hour = base_tm.tm_hour;
                                    next_tm.tm_min  = cand_m;
                                    break;
                                }
                            }
                        }
                        if (!repeated_std)
                            next_tm.tm_hour = _bit_next(entry->schedHour,
                                                        base_tm.tm_hour, 3);
                    }
                } else {
                    next_tm.tm_hour = -1;
                }

                if (next_tm.tm_hour == -1) {
                    next_tm.tm_min  = _bit_next(entry->schedMinute, -1, 8);
                    next_tm.tm_hour = _bit_next(entry->schedHour,   -1, 3);
                    mon = (base_tm.tm_mon == 1 &&
                           _is_leap_year(base_tm.tm_year))
                        ? 12 : base_tm.tm_mon;
                    next_tm.tm_mday = _bit_next_day(entry->schedDay,
                                                    entry->schedWeekDay,
                                                    base_tm.tm_mday,
                                                    mon, base_tm.tm_year);
                }
            } else {
                next_tm.tm_min  = _bit_next(entry->schedMinute, -1, 8);
                next_tm.tm_hour = _bit_next(entry->schedHour,   -1, 3);
                next_tm.tm_mday = -1;
                next_tm.tm_mon  = base_tm.tm_mon;
            }

            {
                int years_searched = 0;

                while (next_tm.tm_mday == -1) {
                    next_tm.tm_mon = _bit_next(entry->schedMonth,
                                               next_tm.tm_mon, 2);
                    if (next_tm.tm_mon == -1 || next_tm.tm_mon >= 12) {
                        if (++years_searched > 400) {
                            DEBUGMSGTL(("disman:schedule:time",
                                        "calendar: no matching date found\n"));
                            return;
                        }
                        next_tm.tm_year++;
                        next_tm.tm_mon = _bit_next(entry->schedMonth, -1, 2);
                        if (next_tm.tm_mon == -1 || next_tm.tm_mon >= 12)
                            return;
                    }
                    mon = (next_tm.tm_mon == 1 &&
                           _is_leap_year(next_tm.tm_year))
                        ? 12 : next_tm.tm_mon;
                    next_tm.tm_mday = _bit_next_day(entry->schedDay,
                                                    entry->schedWeekDay,
                                                    -1, mon, next_tm.tm_year);
                }
            }

            cand_year = next_tm.tm_year;
            cand_mon  = next_tm.tm_mon;
            cand_mday = next_tm.tm_mday;
            cand_hour = next_tm.tm_hour;
            cand_min  = next_tm.tm_min;

            cand_t = _sched_first_after(&next_tm, now);
            if (cand_t == (time_t)-1) {
                /* Retry from the next slot. */
                if (_sched_advance_dst_base(&base_tm, cand_year, cand_mon,
                                            cand_mday, cand_hour,
                                            cand_min) < 0) {
                    DEBUGMSGTL(("disman:schedule:time",
                                "calendar: invalid time\n"));
                    return;
                }
                continue;
            }

            entry->schedNextRun = cand_t;
            {
                uint64_t diff = _sched_time_diff_u64(entry->schedNextRun, now);

                delay = (diff > UINT_MAX) ? UINT_MAX : (unsigned int)diff;
            }
            /*
             * Alarms are based on the monotonic clock. Wake up regularly to
             * notice changes of the wall clock.
             */
            if (delay > SCHED_MAX_CALENDAR_DELAY)
                delay = SCHED_MAX_CALENDAR_DELAY;
            break;
        }
        if (attempt >= 512) {
            DEBUGMSGTL(("disman:schedule:time",
                        "calendar: exceeded DST adjustment attempts\n"));
            return;
        }
        DEBUGMSGTL(("disman:schedule:time", "calendar: (%ld) %s",
                    (long) entry->schedNextRun,
                    _sched_ctime_str(&entry->schedNextRun)));
        break;
    }

    default:
        DEBUGMSGTL(("disman:schedule:time", "unknown type (%ld)\n",
                                             entry->schedType));
        return;
    }
    entry->schedCallbackID = snmp_alarm_register(
                                _sched_clamp_alarm_delay(delay,
                                    mono_now ? mono_now->tv_sec : 0),
                                0, sched_callback, entry );
    return;
}

void
_sched_nextTime_at( struct schedTable_entry *entry,
                    time_t now, time_t mono_now )
{
    struct timeval mono_tv;

    mono_tv.tv_sec = mono_now;
    mono_tv.tv_usec = 0;
    _sched_nextTime_at_tv(entry, now, &mono_tv);
}

void
sched_nextTime( struct schedTable_entry *entry )
{
    struct timeval mono_tv;
    time_t now;

    time(&now);
    netsnmp_get_monotonic_clock(&mono_tv);
    _sched_nextTime_at_tv(entry, now, &mono_tv);
}

#ifndef NETSNMP_FEATURE_REMOVE_SCHED_NEXTROWTIME
void
sched_nextRowTime( netsnmp_tdata_row *row )
{
    sched_nextTime((struct schedTable_entry *) row->data );
}
#endif /* NETSNMP_FEATURE_REMOVE_SCHED_NEXTROWTIME */

netsnmp_tdata_row *
schedTable_findEntry(const char *schedOwner, const char *schedName)
{
    netsnmp_variable_list *vars = NULL;
    netsnmp_tdata_row     *row;
    const char            *owner = schedOwner ? schedOwner : "";

    if (!schedule_table || !schedule_table->container || !schedName)
        return NULL;
    if (!snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   owner, strlen(owner)) ||
        !snmp_varlist_add_variable(&vars, NULL, 0, ASN_OCTET_STR,
                                   schedName, strlen(schedName))) {
        snmp_free_varbind(vars);
        return NULL;
    }
    row = netsnmp_tdata_row_get_byidx(schedule_table, vars);
    snmp_free_varbind(vars);
    return row;
}

struct sched_destroyed_entry {
    char            owner[SCHED_STR1_LEN + 1];
    char            name[SCHED_STR1_LEN + 1];
    struct sched_destroyed_entry *next;
};

static struct sched_destroyed_entry *sched_destroyed;

static struct sched_destroyed_entry *
_sched_find_destroyed(const char *owner, const char *name,
                      struct sched_destroyed_entry ***prev_out)
{
    struct sched_destroyed_entry **pp, *cur;
    const char *own = owner ? owner : "";

    for (pp = &sched_destroyed; (cur = *pp) != NULL; pp = &cur->next) {
        if (strcmp(cur->owner, own) == 0 && strcmp(cur->name, name) == 0) {
            if (prev_out)
                *prev_out = pp;
            return cur;
        }
    }
    if (prev_out)
        *prev_out = NULL;
    return NULL;
}

void
schedTable_unmarkDestroyed(const char *schedOwner, const char *schedName)
{
    struct sched_destroyed_entry **pp, *cur;

    if (!schedName)
        return;
    cur = _sched_find_destroyed(schedOwner, schedName, &pp);
    if (cur && pp) {
        *pp = cur->next;
        free(cur);
    }
}

void
schedTable_markDestroyed(const char *schedOwner, const char *schedName)
{
    struct sched_destroyed_entry *node;
    const char *owner = schedOwner ? schedOwner : "";
    size_t olen, nlen;

    if (!schedName || _sched_find_destroyed(owner, schedName, NULL) != NULL)
        return;
    node = calloc(1, sizeof(*node));
    if (!node)
        return;
    olen = strlen(owner);
    if (olen > SCHED_STR1_LEN)
        olen = SCHED_STR1_LEN;
    memcpy(node->owner, owner, olen);
    nlen = strlen(schedName);
    if (nlen > SCHED_STR1_LEN)
        nlen = SCHED_STR1_LEN;
    memcpy(node->name, schedName, nlen);
    node->next = sched_destroyed;
    sched_destroyed = node;
}

int
schedTable_isDestroyed(const char *schedOwner, const char *schedName)
{
    if (!schedName)
        return 0;
    return _sched_find_destroyed(schedOwner, schedName, NULL) != NULL;
}

void
schedTable_clearDestroyed(void)
{
    while (sched_destroyed != NULL) {
        struct sched_destroyed_entry *next = sched_destroyed->next;

        free(sched_destroyed);
        sched_destroyed = next;
    }
}

/*
 * create a new row in the table 
 */
netsnmp_tdata_row *
schedTable_createEntry(const char *schedOwner, const char *schedName)
{
    struct schedTable_entry *entry;
    netsnmp_tdata_row *row;
    size_t len;

    if (!schedName || !schedule_table || !schedule_table->container)
        return NULL;

    DEBUGMSGTL(("disman:schedule:entry", "creating entry (%s, %s)\n",
                                          schedOwner ? schedOwner : "",
                                          schedName));
    entry = SNMP_MALLOC_TYPEDEF(struct schedTable_entry);
    if (!entry)
        return NULL;

    row = netsnmp_tdata_create_row();
    if (!row) {
        SNMP_FREE(entry);
        return NULL;
    }
    row->data = entry;
    /*
     * Set the indexing for this entry, both in the row
     *  data structure, and in the table_data helper.
     */
    if (schedOwner) {
        len = strlen(schedOwner);
        if (len >= sizeof(entry->schedOwner))
            len = sizeof(entry->schedOwner) - 1;
        memcpy(entry->schedOwner, schedOwner, len);
        netsnmp_tdata_row_add_index(row, ASN_OCTET_STR, entry->schedOwner, len);
    } else {
        netsnmp_tdata_row_add_index(row, ASN_OCTET_STR, "", 0);
    }

    len = strlen(schedName);
    if (len >= sizeof(entry->schedName))
        len = sizeof(entry->schedName) - 1;
    memcpy(entry->schedName, schedName, len);
    netsnmp_tdata_row_add_index(row, ASN_OCTET_STR, entry->schedName, len);
    /*
     * Set the (non-zero) default values in the row data structure.
     */
    entry->schedType         = SCHED_TYPE_PERIODIC;
    entry->schedStorageType  = ST_VOLATILE;
    entry->schedVariable_len = 2;   /* .0.0 */

    if (netsnmp_tdata_add_row(schedule_table, row) != SNMPERR_SUCCESS) {
        netsnmp_tdata_delete_row(row);
        SNMP_FREE(entry);
        return NULL;
    }
    return row;
}


/*
 * remove a row from the table 
 */
void
schedTable_removeEntry(netsnmp_tdata_row *row)
{
    struct schedTable_entry *entry;

    if (!row || !row->data) {
        DEBUGMSGTL(("disman:schedule:entry", "remove: missing entry\n"));
        return;                 /* Nothing to remove */
    }
    entry = (struct schedTable_entry *)
        netsnmp_tdata_remove_and_delete_row(schedule_table, row);
    if (entry) {
        DEBUGMSGTL(("disman:schedule:entry", "remove entry (%s, %s)\n",
                                     entry->schedOwner, entry->schedName));
        if (entry->schedCallbackID) {
            snmp_alarm_unregister(entry->schedCallbackID);
            entry->schedCallbackID = 0;
        }
        if (entry->in_use > 0)
            entry->deleted = 1;
        else
            _schedTable_freeEntry(entry);
    }
}
