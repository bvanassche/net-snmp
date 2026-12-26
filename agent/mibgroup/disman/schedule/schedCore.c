/*
 * DisMan Schedule MIB:
 *     Core implementation of the schedule handling behaviour
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <limits.h>
#include "disman/schedule/schedCore.h"
#include "utilities/iquery.h"

netsnmp_feature_require(iquery);
netsnmp_feature_require(table_tdata);
netsnmp_feature_require(table_tdata_delete_table);

netsnmp_feature_child_of(sched_nextrowtime, netsnmp_unused);

netsnmp_tdata *schedule_table;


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

static uint64_t
_sched_time_diff_u64(time_t a, time_t b)
{
    if ((a >= 0) == (b >= 0))
        return (uint64_t)(a - b);
    /* a >= 0 > b: avoid signed subtraction overflow and -INT64_MIN. */
    return (uint64_t)a + (uint64_t)(-(b + 1)) + 1ULL;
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
    if (entry->schedCallbackID) {
        snmp_alarm_unregister(entry->schedCallbackID);
        entry->schedCallbackID = 0;
    }
    netsnmp_iquery_close_session(&entry->session);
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
    netsnmp_variable_list assign;

    if ( !entry ) {
        DEBUGMSGTL(("disman:schedule:callback", "missing entry\n"));
        return;
    }
    if (entry->deleted || (entry->flags & SCHEDULE_FLAG_NO_OWNER) ||
        (entry->schedStorageType != ST_READONLY && !entry->session))
        return;

    netsnmp_get_monotonic_clock(&entry->schedLastRunMono);
    entry->has_last_run_mono = 1;
    entry->in_use++;
    entry->schedLastRun = time(NULL);
    entry->schedTriggers++;

    DEBUGMSGTL(( "disman:schedule:callback", "assignment "));
    DEBUGMSGOID(("disman:schedule:callback", entry->schedVariable,
                                             entry->schedVariable_len));
    DEBUGMSG((   "disman:schedule:callback", " = %ld\n", entry->schedValue));

    memset(&assign, 0, sizeof(netsnmp_variable_list));
    snmp_set_var_objid(&assign, entry->schedVariable, entry->schedVariable_len);
    snmp_set_var_typed_value(&assign, ASN_INTEGER,
                                     (u_char *)&entry->schedValue,
                                         sizeof(entry->schedValue));

    ret = netsnmp_query_set( &assign, entry->session );
    snmp_reset_var_buffers(&assign);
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

static u_char _truncate[] = { 0xfe, 0xf0, 0xfe, 0xfc,
                              0xfe, 0xfc, 0xfe, 0xfe,
                              0xfc, 0xfe, 0xfc, 0xfe, 0xf8 };

/*
 * What is the next day with a relevant bit set?
 *
 * Merge the forward and reverse day bits into a single
 *   pattern relevant for this particular month,
 *   and apply the standard _bit_next() call.
 * Then check this result against the day of the week bits.
 */
static int
_bit_next_day(const u_char *day_pattern, const u_char *weekday_pattern,
               int day, int month, int year ) {
    u_char buf[4];
    union {
        char buf2[4];
        int int_val;
    } rev;
    int next_day, i;
    struct tm tm_val;

        /* Make a working copy of the forward day bits ... */
    memset( buf,  0, 4 );
    memcpy( buf,  day_pattern, 4 );

        /* ... and another (right-aligned) of the reverse day bits */
    memset( rev.buf2, 0, 4 );
    memcpy( rev.buf2, day_pattern+4, 4 );
    rev.int_val >>= 2;
    if ( buf[3] & 0x01 )
        rev.buf2[0] |= 0x40;
    if ( month == 3 || month == 5 ||
         month == 8 || month == 10 )
        rev.int_val >>= 1;  /* April, June, September, November */
    if ( month == 1 )
        rev.int_val >>= 3;  /* February */
    if ( month == 12 )
        rev.int_val >>= 2;  /* February (leap year) */

        /* Combine the two bit patterns, and truncate to the month end */
    for ( i=0; i<4; i++ ) {
        if ( rev.buf2[i] & 0x80 ) buf[3-i] |= 0x01;
        if ( rev.buf2[i] & 0x40 ) buf[3-i] |= 0x02;
        if ( rev.buf2[i] & 0x20 ) buf[3-i] |= 0x04;
        if ( rev.buf2[i] & 0x10 ) buf[3-i] |= 0x08;
        if ( rev.buf2[i] & 0x08 ) buf[3-i] |= 0x10;
        if ( rev.buf2[i] & 0x04 ) buf[3-i] |= 0x20;
        if ( rev.buf2[i] & 0x02 ) buf[3-i] |= 0x40;
        if ( rev.buf2[i] & 0x01 ) buf[3-i] |= 0x80;
    }

    buf[3] &= _truncate[ month ];

    next_day = day-1;  /* tm_day is 1-based, not 0-based */
    do {
        next_day = _bit_next( buf, next_day, 4 );
        if ( next_day < 0 )
            return -1;

            /*
             * Calculate the day of the week, and
             * check this against the weekday pattern
             */
        memset( &tm_val,  0, sizeof(struct tm));
        tm_val.tm_mday = next_day+1;
        tm_val.tm_mon  = month;
        tm_val.tm_year = year;
        if (mktime(&tm_val) == (time_t)-1)
            return -1;
    } while ( !_bit_set( weekday_pattern, tm_val.tm_wday ));
    return next_day+1; /* Convert back to 1-based list */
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
 * determine the time for the next scheduled action of a given entry
 */
void
_sched_nextTime_at_tv( struct schedTable_entry *entry,
                       time_t now, const struct timeval *mono_now )
{
    struct tm now_tm, next_tm;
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
                    (long) entry->schedNextRun, ctime(&entry->schedNextRun)));
        break;

    case SCHED_TYPE_ONESHOT:
        if ( entry->schedLastRun ) {
            DEBUGMSGTL(("disman:schedule:time", "one-shot: expired (%ld) %s",
                        (long) entry->schedNextRun,
                        ctime(&entry->schedNextRun)));
            return;
        }
        DEBUGMSGTL(("disman:schedule:time", "one-shot: fallthrough\n"));
        NETSNMP_FALLTHROUGH;
    case SCHED_TYPE_CALENDAR:
        /*
         *  Check for complete time specification
         *  If any of the five fields have no bits set,
         *    the entry can't possibly match any time.
         */
        if ( _bit_allClear( entry->schedMinute, 8 ) ||
             _bit_allClear( entry->schedHour,   3 ) ||
             _bit_allClear( entry->schedDay,  4+4 ) ||
             _bit_allClear( entry->schedMonth,  2 ) ||
             _bit_allClear( entry->schedWeekDay, 1 )) {
            DEBUGMSGTL(("disman:schedule:time", "calendar: incomplete spec\n"));
            return;
        }

        /*
         *  Calculate the next run time:
         *
         *  If the current Month, Day & Hour bits are set
         *    calculate the next specified minute
         *  If this fails (or the current Hour bit is not set)
         *    use the first specified minute,
         *    and calculate the next specified hour
         *  If this fails (or the current Day bit is not set)
         *    use the first specified minute and hour
         *    and calculate the next specified day (in this month)
         *  If this fails (or the current Month bit is not set)
         *    use the first specified minute and hour
         *    calculate the next specified month, and
         *    the first specified day (in that month)
         */

        (void) localtime_r( &now, &now_tm );
        (void) localtime_r( &now, &next_tm );

        next_tm.tm_mon=-1;
        next_tm.tm_mday=-1;
        next_tm.tm_hour=-1;
        next_tm.tm_min=-1;
        next_tm.tm_sec=0;
        if ( _bit_set( entry->schedMonth, now_tm.tm_mon )) {
            next_tm.tm_mon = now_tm.tm_mon;
            rev_day = _daysPerMonth[ now_tm.tm_mon ] - now_tm.tm_mday;
            if ( _bit_set( entry->schedWeekDay, now_tm.tm_wday ) &&
                (_bit_set( entry->schedDay, now_tm.tm_mday-1 ) ||
                 _bit_set( entry->schedDay, 31+rev_day ))) {
                next_tm.tm_mday = now_tm.tm_mday;

                if ( _bit_set( entry->schedHour, now_tm.tm_hour )) {
                    next_tm.tm_hour = now_tm.tm_hour;
                    /* XXX - Check Fall timechange */
                    next_tm.tm_min = _bit_next( entry->schedMinute,
                                                  now_tm.tm_min, 8 );
                } else {
                    next_tm.tm_min = -1;
                }
   
                if ( next_tm.tm_min == -1 ) {
                    next_tm.tm_min  = _bit_next( entry->schedMinute, -1, 8 );
                    next_tm.tm_hour = _bit_next( entry->schedHour,
                                                   now_tm.tm_hour, 3 );
                }
            } else {
                next_tm.tm_hour = -1;
            }

            if ( next_tm.tm_hour == -1 ) {
                next_tm.tm_min  = _bit_next( entry->schedMinute, -1, 8 );
                next_tm.tm_hour = _bit_next( entry->schedHour,   -1, 3 );
                    /* Handle leap years */
                mon = now_tm.tm_mon;
                if ( mon == 1 && (now_tm.tm_year%4 == 0) )
                    mon = 12;
                next_tm.tm_mday = _bit_next_day( entry->schedDay,
                                                 entry->schedWeekDay,
                                                 now_tm.tm_mday,
                                                 mon, now_tm.tm_year );
            }
        } else {
            next_tm.tm_min  = _bit_next( entry->schedMinute, -1, 2 );
            next_tm.tm_hour = _bit_next( entry->schedHour,   -1, 3 );
            next_tm.tm_mday = -1;
            next_tm.tm_mon  = now_tm.tm_mon;
        }

        while ( next_tm.tm_mday == -1 ) {
            next_tm.tm_mon  = _bit_next( entry->schedMonth,
                                          next_tm.tm_mon, 2 );
            if ( next_tm.tm_mon == -1 ) {
                next_tm.tm_year++;
                next_tm.tm_mon  = _bit_next( entry->schedMonth,
                                             -1, 2 );
            }
                /* Handle leap years */
            mon = next_tm.tm_mon;
            if ( mon == 1 && (next_tm.tm_year%4 == 0) )
                mon = 12;
            next_tm.tm_mday = _bit_next_day( entry->schedDay,
                                             entry->schedWeekDay,
                                             -1, mon, next_tm.tm_year );
            /* XXX - catch infinite loop */
        }

        /* XXX - Check for Spring timechange */

        /*
         * 'next_tm' now contains the time for the next scheduled run
         */
        next_tm.tm_isdst = -1;
        entry->schedNextRun = mktime( &next_tm );
        if (entry->schedNextRun == (time_t)-1) {
            DEBUGMSGTL(("disman:schedule:time", "calendar: invalid time\n"));
            return;
        }
        if (entry->schedNextRun <= now)
            delay = 1;
        else if ((uint64_t)(entry->schedNextRun - now) > UINT_MAX)
            delay = UINT_MAX;
        else
            delay = (unsigned int)(entry->schedNextRun - now);
        DEBUGMSGTL(("disman:schedule:time", "calendar: (%ld) %s",
                    (long) entry->schedNextRun, ctime(&entry->schedNextRun)));
        break;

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

/*
 * create a new row in the table 
 */
netsnmp_tdata_row *
schedTable_createEntry(const char *schedOwner, const char *schedName)
{
    struct schedTable_entry *entry;
    netsnmp_tdata_row *row;
    int len;

    DEBUGMSGTL(("disman:schedule:entry", "creating entry (%s, %s)\n",
                                          schedOwner, schedName));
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
        if (len > sizeof(entry->schedOwner))
            len = sizeof(entry->schedOwner);
        memcpy(entry->schedOwner, schedOwner, len);
        netsnmp_tdata_row_add_index(row, ASN_OCTET_STR, entry->schedOwner, len);
    }
    else
        netsnmp_tdata_row_add_index(row, ASN_OCTET_STR, "", 0 );

    len = strlen(schedName);
    if (len > sizeof(entry->schedName))
        len = sizeof(entry->schedName);
    memcpy(entry->schedName, schedName, len);
    netsnmp_tdata_row_add_index(row, ASN_OCTET_STR, entry->schedName, len);
    /*
     * Set the (non-zero) default values in the row data structure.
     */
    entry->schedType         = SCHED_TYPE_PERIODIC;
    entry->schedVariable_len = 2;   /* .0.0 */

    netsnmp_tdata_add_row(schedule_table, row);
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
