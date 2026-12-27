#ifndef SCHEDCORE_H
#define SCHEDCORE_H

config_require(utilities/iquery);

    /*
     * Values for schedType field
     */
#define SCHED_TYPE_PERIODIC   1
#define SCHED_TYPE_CALENDAR   2
#define SCHED_TYPE_ONESHOT    3

    /*
     * Schedule flags
     */
#define SCHEDULE_FLAG_ENABLED     0x01    /* for schedAdminStatus  */
#define SCHEDULE_FLAG_ACTIVE      0x02    /* for schedRowStatus    */
#define SCHEDULE_FLAG_VALID       0x04    /* for row creation/undo */
#define SCHEDULE_FLAG_NO_OWNER    0x08    /* missing owner session */
#define SCHEDULE_FLAG_OWN_SESSION 0x10    /* owns session pointer  */
#define SCHEDULE_FLAG_DONE            0x20    /* completed one-shot       */
#define SCHEDULE_FLAG_WAS_NONVOLATILE 0x40    /* ever set to nonVolatile  */

    /*
     * All Schedule-MIB OCTET STRING objects are either short (32-char)
     *   tags, or SnmpAdminString values (i.e. 255 characters)
     */
#define SCHED_STR1_LEN      32
#define SCHED_STR2_LEN     255

    /*
     * Data structure for a schedTable row entry 
     */
struct schedTable_entry {
    /*
     * Index values 
     */
    char            schedOwner[SCHED_STR1_LEN+1];
    char            schedName[ SCHED_STR1_LEN+1];

    /*
     * Column values - schedule actions
     */
    char            schedDescr[SCHED_STR2_LEN+1];
    u_long          schedInterval;
    u_char          schedWeekDay[1];
    u_char          schedMonth[2];
    u_char          schedDay[4+4];
    u_char          schedHour[3];
    u_char          schedMinute[8];
    char            schedContextName[SCHED_STR1_LEN+1];
    oid             schedVariable[   MAX_OID_LEN   ];
    size_t          schedVariable_len;
    long            schedValue;

    /*
     * Column values - schedule control
     */
    long            schedType;
    u_long          schedFailures;
    long            schedLastFailure;
    time_t          schedLastFailed;
    long            schedStorageType;
    u_long          schedTriggers;

    /*
     * Supporting values
     */
    time_t          schedLastRun;
    time_t          schedNextRun;
    struct timeval  schedLastRunMono;
    int             has_last_run_mono;
    unsigned int    schedCallbackID;
    netsnmp_session *session;
    long            flags;
    int             in_use;
    int             deleted;
};

/*
 * function declarations 
 */
extern netsnmp_tdata *schedule_table;
void             init_schedule_container(void);
void             sched_acquire_container(void);
void             sched_release_container(void);
void             init_schedCore(void);

netsnmp_tdata_row *
      schedTable_createEntry(const char *schedOwner, const char *schedName);
netsnmp_tdata_row *
      schedTable_findEntry(  const char *schedOwner, const char *schedName);
void  schedTable_markDestroyed(const char *schedOwner, const char *schedName);
void  schedTable_unmarkDestroyed(const char *schedOwner, const char *schedName);
int   schedTable_isDestroyed(const char *schedOwner, const char *schedName);
void  schedTable_clearDestroyed(void);
void  schedTable_removeEntry(netsnmp_tdata_row *row);
void  sched_callback(        unsigned int reg, void *magic );
void  sched_nextTime(        struct schedTable_entry *entry );
void  _sched_nextTime_at(    struct schedTable_entry *entry,
                             time_t wall_now, time_t mono_now );
void  _sched_nextTime_at_tv( struct schedTable_entry *entry,
                             time_t wall_now, const struct timeval *mono_now );
void  sched_nextRowTime(     netsnmp_tdata_row *row );

#endif                          /* SCHEDCORE_H */
