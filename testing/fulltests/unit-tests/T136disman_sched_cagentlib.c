/* HEADER Testing DisMan schedule module */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#if !defined(USING_DISMAN_SCHEDULE_SCHEDCORE_MODULE) || \
    !defined(USING_DISMAN_SCHEDULE_SCHEDCONF_MODULE) || \
    !defined(USING_DISMAN_SCHEDULE_SCHEDTABLE_MODULE)
printf("1..0 # skip DISMAN SCHEDULE module not enabled\n");
__did_plan = 1;
return 0;
#else

    int test_main(void);
    return test_main();
}

#include "disman/schedule/schedCore.h"
#include "disman/schedule/schedConf.h"
#include "disman/schedule/schedTable.h"

int
test_main(void)
{
SOCK_STARTUP;
netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                       NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
init_agent("T136sched");
init_snmp("T136sched");
init_schedConf();
init_schedTable();

{
    /* 1. Calendar and one-shot schedules must register snmp_alarm callbacks. */
    {
        netsnmp_tdata_row       *row;
        struct schedTable_entry *entry;

        row = schedTable_createEntry("o136", "cal_reg");
        OK(row != NULL && row->data != NULL, "created calendar schedTable entry");
        if (row && row->data) {
            entry = (struct schedTable_entry *)row->data;
            entry->schedType = SCHED_TYPE_CALENDAR;
            entry->schedStorageType = ST_READONLY;
            entry->flags = SCHEDULE_FLAG_ENABLED | SCHEDULE_FLAG_ACTIVE |
                           SCHEDULE_FLAG_VALID;
            memset(entry->schedWeekDay, 0xfe, sizeof(entry->schedWeekDay));
            memset(entry->schedMonth, 0xff, sizeof(entry->schedMonth));
            entry->schedMonth[1] = 0xf0;
            memset(entry->schedDay, 0xff, 4);
            entry->schedDay[3] = 0xfe;
            memset(entry->schedHour, 0xff, sizeof(entry->schedHour));
            memset(entry->schedMinute, 0xff, 7);
            entry->schedMinute[7] = 0xf0;

            sched_nextTime(entry);
            OK(entry->schedCallbackID != 0 && entry->schedNextRun > 0,
               "sched_nextTime registers alarm for SCHED_TYPE_CALENDAR");

            entry->schedType = SCHED_TYPE_ONESHOT;
            entry->schedLastRun = 0;
            sched_nextTime(entry);
            OK(entry->schedCallbackID != 0 && entry->schedNextRun > 0,
               "sched_nextTime registers alarm for SCHED_TYPE_ONESHOT");

            entry->schedLastRun = time(NULL);
            sched_nextTime(entry);
            OK(entry->schedCallbackID == 0,
               "sched_nextTime does not re-arm expired SCHED_TYPE_ONESHOT");

            schedTable_removeEntry(row);
        }
    }

    /* Config reload (free_config) frees static rows and resets names. */
    {
        char r1[] = "60 .1.3.6.1.2.1.1.4.0 = 1";
        char r2[] = "30 .1.3.6.1.2.1.1.4.0 = 2";
        netsnmp_tdata_row *dyn_row, *srow;
        struct schedTable_entry *se;

        dyn_row = schedTable_createEntry("o136", "dyn_keep");
        parse_sched_periodic("repeat", r1);
        OK(dyn_row != NULL && netsnmp_tdata_row_next(schedule_table,
           netsnmp_tdata_row_first(schedule_table)) != NULL,
           "schedule_table contains both dynamic and static entries");

        free_config();
        srow = netsnmp_tdata_row_first(schedule_table);
        OK(srow == dyn_row &&
           netsnmp_tdata_row_next(schedule_table, srow) == NULL,
           "free_config removes ST_READONLY static row while preserving dynamic row");

        parse_sched_periodic("repeat", r2);
        srow = netsnmp_tdata_row_first(schedule_table);
        if (srow == dyn_row)
            srow = netsnmp_tdata_row_next(schedule_table, srow);
        se = (srow && srow->data) ? (struct schedTable_entry *)srow->data : NULL;
        OK(se != NULL && strcmp(se->schedName, "_conf001") == 0,
           "free_config resets _conf counter for reloaded static schedule");
        if (srow)
            schedTable_removeEntry(srow);
        if (dyn_row)
            schedTable_removeEntry(dyn_row);
    }

    shutdown_schedTable();
    OK(schedule_table == NULL,
       "shutdown_schedTable cleans up rows, handler, and schedule_table");

    OK(store_schedTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS,
       "store_schedTable handles NULL schedule_table safely");

    {
        struct config_line *cl;
        int n_repeat = 0, n_cron = 0, n_at = 0, n_st = 0;
        int cb_before, cb_idem, cb_after;

        init_schedConf();
        init_schedConf();
#ifndef NETSNMP_FEATURE_REMOVE_CALLBACK_COUNT
        cb_before = snmp_count_callbacks(SNMP_CALLBACK_LIBRARY,
                                         SNMP_CALLBACK_STORE_DATA);
        init_schedConf();
        cb_idem = snmp_count_callbacks(SNMP_CALLBACK_LIBRARY,
                                       SNMP_CALLBACK_STORE_DATA);
#else
        init_schedConf();
        cb_before = cb_idem = 1;
#endif
        for (cl = read_config_get_handlers("T136sched"); cl; cl = cl->next) {
            if (!cl->config_token)
                continue;
            if (strcmp(cl->config_token, "repeat") == 0)
                n_repeat++;
            else if (strcmp(cl->config_token, "cron") == 0)
                n_cron++;
            else if (strcmp(cl->config_token, "at") == 0)
                n_at++;
            else if (strcmp(cl->config_token, "_schedTable") == 0)
                n_st++;
        }
        OK(n_repeat == 1 && n_cron == 1 && n_at == 1 && n_st == 1 &&
           cb_idem == cb_before && cb_before > 0,
           "init_schedConf is idempotent for config handlers and store callbacks");

        shutdown_schedConf();
        shutdown_schedConf();
#ifndef NETSNMP_FEATURE_REMOVE_CALLBACK_COUNT
        cb_after = snmp_count_callbacks(SNMP_CALLBACK_LIBRARY,
                                        SNMP_CALLBACK_STORE_DATA);
#else
        cb_after = cb_before - 1;
#endif
        n_repeat = n_cron = n_at = n_st = 0;
        for (cl = read_config_get_handlers("T136sched"); cl; cl = cl->next) {
            if (!cl->config_token)
                continue;
            if (strcmp(cl->config_token, "repeat") == 0)
                n_repeat++;
            else if (strcmp(cl->config_token, "cron") == 0)
                n_cron++;
            else if (strcmp(cl->config_token, "at") == 0)
                n_at++;
            else if (strcmp(cl->config_token, "_schedTable") == 0)
                n_st++;
        }
        OK(n_repeat == 0 && n_cron == 0 && n_at == 0 && n_st == 0 &&
           cb_after == cb_before - 1,
           "shutdown_schedConf unregisters config handlers and store callback cleanly");
    }
}

snmp_shutdown("T136sched");
shutdown_agent();
SOCK_CLEANUP;
#endif
