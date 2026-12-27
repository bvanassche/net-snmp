/* HEADER Testing DisMan Event MIB module */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/agent_callbacks.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) || \
    !defined(USING_DISMAN_EVENT_MTETRIGGER_MODULE) || \
    !defined(USING_DISMAN_EVENT_MTETRIGGERCONF_MODULE) || \
    !defined(USING_DISMAN_EVENT_MTEOBJECTS_MODULE) || \
    !defined(USING_DISMAN_EVENT_MTEEVENT_MODULE) || \
    defined(NETSNMP_FEATURE_REMOVE_MTETRIGGER_REMOVEENTRY)
printf("1..0 # skip DisMan Event modules or callback transport disabled\n");
__did_plan = 1;
return 0;
#else

    int test_main(void);
    return test_main();
}

#include <net-snmp/library/snmpCallbackDomain.h>
#include "disman/event/mteObjects.h"
#include "disman/event/mteTrigger.h"
#include "disman/event/mteTriggerConf.h"
#include "disman/event/mteEvent.h"
#ifdef USING_DISMAN_EVENT_MTEEVENTCONF_MODULE
#include "disman/event/mteEventConf.h"
#endif

static int
_t137_cb_noop(int op, netsnmp_session *sess, int reqid, netsnmp_pdu *pdu,
              void *magic)
{
    (void)op;
    (void)sess;
    (void)reqid;
    (void)pdu;
    (void)magic;
    return 1;
}

int
test_main(void)
{
    netsnmp_session *srv, *cli;
    netsnmp_tdata_row *row;

    SOCK_STARTUP;
    netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID,
                           NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
    init_agent("T137event");
    init_snmp("T137event");
    init_objects_table_data();
    init_trigger_table_data();
    init_event_table_data();

    srv = netsnmp_callback_open(0, _t137_cb_noop, NULL, NULL);
    cli = srv ? netsnmp_callback_open(srv->local_port, NULL, NULL, NULL) : NULL;
    OK(srv != NULL && cli != NULL, "created dummy default query session");
    netsnmp_query_set_default_session(cli);

    /*
     * 1. Destroying a monitor trigger before clear_mteTTable() or
     *    SNMP_CALLBACK_POST_READ_CONFIG must unregister its enable callback
     *    without use-after-free.
     */
    parse_mteMonitor("monitor", "\"t_uaf\" .1.3.6.1.2.1.1.3.0 != 0");
    row = netsnmp_tdata_row_first(trigger_table_data);
    OK(row != NULL && row->data != NULL,
       "parse_mteMonitor created trigger row");
    if (row)
        mteTrigger_removeEntry(row);

    clear_mteTTable(0, 0, NULL, NULL);
    snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                        SNMP_CALLBACK_POST_READ_CONFIG, NULL);
    OK(netsnmp_tdata_row_first(trigger_table_data) == NULL,
       "POST_READ_CONFIG after removing trigger and clearing table is safe");

    {
        char line[256];
        struct mteTrigger *entry;

        snprintf(line, sizeof(line),
                 "\"o137\" \"t_persist\" \"\" .1.3.6.1.2.1.1.3.0 \"\" \"\" 60 "
                 "\"\" \"\" %u 3 3 1 \"sec137\" \"e\"",
                 MTE_TRIGGER_FLAG_ENABLED | MTE_TRIGGER_FLAG_ACTIVE);
        parse_mteTTable("_mteTTable", line);
        row = netsnmp_tdata_row_first(trigger_table_data);
        entry = row ? (struct mteTrigger *)row->data : NULL;
        OK(entry != NULL && entry->enable_cb != NULL,
           "parse_mteTTable records enable_cb on loaded active trigger");
        if (row)
            mteTrigger_removeEntry(row);

        snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                            SNMP_CALLBACK_POST_READ_CONFIG, NULL);
        OK(netsnmp_tdata_row_first(trigger_table_data) == NULL,
           "POST_READ_CONFIG after removing parse_mteTTable row without clear is safe");
    }

#ifndef NETSNMP_FEATURE_REMOVE_CALLBACK_COUNT
    {
        char comb_bool[] = "\"t_comb\" .1.3.6.1.2.1.1.3.0 != 0";
        char comb_ex[] = "\"t_comb\" .1.3.6.1.2.1.1.3.0";
        int cb_before =
            snmp_count_callbacks(SNMP_CALLBACK_LIBRARY,
                                 SNMP_CALLBACK_POST_READ_CONFIG);

        parse_mteMonitor("monitor", comb_bool);
        parse_mteMonitor("monitor", comb_ex);
        OK(snmp_count_callbacks(SNMP_CALLBACK_LIBRARY,
                                SNMP_CALLBACK_POST_READ_CONFIG) ==
           cb_before + 1,
           "combined monitor directives register enable_cb only once");
        clear_mteTTable(0, 0, NULL, NULL);
    }
#endif /* !NETSNMP_FEATURE_REMOVE_CALLBACK_COUNT */
    /*
     * 2. parse_mteMonitor malformed expressions, -d OID bounds, and error cleanup.
     */
    {
        char oob_thresh[] = "\"t_bad_thresh\" .1.3.6.1.2.1.1.3.0 10";
        char bad_oid[] = "-o .1.3.6.1.2.1.1.4.0 \"t_bad_oid\" not.an.oid != 0";
        char bad_dthresh[] = "\"t_bad_dth\" .1.3.6.1.2.1.1.3.0 1 2 3";
        char quoted_ev[] = "-e \"my ev\" \"t_ok\" .1.3.6.1.2.1.1.3.0 1 5";
        char long_doid[] =
            "-o .1.3.6.1.2.1.1.4.0 -d .1.3.6.1.2.1.1.1.1.1.1.1.1.1.1.1.1.1.1 \"t_d\" .1.3.6.1.2.1.1.3.0 != 0";
        char dup_bad[] = "-o .1.3.6.1.2.1.1.5.0 \"t_d\" .1.3.6.1.2.1.1.3.0 != 0";
        struct mteTrigger *de;

        parse_mteMonitor("monitor", oob_thresh);
        parse_mteMonitor("monitor", bad_oid);
        parse_mteMonitor("monitor", bad_dthresh);
        OK(netsnmp_tdata_row_first(trigger_table_data) == NULL &&
           netsnmp_tdata_row_first(objects_table_data) == NULL,
           "parse_mteMonitor rejects malformed triggers without leaving rows or objects");

        parse_mteMonitor("monitor", quoted_ev);
        row = netsnmp_tdata_row_first(trigger_table_data);
        de = (row && row->data) ? (struct mteTrigger *)row->data : NULL;
        OK(de != NULL && strcmp(de->mteTThRiseEvent, "my ev") == 0 &&
           (de->mteTriggerTest & MTE_TRIGGER_THRESHOLD),
           "parse_mteMonitor scans quoted -e option consistently across both passes");

        parse_mteMonitor("monitor", long_doid);
        for (row = netsnmp_tdata_row_first(trigger_table_data); row;
             row = netsnmp_tdata_row_next(trigger_table_data, row)) {
            de = (struct mteTrigger *)row->data;
            if (de && strcmp(de->mteTName, "t_d") == 0)
                break;
        }
        OK(row != NULL && de != NULL && de->mteDeltaDiscontID_len == 19,
           "parse_mteMonitor preserves full discontinuity OID > 31 chars");

        /* Duplicate boolean trigger must not remove objects of existing trigger */
        parse_mteMonitor("monitor", dup_bad);
        OK(netsnmp_tdata_row_first(objects_table_data) != NULL,
           "duplicate monitor preserves existing trigger objects");

        clear_mteTTable(0, 0, NULL, NULL);
        while ((row = netsnmp_tdata_row_first(objects_table_data)) != NULL)
            mteObjects_removeEntry(row);
    }

#ifdef USING_DISMAN_EVENT_MTEEVENTCONF_MODULE
    /*
     * 3. parse_notificationEvent cleans up objects on error and preserves
     *    existing event objects on duplicate definitions.
     */
    {
        char bad_notif[] = "evbad .1.3.6.1.2.1.1.3.0 -o .1.3.6.1.2.1.1.4.0 -z";
        char ok_notif[] = "evok .1.3.6.1.2.1.1.3.0 -o .1.3.6.1.2.1.1.4.0";
        char dup_notif[] = "evok .1.3.6.1.2.1.1.3.0 -o .1.3.6.1.2.1.1.5.0";

        parse_notificationEvent("notificationEvent", bad_notif);
        OK(netsnmp_tdata_row_first(objects_table_data) == NULL &&
           netsnmp_tdata_row_first(event_table_data) == NULL,
           "parse_notificationEvent removes partial mteObjects on option error");

        parse_notificationEvent("notificationEvent", ok_notif);
        parse_notificationEvent("notificationEvent", dup_notif);
        OK(netsnmp_tdata_row_first(objects_table_data) != NULL &&
           netsnmp_tdata_row_next(objects_table_data,
                                  netsnmp_tdata_row_first(objects_table_data)) == NULL,
           "duplicate notificationEvent preserves original objects cleanly");

        clear_mteETable(0, 0, NULL, NULL);
        while ((row = netsnmp_tdata_row_first(objects_table_data)) != NULL)
            mteObjects_removeEntry(row);
    }
#endif

    netsnmp_query_set_default_session(NULL);
    if (cli)
        snmp_close(cli);
    if (srv)
        snmp_close(srv);

    if (trigger_table_data) {
        while ((row = netsnmp_tdata_row_first(trigger_table_data)) != NULL)
            mteTrigger_removeEntry(row);
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
        netsnmp_tdata_delete_table(trigger_table_data);
        trigger_table_data = NULL;
#endif
    }
    if (event_table_data) {
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
        netsnmp_tdata_delete_table(event_table_data);
        event_table_data = NULL;
#endif
    }
    if (objects_table_data) {
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
        netsnmp_tdata_delete_table(objects_table_data);
        objects_table_data = NULL;
#endif
    }

    snmp_shutdown("T137event");
    shutdown_agent();
    SOCK_CLEANUP;
#endif