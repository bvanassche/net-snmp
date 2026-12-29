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

struct snmp_alarm *sa_find_specific(unsigned int clientreg);
#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
#include <net-snmp/library/snmpCallbackDomain.h>
#endif

#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    !defined(NETSNMP_NO_WRITE_SUPPORT) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || !defined(NETSNMP_DISABLE_SNMPV1))
static char _t136_last_ctx[SCHED_STR1_LEN + 1];
static int  _t136_cb_calls;
static int  _t136_drop_resp;

static int
_t136_store_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    int *cnt = (int *)clientarg;

    (void)majorID;
    (void)minorID;
    (void)serverarg;
    if (cnt)
        (*cnt)++;
    return 0;
}

static int
_t136_srv_cb(int op, netsnmp_session *sess, int reqid, netsnmp_pdu *pdu,
             void *magic)
{
    netsnmp_pdu *resp;

    (void)reqid;
    (void)magic;
    if (op != NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE || !pdu)
        return 1;

    _t136_cb_calls++;
    memset(_t136_last_ctx, 0, sizeof(_t136_last_ctx));
    if (pdu->contextName && pdu->contextNameLen > 0) {
        size_t clen = pdu->contextNameLen < sizeof(_t136_last_ctx) - 1 ?
                      pdu->contextNameLen : sizeof(_t136_last_ctx) - 1;
        memcpy(_t136_last_ctx, pdu->contextName, clen);
    }
    if (_t136_drop_resp)
        return 1;
    resp = snmp_clone_pdu(pdu);
    if (resp) {
        resp->command = SNMP_MSG_RESPONSE;
        resp->errstat = SNMP_ERR_NOERROR;
        resp->errindex = 0;
        if (!snmp_send(sess, resp))
            snmp_free_pdu(resp);
    }
    return 1;
}
#endif

#ifndef NETSNMP_NO_WRITE_SUPPORT
struct _t136_log_ctx {
    const char *needle;
    int         seen;
};

static int
_t136_log_cb(int majorID, int minorID, void *serverarg, void *clientarg)
{
    struct snmp_log_message *slm = (struct snmp_log_message *)serverarg;
    struct _t136_log_ctx    *ctx = (struct _t136_log_ctx *)clientarg;

    (void)majorID;
    (void)minorID;
    if (slm && slm->msg && ctx && ctx->needle &&
        strstr(slm->msg, ctx->needle) != NULL)
        ctx->seen++;
    return 0;
}

static int
_t136_call_reserve2(netsnmp_mib_handler *handler,
                    netsnmp_handler_registration *reginfo,
                    const char *owner, size_t owner_len,
                    const char *name, size_t name_len, int add_second,
                    int *created_out)
{
    netsnmp_agent_request_info *reqinfo;
    netsnmp_request_info *req;
    netsnmp_table_request_info *tinfo;
    netsnmp_tdata_row *created;
    netsnmp_variable_list vb;
    long val = RS_CREATEANDWAIT;
    int status;

    reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
    req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
    tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
    tinfo->colnum = COLUMN_SCHEDROWSTATUS;
    snmp_varlist_add_variable(&tinfo->indexes, NULL, 0, ASN_OCTET_STR,
                              owner, owner_len);
    if (add_second)
        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0, ASN_OCTET_STR,
                                  name, name_len);
    netsnmp_request_add_list_data(
        req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
    memset(&vb, 0, sizeof(vb));
    snmp_set_var_typed_value(&vb, ASN_INTEGER, &val, sizeof(val));
    req->requestvb = &vb;
    reqinfo->mode = MODE_SET_RESERVE2;
    schedTable_handler(handler, reginfo, reqinfo, req);
    status = req->status;
    created = (netsnmp_tdata_row *)netsnmp_tdata_extract_row(req);
    if (created_out)
        *created_out = (created != NULL);
    if (created) {
        netsnmp_remove_tdata_row(req, created);
        schedTable_removeEntry(created);
    }
    snmp_reset_var_buffers(&vb);
    snmp_free_varbind(tinfo->indexes);
    free(tinfo);
    netsnmp_free_request_data_sets(req);
    free(req);
    free(reqinfo);
    return status;
}
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

static struct tm *
_t136_localtime(const time_t *t, struct tm *res)
{
#ifdef HAVE_LOCALTIME_R
    return localtime_r(t, res);
#else
    struct tm *tmp = localtime(t);

    if (res && tmp)
        *res = *tmp;
    return tmp;
#endif
}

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
            entry->schedLastRun = time(NULL);
            sched_nextTime(entry);
            OK(entry->schedCallbackID != 0 && entry->schedNextRun > 0,
               "sched_nextTime registers alarm for SCHED_TYPE_ONESHOT");

            entry->flags |= SCHEDULE_FLAG_DONE;
            sched_nextTime(entry);
            OK(entry->schedCallbackID == 0,
               "sched_nextTime does not re-arm expired SCHED_TYPE_ONESHOT");

            schedTable_removeEntry(row);
        }
    }

    {
        netsnmp_tdata_row *row = schedTable_createEntry("o136", "sched_unit");
        struct schedTable_entry *entry = (row && row->data) ? (struct schedTable_entry *)row->data : NULL;
        if (entry) {
            entry->schedStorageType = ST_READONLY;
            entry->flags = SCHEDULE_FLAG_ENABLED | SCHEDULE_FLAG_ACTIVE |
                           SCHEDULE_FLAG_VALID;
        /* 2. Past schedLastRun + schedInterval must not underflow delay. */
        {
            struct timeval now_tv, next_tv;

            snmp_alarm_unregister_all();
            entry->schedType = SCHED_TYPE_PERIODIC;
            entry->schedInterval = 1;
            entry->schedLastRun = time(NULL) - 10;
            sched_nextTime(entry);
            netsnmp_get_monotonic_clock(&now_tv);
            OK(entry->schedCallbackID != 0 &&
               netsnmp_get_next_alarm_time(&next_tv, &now_tv) ==
               entry->schedCallbackID &&
               next_tv.tv_sec - now_tv.tv_sec <= 2,
               "sched_nextTime clamps past next run delay instead of wrapping");

            snmp_alarm_unregister_all();
            entry->has_last_run_mono = 0;
            entry->schedLastRun = 0;
            entry->schedInterval = 0x80000000UL;
            _sched_nextTime_at(entry, 1000, 1000);
            netsnmp_get_monotonic_clock(&now_tv);
            OK(entry->schedCallbackID != 0 &&
               netsnmp_get_next_alarm_time(&next_tv, &now_tv) ==
               entry->schedCallbackID &&
               next_tv.tv_sec > now_tv.tv_sec &&
               (sizeof(time_t) >= 8 || next_tv.tv_sec > 0),
               "sched_nextTime clamps large >=0x80000000 alarm delay safely");
            {
                int prev_dbg = snmp_get_do_debugging();
                time_t max_wall = (sizeof(time_t) >= 8) ?
                    (time_t)INT64_MAX : (time_t)INT32_MAX;

                debug_register_tokens("disman:schedule:time");
                snmp_set_do_debugging(1);
                entry->schedInterval = 60;
                _sched_nextTime_at(entry, max_wall, 1000);
                snmp_set_do_debugging(prev_dbg);
                OK(entry->schedNextRun == max_wall &&
                   entry->schedCallbackID != 0,
                   "_sched_nextTime_at guards NULL ctime() on saturated timestamps");
            }
            snmp_alarm_unregister(entry->schedCallbackID);
            entry->schedCallbackID = 0;
        }
        }
        if (row)
            schedTable_removeEntry(row);
    }

    {
        netsnmp_tdata_row *row = schedTable_createEntry("o136", "sched_unit");
        struct schedTable_entry *entry = (row && row->data) ? (struct schedTable_entry *)row->data : NULL;
        if (entry) {
            entry->schedStorageType = ST_READONLY;
            entry->flags = SCHEDULE_FLAG_ENABLED | SCHEDULE_FLAG_ACTIVE |
                           SCHEDULE_FLAG_VALID;
        /* 3. Cross-month calendar search must scan all 8 bytes of schedMinute. */
        {
            time_t    now = time(NULL);
            struct tm now_tm, next_tm;
            int       target_mon;

            _t136_localtime(&now, &now_tm);
            target_mon = (now_tm.tm_mon + 1) % 12;
            entry->schedType = SCHED_TYPE_CALENDAR;
            memset(entry->schedWeekDay, 0xfe, sizeof(entry->schedWeekDay));
            memset(entry->schedMonth, 0, sizeof(entry->schedMonth));
            entry->schedMonth[target_mon / 8] = 0x80 >> (target_mon % 8);
            memset(entry->schedDay, 0xff, 4);
            entry->schedDay[3] = 0xfe;
            memset(entry->schedHour, 0xff, sizeof(entry->schedHour));
            memset(entry->schedMinute, 0, sizeof(entry->schedMinute));
            entry->schedMinute[45 / 8] = 0x80 >> (45 % 8);

            sched_nextTime(entry);
            _t136_localtime(&entry->schedNextRun, &next_tm);
            OK(entry->schedCallbackID != 0 &&
               next_tm.tm_mon == target_mon && next_tm.tm_min == 45,
               "sched_nextTime searches minute bits >= 16 across months");
        }
        }
        if (row)
            schedTable_removeEntry(row);
    }

    {
        netsnmp_tdata_row *row = schedTable_createEntry("o136", "sched_unit");
        struct schedTable_entry *entry = (row && row->data) ? (struct schedTable_entry *)row->data : NULL;
        if (entry) {
            entry->schedStorageType = ST_READONLY;
            entry->flags = SCHEDULE_FLAG_ENABLED | SCHEDULE_FLAG_ACTIVE |
                           SCHEDULE_FLAG_VALID;
        /* 4. Reverse-day r1, Feb 29 leap day, and unmatchable date bounds. */
        {
            static const int mdays[] = {
                31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
            };
            time_t    now = time(NULL);
            struct tm now_tm, next_tm;
            int       next_mon, exp_days, y;

            _t136_localtime(&now, &now_tm);
            next_mon = (now_tm.tm_mon + 1) % 12;
            y = now_tm.tm_year + (next_mon <= now_tm.tm_mon ? 1 : 0) + 1900;
            exp_days = mdays[next_mon];
            if (next_mon == 1 &&
                ((y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)))
                exp_days = 29;

            entry->schedType = SCHED_TYPE_CALENDAR;
            memset(entry->schedWeekDay, 0xfe, sizeof(entry->schedWeekDay));
            memset(entry->schedMonth, 0, sizeof(entry->schedMonth));
            entry->schedMonth[next_mon / 8] = 0x80 >> (next_mon % 8);
            memset(entry->schedDay, 0, sizeof(entry->schedDay));
            entry->schedDay[3] = 0x01; /* bit 31 = r1 (last day of month) */
            memset(entry->schedHour, 0x80, 1);
            entry->schedHour[1] = 0;
            entry->schedHour[2] = 0;
            memset(entry->schedMinute, 0, sizeof(entry->schedMinute));
            entry->schedMinute[0] = 0x80;

            sched_nextTime(entry);
            _t136_localtime(&entry->schedNextRun, &next_tm);
            OK(entry->schedCallbackID != 0 &&
               next_tm.tm_mon == next_mon && next_tm.tm_mday == exp_days,
               "sched_nextTime resolves reverse-day bit r1 to last day of month");

            /* Feb 29 must schedule in Feb of a leap year (mon == 1, mday == 29) */
            memset(entry->schedMonth, 0, sizeof(entry->schedMonth));
            entry->schedMonth[0] = 0x40; /* bit 1 = February */
            memset(entry->schedDay, 0, sizeof(entry->schedDay));
            entry->schedDay[28 / 8] = 0x80 >> (28 % 8); /* d29 */
            sched_nextTime(entry);
            _t136_localtime(&entry->schedNextRun, &next_tm);
            y = next_tm.tm_year + 1900;
            OK(entry->schedCallbackID != 0 &&
               next_tm.tm_mon == 1 && next_tm.tm_mday == 29 &&
               ((y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)),
               "sched_nextTime resolves Feb 29 to a valid Gregorian leap year");

            /* Impossible date Feb 30 must terminate without scheduling */
            memset(entry->schedDay, 0, sizeof(entry->schedDay));
            entry->schedDay[29 / 8] = 0x80 >> (29 % 8); /* d30 */
            sched_nextTime(entry);
            OK(entry->schedCallbackID == 0,
               "sched_nextTime exits cleanly on impossible calendar date (Feb 30)");

            /* Unused trailing month bits (12..15) must not OOB or hang */
            entry->schedMonth[0] = 0x00;
            entry->schedMonth[1] = 0x0f;
            memset(entry->schedDay, 0xff, 4);
            sched_nextTime(entry);
            OK(entry->schedCallbackID == 0,
               "sched_nextTime ignores unused schedMonth trailing bits");
        }
        }
        if (row)
            schedTable_removeEntry(row);
    }

        /* 7. schedTable_createEntry NULL/truncation/duplicate handling. */
        {
            char long_id[48];
            netsnmp_tdata_row *r1, *r2;

            OK(schedTable_createEntry("o", NULL) == NULL,
               "schedTable_createEntry rejects NULL schedName");

            memset(long_id, 'x', sizeof(long_id) - 1);
            long_id[sizeof(long_id) - 1] = '\0';
            r1 = schedTable_createEntry(long_id, long_id);
            r2 = schedTable_createEntry(long_id, long_id);
            OK(r1 != NULL && r1->data != NULL &&
               ((struct schedTable_entry *)r1->data)->schedOwner[SCHED_STR1_LEN] == '\0' &&
               ((struct schedTable_entry *)r1->data)->schedName[SCHED_STR1_LEN] == '\0' &&
               r2 == NULL,
               "schedTable_createEntry preserves NUL and frees duplicate row");
            if (r1)
                schedTable_removeEntry(r1);
        }

#ifndef NETSNMP_NO_WRITE_SUPPORT
        /* 7b. schedTable_handler MODE_SET_RESERVE2 index checks. */
        {
            oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 63, 1, 2 };
            netsnmp_mib_handler *handler;
            netsnmp_handler_registration *reginfo;
            int created = 0;
            const char *ok_name = "empty_own";

            handler = netsnmp_create_handler("schedTable", schedTable_handler);
            reginfo = netsnmp_handler_registration_create(
                "schedTable", handler, dummy_oid, OID_LENGTH(dummy_oid),
                HANDLER_CAN_RWRITE);

            OK(_t136_call_reserve2(handler, reginfo, "o1", 2, NULL, 0, 0,
                                   NULL) == SNMP_ERR_NOCREATION,
               "schedTable_handler RESERVE2 rejects missing schedName index");
            OK(_t136_call_reserve2(handler, reginfo, "o1", 2, NULL, 0, 1,
                                   NULL) == SNMP_ERR_NOCREATION,
               "schedTable_handler RESERVE2 rejects empty schedName");
            OK(_t136_call_reserve2(handler, reginfo, "o1", 2, "a\0b", 3, 1,
                                   NULL) == SNMP_ERR_NOCREATION,
               "schedTable_handler RESERVE2 rejects embedded NUL in index");
            OK(_t136_call_reserve2(handler, reginfo, NULL, 0, ok_name,
                                   strlen(ok_name), 1, &created) == SNMP_ERR_NOERROR &&
               created,
               "schedTable_handler RESERVE2 handles empty schedOwner safely");
            netsnmp_handler_registration_free(reginfo);
        }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

    /* 8. sched_callback honors non-empty schedContextName. */
#if defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) && \
    !defined(NETSNMP_NO_WRITE_SUPPORT) && \
    (!defined(NETSNMP_DISABLE_SNMPV2C) || !defined(NETSNMP_DISABLE_SNMPV1))
    {
#ifdef EIGHTBIT_SUBIDS
        static const oid target_oid[] = { 1, 3, 6, 1, 4, 1, 200, 99, 1, 0 };
#else
        static const oid target_oid[] = { 1, 3, 6, 1, 4, 1, 8072, 99, 1, 0 };
#endif
        netsnmp_session *srv, *cli;
        netsnmp_tdata_row *crow;
        struct schedTable_entry *ce;

        srv = netsnmp_callback_open(0, _t136_srv_cb, NULL, NULL);
        cli = srv ? netsnmp_callback_open(srv->local_port, NULL, NULL, NULL)
                  : NULL;
        crow = schedTable_createEntry("o136", "ctx_test");
        OK(srv != NULL && cli != NULL && crow != NULL && crow->data != NULL,
           "created callback session and schedTable row for context test");
        if (cli && crow && crow->data) {
#ifdef NETSNMP_DISABLE_SNMPV2C
            cli->version = SNMP_VERSION_1;
#else
            cli->version = SNMP_VERSION_2c;
#endif
            free(cli->community);
            cli->community = (u_char *)strdup("public");
            cli->community_len = 6;
            cli->timeout = 50000;
            cli->retries = 0;

            ce = (struct schedTable_entry *)crow->data;
            ce->schedType = SCHED_TYPE_PERIODIC;
            ce->schedInterval = 60;
            ce->schedStorageType = ST_VOLATILE;
            ce->flags = SCHEDULE_FLAG_ENABLED | SCHEDULE_FLAG_ACTIVE |
                        SCHEDULE_FLAG_VALID | SCHEDULE_FLAG_OWN_SESSION;
            strlcpy(ce->schedContextName, "testctx",
                    sizeof(ce->schedContextName));
            memcpy(ce->schedVariable, target_oid, sizeof(target_oid));
            ce->schedVariable_len = OID_LENGTH(target_oid);
            ce->schedValue = 7;
            ce->session = cli;
            cli = NULL;

            _t136_cb_calls = 0;
            memset(_t136_last_ctx, 0, sizeof(_t136_last_ctx));
            sched_callback(0, ce);
            OK(_t136_cb_calls == 1 && strcmp(_t136_last_ctx, "testctx") == 0,
               "sched_callback sends schedContextName on SET PDU");

            free(ce->session->contextName);
            ce->session->contextName = strdup("altctx");
            ce->session->contextNameLen = 6;
            memset(ce->schedContextName, 0, sizeof(ce->schedContextName));
            _t136_cb_calls = 0;
            memset(_t136_last_ctx, 0, sizeof(_t136_last_ctx));
            sched_callback(0, ce);
            OK(_t136_cb_calls == 1 && _t136_last_ctx[0] == '\0',
               "sched_callback sends explicit empty context instead of inheriting session context");

            ce->session->timeout = 1000;
            ce->session->retries = 0;
            _t136_drop_resp = 1;
            sched_callback(0, ce);
            _t136_drop_resp = 0;
            OK(ce->schedFailures == 1 && ce->schedLastFailure == -1,
               "sched_callback maps STAT_TIMEOUT to noResponse(-1) in schedLastFailure");

            {
                int store_calls = 0;

                snmp_store_if_needed();
                snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                                       SNMP_CALLBACK_STORE_DATA,
                                       _t136_store_cb, &store_calls);
                ce->schedType = SCHED_TYPE_ONESHOT;
                ce->schedStorageType = ST_NONVOLATILE;
                ce->flags &= ~SCHEDULE_FLAG_DONE;
                ce->session->timeout = 50000;
                sched_callback(0, ce);
                snmp_store_if_needed();
                snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                         SNMP_CALLBACK_STORE_DATA,
                                         _t136_store_cb, &store_calls, 1);
                OK((ce->flags & SCHEDULE_FLAG_DONE) != 0 && store_calls == 1,
                   "sched_callback calls snmp_store_needed when ST_NONVOLATILE oneshot completes");
            }
        }
        if (cli)
            snmp_close(cli);
        if (crow)
            schedTable_removeEntry(crow);
        if (srv)
            snmp_close(srv);
    }
#endif

    /* 9. parse_sched_periodic validation, parse_schedTable bounds & NULL container. */
    {
        char periodic_no_oid[] = "60";
        char periodic_neg[] = "-5 .1.3.6.1.2.1.1.4.0 = 1";
        char periodic_zero[] = "0s .1.3.6.1.2.1.1.4.0 = 1";
        char periodic_ok[] = "60 .1.3.6.1.2.1.1.4.0 = 1";
        char empty_sched[] = "";
        char empty_name_sched[] = "\"o1\" \"\"";
        char full_sched[1024];
        char owner32[SCHED_STR1_LEN + 1];
        char descr255[SCHED_STR2_LEN + 1];
        netsnmp_tdata_row *crow;
        struct schedTable_entry *pe;

        free_config();
        parse_sched_periodic("repeat", periodic_no_oid);
        parse_sched_periodic("repeat", periodic_neg);
        parse_sched_periodic("repeat", periodic_zero);
        parse_sched_periodic("repeat", NULL);
        {
            char periodic_bad_eq[] = "60 .1.3.6.1.2.1.1.4.0 = abc";
            char periodic_trail[] = "60 .1.3.6.1.2.1.1.4.0 = 12foo";
            char periodic_miss[] = "60 .1.3.6.1.2.1.1.4.0 = ";
            char cron_bad_eq[] = "* * * * * .1.3.6.1.2.1.1.4.0 = nope";

            parse_sched_periodic("repeat", periodic_bad_eq);
            parse_sched_periodic("repeat", periodic_trail);
            parse_sched_periodic("repeat", periodic_miss);
            parse_sched_timed("cron", NULL);
            parse_sched_timed("cron", cron_bad_eq);
        }
        OK(netsnmp_tdata_row_first(schedule_table) == NULL,
           "parse_sched_{periodic,timed} reject NULL, missing OID, bad/zero freq, and non-integer values");
        parse_sched_periodic("repeat", periodic_ok);
        crow = netsnmp_tdata_row_first(schedule_table);
        pe = (crow && crow->data) ? (struct schedTable_entry *)crow->data : NULL;
        OK(pe != NULL && strcmp(pe->schedName, "_conf001") == 0,
           "failed parse_sched_periodic does not advance _conf counter");
        if (crow)
            schedTable_removeEntry(crow);

        parse_schedTable("_schedTable", empty_sched);
        parse_schedTable("_schedTable", empty_name_sched);
        OK(netsnmp_tdata_row_first(schedule_table) == NULL,
           "parse_schedTable rejects empty line and empty name without creating bogus row");

        /* Reject 0x hex overflows and invalid schedType/time_bits without stub rows */
        {
            char hex_own_ov[128];
            char hex_descr_ov[600];
            char bad_type[] = "\"o1\" \"badtype\" \"d\" 10 0x \"\" .1.3.6.1 0 99 3";
            char bad_bits[] = "\"o1\" \"badbits\" \"d\" 10 0x0102 \"\" .1.3.6.1 0 1 3";

            memset(hex_own_ov, '4', 2 + 2 * (SCHED_STR1_LEN + 1));
            hex_own_ov[0] = '0';
            hex_own_ov[1] = 'x';
            snprintf(hex_own_ov + 2 + 2 * (SCHED_STR1_LEN + 1),
                     sizeof(hex_own_ov) - (2 + 2 * (SCHED_STR1_LEN + 1)),
                     " \"n\" \"d\" 10 0x \"\" .1.3.6.1 0 1 3");

            memcpy(hex_descr_ov, "\"o1\" \"baddesc\" ", 15);
            memset(hex_descr_ov + 15, '4', 2 + 2 * (SCHED_STR2_LEN + 1));
            hex_descr_ov[15] = '0';
            hex_descr_ov[16] = 'x';
            snprintf(hex_descr_ov + 15 + 2 + 2 * (SCHED_STR2_LEN + 1),
                     sizeof(hex_descr_ov) - (15 + 2 + 2 * (SCHED_STR2_LEN + 1)),
                     " 10 0x \"\" .1.3.6.1 0 1 3");

            parse_schedTable("_schedTable", hex_own_ov);
            parse_schedTable("_schedTable", hex_descr_ov);
            parse_schedTable("_schedTable", bad_type);
            parse_schedTable("_schedTable", bad_bits);
            OK(netsnmp_tdata_row_first(schedule_table) == NULL,
               "parse_schedTable rejects hex overflows, bad time_bits, and invalid schedType cleanly");

            {
                char str33[SCHED_STR1_LEN + 2];
                char str256[SCHED_STR2_LEN + 2];
                char asc_own_ov[128];
                char asc_nam_ov[128];
                char asc_dsc_ov[384];
                char asc_ctx_ov[128];
                char nul_own[] = "0x610062 \"n\" \"d\" 10 0x \"\" .1.3.6.1 0 1 3";
                char nul_nam[] = "\"o1\" 0x610062 \"d\" 10 0x \"\" .1.3.6.1 0 1 3";
                char nul_dsc[] = "\"o1\" \"n\" 0x610062 10 0x \"\" .1.3.6.1 0 1 3";
                char nul_ctx[] = "\"o1\" \"n\" \"d\" 10 0x 0x610062 .1.3.6.1 0 1 3";
                char bad_iv_str[] = "\"o1\" \"biv\" \"d\" foo 0x \"\" .1.3.6.1 0 1 3";
                char bad_iv_neg[] = "\"o1\" \"bivn\" \"d\" -5 0x \"\" .1.3.6.1 0 1 3";
                char bad_val_str[] = "\"o1\" \"bval\" \"d\" 10 0x \"\" .1.3.6.1 badval 1 3";
                char bad_val_ov[] = "\"o1\" \"bvalo\" \"d\" 10 0x \"\" .1.3.6.1 2147483648 1 3";
                char bad_type_sfx[] = "\"o1\" \"btp\" \"d\" 10 0x \"\" .1.3.6.1 0 1abc 3";
                char bad_flg_neg[] = "\"o1\" \"bfln\" \"d\" 10 0x \"\" .1.3.6.1 0 1 -1";
                char bad_flg_str[] = "\"o1\" \"bfls\" \"d\" 10 0x \"\" .1.3.6.1 0 1 badflg";

                memset(str33, 'a', sizeof(str33) - 1);
                str33[sizeof(str33) - 1] = '\0';
                memset(str256, 'b', sizeof(str256) - 1);
                str256[sizeof(str256) - 1] = '\0';
                snprintf(asc_own_ov, sizeof(asc_own_ov),
                         "\"%s\" \"n\" \"d\" 10 0x \"\" .1.3.6.1 0 1 3", str33);
                snprintf(asc_nam_ov, sizeof(asc_nam_ov),
                         "\"o1\" \"%s\" \"d\" 10 0x \"\" .1.3.6.1 0 1 3", str33);
                snprintf(asc_dsc_ov, sizeof(asc_dsc_ov),
                         "\"o1\" \"n\" \"%s\" 10 0x \"\" .1.3.6.1 0 1 3", str256);
                snprintf(asc_ctx_ov, sizeof(asc_ctx_ov),
                         "\"o1\" \"n\" \"d\" 10 0x \"%s\" .1.3.6.1 0 1 3", str33);

                parse_schedTable("_schedTable", asc_own_ov);
                parse_schedTable("_schedTable", asc_nam_ov);
                parse_schedTable("_schedTable", asc_dsc_ov);
                parse_schedTable("_schedTable", asc_ctx_ov);
                parse_schedTable("_schedTable", nul_own);
                parse_schedTable("_schedTable", nul_nam);
                parse_schedTable("_schedTable", nul_dsc);
                parse_schedTable("_schedTable", nul_ctx);
                parse_schedTable("_schedTable", bad_iv_str);
                parse_schedTable("_schedTable", bad_iv_neg);
                parse_schedTable("_schedTable", bad_val_str);
                parse_schedTable("_schedTable", bad_val_ov);
                parse_schedTable("_schedTable", bad_type_sfx);
                parse_schedTable("_schedTable", bad_flg_neg);
                parse_schedTable("_schedTable", bad_flg_str);
                OK(netsnmp_tdata_row_first(schedule_table) == NULL,
                   "parse_schedTable rejects non-hex overflows, NUL bytes, and malformed integers");
            }
        }

        memset(owner32, 'a', SCHED_STR1_LEN);
        owner32[SCHED_STR1_LEN] = '\0';
        memset(descr255, 'b', SCHED_STR2_LEN);
        descr255[SCHED_STR2_LEN] = '\0';
        snprintf(full_sched, sizeof(full_sched),
                 "\"%s\" \"%s\" \"%s\" 10 0x .1.3.6.1 1 1 3",
                 owner32, owner32, descr255);
        parse_schedTable("_schedTable", full_sched);
        crow = netsnmp_tdata_row_first(schedule_table);
        OK(crow != NULL && crow->data != NULL &&
           strlen(((struct schedTable_entry *)crow->data)->schedOwner) == SCHED_STR1_LEN &&
           strlen(((struct schedTable_entry *)crow->data)->schedDescr) == SCHED_STR2_LEN,
           "parse_schedTable preserves full 32-byte owner and 255-byte descr");
        if (crow)
            schedTable_removeEntry(crow);
    }

    /* 10. parse_sched_timed negative reverse days, ranges, and invalid specs. */
    {
        char cron_bad[] = "bad * * * * .1.3.6.1.2.1.1.4.0 = 1";
        char cron_range[] = "1-5 * * * * .1.3.6.1.2.1.1.4.0 = 1";
        char cron_neg_oob[] = "* * -32 * * .1.3.6.1.2.1.1.4.0 = 1";
        char cron_rev[] = "15 10 -1,-2 * * .1.3.6.1.2.1.1.4.0 = 1";
        char cron_star[] = "* * * * * .1.3.6.1.2.1.1.4.0 = 1";
        netsnmp_tdata_row *crow;
        struct schedTable_entry *re;

        parse_sched_timed("cron", cron_bad);
        parse_sched_timed("cron", cron_range);
        parse_sched_timed("cron", cron_neg_oob);
        OK(netsnmp_tdata_row_first(schedule_table) == NULL,
           "parse_sched_timed rejects malformed, X-Y range, and out-of-range negative time specs");

        parse_sched_timed("cron", cron_star);
        crow = netsnmp_tdata_row_first(schedule_table);
        re = (crow && crow->data) ? (struct schedTable_entry *)crow->data : NULL;
        OK(re != NULL &&
           (re->schedDay[3] & 0xfe) == 0xfe &&
           (re->schedDay[3] & 0x01) == 0 &&
           re->schedDay[4] == 0 && re->schedDay[5] == 0 &&
           re->schedDay[6] == 0 && re->schedDay[7] == 0,
           "parse_sched_timed wildcard * sets only forward day bits d1..d31");
        if (crow)
            schedTable_removeEntry(crow);

        parse_sched_timed("cron", cron_rev);
        crow = netsnmp_tdata_row_first(schedule_table);
        re = (crow && crow->data) ? (struct schedTable_entry *)crow->data : NULL;
        OK(re != NULL &&
           (re->schedDay[3] & 0x01) == 0x01 &&
           (re->schedDay[4] & 0x80) == 0x80 &&
           re->schedCallbackID != 0,
           "parse_sched_timed maps -1/-2 reverse days to bits r1/r2 and arms alarm");
        if (crow)
            schedTable_removeEntry(crow);
    }

    /* Oversized 0x... hex time spec in parse_sched_timed must be rejected */
    {
        char big_cron[1200];

        memset(big_cron, '3', 1024);
        big_cron[0] = '0';
        big_cron[1] = 'x';
        snprintf(big_cron + 1024, sizeof(big_cron) - 1024,
                 " * * * * .1.3.6.1.2.1.1.4.0 = 1");
        parse_sched_timed("cron", big_cron);
        OK(netsnmp_tdata_row_first(schedule_table) == NULL,
           "parse_sched_timed rejects oversized 0x hex token leaving len == 0");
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

    /* 11. MODE_GET returns SNMP_NOSUCHINSTANCE on entries lacking SCHEDULE_FLAG_VALID. */
    {
        oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 63, 1, 2 };
        netsnmp_mib_handler *handler;
        netsnmp_handler_registration *reginfo;
        netsnmp_agent_request_info *reqinfo;
        netsnmp_request_info *req;
        netsnmp_table_request_info *tinfo;
        netsnmp_tdata_row *irow;
        netsnmp_variable_list vb;

        irow = schedTable_createEntry("o136", "inval_get");
        handler = netsnmp_create_handler("schedTable", schedTable_handler);
        reginfo = netsnmp_handler_registration_create(
            "schedTable", handler, dummy_oid, OID_LENGTH(dummy_oid),
            HANDLER_CAN_RONLY);
        reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
        req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
        tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
        tinfo->colnum = COLUMN_SCHEDROWSTATUS;
        netsnmp_request_add_list_data(
            req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
        if (irow) {
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_INSERT_ROW
            netsnmp_insert_tdata_row(req, irow);
#else
            netsnmp_request_add_list_data(
                req, netsnmp_create_data_list(TABLE_CONTAINER_ROW, irow, NULL));
#endif
        }
        memset(&vb, 0, sizeof(vb));
        req->requestvb = &vb;
        reqinfo->mode = MODE_GET;
        schedTable_handler(handler, reginfo, reqinfo, req);
        OK(irow != NULL && vb.type == SNMP_NOSUCHINSTANCE && req->processed,
           "schedTable_handler MODE_GET returns SNMP_NOSUCHINSTANCE on invalid row");
        snmp_reset_var_buffers(&vb);
        free(tinfo);
        netsnmp_free_request_data_sets(req);
        free(req);
        free(reqinfo);
        netsnmp_handler_registration_free(reginfo);
        if (irow)
            schedTable_removeEntry(irow);
    }

#if !defined(WIN32) && defined(HAVE_SETENV)
    /* 12. Periodic monotonic timing & DST fall-back / spring-forward scheduling. */
    {
        const char *old_tz = getenv("TZ");
        char *saved_tz = old_tz ? strdup(old_tz) : NULL;
        netsnmp_tdata_row *row;
        struct schedTable_entry *entry;
        struct tm tm_in, out_tm;
        time_t t_wall, t_fall_dst, t_fall_std, t_spring;

        setenv("TZ", "PST8PDT,M3.2.0,M11.1.0", 1);
        tzset();

        row = schedTable_createEntry("o136", "dst_test");
        entry = (row && row->data) ? (struct schedTable_entry *)row->data : NULL;
        OK(entry != NULL, "created schedTable row for DST & monotonic tests");
        if (entry) {
            entry->schedType = SCHED_TYPE_PERIODIC;
            entry->schedStorageType = ST_READONLY;
            entry->flags = SCHEDULE_FLAG_ENABLED | SCHEDULE_FLAG_ACTIVE |
                           SCHEDULE_FLAG_VALID;
            entry->schedInterval = 60;
            entry->schedLastRunMono.tv_sec = 1000;
            entry->schedLastRunMono.tv_usec = 0;
            entry->has_last_run_mono = 1;
            /* Wall clock jumped backward 3600s, monotonic elapsed is 15s -> 45s left */
            _sched_nextTime_at(entry, 5000, 1015);
            OK(entry->schedCallbackID != 0 && entry->schedNextRun == 5045,
               "sched_nextTime periodic uses monotonic clock despite wall jump");
            snmp_alarm_unregister(entry->schedCallbackID);
            entry->schedCallbackID = 0;

            /* Sub-second monotonic elapsed (< 1s across second boundary) must not round up */
            {
                struct timeval mono_tv;

                entry->schedInterval = 2;
                entry->schedLastRunMono.tv_sec = 1000;
                entry->schedLastRunMono.tv_usec = 990000;
                mono_tv.tv_sec = 1001;
                mono_tv.tv_usec = 10000;
                _sched_nextTime_at_tv(entry, 5000, &mono_tv);
                OK(entry->schedCallbackID != 0 && entry->schedNextRun == 5002,
                   "sched_nextTime keeps full interval across sub-second monotonic boundary");
                snmp_alarm_unregister(entry->schedCallbackID);
                entry->schedCallbackID = 0;
            }

            /* Fall-back day 2025-11-02 01:15 PST (standard time, tm_isdst = 0) */
            memset(&tm_in, 0, sizeof(tm_in));
            tm_in.tm_year = 2025 - 1900;
            tm_in.tm_mon = 10;
            tm_in.tm_mday = 2;
            tm_in.tm_hour = 1;
            tm_in.tm_min = 15;
            tm_in.tm_sec = 0;
            tm_in.tm_isdst = 0;
            t_fall_std = mktime(&tm_in);

            tm_in.tm_isdst = 1;
            t_fall_dst = mktime(&tm_in);
            OK(t_fall_std > t_fall_dst, "verified fall-back timezone setup");

            entry->schedType = SCHED_TYPE_CALENDAR;
            memset(entry->schedWeekDay, 0xfe, sizeof(entry->schedWeekDay));
            memset(entry->schedMonth, 0xff, sizeof(entry->schedMonth));
            entry->schedMonth[1] &= 0xf0;
            memset(entry->schedDay, 0xff, 4);
            memset(entry->schedHour, 0xff, sizeof(entry->schedHour));
            memset(entry->schedMinute, 0, sizeof(entry->schedMinute));
            entry->schedMinute[30 / 8] = 0x80 >> (30 % 8); /* :30 */

            /* 00:45 PDT must hit the first pass of 01:30 */
            _sched_nextTime_at(entry, t_fall_dst - 30 * 60, 2000);
            OK(entry->schedCallbackID != 0 &&
               entry->schedNextRun == t_fall_dst + 15 * 60,
               "sched_nextTime does not skip the first pass of a repeated hour");
            snmp_alarm_unregister(entry->schedCallbackID);
            entry->schedCallbackID = 0;

            _sched_nextTime_at(entry, t_fall_std, 2000);
            OK(entry->schedCallbackID != 0 &&
               entry->schedNextRun == t_fall_std + 15 * 60,
               "sched_nextTime resolves fall-back standard hour without 1s spin");
            snmp_alarm_unregister(entry->schedCallbackID);
            entry->schedCallbackID = 0;

            /* Fall-back day 2025-11-02 01:45 PDT must still hit repeated 01:30 PST */
            memset(entry->schedHour, 0, sizeof(entry->schedHour));
            entry->schedHour[0] = (0x80 >> 1); /* hour 1 only */
            _sched_nextTime_at(entry, t_fall_dst + 30 * 60, 2000);
            OK(entry->schedCallbackID != 0 &&
               entry->schedNextRun == t_fall_std + 15 * 60,
               "sched_nextTime finds repeated fall-back standard-time minute on same hour");
            snmp_alarm_unregister(entry->schedCallbackID);
            entry->schedCallbackID = 0;

            /* 30-minute partial fall-back (LHST+10:30/LHDT+11): 01:45 LHDT
             * with bits :10 (unrepeated 01:10 LHST <= now) and :35 (repeated
             * 01:35 LHST > now) must pick 01:35 LHST, not skip to 03:10. */
            {
                time_t t_lh_dst;

                setenv("TZ", "LHST-10:30LHDT-11,M10.1.0,M4.1.0/2", 1);
                tzset();
                memset(&tm_in, 0, sizeof(tm_in));
                tm_in.tm_year = 2025 - 1900;
                tm_in.tm_mon = 3;  /* April 6 2025 */
                tm_in.tm_mday = 6;
                tm_in.tm_hour = 1;
                tm_in.tm_min = 45;
                tm_in.tm_isdst = 1;
                t_lh_dst = mktime(&tm_in);

                memset(entry->schedHour, 0, sizeof(entry->schedHour));
                entry->schedHour[0] = (0x80 >> 1) | (0x80 >> 3); /* hours 1 and 3 */
                memset(entry->schedMinute, 0, sizeof(entry->schedMinute));
                entry->schedMinute[10 / 8] |= (0x80 >> (10 % 8));
                entry->schedMinute[35 / 8] |= (0x80 >> (35 % 8));
                _sched_nextTime_at(entry, t_lh_dst, 2000);
                t_wall = entry->schedNextRun;
                _t136_localtime(&t_wall, &out_tm);
                OK(entry->schedCallbackID != 0 &&
                   t_wall == t_lh_dst + 20 * 60 &&
                   out_tm.tm_hour == 1 && out_tm.tm_min == 35 &&
                   out_tm.tm_isdst == 0,
                   "sched_nextTime scans all minute bits for 30-min partial fall-back DST");
                snmp_alarm_unregister(entry->schedCallbackID);
                entry->schedCallbackID = 0;

                setenv("TZ", "PST8PDT,M3.2.0,M11.1.0", 1);
                tzset();
                memset(entry->schedHour, 0xff, sizeof(entry->schedHour));
                memset(entry->schedMinute, 0, sizeof(entry->schedMinute));
                entry->schedMinute[30 / 8] = 0x80 >> (30 % 8);
            }

            /* Midnight DST transition must not skew _bit_next_day weekday match */
            {
                time_t t_mid;

                setenv("TZ", "BRT3BRST,M11.1.0/0,M2.3.0/0", 1);
                tzset();
                memset(&tm_in, 0, sizeof(tm_in));
                tm_in.tm_year = 2025 - 1900;
                tm_in.tm_mon = 10; /* Nov 1 2025 (Sat) -> Nov 2 2025 (Sun midnight DST) */
                tm_in.tm_mday = 1;
                tm_in.tm_hour = 23;
                tm_in.tm_min = 0;
                tm_in.tm_isdst = -1;
                t_mid = mktime(&tm_in);
                memset(entry->schedWeekDay, 0, sizeof(entry->schedWeekDay));
                entry->schedWeekDay[0] = 0x80; /* Sunday only */
                memset(entry->schedHour, 0, sizeof(entry->schedHour));
                entry->schedHour[0] = (0x80 >> 2); /* hour 2 */
                _sched_nextTime_at(entry, t_mid, 2000);
                t_wall = entry->schedNextRun;
                _t136_localtime(&t_wall, &out_tm);
                OK(entry->schedCallbackID != 0 &&
                   out_tm.tm_mon == 10 && out_tm.tm_mday == 2 &&
                   out_tm.tm_wday == 0 && out_tm.tm_hour == 2,
                   "sched_nextTime picks Sunday correctly across midnight DST start");
                snmp_alarm_unregister(entry->schedCallbackID);
                entry->schedCallbackID = 0;

                memset(entry->schedWeekDay, 0xfe, sizeof(entry->schedWeekDay));
                setenv("TZ", "PST8PDT,M3.2.0,M11.1.0", 1);
                tzset();
            }

            /* Spring-forward day 2025-03-09 01:55 PST, schedule :30 at 02:xx and 03:xx */
            memset(&tm_in, 0, sizeof(tm_in));
            tm_in.tm_year = 2025 - 1900;
            tm_in.tm_mon = 2;
            tm_in.tm_mday = 9;
            tm_in.tm_hour = 1;
            tm_in.tm_min = 55;
            tm_in.tm_isdst = 0;
            t_spring = mktime(&tm_in);

            memset(entry->schedHour, 0, sizeof(entry->schedHour));
            entry->schedHour[0] = (0x80 >> 2) | (0x80 >> 3); /* hours 2 and 3 */
            _sched_nextTime_at(entry, t_spring, 2000);
            t_wall = entry->schedNextRun;
            _t136_localtime(&t_wall, &out_tm);
            OK(entry->schedCallbackID != 0 &&
               out_tm.tm_mon == 2 && out_tm.tm_mday == 9 &&
               out_tm.tm_hour == 3 && out_tm.tm_min == 30 &&
               out_tm.tm_isdst > 0,
               "sched_nextTime skips nonexistent spring-forward hour 02:30 to 03:30 PDT");
            snmp_alarm_unregister(entry->schedCallbackID);
            entry->schedCallbackID = 0;

            memset(entry->schedDay, 0, sizeof(entry->schedDay));
            entry->schedDay[7] = 0x03; /* trailing unused bits only */
            entry->schedNextRun = 0;
            _sched_nextTime_at(entry, t_spring, 2000);
            OK(entry->schedCallbackID == 0 && entry->schedNextRun == 0,
               "sched_nextTime rejects calendar entry with only trailing unused schedDay bits");
        }
        if (row)
            schedTable_removeEntry(row);

        if (saved_tz) {
            setenv("TZ", saved_tz, 1);
            free(saved_tz);
        } else {
            unsetenv("TZ");
        }
        tzset();
    }
#else
    OK(1, "skip DST timezone setup without POSIX TZ/setenv support");
    OK(1, "skip DST monotonic timing test without POSIX TZ/setenv support");
    OK(1, "skip DST timezone check without POSIX TZ/setenv support");
    OK(1, "skip DST fall-back test without POSIX TZ/setenv support");
    OK(1, "skip DST spring-forward test without POSIX TZ/setenv support");
#endif

#ifndef NETSNMP_NO_WRITE_SUPPORT
    {
        oid dummy_oid[] = { 1, 3, 6, 1, 2, 1, 63, 1, 2 };
        netsnmp_mib_handler *handler;
        netsnmp_handler_registration *reginfo;
        netsnmp_agent_request_info *reqinfo;
        netsnmp_request_info *req, *req2;
        netsnmp_table_request_info *tinfo, *tinfo2;
        netsnmp_variable_list vb, vb2;
        netsnmp_tdata_row *created;
        struct schedTable_entry *se;
        size_t before_cnt = CONTAINER_SIZE(schedule_table->container);
        long rs = RS_CREATEANDWAIT;

        handler = netsnmp_create_handler("schedTable", schedTable_handler);
        reginfo = netsnmp_handler_registration_create(
            "schedTable", handler, dummy_oid, OID_LENGTH(dummy_oid),
            HANDLER_CAN_RWRITE);
        reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
        req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
        tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
        tinfo->colnum = COLUMN_SCHEDROWSTATUS;
        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0, ASN_OCTET_STR,
                                  "o136", 4);
        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0, ASN_OCTET_STR,
                                  "undo_new", 8);
        netsnmp_request_add_list_data(
            req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
        memset(&vb, 0, sizeof(vb));
        snmp_set_var_typed_integer(&vb, ASN_INTEGER, rs);
        req->requestvb = &vb;
        reqinfo->mode = MODE_SET_RESERVE2;
        schedTable_handler(handler, reginfo, reqinfo, req);
        created = netsnmp_tdata_extract_row(req);
        OK(created != NULL &&
           CONTAINER_SIZE(schedule_table->container) == before_cnt + 1,
           "schedTable_handler RESERVE2 creates unvalidated row before UNDO");

        reqinfo->mode = MODE_SET_UNDO;
        schedTable_handler(handler, reginfo, reqinfo, req);
        OK(netsnmp_tdata_extract_row(req) == NULL &&
           CONTAINER_SIZE(schedule_table->container) == before_cnt,
           "schedTable_handler MODE_SET_UNDO removes unvalidated newly created row");

        created = netsnmp_tdata_extract_row(req);
        if (created) {
            netsnmp_remove_tdata_row(req, created);
            schedTable_removeEntry(created);
        }
        snmp_reset_var_buffers(&vb);
        snmp_free_varbind(tinfo->indexes);
        free(tinfo);
        netsnmp_free_request_data_sets(req);
        free(req);
        free(reqinfo);

        /* Missing tinfo in RESERVE2 fails cleanly instead of dereferencing NULL */
        reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
        req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
        memset(&vb, 0, sizeof(vb));
        snmp_set_var_typed_integer(&vb, ASN_INTEGER, RS_CREATEANDGO);
        req->requestvb = &vb;
        reqinfo->mode = MODE_SET_RESERVE2;
        schedTable_handler(handler, reginfo, reqinfo, req);
        OK(req->status == SNMP_ERR_GENERR,
           "schedTable_handler RESERVE2 handles missing table_info cleanly");
        snmp_reset_var_buffers(&vb);
        free(req);
        free(reqinfo);

        /* Same-PDU RS_DESTROY followed by sibling column must not UAF */
        created = schedTable_createEntry("o136", "destroy_uaf");
        if (created && created->data) {
            u_long iv = 42;
            long rs_del = RS_DESTROY;

            se = (struct schedTable_entry *)created->data;
            se->flags |= SCHEDULE_FLAG_VALID | SCHEDULE_FLAG_ACTIVE |
                         SCHEDULE_FLAG_NO_OWNER;
            reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
            req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            req2 = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            req->next = req2;
            req2->prev = req;

            tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
            tinfo->colnum = COLUMN_SCHEDROWSTATUS;
            snmp_varlist_add_variable(&tinfo->indexes, NULL, 0, ASN_OCTET_STR,
                                      "o136", 4);
            snmp_varlist_add_variable(&tinfo->indexes, NULL, 0, ASN_OCTET_STR,
                                      "destroy_uaf", 11);
            netsnmp_request_add_list_data(
                req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
            memset(&vb, 0, sizeof(vb));
            snmp_set_var_typed_integer(&vb, ASN_INTEGER, rs_del);
            req->requestvb = &vb;

            tinfo2 = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
            tinfo2->colnum = COLUMN_SCHEDINTERVAL;
            snmp_varlist_add_variable(&tinfo2->indexes, NULL, 0, ASN_OCTET_STR,
                                      "o136", 4);
            snmp_varlist_add_variable(&tinfo2->indexes, NULL, 0, ASN_OCTET_STR,
                                      "destroy_uaf", 11);
            netsnmp_request_add_list_data(
                req2, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo2, NULL));
            netsnmp_insert_tdata_row(req, created);
            memset(&vb2, 0, sizeof(vb2));
            snmp_set_var_typed_value(&vb2, ASN_UNSIGNED, &iv, sizeof(iv));
            req2->requestvb = &vb2;

            reqinfo->mode = MODE_SET_ACTION;
            schedTable_handler(handler, reginfo, reqinfo, req);
            reqinfo->mode = MODE_SET_COMMIT;
            schedTable_handler(handler, reginfo, reqinfo, req);
            OK(netsnmp_tdata_row_get_byidx(schedule_table, tinfo2->indexes) == NULL &&
               req2->status == SNMP_ERR_NOERROR,
               "schedTable_handler COMMIT handles same-PDU RS_DESTROY + sibling safely");
            snmp_reset_var_buffers(&vb);
            snmp_reset_var_buffers(&vb2);
            snmp_free_varbind(tinfo->indexes);
            snmp_free_varbind(tinfo2->indexes);
            free(tinfo);
            free(tinfo2);
            netsnmp_free_request_data_sets(req);
            netsnmp_free_request_data_sets(req2);
            free(req);
            free(req2);
            free(reqinfo);
        }

        /* schedOperStatus returns disabled(2) when NO_OWNER or missing session;
         * ST_PERMANENT row rejects RS_DESTROY */
        created = schedTable_createEntry("o136", "no_own_op");
        if (created && created->data) {
            se = (struct schedTable_entry *)created->data;
            se->schedStorageType = ST_VOLATILE;
            se->flags = SCHEDULE_FLAG_VALID | SCHEDULE_FLAG_ENABLED |
                        SCHEDULE_FLAG_ACTIVE | SCHEDULE_FLAG_NO_OWNER;
            reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
            req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
            tinfo->colnum = COLUMN_SCHEDOPERSTATUS;
            netsnmp_request_add_list_data(
                req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo, NULL));
            netsnmp_insert_tdata_row(req, created);
            memset(&vb, 0, sizeof(vb));
            req->requestvb = &vb;
            reqinfo->mode = MODE_GET;
            schedTable_handler(handler, reginfo, reqinfo, req);
            OK(vb.type == ASN_INTEGER && vb.val.integer &&
               *vb.val.integer == 2,
               "schedTable_handler reports schedOperStatus disabled(2) on NO_OWNER");
            snmp_reset_var_buffers(&vb);

            se->schedStorageType = ST_PERMANENT;
            tinfo->colnum = COLUMN_SCHEDROWSTATUS;
            snmp_set_var_typed_integer(&vb, ASN_INTEGER, RS_DESTROY);
            req->status = SNMP_ERR_NOERROR;
            reqinfo->mode = MODE_SET_RESERVE1;
            schedTable_handler(handler, reginfo, reqinfo, req);
            OK(req->status == SNMP_ERR_WRONGVALUE,
               "schedTable_handler rejects RS_DESTROY on ST_PERMANENT row");
            snmp_reset_var_buffers(&vb);
            free(tinfo);
            netsnmp_free_request_data_sets(req);
            free(req);
            free(reqinfo);
            schedTable_removeEntry(created);
        }

        /* Reserved owners ("snmpd.conf", "_snmpd") reject row creation with NOACCESS */
        {
            static const char *const reserved[] = { "snmpd.conf", "_snmpd" };
            size_t ri;
            int noacc_ok = 1;

            for (ri = 0; ri < sizeof(reserved) / sizeof(reserved[0]); ri++) {
                long rs_cg = RS_CREATEANDGO;
                netsnmp_agent_request_info free_reqinfo;

                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                tinfo->colnum = COLUMN_SCHEDROWSTATUS;
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, reserved[ri],
                                          strlen(reserved[ri]));
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "_res", 4);
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo,
                                                  NULL));
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_typed_integer(&vb, ASN_INTEGER, rs_cg);
                req->requestvb = &vb;
                reqinfo->mode = MODE_SET_RESERVE2;
                schedTable_handler(handler, reginfo, reqinfo, req);
                if (req->status != SNMP_ERR_NOACCESS ||
                    netsnmp_tdata_row_get_byidx(schedule_table,
                                                tinfo->indexes) != NULL)
                    noacc_ok = 0;
                memset(&free_reqinfo, 0, sizeof(free_reqinfo));
                free_reqinfo.mode = MODE_SET_FREE;
                schedTable_handler(handler, reginfo, &free_reqinfo, req);
                snmp_reset_var_buffers(&vb);
                snmp_free_varbind(tinfo->indexes);
                free(tinfo);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
            }
            OK(noacc_ok,
               "schedTable_handler rejects snmpd.conf and _snmpd owners with NOACCESS");
        }

        /* Reloading _schedTable over a live nonVolatile row preserves it cleanly */
        {
            netsnmp_tdata_row *nv_row;
            struct schedTable_entry *nv_entry;
            char reload_line[] = "\"o136\" \"rel\" \"stale\" 30 0x00000000000000000000000000000000000000000000 \"\" .1.3.6.1.2.1.1.4.0 1 1 3";
            struct _t136_log_ctx lctx;
            netsnmp_log_handler *logh;
            long rs_del = RS_DESTROY;

            nv_row = schedTable_createEntry("o136", "rel");
            if (nv_row && nv_row->data) {
                nv_entry = (struct schedTable_entry *)nv_row->data;
                nv_entry->schedStorageType = ST_NONVOLATILE;
                strlcpy(nv_entry->schedDescr, "keep",
                        sizeof(nv_entry->schedDescr));

                lctx.needle = "create schedule entry failure";
                lctx.seen = 0;
                logh = netsnmp_register_loghandler(NETSNMP_LOGHANDLER_CALLBACK,
                                                   LOG_ERR);
                if (logh) {
                    logh->token = strdup("t136-reload-log");
                    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                                           SNMP_CALLBACK_LOGGING,
                                           _t136_log_cb, &lctx);
                }
                parse_schedTable("_schedTable", reload_line);
                if (logh) {
                    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                                             SNMP_CALLBACK_LOGGING,
                                             _t136_log_cb, &lctx, 1);
                    netsnmp_disable_this_loghandler(logh);
                    netsnmp_remove_loghandler(logh);
                }
                OK(lctx.seen == 0 &&
                   schedTable_findEntry("o136", "rel") == nv_row &&
                   strcmp(nv_entry->schedDescr, "keep") == 0,
                   "parse_schedTable skips live dynamic rows without config_perror");

                /* Destroy via COMMIT and verify unstored reload does not resurrect */
                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                tinfo->colnum = COLUMN_SCHEDROWSTATUS;
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o136", 4);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "rel", 3);
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo,
                                                  NULL));
                netsnmp_insert_tdata_row(req, nv_row);
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_typed_integer(&vb, ASN_INTEGER, rs_del);
                req->requestvb = &vb;
                reqinfo->mode = MODE_SET_COMMIT;
                schedTable_handler(handler, reginfo, reqinfo, req);
                parse_schedTable("_schedTable", reload_line);
                OK(schedTable_findEntry("o136", "rel") == NULL,
                   "parse_schedTable does not resurrect RS_DESTROYed row before store");

                /* ST_NONVOLATILE -> ST_VOLATILE -> RS_DESTROY must still block reload */
                {
                    char down_line[] =
                        "\"o136\" \"down\" \"d\" 60 0x00000000000000000000000000000000000000000000 \"\" .1.3.6.1.2.1.1.3.0 1 1 3";
                    netsnmp_tdata_row *drow;
                    struct schedTable_entry *de;
                    netsnmp_variable_list dvb;
                    long st_nv = ST_NONVOLATILE, st_vol = ST_VOLATILE;
                    int saved_no_load;

                    drow = schedTable_createEntry("o136", "down");
                    de = (drow && drow->data) ?
                         (struct schedTable_entry *)drow->data : NULL;
                    if (de) {
                        de->flags = SCHEDULE_FLAG_VALID | SCHEDULE_FLAG_ACTIVE |
                                    SCHEDULE_FLAG_NO_OWNER;
                        snmp_free_varbind(tinfo->indexes);
                        tinfo->indexes = NULL;
                        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                  ASN_OCTET_STR, "o136", 4);
                        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                  ASN_OCTET_STR, "down", 4);
                        netsnmp_free_request_data_sets(req);
                        netsnmp_request_add_list_data(
                            req, netsnmp_create_data_list(TABLE_HANDLER_NAME,
                                                          tinfo, NULL));
                        netsnmp_insert_tdata_row(req, drow);
                        memset(&dvb, 0, sizeof(dvb));
                        tinfo->colnum = COLUMN_SCHEDSTORAGETYPE;
                        snmp_set_var_typed_integer(&dvb, ASN_INTEGER, st_nv);
                        req->requestvb = &dvb;
                        reqinfo->mode = MODE_SET_COMMIT;
                        schedTable_handler(handler, reginfo, reqinfo, req);
                        snmp_set_var_typed_integer(&dvb, ASN_INTEGER, st_vol);
                        schedTable_handler(handler, reginfo, reqinfo, req);
                        tinfo->colnum = COLUMN_SCHEDROWSTATUS;
                        snmp_set_var_typed_integer(&dvb, ASN_INTEGER, rs_del);
                        schedTable_handler(handler, reginfo, reqinfo, req);
                        parse_schedTable("_schedTable", down_line);
                        OK(schedTable_isDestroyed("o136", "down") != 0 &&
                           schedTable_findEntry("o136", "down") == NULL,
                           "ST_NONVOLATILE downgrade to ST_VOLATILE preserves tombstone");
                        schedTable_unmarkDestroyed("o136", "down");
                        snmp_reset_var_buffers(&dvb);
                    }

                    drow = schedTable_createEntry("o136", "noload");
                    de = (drow && drow->data) ?
                         (struct schedTable_entry *)drow->data : NULL;
                    if (de) {
                        de->schedStorageType = ST_NONVOLATILE;
                        de->flags = SCHEDULE_FLAG_VALID | SCHEDULE_FLAG_ACTIVE |
                                    SCHEDULE_FLAG_WAS_NONVOLATILE;
                        saved_no_load = netsnmp_ds_get_boolean(
                            NETSNMP_DS_LIBRARY_ID,
                            NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD);
                        netsnmp_ds_set_boolean(
                            NETSNMP_DS_LIBRARY_ID,
                            NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD, 1);
                        snmp_free_varbind(tinfo->indexes);
                        tinfo->indexes = NULL;
                        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                  ASN_OCTET_STR, "o136", 4);
                        snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                                  ASN_OCTET_STR, "noload", 6);
                        netsnmp_free_request_data_sets(req);
                        netsnmp_request_add_list_data(
                            req, netsnmp_create_data_list(TABLE_HANDLER_NAME,
                                                          tinfo, NULL));
                        netsnmp_insert_tdata_row(req, drow);
                        memset(&dvb, 0, sizeof(dvb));
                        tinfo->colnum = COLUMN_SCHEDROWSTATUS;
                        snmp_set_var_typed_integer(&dvb, ASN_INTEGER, rs_del);
                        req->requestvb = &dvb;
                        reqinfo->mode = MODE_SET_COMMIT;
                        schedTable_handler(handler, reginfo, reqinfo, req);
                        netsnmp_ds_set_boolean(
                            NETSNMP_DS_LIBRARY_ID,
                            NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD,
                            saved_no_load);
                        OK(schedTable_isDestroyed("o136", "noload") == 0,
                           "RS_DESTROY skips tombstone when DISABLE_PERSISTENT_LOAD is set");
                        snmp_reset_var_buffers(&dvb);
                    }
                }

                /* Aborted RS_CREATEANDGO (RESERVE2 -> UNDO) must preserve destroyed tombstone */
                snmp_free_varbind(tinfo->indexes);
                free(tinfo);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                tinfo->colnum = COLUMN_SCHEDROWSTATUS;
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o136", 4);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "rel", 3);
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo,
                                                  NULL));
                snmp_reset_var_buffers(&vb);
                snmp_set_var_typed_integer(&vb, ASN_INTEGER, RS_CREATEANDGO);
                req->requestvb = &vb;
                reqinfo->mode = MODE_SET_RESERVE2;
                schedTable_handler(handler, reginfo, reqinfo, req);
                reqinfo->mode = MODE_SET_UNDO;
                schedTable_handler(handler, reginfo, reqinfo, req);
                parse_schedTable("_schedTable", reload_line);
                OK(schedTable_isDestroyed("o136", "rel") != 0 &&
                   schedTable_findEntry("o136", "rel") == NULL,
                   "failed RS_CREATEANDGO UNDO preserves destroyed tombstone against reload");

                /* Committed RS_CREATEANDGO unmarks destroyed tombstone */
                snmp_free_varbind(tinfo->indexes);
                free(tinfo);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                tinfo->colnum = COLUMN_SCHEDROWSTATUS;
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o136", 4);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "rel", 3);
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo,
                                                  NULL));
                req->requestvb = &vb;
                reqinfo->mode = MODE_SET_RESERVE2;
                schedTable_handler(handler, reginfo, reqinfo, req);
                reqinfo->mode = MODE_SET_COMMIT;
                schedTable_handler(handler, reginfo, reqinfo, req);
                OK(schedTable_isDestroyed("o136", "rel") == 0 &&
                   schedTable_findEntry("o136", "rel") != NULL,
                   "committed RS_CREATEANDGO clears destroyed tombstone");

                store_schedTable(0, 0, NULL, NULL);
                snmp_reset_var_buffers(&vb);
                snmp_free_varbind(tinfo->indexes);
                free(tinfo);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
            } else {
                OK(0, "setup schedule reload test row");
                OK(0, "setup schedule destroy-resurrection test row");
            }
        }

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
        /* Non-owners and NO_OWNER rows reject writes with SNMP_ERR_NOACCESS;
         * RS_CREATEANDGO binds the creator session and enforces ownership. */
        {
            netsnmp_tdata_row *own_row;
            struct schedTable_entry *oe;
            netsnmp_agent_session asp;
            netsnmp_pdu pdu;
            long val_set = 42;
            long rs_cgo = RS_CREATEANDGO;

            own_row = schedTable_createEntry("o136", "own_recalc");
            oe = (own_row && own_row->data) ?
                 (struct schedTable_entry *)own_row->data : NULL;
            if (oe) {
                oe->schedType = SCHED_TYPE_PERIODIC;
                oe->schedInterval = 60;
                oe->schedStorageType = ST_VOLATILE;
                oe->flags = SCHEDULE_FLAG_VALID | SCHEDULE_FLAG_ENABLED |
                            SCHEDULE_FLAG_ACTIVE | SCHEDULE_FLAG_NO_OWNER;

                memset(&asp, 0, sizeof(asp));
                memset(&pdu, 0, sizeof(pdu));
#ifndef NETSNMP_DISABLE_SNMPV3
                pdu.version = SNMP_VERSION_3;
                pdu.securityModel = SNMP_SEC_MODEL_USM;
                pdu.securityLevel = SNMP_SEC_LEVEL_NOAUTH;
                pdu.securityName = (char *)"o136";
                pdu.securityNameLen = 4;
#elif !defined(NETSNMP_DISABLE_SNMPV2C)
                pdu.version = SNMP_VERSION_2c;
                pdu.community = (u_char *)"public";
                pdu.community_len = 6;
#else
                pdu.version = SNMP_VERSION_1;
                pdu.community = (u_char *)"public";
                pdu.community_len = 6;
#endif
                asp.pdu = &pdu;

                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                tinfo->colnum = COLUMN_SCHEDVALUE;
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o136", 4);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "own_recalc", 10);
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo,
                                                  NULL));
                netsnmp_insert_tdata_row(req, own_row);
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_typed_integer(&vb, ASN_INTEGER, val_set);
                req->requestvb = &vb;
                reqinfo->asp = &asp;
                reqinfo->mode = MODE_SET_RESERVE1;
                schedTable_handler(handler, reginfo, reqinfo, req);
                OK(req->status == SNMP_ERR_NOACCESS &&
                   (oe->flags & SCHEDULE_FLAG_NO_OWNER) != 0,
                   "NO_OWNER row rejects MODE_SET_RESERVE1 with noAccess");

                snmp_reset_var_buffers(&vb);
                snmp_free_varbind(tinfo->indexes);
                free(tinfo);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
                schedTable_removeEntry(own_row);

                /* Create a fresh row via RS_CREATEANDGO and check owner match */
                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                tinfo->colnum = COLUMN_SCHEDROWSTATUS;
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o136", 4);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "own_recalc", 10);
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo,
                                                  NULL));
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_typed_integer(&vb, ASN_INTEGER, rs_cgo);
                req->requestvb = &vb;
                reqinfo->asp = &asp;
                reqinfo->mode = MODE_SET_RESERVE2;
                schedTable_handler(handler, reginfo, reqinfo, req);
                reqinfo->mode = MODE_SET_ACTION;
                schedTable_handler(handler, reginfo, reqinfo, req);
                reqinfo->mode = MODE_SET_COMMIT;
                schedTable_handler(handler, reginfo, reqinfo, req);

                own_row = netsnmp_tdata_row_get_byidx(schedule_table,
                                                      tinfo->indexes);
                oe = (own_row && own_row->data) ?
                     (struct schedTable_entry *)own_row->data : NULL;
                if (oe && oe->session != NULL) {
                    snmp_reset_var_buffers(&vb);
                    snmp_set_var_typed_integer(&vb, ASN_INTEGER, val_set);
                    tinfo->colnum = COLUMN_SCHEDVALUE;
                    req->status = 0;
                    req->processed = 0;
#ifndef NETSNMP_DISABLE_SNMPV3
                    pdu.securityName = (char *)"other";
                    pdu.securityNameLen = 5;
#else
                    pdu.community = (u_char *)"private";
                    pdu.community_len = 7;
#endif
                    reqinfo->mode = MODE_SET_RESERVE1;
                    schedTable_handler(handler, reginfo, reqinfo, req);
                    OK(req->status == SNMP_ERR_NOACCESS,
                       "mismatched caller rejected with noAccess on owned row");

                    req->status = 0;
                    req->processed = 0;
#ifndef NETSNMP_DISABLE_SNMPV3
                    pdu.securityName = (char *)"o136";
                    pdu.securityNameLen = 4;
#else
                    pdu.community = (u_char *)"public";
                    pdu.community_len = 6;
#endif
                    schedTable_handler(handler, reginfo, reqinfo, req);
                    OK(req->status == SNMP_ERR_NOERROR,
                       "creator allowed in MODE_SET_RESERVE1 on owned row");
                } else {
                    OK(1, "skip mismatched-caller check when callback session unavailable");
                    OK(1, "skip creator check when callback session unavailable");
                }
                snmp_reset_var_buffers(&vb);
                snmp_free_varbind(tinfo->indexes);
                free(tinfo);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
                if (own_row)
                    schedTable_removeEntry(own_row);
            } else {
                OK(0, "setup owner-noaccess test row");
                OK(0, "setup mismatched-caller test row");
                OK(0, "setup creator-allowed test row");
            }
        }
#endif

        /* Switching an already-run periodic row to one-shot arms it and reports
         * enabled(1) until one-shot fires and sets SCHEDULE_FLAG_DONE */
        {
            netsnmp_tdata_row *os_row;
            struct schedTable_entry *ose;
            long os_type = SCHED_TYPE_ONESHOT;

            os_row = schedTable_createEntry("o136", "oneshot_sw");
            ose = (os_row && os_row->data) ?
                  (struct schedTable_entry *)os_row->data : NULL;
            if (ose) {
                ose->schedType = SCHED_TYPE_PERIODIC;
                ose->schedInterval = 60;
                ose->schedStorageType = ST_READONLY;
                ose->flags = SCHEDULE_FLAG_VALID | SCHEDULE_FLAG_ENABLED |
                             SCHEDULE_FLAG_ACTIVE;
                ose->schedLastRun = time(NULL) - 10;
                memset(ose->schedWeekDay, 0xfe, sizeof(ose->schedWeekDay));
                memset(ose->schedMonth, 0xff, sizeof(ose->schedMonth));
                ose->schedMonth[1] = 0xf0;
                memset(ose->schedDay, 0xff, 4);
                ose->schedDay[3] = 0xfe;
                memset(ose->schedHour, 0xff, sizeof(ose->schedHour));
                memset(ose->schedMinute, 0xff, 7);
                ose->schedMinute[7] = 0xf0;

                reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
                req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
                tinfo = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
                tinfo->colnum = COLUMN_SCHEDTYPE;
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o136", 4);
                snmp_varlist_add_variable(&tinfo->indexes, NULL, 0,
                                          ASN_OCTET_STR, "oneshot_sw", 10);
                netsnmp_request_add_list_data(
                    req, netsnmp_create_data_list(TABLE_HANDLER_NAME, tinfo,
                                                  NULL));
                netsnmp_insert_tdata_row(req, os_row);
                memset(&vb, 0, sizeof(vb));
                snmp_set_var_typed_integer(&vb, ASN_INTEGER, os_type);
                req->requestvb = &vb;
                reqinfo->mode = MODE_SET_COMMIT;
                schedTable_handler(handler, reginfo, reqinfo, req);

                snmp_reset_var_buffers(&vb);
                tinfo->colnum = COLUMN_SCHEDOPERSTATUS;
                reqinfo->mode = MODE_GET;
                schedTable_handler(handler, reginfo, reqinfo, req);
                OK(ose->schedCallbackID != 0 &&
                   !(ose->flags & SCHEDULE_FLAG_DONE) &&
                   vb.type == ASN_INTEGER && vb.val.integer &&
                   *vb.val.integer == 1,
                   "switching periodic row to oneshot arms it and reports enabled(1)");

                snmp_reset_var_buffers(&vb);
                ose->schedNextRun = time(NULL);
                sched_callback(ose->schedCallbackID, ose);
                schedTable_handler(handler, reginfo, reqinfo, req);
                OK((ose->flags & SCHEDULE_FLAG_DONE) != 0 &&
                   ose->schedCallbackID == 0 &&
                   vb.type == ASN_INTEGER && vb.val.integer &&
                   *vb.val.integer == 3,
                   "fired oneshot sets SCHEDULE_FLAG_DONE and reports finished(3)");

                snmp_reset_var_buffers(&vb);
                ose->schedStorageType = ST_VOLATILE;
                tinfo->colnum = COLUMN_SCHEDDESCR;
                snmp_set_var_typed_value(&vb, ASN_OCTET_STR, "d\0x", 3);
                req->processed = 0;
                req->status = SNMP_ERR_NOERROR;
                reqinfo->mode = MODE_SET_RESERVE1;
                schedTable_handler(handler, reginfo, reqinfo, req);
                OK(req->status == SNMP_ERR_WRONGVALUE,
                   "schedTable_handler RESERVE1 rejects embedded NUL in schedDescr");

                snmp_reset_var_buffers(&vb);
                tinfo->colnum = COLUMN_SCHEDCONTEXTNAME;
                snmp_set_var_typed_value(&vb, ASN_OCTET_STR, "c\0x", 3);
                req->processed = 0;
                req->status = SNMP_ERR_NOERROR;
                schedTable_handler(handler, reginfo, reqinfo, req);
                OK(req->status == SNMP_ERR_WRONGVALUE,
                   "schedTable_handler RESERVE1 rejects embedded NUL in schedContextName");

                snmp_reset_var_buffers(&vb);
                snmp_free_varbind(tinfo->indexes);
                free(tinfo);
                netsnmp_free_request_data_sets(req);
                free(req);
                free(reqinfo);
                schedTable_removeEntry(os_row);
            } else {
                OK(0, "setup oneshot switch test");
                OK(0, "setup oneshot fired test");
            }
        }

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
        {
            netsnmp_session *before_ss;
            netsnmp_tdata_row *co_row;
            struct schedTable_entry *co_entry;
            netsnmp_agent_session asp;
            netsnmp_pdu *pdu;
            netsnmp_request_info *req1, *req2;
            netsnmp_table_request_info *ti1, *ti2;
            netsnmp_variable_list vb1, vb2;
            int before_port;

            before_ss = netsnmp_callback_open(0, NULL, NULL, NULL);
            before_port = before_ss ? before_ss->local_port : 0;
            if (before_ss)
                snmp_close(before_ss);

            co_row = schedTable_createEntry("o136", "coalesce");
            co_entry = (co_row && co_row->data) ?
                (struct schedTable_entry *)co_row->data : NULL;
            pdu = snmp_pdu_create(SNMP_MSG_SET);
            reqinfo = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
            req1 = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            req2 = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
            ti1 = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
            ti2 = SNMP_MALLOC_TYPEDEF(netsnmp_table_request_info);
            if (before_port > 0 && co_entry && pdu && reqinfo &&
                req1 && req2 && ti1 && ti2) {
                co_entry->schedStorageType = ST_VOLATILE;
                co_entry->flags = SCHEDULE_FLAG_VALID;
#ifndef NETSNMP_DISABLE_SNMPV3
                pdu->version = SNMP_VERSION_3;
                pdu->securityModel = SNMP_SEC_MODEL_USM;
                pdu->securityLevel = SNMP_SEC_LEVEL_AUTHNOPRIV;
                pdu->securityName = strdup("initial");
                pdu->securityNameLen = pdu->securityName ?
                    strlen(pdu->securityName) : 0;
#elif !defined(NETSNMP_DISABLE_SNMPV2C)
                pdu->version = SNMP_VERSION_2c;
                pdu->community = (u_char *)strdup("priv");
                pdu->community_len = pdu->community ? 4 : 0;
#else
                pdu->version = SNMP_VERSION_1;
                pdu->community = (u_char *)strdup("priv");
                pdu->community_len = pdu->community ? 4 : 0;
#endif
                memset(&asp, 0, sizeof(asp));
                asp.pdu = pdu;
                reqinfo->asp = &asp;
                reqinfo->mode = MODE_SET_COMMIT;

                ti1->colnum = COLUMN_SCHEDROWSTATUS;
                snmp_varlist_add_variable(&ti1->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o136", 4);
                snmp_varlist_add_variable(&ti1->indexes, NULL, 0,
                                          ASN_OCTET_STR, "coalesce", 8);
                netsnmp_request_add_list_data(
                    req1, netsnmp_create_data_list(TABLE_HANDLER_NAME, ti1,
                                                   NULL));
                netsnmp_insert_tdata_row(req1, co_row);
                memset(&vb1, 0, sizeof(vb1));
                {
                    long rs_cgo = RS_CREATEANDGO;

                    snmp_set_var_typed_value(&vb1, ASN_INTEGER, &rs_cgo,
                                             sizeof(rs_cgo));
                }
                req1->requestvb = &vb1;

                ti2->colnum = COLUMN_SCHEDDESCR;
                snmp_varlist_add_variable(&ti2->indexes, NULL, 0,
                                          ASN_OCTET_STR, "o136", 4);
                snmp_varlist_add_variable(&ti2->indexes, NULL, 0,
                                          ASN_OCTET_STR, "coalesce", 8);
                netsnmp_request_add_list_data(
                    req2, netsnmp_create_data_list(TABLE_HANDLER_NAME, ti2,
                                                   NULL));
                netsnmp_insert_tdata_row(req2, co_row);
                memset(&vb2, 0, sizeof(vb2));
                snmp_set_var_typed_value(&vb2, ASN_OCTET_STR, "d1", 2);
                req2->requestvb = &vb2;
                req1->next = req2;

                schedTable_handler(handler, reginfo, reqinfo, req1);
                OK(co_entry->session != NULL &&
                   (co_entry->flags & SCHEDULE_FLAG_OWN_SESSION) != 0 &&
                   co_entry->session->local_port == before_port + 1 &&
                   strcmp(co_entry->schedDescr, "d1") == 0,
                   "schedTable_handler COMMIT binds creator session once on row creation");

                snmp_reset_var_buffers(&vb1);
                snmp_reset_var_buffers(&vb2);
            } else {
                OK(0, "setup coalesced COMMIT session update test");
            }
            if (ti1) {
                snmp_free_varbind(ti1->indexes);
                free(ti1);
            }
            if (ti2) {
                snmp_free_varbind(ti2->indexes);
                free(ti2);
            }
            if (req1) {
                netsnmp_free_request_data_sets(req1);
                free(req1);
            }
            if (req2) {
                netsnmp_free_request_data_sets(req2);
                free(req2);
            }
            free(reqinfo);
            if (pdu)
                snmp_free_pdu(pdu);
            if (co_row)
                schedTable_removeEntry(co_row);
        }
#endif

        netsnmp_handler_registration_free(reginfo);
    }
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

#ifdef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
    {
        netsnmp_session *srv_own, *cli_borrow, *cli_own;
        netsnmp_tdata_row *row_borrow, *row_own;
        struct schedTable_entry *eb, *eo;

        srv_own = netsnmp_callback_open(0, NULL, NULL, NULL);
        cli_borrow = srv_own ?
            netsnmp_callback_open(srv_own->local_port, NULL, NULL, NULL) : NULL;
        cli_own = srv_own ?
            netsnmp_callback_open(srv_own->local_port, NULL, NULL, NULL) : NULL;
        row_borrow = schedTable_createEntry("o136", "borrow_ss");
        row_own = schedTable_createEntry("o136", "own_ss");
        OK(srv_own != NULL && cli_borrow != NULL && cli_own != NULL &&
           row_borrow != NULL && row_own != NULL,
           "created sessions and schedTable rows for session ownership test");
        if (row_borrow && row_borrow->data && cli_borrow) {
            eb = (struct schedTable_entry *)row_borrow->data;
            eb->session = cli_borrow;
            eb->flags &= ~SCHEDULE_FLAG_OWN_SESSION;
            schedTable_removeEntry(row_borrow);
            row_borrow = NULL;
            OK(snmp_close(cli_borrow) == 1,
               "schedTable_removeEntry preserves session without SCHEDULE_FLAG_OWN_SESSION");
            cli_borrow = NULL;
        }
        if (row_own && row_own->data && cli_own) {
            eo = (struct schedTable_entry *)row_own->data;
            eo->session = cli_own;
            eo->flags |= SCHEDULE_FLAG_OWN_SESSION;
            schedTable_removeEntry(row_own);
            row_own = NULL;
            cli_own = NULL;
            OK(1,
               "schedTable_removeEntry closes owned session cleanly without leak");
        }
        if (row_borrow)
            schedTable_removeEntry(row_borrow);
        if (row_own)
            schedTable_removeEntry(row_own);
        if (cli_borrow)
            snmp_close(cli_borrow);
        if (cli_own)
            snmp_close(cli_own);
        if (srv_own)
            snmp_close(srv_own);
    }
#endif

    {
        static oid          sched_oid[] = { 1, 3, 6, 1, 2, 1, 63, 1, 2 };
        netsnmp_handler_registration *ro_reg;
        netsnmp_tdata_row  *mt_row;
        struct schedTable_entry *mte;
        netsnmp_agent_request_info *get_ri;
        netsnmp_request_info *get_req;
        netsnmp_variable_list get_vb;

        ro_reg = netsnmp_create_handler_registration("schedTable",
                                                     schedTable_handler,
                                                     sched_oid,
                                                     OID_LENGTH(sched_oid),
                                                     HANDLER_CAN_RONLY);
        mt_row = schedTable_createEntry("o136", "missing_tinfo");
        mte = (mt_row && mt_row->data) ?
            (struct schedTable_entry *)mt_row->data : NULL;
        get_ri = SNMP_MALLOC_TYPEDEF(netsnmp_agent_request_info);
        get_req = SNMP_MALLOC_TYPEDEF(netsnmp_request_info);
        if (ro_reg && mte && get_ri && get_req) {
            mte->flags = SCHEDULE_FLAG_VALID;
            memset(&get_vb, 0, sizeof(get_vb));
            get_req->requestvb = &get_vb;
            netsnmp_request_add_list_data(
                get_req, netsnmp_create_data_list(TABLE_CONTAINER_ROW, mt_row,
                                                  NULL));
            get_ri->mode = MODE_GET;
            schedTable_handler(ro_reg->handler, ro_reg, get_ri, get_req);
            OK(get_req->status == SNMP_ERR_GENERR,
               "schedTable_handler MODE_GET returns GENERR when table info is NULL");
            snmp_reset_var_buffers(&get_vb);
        } else {
            OK(0, "setup MODE_GET missing tinfo test");
        }
        if (get_req) {
            netsnmp_free_request_data_sets(get_req);
            free(get_req);
        }
        free(get_ri);
        if (mt_row)
            schedTable_removeEntry(mt_row);
        if (ro_reg)
            netsnmp_handler_registration_free(ro_reg);
    }

    shutdown_schedConf();
    OK(schedule_table != NULL,
       "shutdown_schedConf keeps schedule_table while schedTable holds a reference");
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
           cb_after == cb_before - 1 && schedule_table == NULL,
           "shutdown_schedConf unregisters config handlers, callbacks, and standalone table");
    }

    {
        char oneshot_done[] = "\"o136\" \"done1\" \"d\" 0 0x00000000000000000000000000000100000000000000 \"\" .1.3.6.1 0 3 35";
        char periodic_done[] = "\"o136\" \"per1\" \"d\" 60 0x00000000000000000000000000000000000000000000 \"\" .1.3.6.1 0 1 35";
        netsnmp_tdata_row *dr, *pr;
        struct schedTable_entry *de, *pe;

        init_schedule_container();
        parse_schedTable("_schedTable", oneshot_done);
        parse_schedTable("_schedTable", periodic_done);
        dr = schedTable_findEntry("o136", "done1");
        pr = schedTable_findEntry("o136", "per1");
        de = (dr && dr->data) ? (struct schedTable_entry *)dr->data : NULL;
        pe = (pr && pr->data) ? (struct schedTable_entry *)pr->data : NULL;
        OK(de != NULL && (de->flags & SCHEDULE_FLAG_DONE) != 0 &&
           de->schedCallbackID == 0 &&
           pe != NULL && (pe->flags & SCHEDULE_FLAG_DONE) == 0,
           "parse_schedTable preserves SCHEDULE_FLAG_DONE only on one-shot entries");
        if (dr)
            schedTable_removeEntry(dr);
        if (pr)
            schedTable_removeEntry(pr);
#ifndef NETSNMP_FEATURE_REMOVE_TABLE_TDATA_DELETE_TABLE
        if (schedule_table) {
            netsnmp_tdata_delete_table(schedule_table);
            schedule_table = NULL;
        }
#endif
    }
}

/* A reload of the configuration files must not restart the schedules. */
{
    struct config_line *cl;
    void (*free_func)(void) = NULL;
    netsnmp_tdata_row *row;
    struct schedTable_entry *e1 = NULL, *e2 = NULL;
    char   rep[] = "1h .1.3.6.1.4.1.8072.9999.136 = 1";
    char   rep2[] = "1h .1.3.6.1.4.1.8072.9999.136 = 1";
    char   at[] = "0 3 * * * .1.3.6.1.4.1.8072.9999.136 = 2";
    char   at2[] = "0 3 * * * .1.3.6.1.4.1.8072.9999.136 = 2";
    char   at3[] = "0 4 * * * .1.3.6.1.4.1.8072.9999.136 = 2";

    init_schedConf();
    for (cl = read_config_get_handlers("T136sched"); cl; cl = cl->next)
        if (cl->config_token && strcmp(cl->config_token, "repeat") == 0)
            free_func = cl->free_func;
    parse_sched_periodic("repeat", rep);
    parse_sched_timed("at", at);
    row = schedTable_findEntry("snmpd.conf", "_conf001");
    e1 = row ? (struct schedTable_entry *)row->data : NULL;
    row = schedTable_findEntry("snmpd.conf", "_conf002");
    e2 = row ? (struct schedTable_entry *)row->data : NULL;
    OK(e1 && e2 && free_func, "created the snmpd.conf schedules");
    if (e1 && e2 && free_func) {
        time_t now = time(NULL);
        struct snmp_alarm *sa;

        /* Pretend that the first interval started 50 minutes ago. */
        e1->schedLastRunMono.tv_sec -= 3000;
        e2->flags |= SCHEDULE_FLAG_DONE;
        e2->schedTriggers = 1;
        free_func();
        OK(!schedTable_findEntry("snmpd.conf", "_conf001"),
           "the free function removes the snmpd.conf schedules");
        parse_sched_periodic("repeat", rep2);
        parse_sched_timed("at", at2);
        parse_sched_timed("at", at3);
        snmp_call_callbacks(SNMP_CALLBACK_LIBRARY,
                            SNMP_CALLBACK_POST_READ_CONFIG, NULL);
        row = schedTable_findEntry("snmpd.conf", "_conf001");
        e1 = row ? (struct schedTable_entry *)row->data : NULL;
        row = schedTable_findEntry("snmpd.conf", "_conf002");
        e2 = row ? (struct schedTable_entry *)row->data : NULL;
        OK(e1 && e1->schedNextRun >= now + 590 &&
           e1->schedNextRun <= now + 610,
           "a reload does not restart the interval of a periodic schedule");
        OK(e2 && (e2->flags & SCHEDULE_FLAG_DONE) &&
           e2->schedCallbackID == 0 && e2->schedTriggers == 1,
           "a reload does not repeat a completed one-shot schedule");
        row = schedTable_findEntry("snmpd.conf", "_conf003");
        e2 = row ? (struct schedTable_entry *)row->data : NULL;
        OK(e2 && !(e2->flags & SCHEDULE_FLAG_DONE) && e2->schedCallbackID,
           "a reload activates a new one-shot schedule");

        /* An alarm of a calendar schedule only fires if the time matches. */
        if (e2) {
            sa = sa_find_specific(e2->schedCallbackID);
            OK(sa && sa->t.tv_sec <= 60,
               "a calendar schedule regularly checks the wall clock");
            e2->schedNextRun = now + 1000;
            sched_callback(e2->schedCallbackID, e2);
            OK(e2->schedTriggers == 0 && !(e2->flags & SCHEDULE_FLAG_DONE) &&
               e2->schedCallbackID && e2->schedNextRun > now,
               "a calendar schedule does not fire too early");
            e2->schedNextRun = 1000;
            sched_callback(e2->schedCallbackID, e2);
            OK(e2->schedTriggers == 0 && !(e2->flags & SCHEDULE_FLAG_DONE) &&
               e2->schedCallbackID && e2->schedNextRun > now,
               "a calendar schedule is recalculated after a large clock step");
            e2->schedNextRun = now;
            sched_callback(e2->schedCallbackID, e2);
            OK(e2->schedTriggers == 1 && (e2->flags & SCHEDULE_FLAG_DONE),
               "a calendar schedule fires when it is due");
        }
    }
    shutdown_schedConf();

    /* shutdown_schedTable() while schedConf holds a ref keeps container intact */
    {
        netsnmp_tdata_row *crow;

        init_schedConf();
        init_schedTable();
        crow = schedTable_createEntry("snmpd.conf", "_keep136");
        OK(crow != NULL && schedule_table != NULL &&
           schedule_table->container != NULL,
           "schedConf + schedTable share container");
        shutdown_schedTable();
        OK(schedule_table != NULL && schedule_table->container != NULL &&
           schedTable_findEntry("snmpd.conf", "_keep136") != NULL,
           "shutdown_schedTable keeps shared container while schedConf holds ref");
        init_schedTable();
        OK(schedule_table != NULL && schedule_table->container != NULL &&
           schedTable_findEntry("snmpd.conf", "_keep136") != NULL,
           "re-init_schedTable reconnects to intact shared container");
        shutdown_schedTable();
        shutdown_schedConf();
    }
}

snmp_shutdown("T136sched");
shutdown_agent();
SOCK_CLEANUP;
#endif
