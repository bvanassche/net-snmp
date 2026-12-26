/* HEADER Testing DisMan Expression MIB module */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>
#include <net-snmp/agent/mib_module_config.h>

#if !defined(NETSNMP_TRANSPORT_CALLBACK_DOMAIN) || \
    !defined(USING_DISMAN_EXPR_EXPEXPRESSION_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPEXPRESSIONTABLE_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPERRORTABLE_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPOBJECT_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPOBJECTTABLE_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPVALUE_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPVALUETABLE_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPEXPRESSIONCONF_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPOBJECTCONF_MODULE) || \
    !defined(USING_DISMAN_EXPR_EXPSCALARS_MODULE)
printf("1..0 # skip DisMan Expression modules or callback transport disabled\n");
__did_plan = 1;
return 0;
#else

    int test_main(void);
    return test_main();
}

#include <net-snmp/library/snmpCallbackDomain.h>
#include "disman/expr/expExpression.h"
#include "disman/expr/expExpressionTable.h"
#include "disman/expr/expExpressionConf.h"
#include "disman/expr/expErrorTable.h"
#include "disman/expr/expObject.h"
#include "disman/expr/expObjectTable.h"
#include "disman/expr/expObjectConf.h"
#include "disman/expr/expScalars.h"
#include "disman/expr/expValue.h"
#include "disman/expr/expValueTable.h"

int
test_main(void)
{
    netsnmp_tdata_row *erow, *orow;

    SOCK_STARTUP;
    init_agent("T138expr");
    init_snmp("T138expr");

    init_expValue();
    init_expExpressionTable();
    init_expExpressionTable();
    init_expErrorTable();
    init_expObjectTable();
    init_expValueTable();
    init_expExpressionConf();
    init_expObjectConf();
    init_expScalars();
    init_expScalars();

    erow = expExpression_createRow("o138", "e1", 0);
    orow = expObject_createRow("o138", "e1", 1, 0);
    OK(erow != NULL && orow != NULL &&
       expr_table_data != NULL && expObject_table_data != NULL,
       "DisMan Expression tables initialize cleanly");
    {
        const char *long_str =
            "012345678901234567890123456789012345678901234567890123456789";

        OK(expExpression_getEntry(long_str, long_str) == NULL &&
           expExpression_getNextEntry(long_str, long_str) == NULL &&
           expObject_getFirst(long_str, long_str) == NULL,
           "oversized lookup keys free temporary varbind buffers cleanly");
    }

    shutdown_expExpressionTable();
    shutdown_expExpressionTable();
    OK(expr_table_data != NULL && netsnmp_tdata_row_first(expr_table_data) != NULL,
       "shared expr_table_data survives until expErrorTable shuts down");

    shutdown_expErrorTable();
    shutdown_expObjectTable();
    shutdown_expValueTable();
    shutdown_expValueTable();
    shutdown_expExpressionConf();
    shutdown_expObjectConf();
    shutdown_expScalars();
    shutdown_expScalars();
    OK(expr_table_data == NULL && expObject_table_data == NULL,
       "shutdown frees DisMan Expression containers and unregister state");

    init_expExpressionTable();
    init_expErrorTable();
    init_expObjectTable();
    init_expValueTable();
    init_expScalars();
    erow = expExpression_createRow("o138", "e2", 0);
    OK(erow != NULL && expr_table_data != NULL && expObject_table_data != NULL,
       "DisMan Expression tables re-initialize after shutdown");

    {
        char line_e[2048];
        char owner32[EXP_STR1_LEN + 1];
        char name32[EXP_STR1_LEN + 1];
        char comment255[EXP_STR2_LEN + 1];
        char expr1024[EXP_STR3_LEN + 1];
        char line_o[512];
        struct expExpression *exp;
        struct expObject *obj;

        memset(owner32, 'a', EXP_STR1_LEN);
        owner32[EXP_STR1_LEN] = '\0';
        memset(name32, 'b', EXP_STR1_LEN);
        name32[EXP_STR1_LEN] = '\0';
        memset(comment255, 'c', EXP_STR2_LEN);
        comment255[EXP_STR2_LEN] = '\0';
        memset(expr1024, '1', EXP_STR3_LEN);
        expr1024[EXP_STR3_LEN] = '\0';

        snprintf(line_e, sizeof(line_e),
                 "\"%s\" \"%s\" \"%s\" 1 \"%s\" 0 .0.0 0",
                 owner32, name32, expr1024, comment255);
        parse_expETable("_expETable", line_e);
        exp = expExpression_getEntry(owner32, name32);
        OK(exp != NULL &&
           strlen(exp->expExpression) == EXP_STR3_LEN &&
           strlen(exp->expComment) == EXP_STR2_LEN,
           "parse_expETable preserves max-length owner, name, expr, and comment");

        snprintf(line_o, sizeof(line_o),
                 "\"%s\" \"%s\" 1 .1.3.6.1.2.1.1.3.0 1 .0.0 1 .0.0 0",
                 owner32, name32);
        parse_expOTable("_expOTable", line_o);
        orow = expObject_getFirst(owner32, name32);
        obj = orow ? (struct expObject *)orow->data : NULL;
        OK(obj != NULL && obj->expObjectIndex == 1 &&
           strcmp(obj->expOwner, owner32) == 0 &&
           strcmp(obj->expName, name32) == 0,
           "parse_expOTable preserves max-length owner and name");

        OK(expObject_createEntry("o138", "u32", 0, 0) == NULL,
           "expObject_createEntry rejects zero expObjectIndex");
        obj = expObject_createEntry("o138", "u32", 0x80000001UL, 0);
        orow = expObject_getFirst("o138", "u32");
        OK(obj != NULL && orow != NULL &&
           orow->indexes->next_variable->next_variable->type == ASN_UNSIGNED &&
           obj->expObjectIndex == 0x80000001UL,
           "expObject_createEntry stores high Unsigned32 expObjectIndex as ASN_UNSIGNED");

        strlcpy(line_o, "\"o138\" \"u32z\" 0 .1.3.6.1.2.1.1.3.0 1 .0.0 1 .0.0 0",
                sizeof(line_o));
        parse_expOTable("_expOTable", line_o);
        OK(expObject_getFirst("o138", "u32z") == NULL,
           "parse_expOTable rejects zero expObjectIndex");
    }

    /* store_expETable / store_expOTable skip unvalidated rows */
    {
        netsnmp_tdata_row *unval_e = expExpression_createRow("o138", "inv_st", 0);
        netsnmp_tdata_row *unval_o = expObject_createRow("o138", "inv_st", 1, 0);

        OK(store_expETable(0, 0, NULL, NULL) == SNMPERR_SUCCESS &&
           store_expOTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS,
           "store_expETable/store_expOTable skip unvalidated rows without error");
        if (unval_o)
            expObject_removeEntry(unval_o);
        if (unval_e)
            expExpression_removeEntry(unval_e);
    }

    shutdown_expExpression();
    shutdown_expObject();
    OK(expr_table_data != NULL && expObject_table_data != NULL,
       "core shutdown preserves expression and object containers while tables hold refs");

    shutdown_expErrorTable();
    shutdown_expExpressionTable();
    shutdown_expObjectTable();
    shutdown_expValueTable();
    shutdown_expScalars();
    OK(expr_table_data == NULL && expObject_table_data == NULL,
       "second shutdown cleans up re-initialized DisMan Expression tables");

    init_expExpressionConf();
    init_expExpressionConf();
    init_expObjectConf();
    init_expObjectConf();
    expExpression_createRow("o138_sc", "e_sc", 0);
    expObject_createRow("o138_sc", "e_sc", 1, 0);
    OK(expr_table_data != NULL && expObject_table_data != NULL,
       "standalone conf init creates expression and object containers");
    shutdown_expExpressionConf();
    shutdown_expExpressionConf();
    shutdown_expObjectConf();
    shutdown_expObjectConf();
    shutdown_expExpression();
    shutdown_expObject();
    OK(expr_table_data == NULL && expObject_table_data == NULL,
       "standalone conf and core shutdown cleans up unused containers");

    OK(store_expETable(0, 0, NULL, NULL) == SNMPERR_SUCCESS &&
       store_expOTable(0, 0, NULL, NULL) == SNMPERR_SUCCESS &&
       expExpression_getFirstEntry() == NULL &&
       expExpression_getNextEntry("o", "n") == NULL &&
       expExpression_getEntry("o", "n") == NULL &&
       expExpression_getEntry(NULL, NULL) == NULL &&
       expExpression_getNumEntries(0) == 0 &&
       expObject_getFirst("o", "n") == NULL &&
       expObject_getNext(NULL) == NULL,
       "expr helpers and store callbacks tolerate NULL containers and args");

    snmp_shutdown("T138expr");
    shutdown_agent();
    SOCK_CLEANUP;
#endif
