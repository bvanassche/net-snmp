#ifndef EXPEXPRESSION_H
#define EXPEXPRESSION_H

config_require(utilities/iquery);
config_require(disman/expr/expObject);

#include "disman/expr/exp_enum.h"

    /*
     * Flags relating to the expression table ....
     */
#define EXP_FLAG_ACTIVE  0x01    /* for expExpressionEntryStatus */
#define EXP_FLAG_FIXED   0x02    /* for snmpd.conf persistence   */
#define EXP_FLAG_VALID   0x04    /* for row creation/undo        */
#define EXP_FLAG_SYSUT       0x08 /* sysUpTime.0 discontinuity   */
#define EXP_FLAG_DEFER       0x10 /* defer enable past read_conf */
#define EXP_FLAG_NO_OWNER    0x20 /* missing owner session       */
#define EXP_FLAG_OWN_SESSION 0x40 /* owns session pointer        */
#define EXP_FLAG_EVALUATING  0x80  /* recursion guard             */
#define EXP_FLAG_REC_HIT     0x100 /* recursion detected in eval  */
#define EXP_FLAG_HAS_SYSUT   0x200 /* prior sysUpTime sample held */
#define EXP_FLAG_TEMP_SYNC   0x400 /* sampling temporal accumulators */
#define EXP_FLAG_DEF_SESSION 0x800 /* use the default session     */

    /*
     * Standard lengths for various Expression-MIB OCTET STRING objects:
     *   short tags                   ( 32 characters)
     *   SnmpAdminString-style values (255 characters)
     *   "long" DisplayString values (1024 characters)
     */
#define EXP_STR1_LEN	32
#define EXP_STR2_LEN	255
#define EXP_STR3_LEN	1024

struct expTempSample {
    size_t          expr_offset;
    oid             suffix[MAX_OID_LEN];
    size_t          suffix_len;
    uint64_t        last_gen;
    uint64_t        count;
    uint64_t        uacc;
    uint64_t        uacc_hi;
    int64_t         sbest;
    int             is_c64;
    int             is_signed;
    int             has_unsigned;
    int             uacc_neg;
    int             has_neg_best;
    int64_t         neg_best;
    struct expTempSample *next;
};

/*
 * Data structure for an expression row.
 * Covers both expExpressionTable and expErrorTable
 */
struct expExpression {
    /*
     * Index values 
     */
    char            expOwner[ EXP_STR1_LEN+1 ];
    char            expName[  EXP_STR1_LEN+1 ];

    /*
     * Column values for the main expExpressionTable
     */
    char            expExpression[ EXP_STR3_LEN+1 ];
    char            expComment[    EXP_STR2_LEN+1 ];
    oid             expPrefix[     MAX_OID_LEN ];
    size_t          expPrefix_len;
    long            expValueType;
    long            expDeltaInterval;
    u_long          expErrorCount;

    /*
     * Column values for the expExpressionErrorTable
     */
    u_long          expErrorTime;
    long            expErrorIndex;
    long            expErrorCode;
    oid             expErrorInstance[ MAX_OID_LEN ];
    size_t          expErrorInst_len;

    unsigned int    oneshot_reg;
    unsigned int    alarm;
    int             in_use;
    int             deleted;
    netsnmp_session *session;
    netsnmp_variable_list *pvars;  /* expPrefix values */
    long            sysUpTime;
    long            count;
    long            flags;
    uint64_t        sample_gen;
    u_int           config_gen;    /* incremented if sampling changes */
    u_int           epoch;         /* epoch in which evaluation started */
    struct expTempSample *temp_samples;
};


  /*
   * Container structure for the expExpressionTable,
   * and initialisation routine to create this.
   */
extern netsnmp_tdata *expr_table_data;
extern void      init_expr_table_data(void);
void             expExpression_register_table(void);
void             expExpression_unregister_table(void);
void             expExpression_cleanup_table(void);

/*
 * function declarations
 */
int              expExpression_aborted(const struct expExpression *entry,
                                       u_int config_gen);
u_int            expExpression_enterEpoch(void);
void             expExpression_leaveEpoch(u_int saved_epoch);
void             expExpression_startEval(struct expExpression *entry);
int              expExpression_concurrent(const struct expExpression *entry);
void             init_expExpression(void);
void             shutdown_expExpression(void);

struct expExpression *expExpression_createEntry(const char *, const char *, int);
netsnmp_tdata_row    *expExpression_createRow(const char *, const char *, int);
void                  expExpression_removeEntry(   netsnmp_tdata_row *);

struct expExpression *expExpression_getEntry(const char *, const char *);
struct expExpression *expExpression_getFirstEntry( void );
struct expExpression *expExpression_getNextEntry(const char *, const char *);

void                  expExpression_enable(  struct expExpression *);
void                  expExpression_enable_deferred(struct expExpression *);
void                  expExpression_disable( struct expExpression *);
void                  expExpression_clearSamples(struct expExpression *);
void                  expExpression_release( struct expExpression *);

void                  expExpression_getData(   unsigned int, void *);
long                  expExpression_getNumEntries(int);
void                  expExpression_updatePrefix(const char *, const char *);
int                   expExpression_objUsedOutsideSum(const char *, u_long);
int                   expExpression_objUsedInSum(const char *, u_long);
typedef void (*exp_temporal_hook_fn)(struct expExpression *);
void                  expExpression_set_temporal_hook(exp_temporal_hook_fn);
void                  expExpression_resetTemporal(struct expExpression *);

#endif                          /* EXPEXPRESSIONTABLE_H */
