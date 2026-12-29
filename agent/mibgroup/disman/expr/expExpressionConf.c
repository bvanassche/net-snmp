/*
 * DisMan Expression MIB:
 *    Implementation of the expression table configuration handling.
 */

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-features.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#include <ctype.h>
#include <errno.h>
#include <limits.h>

#include "utilities/iquery.h"
#include "disman/expr/expExpression.h"
#include "disman/expr/expObject.h"
#include "disman/expr/expExpressionConf.h"

netsnmp_feature_require(iquery);
netsnmp_feature_require(snmpd_unregister_config_handler);

static int _expExpressionConf_init;
static int _expExpression_reading_config;

static int
_expExpression_pre_read_config(int majorID, int minorID,
                               void *serverarg, void *clientarg)
{
    (void)majorID;
    (void)minorID;
    (void)serverarg;
    (void)clientarg;
    _expExpression_reading_config = 1;
    return SNMPERR_SUCCESS;
}

static int
_expExpression_post_read_config(int majorID, int minorID,
                                void *serverarg, void *clientarg)
{
    netsnmp_tdata_row *row, *next;

    (void)majorID;
    (void)minorID;
    (void)serverarg;
    (void)clientarg;
    _expExpression_reading_config = 0;
    for (row = expr_table_data ?
             netsnmp_tdata_row_first(expr_table_data) : NULL;
         row; row = next) {
        struct expExpression *entry =
            (struct expExpression *)netsnmp_tdata_row_entry(row);

        next = netsnmp_tdata_row_next(expr_table_data, row);
        if (!entry)
            continue;
        expExpression_updatePrefix(entry->expOwner, entry->expName);
        if (!(entry->flags & EXP_FLAG_DEFER))
            continue;
        entry->flags &= ~EXP_FLAG_DEFER;
        expExpression_enable_deferred(entry);
    }
    return SNMPERR_SUCCESS;
}

/* Free fixed expressions configured via snmpd.conf before reload. */
static void
free_expression(void)
{
    netsnmp_tdata_row    *row, *next;
    struct expExpression *entry;
    struct expObject     *object;

    for (row = expr_table_data ? netsnmp_tdata_row_first(expr_table_data) : NULL;
         row; row = next) {
        next = netsnmp_tdata_row_next(expr_table_data, row);
        entry = (struct expExpression *)row->data;
        if (entry && (entry->flags & EXP_FLAG_FIXED))
            expExpression_removeEntry(row);
    }

    for (row = expObject_table_data ?
               netsnmp_tdata_row_first(expObject_table_data) : NULL;
         row; row = next) {
        next = netsnmp_tdata_row_next(expObject_table_data, row);
        object = (struct expObject *)row->data;
        if (object && (object->flags & EXP_OBJ_FLAG_FIXED))
            expObject_removeEntry(row);
    }
}

/* Initializes the expExpressionConf module */
void
init_expExpressionConf(void)
{
    init_expr_table_data();
    if (_expExpressionConf_init)
        return;
    _expExpressionConf_init = 1;

    /*
     * Register config handler for user-level (fixed) expressions...
     *    XXX - TODO
     */
    snmpd_register_config_handler("expression", parse_expression,
                                  free_expression, NULL);

    /*
     * ... and persistent storage of dynamically configured entries.
     */
    snmpd_register_config_handler("_expETable", parse_expETable, NULL, NULL);

    /*
     * Register to save (non-fixed) entries when the agent shuts down
     */
    snmp_register_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                           store_expETable, NULL);
    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                           SNMP_CALLBACK_PRE_READ_CONFIG,
                           _expExpression_pre_read_config, NULL);
    snmp_register_callback(SNMP_CALLBACK_LIBRARY,
                           SNMP_CALLBACK_POST_READ_CONFIG,
                           _expExpression_post_read_config, NULL);
}

void
shutdown_expExpressionConf(void)
{
    if (!_expExpressionConf_init)
        return;
    _expExpressionConf_init = 0;
    _expExpression_reading_config = 0;
    snmpd_unregister_config_handler("expression");
    snmpd_unregister_config_handler("_expETable");
    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY, SNMP_CALLBACK_STORE_DATA,
                             store_expETable, NULL, 1);
    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                             SNMP_CALLBACK_PRE_READ_CONFIG,
                             _expExpression_pre_read_config, NULL, 1);
    snmp_unregister_callback(SNMP_CALLBACK_LIBRARY,
                             SNMP_CALLBACK_POST_READ_CONFIG,
                             _expExpression_post_read_config, NULL, 1);
    expExpression_cleanup_table();
    expObject_cleanup_table();
}



/* ================================================
 *
 *  Handlers for loading/storing persistent expression entries
 *
 * ================================================ */

static char *
_expEConf_read_uint(char *line, unsigned int *valp, int *errp)
{
    char         *tok, *endp = NULL;
    unsigned long parsed;

    *valp = 0;
    if (!line) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    tok = skip_white(line);
    if (!tok || !*tok || *tok == '-') {
        if (errp)
            *errp = 1;
        return NULL;
    }
    errno = 0;
    parsed = strtoul(tok, &endp, 0);
    if (errno != 0 || endp == tok ||
        (*endp != '\0' && !isspace((unsigned char)*endp)) ||
        parsed > UINT_MAX) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    *valp = (unsigned int)parsed;
    return skip_white(endp);
}

static char *
_expEConf_read_oid(char *line, oid *buf, size_t *len, int *errp)
{
    char *tok;
    void *vp = buf;

    if (!line) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    tok = skip_white(line);
    if (!tok || !*tok) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    memset(buf, 0, MAX_OID_LEN * sizeof(oid));
    *len = MAX_OID_LEN;
    line = read_config_read_data(ASN_OBJECT_ID, tok, &vp, len);
    if (*len == 0 &&
        !(strncmp(tok, "NULL", 4) == 0 &&
          (tok[4] == '\0' || isspace((unsigned char)tok[4])))) {
        if (errp)
            *errp = 1;
        return NULL;
    }
    return line;
}

static char *
_parse_expECols_checked(char *line, struct expExpression *entry, int *errp)
{
    unsigned int tmp = 0;

    if (errp)
        *errp = 0;
    if (!line || !*line ||
        expObject_read_str(&line, entry->expExpression,
                           sizeof(entry->expExpression)) < 0) {
        if (errp)
            *errp = 1;
        return NULL;
    }

    line = _expEConf_read_uint(line, &tmp, errp);
    if (errp && *errp)
        return NULL;
    if (tmp >= EXPVALTYPE_COUNTER && tmp <= EXPVALTYPE_COUNTER64)
        entry->expValueType = tmp;
    else
        entry->expValueType = EXPVALTYPE_COUNTER;

    if (!line || !*line ||
        expObject_read_str(&line, entry->expComment,
                           sizeof(entry->expComment)) < 0) {
        if (errp)
            *errp = 1;
        return NULL;
    }

    line = _expEConf_read_uint(line, &tmp, errp);
    if (errp && *errp)
        return NULL;
    if (tmp > 86400)
        tmp = 86400;
    entry->expDeltaInterval = tmp;

    line = _expEConf_read_oid(line, entry->expPrefix,
                              &entry->expPrefix_len, errp);
    if (errp && *errp)
        return NULL;

    line = _expEConf_read_uint(line, &tmp, errp);
    if (errp && *errp)
        return NULL;
    entry->flags |= (tmp & EXP_FLAG_ACTIVE);

    return line;
}


/* Returns 1 if [name, name + len) is a defined RFC 2982 expression function. */
static int
_is_expr_func(const char *name, size_t len)
{
    static const char *const funcs[] = {
        "arraySection",
        "average",
        "counter32",
        "counter64",
        "exists",
        "maximum",
        "minimum",
        "oidBegins",
        "oidContains",
        "oidEnds",
        "stringBegins",
        "stringContains",
        "stringEnds",
        "sum",
    };
    size_t i;

    for (i = 0; i < sizeof(funcs) / sizeof(funcs[0]); i++) {
        if (strlen(funcs[i]) == len && strncmp(name, funcs[i], len) == 0)
            return 1;
    }
    return 0;
}

/* Copies one MIB object token into buf up to an expression delimiter. */
static char *
_copy_expr_oid_token(char *cp, char *buf, size_t buf_size)
{
    size_t i = 0;
    int allow_dash = 0;
    const char *p;

    for (p = cp; *p; p++) {
        unsigned char c = (unsigned char)*p;

        if (isspace(c) || strchr("(),;\"+*/%&|^~!=<>.[]'", c))
            break;
        if (c == ':' && p[1] == ':') {
            allow_dash = 1;
            break;
        }
        if (c == ':')
            break;
    }

    while (*cp) {
        unsigned char c = (unsigned char)*cp;

        if (isspace(c) || strchr("(),;\"+*/%&|^~!=<>", c))
            break;
        if (c == '-') {
            if (!allow_dash)
                break;
        }
        if (cp[0] == ':' && cp[1] == ':')
            allow_dash = 0;
        if (i + 1 >= buf_size)
            return NULL;
        buf[i++] = *cp++;
    }
    buf[i] = '\0';
    return cp;
}

static int
_expr_oid_is_scalar(const oid *name, size_t name_len)
{
#ifndef NETSNMP_DISABLE_MIB_LOADING
    struct tree *tp = get_tree(name, name_len, get_tree_head());

    if (tp && tp->type != TYPE_OTHER) {
        size_t depth = 0;
        struct tree *t;

        for (t = tp; t; t = t->parent)
            depth++;
        return name_len > depth;
    }
#endif
    return name_len > 1 && name[name_len - 1] == 0;
}

void
parse_expression(const char *token, char *line)
{
    char   buf[ SPRINT_MAX_LEN];
    char   ename[EXP_STR1_LEN+1];
    oid    name_buf[MAX_OID_LEN];
    size_t name_len;
    char *cp, *cp2, *end;
    netsnmp_tdata_row *row, *orow;
    netsnmp_tdata_row **orows = NULL;
    size_t num_orows = 0, max_orows = 0;
    struct expExpression *entry;
    struct expObject     *object;
    netsnmp_session *sess = NULL;
    int    type=EXPVALTYPE_COUNTER;
    int    i=1;
    int    n;

    DEBUGMSGTL(("disman:expr:conf", "Parsing expression config...  "));

    memset(buf,   0, sizeof(buf));
    memset(ename, 0, sizeof(ename));

    for (cp = copy_nword(line, buf, sizeof(buf));
         buf[0] == '-';
         buf[0] = '\0', cp = copy_nword(cp, buf, sizeof(buf))) {

        switch (buf[1]) {
        case 't':   /*  type */
            if (buf[3] != '\0') {
                config_perror("unknown expression type");
                goto err;
            }
            switch (buf[2]) {
            case 'c':   type = EXPVALTYPE_COUNTER;   break;
            case 'u':   type = EXPVALTYPE_UNSIGNED;  break;
            case 't':   type = EXPVALTYPE_TIMETICKS; break;
            case 'i':   type = EXPVALTYPE_INTEGER;   break;
            case 'a':   type = EXPVALTYPE_IPADDRESS; break;
            case 's':   type = EXPVALTYPE_STRING;    break;
            case 'o':   type = EXPVALTYPE_OID;       break;
            case 'C':   type = EXPVALTYPE_COUNTER64; break;
            default:
                config_perror("unknown expression type");
                goto err;
            }
            break;
        case 'u':   /*  user */
            if (buf[2] != '\0') {
                config_perror("unrecognised option");
                goto err;
            }
            if (!cp) {
                config_perror("missing user for expression");
                goto err;
            }
            buf[0] = '\0';
            cp = copy_nword(cp, buf, sizeof(buf));
            if (buf[0] == '\0') {
                config_perror("missing user for expression");
                goto err;
            }
            if (sess)
                snmp_close(sess);
            sess = netsnmp_iquery_user_session(buf);
            if (!sess) {
                config_perror("unknown user for expression");
                goto err;
            }
            break;
        default:
            config_perror("unrecognised option");
            goto err;
        }
    }

    if (buf[0] == '\0') {
        config_perror("missing expression name");
        goto err;
    }
    if (strlcpy(ename, buf, sizeof(ename)) >= sizeof(ename)) {
        config_perror("expression name too long");
        goto err;
    }
    if (!cp || *skip_white_const(cp) == '\0') {
        config_perror("missing expression");
        goto err;
    }
    if (!expr_table_data)
        init_expr_table_data();
    if (!expObject_table_data)
        init_expObject_table_data();
    if (!expr_table_data || !expObject_table_data)
        goto err;
    if (expExpression_getEntry("snmpd.conf", ename)) {
        config_perror("duplicate expression name");
        goto err;
    }
    row = expExpression_createRow("snmpd.conf", ename, 1);
    if (!row)
        goto err;
    entry = (struct expExpression *)row->data;

    cp2 = entry->expExpression;
    end = entry->expExpression + sizeof(entry->expExpression) - 1;
    while (cp && *cp) {
        if (*cp == '"' || *cp == '\'') {
            char quote = *cp;

            do {
                if (cp2 >= end) {
                    config_perror("expression too long");
                    goto fail;
                }
                if (*cp == '\\' && cp[1] != '\0') {
                    *cp2++ = *cp++;
                    if (cp2 >= end) {
                        config_perror("expression too long");
                        goto fail;
                    }
                }
                *cp2++ = *cp++;
            } while (*cp && *cp != quote);
            if (*cp == quote) {
                if (cp2 >= end) {
                    config_perror("expression too long");
                    goto fail;
                }
                *cp2++ = *cp++;
            }
            continue;
        }
        if (cp[0] == '0' && (cp[1] == 'x' || cp[1] == 'X') &&
            isxdigit((unsigned char)cp[2])) {
            if (end - cp2 < 2) {
                config_perror("expression too long");
                goto fail;
            }
            *cp2++ = *cp++;
            *cp2++ = *cp++;
            while (*cp && isxdigit((unsigned char)*cp)) {
                if (cp2 >= end) {
                    config_perror("expression too long");
                    goto fail;
                }
                *cp2++ = *cp++;
            }
            continue;
        }
        /*
         * Copy everything that can't possibly be a MIB
         * object name into the expression field...
         */
        if (!isalpha(*cp & 0xFF)) {
            if (cp2 >= end) {
                config_perror("expression too long");
                goto fail;
            }
            *cp2++ = *cp++;
            continue;
        }
        {
            const char *tok_end = cp;
            const char *after_ws;
            size_t tok_len;

            while (isalnum((unsigned char)*tok_end) || *tok_end == '_')
                tok_end++;
            tok_len = (size_t)(tok_end - cp);
            after_ws = tok_end;
            while (*after_ws && isspace((unsigned char)*after_ws))
                after_ws++;
            if (_is_expr_func(cp, tok_len) && *after_ws == '(') {
                if (tok_len > (size_t)(end - cp2)) {
                    config_perror("expression too long");
                    goto fail;
                }
                memcpy(cp2, cp, tok_len);
                cp2 += tok_len;
                cp += tok_len;
                continue;
            }
        }

        /*
         * Anything else is presumably a MIB object (or instance).
         * Create an entry in the expObjectTable, and insert a
         *   corresponding parameter in the expression itself.
         */
        name_len = MAX_OID_LEN;
        cp = _copy_expr_oid_token(cp, buf, sizeof(buf));
        if (!cp || !snmp_parse_oid(buf, name_buf, &name_len)) {
            config_perror("unknown expression object");
            goto fail;
        }
        if (num_orows == max_orows) {
            size_t new_max = max_orows ? max_orows * 2 : 4;
            netsnmp_tdata_row **tmp =
                realloc(orows, new_max * sizeof(*orows));

            if (!tmp) {
                config_perror("out of memory parsing expression");
                goto fail;
            }
            orows = tmp;
            max_orows = new_max;
        }
        orow = expObject_createRow("snmpd.conf", ename, i, 1);
        if (!orow) {
            config_perror("failed to create expression object entry");
            goto fail;
        }
        orows[num_orows++] = orow;
        object = (struct expObject *)orow->data;
        memcpy(object->expObjectID, name_buf, name_len * sizeof(oid));
        object->expObjectID_len = name_len;
        object->flags |= EXP_OBJ_FLAG_VALID
                      |  EXP_OBJ_FLAG_ACTIVE;
        if (!_expr_oid_is_scalar(name_buf, name_len))
            object->flags |= EXP_OBJ_FLAG_OWILD;
        n = snprintf(cp2, (size_t)(end - cp2 + 1), "$%d", i++);
        if (n < 0 || (size_t)n > (size_t)(end - cp2)) {
            config_perror("expression too long");
            goto fail;
        }
        cp2 += n;
    }
    *cp2 = '\0';
    expExpression_updatePrefix(entry->expOwner, entry->expName);

    if (sess) {
        entry->session = sess;
        entry->flags  |= EXP_FLAG_OWN_SESSION;
    } else
        entry->session = netsnmp_query_get_default_session();
    entry->expDeltaInterval = 10;
    entry->expValueType     = type;
    entry->flags |= EXP_FLAG_VALID
                 |  EXP_FLAG_ACTIVE;
    free(orows);
    DEBUGMSG(("disman:expr:conf", "(%s, %s)\n", ename,
                                                entry->expExpression));
    if (_expExpression_reading_config)
        entry->flags |= EXP_FLAG_DEFER;
    else
        expExpression_enable(entry);
    return;

fail:
    while (num_orows > 0)
        expObject_removeEntry(orows[--num_orows]);
    free(orows);
    expExpression_removeEntry(row);
err:
    if (sess)
        snmp_close(sess);
}

void
parse_expETable(const char *token, char *line)
{
    char   owner[EXP_STR1_LEN+1];
    char   ename[EXP_STR1_LEN+1];
    netsnmp_tdata_row *row;
    struct expExpression *entry;
    int err = 0;

    DEBUGMSGTL(("disman:expr:conf", "Parsing mteExpressionTable config...  "));

    if (!line)
        return;

    /*
     * Read in the index information for this entry
     *  and create a (non-fixed) data structure for it.
     */
    memset( owner, 0, sizeof(owner));
    memset( ename, 0, sizeof(ename));
    if (expObject_read_str(&line, owner, sizeof(owner)) <= 0 ||
        expObject_read_str(&line, ename, sizeof(ename)) <= 0 ||
        !line || ename[0] == '\0')
        return;
    row = expExpression_createRow( owner, ename, 0 );
    if (!row || !row->data)
        return;
    entry = (struct expExpression *)row->data;

    DEBUGMSG(("disman:expr:conf", "(%s, %s) ", owner, ename));
    
    /*
     * Read in the accessible column values.
     */
    line = _parse_expECols_checked(line, entry, &err);
    if (err) {
        config_perror("invalid or oversized hex string in _expETable");
        expExpression_removeEntry(row);
        return;
    }
    /*
     * Rows without session information have been saved by an older Net-SNMP
     * version. Use the default session for these rows. Do not start sampling
     * automatically because older versions didn't do that either.
     */
    if (line)
        line = skip_white(line);
    if (!line || !*line)
        entry->flags |= EXP_FLAG_DEF_SESSION;
    else
        netsnmp_iquery_parse_session(line, &entry->session, &entry->flags,
                                     EXP_FLAG_OWN_SESSION, EXP_FLAG_NO_OWNER);
    entry->flags |= EXP_FLAG_VALID;
    if (!(entry->flags & (EXP_FLAG_NO_OWNER | EXP_FLAG_DEF_SESSION)) &&
        (entry->flags & EXP_FLAG_ACTIVE) &&
        entry->expDeltaInterval) {
        if (_expExpression_reading_config)
            entry->flags |= EXP_FLAG_DEFER;
        else
            expExpression_enable(entry);
    }

    DEBUGMSG(("disman:expr:conf", "\n"));
}


static char *
_format_expETable(void *ctx, char *buf, size_t len)
{
    struct expExpression *entry = ctx;
    const char           *const end = buf + len;
    char                 *cptr, *cp;
    void                 *vp;
    size_t                tint;
    int                   n;

    n = snprintf(buf, len, "_expETable ");
    if (n < 0 || (size_t) n >= len)
        return NULL;
    cptr = buf + n;

    cp   = entry->expOwner;          tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr, end - cptr,
                                   &cp, &tint);
    cp   = entry->expName;           tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);

    cp   = entry->expExpression;     tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)entry->expValueType);
    cp   = entry->expComment;        tint = strlen( cp );
    cptr = read_config_store_data2(ASN_OCTET_STR, cptr,
                                   cptr ? end - cptr : 0, &cp, &tint);
    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)entry->expDeltaInterval);

    vp   = entry->expPrefix;
    tint = entry->expPrefix_len;
    cptr = read_config_store_data2(ASN_OBJECT_ID, cptr,
                                   cptr ? end - cptr : 0, &vp, &tint);

    cptr = read_config_store_data2_ulong(ASN_UNSIGNED, cptr,
                                         cptr ? end - cptr : 0,
                                         (u_long)(entry->flags &
                                                  EXP_FLAG_ACTIVE));
    if (cptr && entry->session)
        cptr = netsnmp_iquery_store_session(cptr, end, entry->session);
    else if (cptr && !(entry->flags & EXP_FLAG_DEF_SESSION))
        /* An invalid version. Prevents that the default session is used. */
        cptr = read_config_store_data2_long(cptr, end - cptr, -1);

    return cptr;
}

int
store_expETable(int majorID, int minorID, void *serverarg, void *clientarg)
{
    netsnmp_tdata_row    *row;
    struct expExpression *entry;


    DEBUGMSGTL(("disman:expr:conf", "Storing expExpressionTable config:\n"));

    if (!expr_table_data)
        return SNMPERR_SUCCESS;

    for (row = netsnmp_tdata_row_first( expr_table_data );
         row;
         row = netsnmp_tdata_row_next( expr_table_data, row )) {

        /*
         * Skip entries that were set up via static config directives
         */
        entry = (struct expExpression *)netsnmp_tdata_row_entry( row );
        if (!entry || (entry->flags & EXP_FLAG_FIXED) ||
            !(entry->flags & EXP_FLAG_VALID))
            continue;

        DEBUGMSGTL(("disman:expr:conf", "  Storing (%s %s)\n",
                         entry->expOwner, entry->expName));

        /*
         * Save the basic expExpression entry
         */
        snmpd_store_config_formatted("store_expETable",
                                     _format_expETable, entry);
    }

    DEBUGMSGTL(("disman:expr:conf", "  done.\n"));
    return SNMPERR_SUCCESS;
}
