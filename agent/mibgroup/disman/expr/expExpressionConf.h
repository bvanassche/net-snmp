#ifndef EXPEXPRESSIONCONF_H
#define EXPEXPRESSIONCONF_H

config_require(utilities/iquery);
config_require(disman/expr/expExpression);
config_require(disman/expr/expObject);

void    init_expExpressionConf(void);
void    shutdown_expExpressionConf(void);

void          parse_expression(const char *, char *);
void          parse_expETable( const char *, char *);
SNMPCallback  store_expETable;

#endif   /* EXPEXPRESSIONCONF_H */
