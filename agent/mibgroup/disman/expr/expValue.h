
#ifndef EXPVALUE_H
#define EXPVALUE_H

config_require(disman/expr/expExpression);
config_require(disman/expr/expObject);

#include "disman/expr/expExpression.h"

void              init_expValue(void);
netsnmp_variable_list *
expValue_evaluateExpression( struct expExpression *exp,
                             oid *suffix, size_t suffix_len );

#endif                          /* EXPVALUE_H */
