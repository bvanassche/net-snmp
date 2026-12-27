#ifndef EXPOBJECTCONF_H
#define EXPOBJECTCONF_H

config_require(utilities/iquery);
config_require(disman/expr/expObject);

void    init_expObjectConf(void);
void    shutdown_expObjectConf(void);

void          parse_expOTable(const char *, char *);
SNMPCallback  store_expOTable;

#endif   /* EXPOBJECTCONF_H */
