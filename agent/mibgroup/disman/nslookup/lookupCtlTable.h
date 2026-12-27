/*
 *Copyright(c)2004,Cisco URP imburses and Network Information Center in Beijing University of Posts and Telecommunications researches.
 *
 *All right reserved
 *
 *File Name:lookupCtlTable.h
 *File Description:The head file of lookupCtlTable.c
 *
 *Current Version:1.0
 *Author:ChenJing
 *Date:2004.8.20
 */

#ifndef LOOKUPCTLTABLE_H
#define LOOKUPCTLTABLE_H

/*
 * we may use header_complex from the header_complex module 
 */


config_require(header_complex);

#ifndef INETADDRESSTYPE_ENUMS
#define INETADDRESSTYPE_ENUMS

#define INETADDRESSTYPE_UNKNOWN  0
#define INETADDRESSTYPE_IPV4     1
#define INETADDRESSTYPE_IPV6     2
#define INETADDRESSTYPE_IPV4Z    3
#define INETADDRESSTYPE_IPV6Z    4
#define INETADDRESSTYPE_DNS     16

#endif                          /* INETADDRESSTYPE_ENUMS */

#define LOOKUP_VALID_ADDR_TYPE(val) \
    ((val) == INETADDRESSTYPE_UNKNOWN || \
     (val) == INETADDRESSTYPE_IPV4 || \
     (val) == INETADDRESSTYPE_IPV6 || \
     (val) == INETADDRESSTYPE_IPV4Z || \
     (val) == INETADDRESSTYPE_IPV6Z || \
     (val) == INETADDRESSTYPE_DNS)

    /*
     * our storage structure(s) 
     */

struct lookupTable_data {
    char           *lookupCtlOwnerIndex;        /* string */
    size_t          lookupCtlOwnerIndexLen;
    char           *lookupCtlOperationName;     /* string */
    size_t          lookupCtlOperationNameLen;
    long            lookupCtlTargetAddressType; /* integer32 */
    char           *lookupCtlTargetAddress;     /* string */
    size_t          lookupCtlTargetAddressLen;
    long            lookupCtlOperStatus;        /* integer */
    unsigned long   lookupCtlTime;      /* unsigned integer */
    long            lookupCtlRc;        /* integer32 */
    long            lookupCtlRowStatus; /* integer */
    int             storagetype;

    struct lookupResultsTable_data *ResultsTable;
};


struct lookupResultsTable_data {
    struct lookupResultsTable_data *next;
    char           *lookupCtlOwnerIndex;        /* string */
    size_t          lookupCtlOwnerIndexLen;
    char           *lookupCtlOperationName;     /* string */
    size_t          lookupCtlOperationNameLen;
    unsigned long   lookupResultsIndex;
    long            lookupResultsAddressType;
    char           *lookupResultsAddress;
    size_t          lookupResultsAddressLen;
    int             storagetype;
};

struct hostent;
struct header_complex_index;

extern struct header_complex_index *lookupCtlTableStorage;
extern struct header_complex_index *lookupResultsTableStorage;

/*
 * function declarations 
 */
void            init_lookupCtlTable(void);
void            shutdown_lookupCtlTable(void);
FindVarMethod   var_lookupCtlTable;
void            parse_lookupCtlTable(const char *, char *);
SNMPCallback    store_lookupCtlTable;
struct lookupTable_data *create_lookupTable_data(void);
int             lookupCtlTable_add(struct lookupTable_data *thedata);
int             lookupResultsTable_add(struct lookupTable_data *thedata);
int             lookupResultsTable_del(struct lookupTable_data *thedata);
struct lookupResultsTable_data *lookup_add_result(struct lookupTable_data *item,
                                                  int index, int iatype,
                                                  const void *data,
                                                  size_t data_len);
void            run_lookup(struct lookupTable_data *item);
void            lookup_record_reverse_hostent(struct lookupTable_data *item,
                                              const struct hostent *lookup);
void            lookupCtlTable_cleaner(struct header_complex_index *thestuff);
int             lookup_read_long_token(char **linep, long *val);
int             lookup_read_ulong_token(char **linep, u_long *val);

#ifndef NETSNMP_NO_WRITE_SUPPORT 
WriteMethod     write_lookupCtlTargetAddressType;
WriteMethod     write_lookupCtlTargetAddress;
WriteMethod     write_lookupCtlRowStatus;
#endif /* !NETSNMP_NO_WRITE_SUPPORT */

/*
 * column number definitions for table lookupCtlTable 
 */
#define COLUMN_LOOKUPCTLOWNERINDEX		1
#define COLUMN_LOOKUPCTLOPERATIONNAME		2
#define COLUMN_LOOKUPCTLTARGETADDRESSTYPE	3
#define COLUMN_LOOKUPCTLTARGETADDRESS		4
#define COLUMN_LOOKUPCTLOPERSTATUS		5
#define COLUMN_LOOKUPCTLTIME			6
#define COLUMN_LOOKUPCTLRC			7
#define COLUMN_LOOKUPCTLROWSTATUS		8

#endif                          /* LOOKUPMIB_H */
