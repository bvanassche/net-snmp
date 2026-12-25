#ifndef IQUERY_H
#define IQUERY_H

config_belongs_in(agent_module);

#ifndef NETSNMP_TRANSPORT_CALLBACK_DOMAIN
config_error(utilities/iquery depends on the Callback transport);
#endif

void init_iquery(void);

netsnmp_session *netsnmp_iquery_user_session(      char* secName);
netsnmp_session *netsnmp_iquery_community_session( char* community, int version );
netsnmp_session *netsnmp_iquery_pdu_session(netsnmp_pdu* pdu);
netsnmp_session *netsnmp_iquery_session( char* secName,  int   version,
                                        int   secModel,  int   secLevel,
                                      u_char* engineID, size_t engIDLen);

void             netsnmp_iquery_close_session(netsnmp_session **sessp);
int              netsnmp_iquery_stage_pdu_sessions(
                                        netsnmp_agent_request_info *reqinfo,
                                        netsnmp_request_info *requests,
                                        unsigned int status_col,
                                        int create_only);
void             netsnmp_iquery_update_pdu_session(netsnmp_request_info *request,
                                                   netsnmp_session **sessp,
                                                   netsnmp_pdu *pdu,
                                                   long *flags,
                                                   long own_flag,
                                                   long no_owner_flag);
int              netsnmp_iquery_same_caller(const netsnmp_session *a,
                                            const netsnmp_session *b);
int              netsnmp_iquery_pdu_matches_session(
                                            const netsnmp_pdu *pdu,
                                            const netsnmp_session *sess);
int              netsnmp_iquery_caller_authorized(const netsnmp_pdu *pdu,
                                                  const netsnmp_session *sess,
                                                  long flags,
                                                  long def_flag,
                                                  long no_owner_flag);
char            *netsnmp_iquery_store_session(char *cptr, const char *end,
                                              const netsnmp_session *ss);
char            *netsnmp_iquery_parse_session(char *line,
                                              netsnmp_session **sessp,
                                              long *flags,
                                              long own_flag,
                                              long no_owner_flag);

#endif                          /* IQUERY_H */
