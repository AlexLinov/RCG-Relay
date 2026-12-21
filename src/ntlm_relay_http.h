#ifndef RCG_NTLM_RELAY_HTTP_H
#define RCG_NTLM_RELAY_HTTP_H

#include <winsock2.h>
#include <windows.h>

typedef struct _RCG_NTLM_HTTP_CONTEXT {
    SOCKET socket;
    BOOL winsock_started;
    const char *host;
    const char *path;
    unsigned short port;
} RCG_NTLM_HTTP_CONTEXT;

void rcg_ntlm_http_init(RCG_NTLM_HTTP_CONTEXT *context);
void rcg_ntlm_http_close(RCG_NTLM_HTTP_CONTEXT *context);

BOOL rcg_ntlm_http_negotiate(
    RCG_NTLM_HTTP_CONTEXT *context,
    const char *host,
    unsigned short port,
    const char *path,
    const BYTE *type1,
    ULONG type1_length,
    BYTE **type2,
    ULONG *type2_length);

BOOL rcg_ntlm_http_authenticate(
    RCG_NTLM_HTTP_CONTEXT *context,
    const BYTE *type3,
    ULONG type3_length,
    int *http_status);

#endif
