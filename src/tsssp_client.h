#ifndef __TSSSP_CLIENT_H__
#define __TSSSP_CLIENT_H__

#include <windows.h>

#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif

#include <sspi.h>

#ifndef CREDSSP_FLAG_REDIRECT
#define CREDSSP_FLAG_REDIRECT 1
#endif

#ifndef CREDSSP_CRED_EX_VERSION
#define CREDSSP_CRED_EX_VERSION 0
#endif

#ifndef TS_SSP_NAME_A
#define TS_SSP_NAME_A "TSSSP"
#endif

typedef enum _CREDSSP_SUBMIT_TYPE {
    CredsspPasswordCreds       = 2,
    CredsspSchannelCreds       = 4,
    CredsspCertificateCreds    = 13,
    CredsspSubmitBufferBoth    = 50,
    CredsspSubmitBufferBothOld = 51,
    CredsspCredEx              = 100,
} CREDSSP_SUBMIT_TYPE;

typedef struct _CREDSSP_CRED {
    CREDSSP_SUBMIT_TYPE Type;
    PVOID pSchannelCred;
    PVOID pSpnegoCred;
} CREDSSP_CRED;

typedef struct _CREDSSP_CRED_EX {
    CREDSSP_SUBMIT_TYPE Type;
    ULONG Version;
    ULONG Flags;
    ULONG Reserved;
    CREDSSP_CRED Cred;
} CREDSSP_CRED_EX;

typedef struct _TSSSP_CLIENT_CONTEXT
{
	BOOL authenticated;
	BOOL cred_valid;
	BOOL context_valid;

	CredHandle cred;
	CtxtHandle context;

} TSSSP_CLIENT_CONTEXT;

void tsssp_client_init_context(TSSSP_CLIENT_CONTEXT* context);
void tsssp_client_free_context(TSSSP_CLIENT_CONTEXT* context);

NTSTATUS tsssp_client_acquire_credentials(TSSSP_CLIENT_CONTEXT* context);
NTSTATUS tsssp_client_initialize_security_context(TSSSP_CLIENT_CONTEXT* context, LPCSTR lpTarget, SecBufferDesc* pInput, SecBufferDesc* pOutput);

#endif
