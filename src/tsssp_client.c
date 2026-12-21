#include "bof_util.h"
#include "bof_compat.h"
#include "tsssp_client.h"


void tsssp_client_init_context(TSSSP_CLIENT_CONTEXT* context)
{
	memset(context, 0, sizeof(TSSSP_CLIENT_CONTEXT));

	context->authenticated = FALSE;
	context->cred_valid = FALSE;
	context->context_valid = FALSE;
	SecInvalidateHandle(&context->cred);
	SecInvalidateHandle(&context->context);
}

void tsssp_client_free_context(TSSSP_CLIENT_CONTEXT* context)
{
	if (context->context_valid)
	{
		DeleteSecurityContext(&context->context);
		SecInvalidateHandle(&context->context);
		context->context_valid = FALSE;
	}

	if (context->cred_valid)
	{
		FreeCredentialsHandle(&context->cred);
		SecInvalidateHandle(&context->cred);
		context->cred_valid = FALSE;
	}

	bof_secure_zero(context, sizeof(*context));
}

NTSTATUS tsssp_client_acquire_credentials(TSSSP_CLIENT_CONTEXT* context)
{
	CREDSSP_CRED_EX cred_ex;
	memset(&cred_ex, 0, sizeof(cred_ex));

	cred_ex.Type = CredsspCredEx;
	cred_ex.Version = CREDSSP_CRED_EX_VERSION;
	cred_ex.Flags = CREDSSP_FLAG_REDIRECT;
	cred_ex.Cred.Type = CredsspSubmitBufferBoth;

	NTSTATUS status = AcquireCredentialsHandleA(NULL, (LPSTR)TS_SSP_NAME_A,
		SECPKG_CRED_OUTBOUND, NULL, &cred_ex, NULL, NULL, &context->cred, NULL);

	if (status == SEC_E_OK)
		context->cred_valid = TRUE;
	else
	{
		SecInvalidateHandle(&context->cred);
	}

	return status;
}

NTSTATUS tsssp_client_initialize_security_context(TSSSP_CLIENT_CONTEXT* context, LPCSTR lpTarget, SecBufferDesc* pInput, SecBufferDesc* pOutput)
{
	TimeStamp ctx_expiry;
	memset(&ctx_expiry, 0, sizeof(ctx_expiry));

	ULONG ctx_attr = 0;

	NTSTATUS status = 0;

	if (!context->context_valid)
	{
		status = InitializeSecurityContextA(&context->cred, NULL, (LPSTR)lpTarget, ISC_REQ_ALLOCATE_MEMORY, 
			0, SECURITY_NATIVE_DREP, NULL, 0, &context->context, pOutput, &ctx_attr, &ctx_expiry);
	}
	else
	{
		status = InitializeSecurityContextA(&context->cred, &context->context, (LPSTR)lpTarget, ISC_REQ_ALLOCATE_MEMORY, 
			0, SECURITY_NATIVE_DREP, pInput, 0, &context->context, pOutput, &ctx_attr, &ctx_expiry);
	}

	if (status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED)
		context->context_valid = TRUE;

	if (status == SEC_E_OK)
		context->authenticated = TRUE;

	return status;
}
