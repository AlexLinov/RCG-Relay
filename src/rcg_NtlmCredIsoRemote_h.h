#ifndef RCG_NTLMCREDISO_H_H
#define RCG_NTLMCREDISO_H_H

#include "rcg_types.h"

typedef enum {
    RemoteInvalidCredKey,
    RemoteIUMCredKey,
    RemoteDomainUserCredKey,
    RemoteLocalUserCredKey,
    RemoteExternallySuppliedCredKey
} MSV1_0_REMOTE_CREDENTIAL_KEY_TYPE;

typedef struct { BYTE Data[8];  } RCG_NT_CHALLENGE;
typedef struct { BYTE Data[24]; } RCG_NT_RESPONSE;
typedef struct { BYTE Response[16]; BYTE ChallengeFromClient[8]; }
    RCG_MSV1_0_LM3_RESPONSE;
typedef struct { BYTE Data[8];  } RCG_LM_SESSION_KEY;
typedef struct { BYTE Data[16]; } RCG_USER_SESSION_KEY;
typedef struct { BYTE Data[16]; } RCG_MSV1_0_NT_OWF_PASSWORD;
typedef struct { BYTE Data[16]; } RCG_MSV1_0_LM_OWF_PASSWORD;
typedef struct { BYTE Data[20]; } RCG_MSV1_0_SHA_OWF_PASSWORD;
typedef struct { BYTE Data[20]; } RCG_MSV1_0_REMOTE_CREDENTIAL_KEY;

typedef struct {
    char NtPasswordPresent;
    char LmPasswordPresent;
    char ShaPasswordPresent;
    MSV1_0_REMOTE_CREDENTIAL_KEY_TYPE CredentialKeyType;
    RCG_MSV1_0_REMOTE_CREDENTIAL_KEY CredentialKeySecret;
    unsigned int EncryptedSize;
    char *EncryptedSecrets;
} RCG_MSV1_0_REMOTE_ENCRYPTED_SECRETS;

typedef struct {
    char NtPasswordPresent;
    char LmPasswordPresent;
    char ShaPasswordPresent;
    MSV1_0_REMOTE_CREDENTIAL_KEY_TYPE CredentialKeyType;
    RCG_MSV1_0_REMOTE_CREDENTIAL_KEY CredentialKeySecret;
    RCG_MSV1_0_NT_OWF_PASSWORD NtOwfPassword;
    RCG_MSV1_0_LM_OWF_PASSWORD LmOwfPassword;
    RCG_MSV1_0_SHA_OWF_PASSWORD ShaOwfPassword;
} RCG_MSV1_0_REMOTE_PLAINTEXT_SECRETS;

typedef struct _NtlmCredIsoRemoteInput {
    RemoteGuardCallId CallId;
    union {
        struct { unsigned int MaxSupportedVersion; } NegotiateVersion;
        struct { RCG_MSV1_0_REMOTE_PLAINTEXT_SECRETS *Credential; }
            ProtectCredential;
        struct {
            RCG_MSV1_0_REMOTE_ENCRYPTED_SECRETS *Credential;
            IUM_UNICODE_STRING *UserName;
            IUM_UNICODE_STRING *LogonDomainName;
            IUM_UNICODE_STRING *ServerName;
            BYTE ChallengeToClient[8];
        } Lm20GetNtlm3ChallengeResponse;
        struct {
            RCG_NT_CHALLENGE *NtChallenge;
            RCG_MSV1_0_REMOTE_ENCRYPTED_SECRETS *Credential;
        } CalculateNtResponse;
        struct {
            RCG_NT_RESPONSE *NtResponse;
            RCG_MSV1_0_REMOTE_ENCRYPTED_SECRETS *Credential;
        } CalculateUserSessionKeyNt;
        struct {
            RCG_MSV1_0_REMOTE_ENCRYPTED_SECRETS *LhsCredential;
            RCG_MSV1_0_REMOTE_ENCRYPTED_SECRETS *RhsCredential;
        } CompareCredentials;
    };
} NtlmCredIsoRemoteInput, *PNtlmCredIsoRemoteInput;

typedef struct _NtlmCredIsoRemoteOutput {
    RemoteGuardCallId CallId;
    int Status;
    union {
        struct { unsigned int VersionToUse; } NegotiateVersion;
        struct { RCG_MSV1_0_REMOTE_ENCRYPTED_SECRETS Credential; }
            ProtectCredential;
        struct {
            unsigned short Ntlm3ResponseLength;
            char *Ntlm3Response;
            RCG_MSV1_0_LM3_RESPONSE Lm3Response;
            RCG_USER_SESSION_KEY UserSessionKey;
            RCG_LM_SESSION_KEY LmSessionKey;
        } Lm20GetNtlm3ChallengeResponse;
        struct { RCG_NT_RESPONSE NtResponse; } CalculateNtResponse;
        struct { RCG_USER_SESSION_KEY UserSessionKey; }
            CalculateUserSessionKeyNt;
        struct {
            IUM_BOOL AreNtOwfsEqual;
            IUM_BOOL AreLmOwfsEqual;
            IUM_BOOL AreShaOwfsEqual;
        } CompareCredentials;
    };
} NtlmCredIsoRemoteOutput, *PNtlmCredIsoRemoteOutput;

size_t PNtlmCredIsoRemoteInput_AlignSize(
    handle_t handle, PNtlmCredIsoRemoteInput *value);
void PNtlmCredIsoRemoteInput_Encode(
    handle_t handle, PNtlmCredIsoRemoteInput *value);
void PNtlmCredIsoRemoteInput_Decode(
    handle_t handle, PNtlmCredIsoRemoteInput *value);
size_t PNtlmCredIsoRemoteOutput_AlignSize(
    handle_t handle, PNtlmCredIsoRemoteOutput *value);
void PNtlmCredIsoRemoteOutput_Encode(
    handle_t handle, PNtlmCredIsoRemoteOutput *value);
void PNtlmCredIsoRemoteOutput_Decode(
    handle_t handle, PNtlmCredIsoRemoteOutput *value);

#endif
