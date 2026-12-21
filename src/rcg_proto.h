/*
 * rcg_proto.h -- MSV1_0 structures for LsaCallAuthenticationPackage.
 *
 * These structures are not in public SDK headers.  Transcribed from
 * DumpGuard's main.c (which mirrors the internal ntsecapi definitions)
 * and cross-checked against Microsoft documentation.
 */
#ifndef RCG_PROTO_H
#define RCG_PROTO_H

#include <windows.h>
#include <ntsecapi.h>

/* ---- GCR parameter control flags ---- */
#define RCG_USE_PRIMARY_PASSWORD            0x01
#define RCG_RETURN_PRIMARY_USERNAME         0x02
#define RCG_RETURN_PRIMARY_LOGON_DOMAINNAME 0x04
#define RCG_RETURN_NON_NT_USER_SESSION_KEY  0x08
#define RCG_GENERATE_CLIENT_CHALLENGE       0x10
#define RCG_GCR_NTLM3_PARMS                0x20
#define RCG_GCR_TARGET_INFO                 0x40
#define RCG_GCR_ALLOW_NTLM                  0x100
#define RCG_GCR_USE_OWF_PASSWORD            0x800
#define RCG_GCR_ALLOW_LM                    0x1000
#define RCG_GCR_VSM_PROTECTED_PASSWORD      0x4000

/* ---- MSV1_0 challenge/response request ---- */
typedef struct {
    MSV1_0_PROTOCOL_MESSAGE_TYPE MessageType;
    ULONG  ParameterControl;
    LUID   LogonId;
    UNICODE_STRING Password;
    UCHAR  ChallengeToClient[MSV1_0_CHALLENGE_LENGTH];
    UNICODE_STRING UserName;
    UNICODE_STRING LogonDomainName;
    UNICODE_STRING ServerName;
} RCG_GETCHALLENRESP_REQUEST;

/* ---- MSV1_0 challenge/response response ---- */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char  *Buffer;
} RCG_ANSI_STRING;

typedef struct {
    MSV1_0_PROTOCOL_MESSAGE_TYPE MessageType;
    RCG_ANSI_STRING CaseSensitiveChallengeResponse;
    RCG_ANSI_STRING CaseInsensitiveChallengeResponse;
    UNICODE_STRING  UserName;
    UNICODE_STRING  LogonDomainName;
    UCHAR UserSessionKey[MSV1_0_USER_SESSION_KEY_LENGTH];
    UCHAR LanmanSessionKey[MSV1_0_LANMAN_SESSION_KEY_LENGTH];
} RCG_GETCHALLENRESP_RESPONSE;

#endif /* RCG_PROTO_H */
