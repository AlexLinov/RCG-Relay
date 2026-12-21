/*
 * rcg_types.h -- C types for KerbCredIsoRemote NDR pickling.
 *
 * Hand-transcribed from rcg_KerbCredIsoRemote.idl + rcg_BaseTypes.h +
 * rcg_RemoteGuardCallIds.h.  Only the 3 call IDs we use are
 * semantically needed but all union arms must be present so the NDR
 * format string (which encodes every arm) stays in sync with memory
 * layout.
 */
#ifndef RCG_TYPES_H
#define RCG_TYPES_H

#include <windows.h>

/* ================================================================
 * From rcg_BaseTypes.h (MIDL-generated)
 * ================================================================ */

typedef struct {
    long long QuadPart;
} IUM_LARGE_INTEGER, *PIUM_LARGE_INTEGER;

typedef int IUM_BOOL;

typedef struct {
    unsigned short Length;
    unsigned short MaximumLength;
    unsigned short *Buffer;
} IUM_UNICODE_STRING, *PIUM_UNICODE_STRING;

typedef struct {
    unsigned short Length;
    unsigned short MaximumLength;
    char *Buffer;
} IUM_STRING, *PIUM_STRING;

typedef struct {
    unsigned long Length;
    unsigned char *Value;
} IUM_OCTET_STRING, *PIUM_OCTET_STRING;

/* ================================================================
 * From rcg_RemoteGuardCallIds.h (MIDL-generated)
 * ================================================================ */

typedef enum {
    RemoteCallKerbNegotiateVersion               = 0x100,
    RemoteCallKerbBuildAsReqAuthenticator         = 0x101,
    RemoteCallKerbVerifyServiceTicket             = 0x102,
    RemoteCallKerbCreateApReqAuthenticator        = 0x103,
    RemoteCallKerbDecryptApReply                  = 0x104,
    RemoteCallKerbUnpackKdcReplyBody              = 0x105,
    RemoteCallKerbComputeTgsChecksum              = 0x106,
    RemoteCallKerbBuildEncryptedAuthData          = 0x107,
    RemoteCallKerbPackApReply                     = 0x108,
    RemoteCallKerbHashS4UPreauth                  = 0x109,
    RemoteCallKerbSignS4UPreauthData              = 0x10a,
    RemoteCallKerbVerifyChecksum                  = 0x10b,
    RemoteCallKerbBuildTicketArmorKey             = 0x10c,
    RemoteCallKerbBuildExplicitArmorKey           = 0x10d,
    RemoteCallKerbVerifyFastArmoredTgsReply       = 0x10e,
    RemoteCallKerbVerifyEncryptedChallengePaData  = 0x10f,
    RemoteCallKerbBuildFastArmoredKdcRequest      = 0x110,
    RemoteCallKerbDecryptFastArmoredKerbError     = 0x111,
    RemoteCallKerbDecryptFastArmoredAsReply       = 0x112,
    RemoteCallKerbDecryptPacCredentials           = 0x113,
    RemoteCallKerbCreateECDHKeyAgreement          = 0x114,
    RemoteCallKerbCreateDHKeyAgreement            = 0x115,
    RemoteCallKerbDestroyKeyAgreement             = 0x116,
    RemoteCallKerbKeyAgreementGenerateNonce       = 0x117,
    RemoteCallKerbFinalizeKeyAgreement            = 0x118,
    RemoteCallNtlmNegotiateVersion                = 0x200,
    RemoteCallNtlmProtectCredential               = 0x201,
    RemoteCallNtlmLm20GetNtlm3ChallengeResponse  = 0x202,
    RemoteCallNtlmCalculateNtResponse             = 0x203,
    RemoteCallNtlmCalculateUserSessionKeyNt       = 0x204,
    RemoteCallNtlmCompareCredentials              = 0x205,
} RemoteGuardCallId;

/* ================================================================
 * From rcg_KerbCredIsoRemote.idl — sub-types
 * ================================================================ */

typedef long long KEY_AGREEMENT_HANDLE;

typedef struct {
    unsigned int Pdu;
    unsigned int Length;
    char *Asn1Buffer;
} KERBISO_ASN1_DATA;

typedef struct {
    short NameType;
    unsigned short NameCount;
    IUM_UNICODE_STRING *Names;
} KERBISO_INTERNAL_NAME;

typedef struct {
    int PreauthDataType;
    IUM_OCTET_STRING PreauthData;
} KERBISO_PA_DATA;

typedef struct {
    int ArmorType;
    IUM_OCTET_STRING ArmorValue;
} KERBISO_FAST_ARMOR;

typedef struct {
    IUM_UNICODE_STRING PackageName;
    unsigned int CredentialSize;
    char *Credentials;
} SECPKG_SUPPLEMENTAL_CRED_IDL, *PSECPKG_SUPPLEMENTAL_CRED_IDL;

typedef struct {
    unsigned int CredentialCount;
    SECPKG_SUPPLEMENTAL_CRED_IDL Credentials[1];
} SECPKG_SUPPLEMENTAL_CRED_ARRAY_IDL, *PSECPKG_SUPPLEMENTAL_CRED_ARRAY_IDL;

typedef struct {
    void *CredIsoObj;    /* [ignore] — always NULL over the wire */
    int KeyType;
    IUM_OCTET_STRING KeyValue;
} KERBISO_REMOTE_ENCRYPTION_KEY, *PKERBISO_REMOTE_ENCRYPTION_KEY;

/* ================================================================
 * KerbCredIsoRemoteInput — discriminated union
 * ================================================================ */

typedef struct {
    RemoteGuardCallId CallId;

    union {
        /* 0x100 */ struct {
            unsigned int MaxSupportedVersion;
        } NegotiateVersion;

        /* 0x101 */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *EncryptionKey;
            KERBISO_REMOTE_ENCRYPTION_KEY *ArmorKey;
            IUM_LARGE_INTEGER *TimeSkew;
        } BuildAsReqAuthenticator;

        /* 0x102 */ struct {
            KERBISO_ASN1_DATA *PackedTicket;
            KERBISO_REMOTE_ENCRYPTION_KEY *ServiceKey;
            IUM_LARGE_INTEGER *TimeSkew;
        } VerifyServiceTicket;

        /* 0x103 — used */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *EncryptionKey;
            unsigned int SequenceNumber;
            KERBISO_INTERNAL_NAME *ClientName;
            PIUM_UNICODE_STRING ClientRealm;
            IUM_LARGE_INTEGER *SkewTime;
            KERBISO_REMOTE_ENCRYPTION_KEY *SubKey;
            KERBISO_ASN1_DATA *AuthData;
            KERBISO_ASN1_DATA *GssChecksum;
            unsigned int KeyUsage;
        } CreateApReqAuthenticator;

        /* 0x104 */ struct {
            KERBISO_ASN1_DATA *EncryptedReply;
            KERBISO_REMOTE_ENCRYPTION_KEY *Key;
        } DecryptApReply;

        /* 0x105 — used */ struct {
            KERBISO_ASN1_DATA *EncryptedData;
            KERBISO_REMOTE_ENCRYPTION_KEY *Key;
            KERBISO_REMOTE_ENCRYPTION_KEY *StrengthenKey;
            unsigned int Pdu;
            unsigned int KeyUsage;
        } UnpackKdcReplyBody;

        /* 0x106 — used */ struct {
            KERBISO_ASN1_DATA *RequestBody;
            KERBISO_REMOTE_ENCRYPTION_KEY *Key;
            unsigned int ChecksumType;
        } ComputeTgsChecksum;

        /* 0x107 */ struct {
            unsigned int KeyUsage;
            KERBISO_REMOTE_ENCRYPTION_KEY *Key;
            KERBISO_ASN1_DATA *PlainAuthData;
        } BuildEncryptedAuthData;

        /* 0x108 */ struct {
            KERBISO_ASN1_DATA *Reply;
            KERBISO_ASN1_DATA *ReplyBody;
            KERBISO_REMOTE_ENCRYPTION_KEY *SessionKey;
        } PackApReply;

        /* 0x109 */ struct {
            KERBISO_ASN1_DATA *S4UPreauth;
            KERBISO_REMOTE_ENCRYPTION_KEY *Key;
            unsigned int ChecksumType;
        } HashS4UPreauth;

        /* 0x10a */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *Key;
            IUM_BOOL IsRequest;
            KERBISO_ASN1_DATA *UserId;
            unsigned int *ChecksumType;
        } SignS4UPreauthData;

        /* 0x10b */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *Key;
            unsigned int ChecksumType;
            unsigned int ExpectedChecksumSize;
            const char *ExpectedChecksum;
            unsigned int DataToCheckSize;
            const char *DataToCheck;
        } VerifyChecksum;

        /* 0x10c */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *SharedKey;
        } BuildTicketArmorKey;

        /* 0x10d */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *TicketSessionKey;
        } BuildExplicitArmorKey;

        /* 0x10e */ struct {
            KERBISO_ASN1_DATA *KdcRequest;
            KERBISO_ASN1_DATA *KdcReply;
            KERBISO_REMOTE_ENCRYPTION_KEY *ArmorKey;
            KERBISO_REMOTE_ENCRYPTION_KEY *ReplyKey;
        } VerifyFastArmoredTgsReply;

        /* 0x10f */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *ArmorKey;
            KERBISO_REMOTE_ENCRYPTION_KEY *UserKey;
            KERBISO_PA_DATA *PaData;
        } VerifyEncryptedChallengePaData;

        /* 0x110 */ struct {
            KEY_AGREEMENT_HANDLE KeyAgreementHandle;
            KERBISO_ASN1_DATA *KdcRequest;
            KERBISO_PA_DATA *PaTgsReqPaData;
            KERBISO_FAST_ARMOR *FastArmor;
            KERBISO_REMOTE_ENCRYPTION_KEY *ArmorKey;
        } BuildFastArmoredKdcRequest;

        /* 0x111 */ struct {
            int RequestNonce;
            KERBISO_ASN1_DATA *InputKerbError;
            KERBISO_REMOTE_ENCRYPTION_KEY *ArmorKey;
        } DecryptFastArmoredKerbError;

        /* 0x112 */ struct {
            KERBISO_ASN1_DATA *KdcRequest;
            KERBISO_ASN1_DATA *KdcReply;
            KERBISO_REMOTE_ENCRYPTION_KEY *ArmorKey;
        } DecryptFastArmoredAsReply;

        /* 0x113 */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *Key;
            unsigned int Version;
            unsigned int EncryptionType;
            unsigned int DataSize;
            char *Data;
        } DecryptPacCredentials;

        /* 0x114 */ struct {
            unsigned int KeyBitLen;
        } CreateECDHKeyAgreement;

        /* 0x115 */ struct {
            unsigned char Ignored;
        } CreateDHKeyAgreement;

        /* 0x116 */ struct {
            KEY_AGREEMENT_HANDLE KeyAgreementHandle;
        } DestroyKeyAgreement;

        /* 0x117 */ struct {
            KEY_AGREEMENT_HANDLE KeyAgreementHandle;
        } KeyAgreementGenerateNonce;

        /* 0x118 */ struct {
            KEY_AGREEMENT_HANDLE *KeyAgreementHandle;
            unsigned int KerbEType;
            unsigned int RemoteNonceLen;
            char *RemoteNonce;
            unsigned int X509PublicKeyLen;
            char *X509PublicKey;
        } FinalizeKeyAgreement;
    };
} KerbCredIsoRemoteInput, *PKerbCredIsoRemoteInput;

/* ================================================================
 * KerbCredIsoRemoteOutput — discriminated union
 * ================================================================ */

typedef struct {
    RemoteGuardCallId CallId;
    int Status;

    union {
        /* 0x100 */ struct {
            unsigned int VersionToUse;
        } NegotiateVersion;

        /* 0x101 */ struct {
            int PreauthDataType;
            IUM_OCTET_STRING PreauthData;
        } BuildAsReqAuthenticator;

        /* 0x102 */ struct {
            KERBISO_ASN1_DATA DecryptedTicket;
            int KerbProtocolError;
        } VerifyServiceTicket;

        /* 0x103 — used */ struct {
            IUM_LARGE_INTEGER AuthenticatorTime;
            KERBISO_ASN1_DATA Authenticator;
            int KerbProtocolError;
        } CreateApReqAuthenticator;

        /* 0x104 */ struct {
            KERBISO_ASN1_DATA ApReply;
        } DecryptApReply;

        /* 0x105 — used */ struct {
            int KerbProtocolError;
            KERBISO_ASN1_DATA ReplyBody;
        } UnpackKdcReplyBody;

        /* 0x106 — used */ struct {
            KERBISO_ASN1_DATA Checksum;
        } ComputeTgsChecksum;

        /* 0x107 */ struct {
            KERBISO_ASN1_DATA EncryptedAuthData;
        } BuildEncryptedAuthData;

        /* 0x108 */ struct {
            unsigned int PackedReplySize;
            char *PackedReply;
        } PackApReply;

        /* 0x109 */ struct {
            unsigned int *ChecksumSize;
            char **ChecksumValue;
        } HashS4UPreauth;

        /* 0x10a */ struct {
            int *ChecksumType;
            unsigned int *ChecksumSize;
            char **ChecksumValue;
        } SignS4UPreauthData;

        /* 0x10b */ struct {
            IUM_BOOL IsValid;
        } VerifyChecksum;

        /* 0x10c */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *SubKey;
            KERBISO_REMOTE_ENCRYPTION_KEY *ArmorKey;
        } BuildTicketArmorKey;

        /* 0x10d */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *ArmorSubKey;
            KERBISO_REMOTE_ENCRYPTION_KEY *ExplicitArmorKey;
            KERBISO_REMOTE_ENCRYPTION_KEY *SubKey;
            KERBISO_REMOTE_ENCRYPTION_KEY *ArmorKey;
        } BuildExplicitArmorKey;

        /* 0x10e */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *NewReplyKey;
            KERBISO_ASN1_DATA *ModifiedKdcReply;
            IUM_LARGE_INTEGER *KdcTime;
        } VerifyFastArmoredTgsReply;

        /* 0x10f */ struct {
            unsigned char *IsValid;
        } VerifyEncryptedChallengePaData;

        /* 0x110 */ struct {
            KERBISO_PA_DATA *FastPaDataResult;
        } BuildFastArmoredKdcRequest;

        /* 0x111 */ struct {
            KERBISO_ASN1_DATA *OutputKerbError;
            KERBISO_ASN1_DATA *FastResponse;
        } DecryptFastArmoredKerbError;

        /* 0x112 */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *StrengthenKey;
            KERBISO_ASN1_DATA *ModifiedKdcReply;
            IUM_LARGE_INTEGER *KdcTime;
        } DecryptFastArmoredAsReply;

        /* 0x113 */ struct {
            PSECPKG_SUPPLEMENTAL_CRED_ARRAY_IDL Credentials;
        } DecryptPacCredentials;

        /* 0x114 */ struct {
            KEY_AGREEMENT_HANDLE *KeyAgreementHandle;
            int *KerbErr;
            unsigned int *EncodedPubKeyLen;
            char **EncodedPubKey;
        } CreateECDHKeyAgreement;

        /* 0x115 */ struct {
            IUM_OCTET_STRING *ModulusP;
            IUM_OCTET_STRING *GeneratorG;
            IUM_OCTET_STRING *FactorQ;
            KEY_AGREEMENT_HANDLE *KeyAgreementHandle;
            int *KerbErr;
            unsigned int *LittleEndianPublicKeyLen;
            char **LittleEndianPublicKey;
        } CreateDHKeyAgreement;

        /* 0x116 */ struct {
            unsigned char Ignored;
        } DestroyKeyAgreement;

        /* 0x117 */ struct {
            unsigned int *NonceLen;
            char **Nonce;
        } KeyAgreementGenerateNonce;

        /* 0x118 */ struct {
            KERBISO_REMOTE_ENCRYPTION_KEY *SharedKey;
        } FinalizeKeyAgreement;
    };
} KerbCredIsoRemoteOutput, *PKerbCredIsoRemoteOutput;

/* MIDL_user_allocate / MIDL_user_free for NDR pickling */
void * __RPC_USER MIDL_user_allocate(size_t size);
void   __RPC_USER MIDL_user_free(void *ptr);

#endif /* RCG_TYPES_H */
