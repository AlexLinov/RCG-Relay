/*
 * bof_dfr.h -- Dynamic Function Resolution declarations.
 *
 * A BOF cannot link against import libraries. Instead it references
 * undefined symbols named LIBRARY$Function; the COFF loader splits on '$',
 * LoadLibrary's the left half and GetProcAddress's the right half.
 *
 * The DFR macro takes the prototype straight from the Windows SDK headers
 * via __typeof__, so the declaration can never drift from the real
 * signature. That matters most on x86, where the calling convention
 * (stdcall vs cdecl) is part of the type and a mismatch silently corrupts
 * the stack.
 *
 * Unused declarations cost nothing: GCC only emits a symbol for a function
 * that is actually referenced.
 */
#ifndef RCG_BOF_DFR_H
#define RCG_BOF_DFR_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <ntsecapi.h>
#include <wtsapi32.h>
#include <tlhelp32.h>
#include <dsgetdc.h>
#include <lm.h>

#define SECURITY_WIN32
#include <security.h>
#include <secext.h>
#include <midles.h>
#include <rpcdcep.h>
#include <bcrypt.h>
#include <wincrypt.h>

#define DFR(lib, fn) DECLSPEC_IMPORT __typeof__(fn) lib##$##fn

/* DFR_MANUAL: for functions not in SDK headers or with wrong prototypes.
 * Declares the import directly with the given calling convention + signature. */
#define DFR_MANUAL(lib, fn, ret, cc, ...) \
    DECLSPEC_IMPORT ret (cc lib##$##fn)(__VA_ARGS__)

/* ---- secur32: LSA logon session enumeration ---- */
DFR(SECUR32, LsaEnumerateLogonSessions);
DFR(SECUR32, LsaGetLogonSessionData);
DFR(SECUR32, LsaFreeReturnBuffer);

/* ---- secur32: LSA authentication package calls ---- */
DFR(SECUR32, LsaConnectUntrusted);
DFR(SECUR32, LsaLookupAuthenticationPackage);
DFR(SECUR32, LsaCallAuthenticationPackage);
DFR(SECUR32, LsaDeregisterLogonProcess);

/* ---- advapi32 ---- */
DFR(ADVAPI32, LsaNtStatusToWinError);
DFR(ADVAPI32, OpenProcessToken);
DFR(ADVAPI32, OpenThreadToken);
DFR(ADVAPI32, SetThreadToken);
DFR(ADVAPI32, AdjustTokenPrivileges);
DFR(ADVAPI32, LookupPrivilegeValueW);
DFR(ADVAPI32, ImpersonateLoggedOnUser);
DFR(ADVAPI32, RevertToSelf);
DFR(ADVAPI32, GetTokenInformation);
DFR(ADVAPI32, EqualSid);

/* ---- wtsapi32: terminal services session decoration ---- */
DFR(WTSAPI32, WTSEnumerateSessionsW);
DFR(WTSAPI32, WTSFreeMemory);

/* ---- kernel32 ---- */
DFR(KERNEL32, GetLastError);
DFR(KERNEL32, GetComputerNameW);
DFR(KERNEL32, OpenProcess);
DFR(KERNEL32, CloseHandle);
DFR(KERNEL32, CreateToolhelp32Snapshot);
DFR(KERNEL32, Process32FirstW);
DFR(KERNEL32, Process32NextW);
DFR(KERNEL32, LocalAlloc);
DFR(KERNEL32, LocalFree);
DFR(KERNEL32, GetSystemTime);

/* ---- secur32/sspicli: SSPI (rcg_tgs TSSSP client) ---- */
DFR(SECUR32, AcquireCredentialsHandleA);
DFR(SECUR32, InitializeSecurityContextA);
DFR(SECUR32, DeleteSecurityContext);
DFR(SECUR32, FreeCredentialsHandle);
DFR(SECUR32, FreeContextBuffer);
DFR(SECUR32, GetUserNameExW);

/* ---- rpcrt4: NDR type pickling (rcg_tgs RDPEAR) ---- */
DFR(RPCRT4, MesEncodeDynBufferHandleCreate);
DFR(RPCRT4, MesBufferHandleReset);
DFR(RPCRT4, MesHandleFree);
DFR(RPCRT4, NdrMesTypeAlignSize2);
DFR(RPCRT4, NdrMesTypeEncode2);
DFR(RPCRT4, NdrMesTypeDecode2);
DFR(RPCRT4, I_RpcMapWin32Status);

/* ---- crypt32: certificate handling (rcg_tgs TSSSP server) ---- */
DFR(CRYPT32, CertCreateCertificateContext);
DFR(CRYPT32, CertFreeCertificateContext);

/* ---- bcrypt: SHA256 binding hash (rcg_tgs CredSSP) ---- */
DFR(BCRYPT, BCryptOpenAlgorithmProvider);
DFR(BCRYPT, BCryptGetProperty);
DFR(BCRYPT, BCryptCreateHash);
DFR(BCRYPT, BCryptHashData);
DFR(BCRYPT, BCryptFinishHash);
DFR(BCRYPT, BCryptDestroyHash);
DFR(BCRYPT, BCryptCloseAlgorithmProvider);

/* ---- ws2_32: KDC network communication (rcg_tgs) ---- */
DFR(WS2_32, WSAStartup);
DFR(WS2_32, WSACleanup);
DFR(WS2_32, socket);
DFR(WS2_32, connect);
DFR(WS2_32, send);
DFR(WS2_32, recv);
DFR(WS2_32, closesocket);
DFR(WS2_32, setsockopt);
DFR(WS2_32, htonl);
DFR(WS2_32, ntohl);
DFR(WS2_32, getaddrinfo);
DFR(WS2_32, freeaddrinfo);

/* ---- netapi32: DC discovery (rcg_tgs) ---- */
DFR(NETAPI32, DsGetDcNameA);
DFR(NETAPI32, NetApiBufferFree);

/* ---- cryptdll: Kerberos crypto engines (rcg_tgs) ---- */
DFR_MANUAL(CRYPTDLL, CDLocateCSystem,  NTSTATUS, WINAPI, int, void**);
DFR_MANUAL(CRYPTDLL, CDLocateCheckSum, NTSTATUS, WINAPI, int, void**);

/* ---- ntdll ---- */
DFR_MANUAL(NTDLL, RtlInitUnicodeString, void, WINAPI, PUNICODE_STRING, PCWSTR);
DFR_MANUAL(NTDLL, RtlNtStatusToDosError, ULONG, WINAPI, NTSTATUS);

/* ---- msvcrt: heap for large dynamic allocations (rcg_tgs) ---- */
DFR_MANUAL(MSVCRT, malloc,   void*, __cdecl, size_t);
DFR_MANUAL(MSVCRT, calloc,   void*, __cdecl, size_t, size_t);
DFR_MANUAL(MSVCRT, realloc,  void*, __cdecl, void*, size_t);
DFR_MANUAL(MSVCRT, free,     void,  __cdecl, void*);
DFR_MANUAL(MSVCRT, memset,   void*, __cdecl, void*, int, size_t);
DFR_MANUAL(MSVCRT, memcpy,   void*, __cdecl, void*, const void*, size_t);
DFR_MANUAL(MSVCRT, memcmp,   int,   __cdecl, const void*, const void*, size_t);
DFR_MANUAL(MSVCRT, strlen,   size_t,__cdecl, const char*);
DFR_MANUAL(MSVCRT, wcslen,   size_t,__cdecl, const wchar_t*);
DFR_MANUAL(MSVCRT, wcsncmp,  int,   __cdecl, const wchar_t*, const wchar_t*, size_t);
DFR_MANUAL(MSVCRT, strncmp,  int,   __cdecl, const char*, const char*, size_t);
DFR_MANUAL(MSVCRT, strchr,   char*, __cdecl, const char*, int);
DFR_MANUAL(MSVCRT, wcsrchr,  wchar_t*, __cdecl, const wchar_t*, wchar_t);
DFR_MANUAL(MSVCRT, toupper,  int,   __cdecl, int);
DFR_MANUAL(MSVCRT, tolower,  int,   __cdecl, int);
DFR_MANUAL(MSVCRT, rand,     int,   __cdecl);
DFR_MANUAL(MSVCRT, srand,    void,  __cdecl, unsigned int);
DFR_MANUAL(MSVCRT, swprintf_s, int, __cdecl, wchar_t*, size_t, const wchar_t*, ...);
DFR_MANUAL(MSVCRT, sprintf_s,  int, __cdecl, char*, size_t, const char*, ...);
DFR_MANUAL(MSVCRT, strcpy_s,   int, __cdecl, char*, size_t, const char*);
DFR_MANUAL(MSVCRT, strcat_s,   int, __cdecl, char*, size_t, const char*);
DFR_MANUAL(MSVCRT, wcscpy_s,   int, __cdecl, wchar_t*, size_t, const wchar_t*);

/* ---- msasn1: ASN.1 runtime (rcg_tgs) ---- */
DFR_MANUAL(MSASN1, ASN1_CreateModule, void*, WINAPI, unsigned int, unsigned int, unsigned int, unsigned int, void*, void*, void*, void*, unsigned int);
DFR_MANUAL(MSASN1, ASN1_CloseModule, void, WINAPI, void*);
DFR_MANUAL(MSASN1, ASN1_CreateEncoder, int, WINAPI, void*, void**, void*, unsigned int, void*);
DFR_MANUAL(MSASN1, ASN1_CloseEncoder, void, WINAPI, void*);
DFR_MANUAL(MSASN1, ASN1_CreateDecoder, int, WINAPI, void*, void**, void*, unsigned int, void*);
DFR_MANUAL(MSASN1, ASN1_CloseDecoder, void, WINAPI, void*);
DFR_MANUAL(MSASN1, ASN1_Encode, int, WINAPI, void*, void*, unsigned int, unsigned int, void*, unsigned int);
DFR_MANUAL(MSASN1, ASN1_Decode, int, WINAPI, void*, void**, unsigned int, unsigned int, void*, unsigned int);
DFR_MANUAL(MSASN1, ASN1_FreeEncoded, void, WINAPI, void*, void*);
DFR_MANUAL(MSASN1, ASN1_FreeDecoded, void, WINAPI, void*, void*, unsigned int);

/* ===================================================================
 * Short aliases — same scheme as above.
 * =================================================================== */

/* ---- existing (rcg_enum, rcg_ntlm) ---- */
#define LsaEnumerateLogonSessions_ SECUR32$LsaEnumerateLogonSessions
#define LsaGetLogonSessionData_    SECUR32$LsaGetLogonSessionData
#define LsaFreeReturnBuffer_       SECUR32$LsaFreeReturnBuffer
#define LsaConnectUntrusted_       SECUR32$LsaConnectUntrusted
#define LsaLookupAuthenticationPackage_ SECUR32$LsaLookupAuthenticationPackage
#define LsaCallAuthenticationPackage_   SECUR32$LsaCallAuthenticationPackage
#define LsaDeregisterLogonProcess_ SECUR32$LsaDeregisterLogonProcess
#define LsaNtStatusToWinError_     ADVAPI32$LsaNtStatusToWinError
#define WTSEnumerateSessionsW_     WTSAPI32$WTSEnumerateSessionsW
#define WTSFreeMemory_             WTSAPI32$WTSFreeMemory
#define OpenProcessToken_          ADVAPI32$OpenProcessToken
#define OpenThreadToken_           ADVAPI32$OpenThreadToken
#define SetThreadToken_            ADVAPI32$SetThreadToken
#define AdjustTokenPrivileges_     ADVAPI32$AdjustTokenPrivileges
#define LookupPrivilegeValueW_     ADVAPI32$LookupPrivilegeValueW
#define ImpersonateLoggedOnUser_   ADVAPI32$ImpersonateLoggedOnUser
#define RevertToSelf_              ADVAPI32$RevertToSelf
#define GetTokenInformation_       ADVAPI32$GetTokenInformation
#define EqualSid_                  ADVAPI32$EqualSid
#define GetLastError_              KERNEL32$GetLastError
#define GetComputerNameW_          KERNEL32$GetComputerNameW
#define OpenProcess_               KERNEL32$OpenProcess
#define CloseHandle_               KERNEL32$CloseHandle
#define CreateToolhelp32Snapshot_  KERNEL32$CreateToolhelp32Snapshot
#define Process32FirstW_           KERNEL32$Process32FirstW
#define Process32NextW_            KERNEL32$Process32NextW
/* ---- kernel32 (rcg_tgs additions) ---- */
#define LocalAlloc_                KERNEL32$LocalAlloc
#define LocalFree_                 KERNEL32$LocalFree
#define GetSystemTime_             KERNEL32$GetSystemTime

/* ---- SSPI (rcg_tgs) ---- */
#define AcquireCredentialsHandleA_ SECUR32$AcquireCredentialsHandleA
#define InitializeSecurityContextA_ SECUR32$InitializeSecurityContextA
#define DeleteSecurityContext_     SECUR32$DeleteSecurityContext
#define FreeCredentialsHandle_     SECUR32$FreeCredentialsHandle
#define FreeContextBuffer_         SECUR32$FreeContextBuffer
#define GetUserNameExW_            SECUR32$GetUserNameExW

/* ---- rpcrt4 (rcg_tgs) ---- */
#define MesEncodeDynBufferHandleCreate_ RPCRT4$MesEncodeDynBufferHandleCreate
#define MesBufferHandleReset_      RPCRT4$MesBufferHandleReset
#define MesHandleFree_             RPCRT4$MesHandleFree
#define NdrMesTypeAlignSize2_      RPCRT4$NdrMesTypeAlignSize2
#define NdrMesTypeEncode2_         RPCRT4$NdrMesTypeEncode2
#define NdrMesTypeDecode2_         RPCRT4$NdrMesTypeDecode2
#define I_RpcMapWin32Status_       RPCRT4$I_RpcMapWin32Status

/* ---- crypt32 (rcg_tgs) ---- */
#define CertCreateCertificateContext_ CRYPT32$CertCreateCertificateContext
#define CertFreeCertificateContext_   CRYPT32$CertFreeCertificateContext

/* ---- bcrypt (rcg_tgs) ---- */
#define BCryptOpenAlgorithmProvider_ BCRYPT$BCryptOpenAlgorithmProvider
#define BCryptGetProperty_         BCRYPT$BCryptGetProperty
#define BCryptCreateHash_          BCRYPT$BCryptCreateHash
#define BCryptHashData_            BCRYPT$BCryptHashData
#define BCryptFinishHash_          BCRYPT$BCryptFinishHash
#define BCryptDestroyHash_         BCRYPT$BCryptDestroyHash
#define BCryptCloseAlgorithmProvider_ BCRYPT$BCryptCloseAlgorithmProvider

/* ---- ws2_32 (rcg_tgs) ---- */
#define WSAStartup_                WS2_32$WSAStartup
#define WSACleanup_                WS2_32$WSACleanup
#define socket_                    WS2_32$socket
#define connect_                   WS2_32$connect
#define send_                      WS2_32$send
#define recv_                      WS2_32$recv
#define closesocket_               WS2_32$closesocket
#define setsockopt_                WS2_32$setsockopt
#define htonl_                     WS2_32$htonl
#define ntohl_                     WS2_32$ntohl
#define getaddrinfo_               WS2_32$getaddrinfo
#define freeaddrinfo_              WS2_32$freeaddrinfo

/* ---- netapi32 (rcg_tgs) ---- */
#define DsGetDcNameA_              NETAPI32$DsGetDcNameA
#define NetApiBufferFree_          NETAPI32$NetApiBufferFree

/* ---- cryptdll (rcg_tgs) ---- */
#define CDLocateCSystem_           CRYPTDLL$CDLocateCSystem
#define CDLocateCheckSum_          CRYPTDLL$CDLocateCheckSum

/* ---- ntdll ---- */
#define RtlInitUnicodeString_      NTDLL$RtlInitUnicodeString
#define RtlNtStatusToDosError_     NTDLL$RtlNtStatusToDosError

/* ---- msvcrt heap (rcg_tgs — too much dynamic alloc for bump allocator) ---- */
#define dg_malloc                  MSVCRT$malloc
#define dg_calloc                  MSVCRT$calloc
#define dg_realloc                 MSVCRT$realloc
#define dg_free                    MSVCRT$free
#define dg_memset                  MSVCRT$memset
#define dg_memcpy                  MSVCRT$memcpy
#define dg_memcmp                  MSVCRT$memcmp
#define dg_strlen                  MSVCRT$strlen
#define dg_wcslen                  MSVCRT$wcslen
#define dg_wcsncmp                 MSVCRT$wcsncmp
#define dg_strncmp                 MSVCRT$strncmp
#define dg_strchr                  MSVCRT$strchr
#define dg_wcsrchr                 MSVCRT$wcsrchr
#define dg_toupper                 MSVCRT$toupper
#define dg_tolower                 MSVCRT$tolower
#define dg_rand                    MSVCRT$rand
#define dg_srand                   MSVCRT$srand
#define dg_swprintf_s              MSVCRT$swprintf_s
#define dg_sprintf_s               MSVCRT$sprintf_s
#define dg_strcpy_s                MSVCRT$strcpy_s
#define dg_strcat_s                MSVCRT$strcat_s
#define dg_wcscpy_s                MSVCRT$wcscpy_s

/* ---- msasn1 (rcg_tgs) ---- */
#define ASN1_CreateModule_         MSASN1$ASN1_CreateModule
#define ASN1_CloseModule_          MSASN1$ASN1_CloseModule
#define ASN1_CreateEncoder_        MSASN1$ASN1_CreateEncoder
#define ASN1_CloseEncoder_         MSASN1$ASN1_CloseEncoder
#define ASN1_CreateDecoder_        MSASN1$ASN1_CreateDecoder
#define ASN1_CloseDecoder_         MSASN1$ASN1_CloseDecoder
#define ASN1_Encode_               MSASN1$ASN1_Encode
#define ASN1_Decode_               MSASN1$ASN1_Decode
#define ASN1_FreeEncoded_          MSASN1$ASN1_FreeEncoded
#define ASN1_FreeDecoded_          MSASN1$ASN1_FreeDecoded

#endif /* RCG_BOF_DFR_H */
