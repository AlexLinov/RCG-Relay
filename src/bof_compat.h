#ifndef RCG_BOF_COMPAT_H
#define RCG_BOF_COMPAT_H

/*
 * Source-compatibility macros: map DumpGuard's original function names
 * to our DFR aliases so the ported .c files need zero body changes.
 * MUST be included AFTER all system/SDK headers (bof_dfr.h handles that).
 */

#include "bof_dfr.h"
#include "bof_output.h"

/* ---- CRT → dg_ aliases ---- */
#define malloc      dg_malloc
#define calloc      dg_calloc
#define realloc     dg_realloc
#define free        dg_free
#define memset      dg_memset
#define memcpy      dg_memcpy
#define memcmp      dg_memcmp
#define strlen      dg_strlen
#define wcslen      dg_wcslen
#define wcsncmp     dg_wcsncmp
#define strncmp     dg_strncmp
#define strchr      dg_strchr
#define wcsrchr     dg_wcsrchr
#define toupper     dg_toupper
#define tolower     dg_tolower
#define rand        dg_rand
#define srand       dg_srand
#define swprintf_s  dg_swprintf_s
#define sprintf_s   dg_sprintf_s
#define strcpy_s    dg_strcpy_s
#define strcat_s    dg_strcat_s
#define wcscpy_s    dg_wcscpy_s

/* ---- KERNEL32 string functions → CRT aliases ---- */
#define lstrlenW        dg_wcslen

/* ---- I/O → BOF output ---- */
#define printf(...)  bof_print(__VA_ARGS__)
#define puts(s)      bof_print("%s\n", (s))

/* ---- byteswap intrinsics (unavailable under -ffreestanding) ---- */
#define _byteswap_ushort(x) __builtin_bswap16(x)
#define _byteswap_ulong(x)  __builtin_bswap32(x)
#define _byteswap_uint64(x) __builtin_bswap64(x)

/* ---- Win32 API → DFR underscore aliases ---- */
#define LsaConnectUntrusted         LsaConnectUntrusted_
#define LsaLookupAuthenticationPackage LsaLookupAuthenticationPackage_
#define LsaCallAuthenticationPackage LsaCallAuthenticationPackage_
#define LsaDeregisterLogonProcess   LsaDeregisterLogonProcess_
#define LsaFreeReturnBuffer         LsaFreeReturnBuffer_
#define LsaNtStatusToWinError       LsaNtStatusToWinError_
#define OpenProcessToken            OpenProcessToken_
#define ImpersonateLoggedOnUser     ImpersonateLoggedOnUser_
#define RevertToSelf                RevertToSelf_
#define GetTokenInformation         GetTokenInformation_
#define CloseHandle                 CloseHandle_
#define OpenProcess                 OpenProcess_
#define GetLastError                GetLastError_
#define LocalAlloc                  LocalAlloc_
#define LocalFree                   LocalFree_
#define GetSystemTime               GetSystemTime_
#define CreateToolhelp32Snapshot    CreateToolhelp32Snapshot_
#define Process32FirstW             Process32FirstW_
#define Process32NextW              Process32NextW_

/* SSPI */
#define AcquireCredentialsHandleA   AcquireCredentialsHandleA_
#define InitializeSecurityContextA  InitializeSecurityContextA_
#define DeleteSecurityContext        DeleteSecurityContext_
#define FreeCredentialsHandle        FreeCredentialsHandle_
#define FreeContextBuffer            FreeContextBuffer_
#define GetUserNameExW               GetUserNameExW_

/* crypt32 */
#define CertCreateCertificateContext  CertCreateCertificateContext_
#define CertFreeCertificateContext    CertFreeCertificateContext_

/* bcrypt */
#define BCryptOpenAlgorithmProvider  BCryptOpenAlgorithmProvider_
#define BCryptGetProperty            BCryptGetProperty_
#define BCryptCreateHash             BCryptCreateHash_
#define BCryptHashData               BCryptHashData_
#define BCryptFinishHash             BCryptFinishHash_
#define BCryptDestroyHash            BCryptDestroyHash_
#define BCryptCloseAlgorithmProvider BCryptCloseAlgorithmProvider_

/* ws2_32 */
#define WSAStartup      WSAStartup_
#define socket          socket_
#define connect         connect_
#define send            send_
#define recv            recv_
#define closesocket     closesocket_
#define htonl           htonl_
#define ntohl           ntohl_
#define getaddrinfo     getaddrinfo_
#define freeaddrinfo    freeaddrinfo_
#ifdef GetAddrInfoA
#undef GetAddrInfoA
#endif
#ifdef FreeAddrInfoA
#undef FreeAddrInfoA
#endif
#define GetAddrInfoA    getaddrinfo_
#define FreeAddrInfoA   freeaddrinfo_

/* netapi32 */
#define DsGetDcNameA    DsGetDcNameA_
#define NetApiBufferFree NetApiBufferFree_

/* cryptdll */
#define CDLocateCSystem  CDLocateCSystem_
#define CDLocateCheckSum CDLocateCheckSum_

/* ntdll — RtlInitUnicodeString inlined to avoid bare-symbol thunk that
   crashes loaders expecting __imp_LIBRARY$Function format */
static inline void _bof_RtlInitUnicodeString(PUNICODE_STRING dst, PCWSTR src) {
    if (src) {
        USHORT len = (USHORT)(dg_wcslen(src) * sizeof(WCHAR));
        dst->Length = len;
        dst->MaximumLength = len + sizeof(WCHAR);
    } else {
        dst->Length = 0;
        dst->MaximumLength = 0;
    }
    dst->Buffer = (PWSTR)src;
}
#define RtlInitUnicodeString  _bof_RtlInitUnicodeString
#define RtlNtStatusToDosError RtlNtStatusToDosError_

/* rpcrt4 */
#define MesEncodeDynBufferHandleCreate MesEncodeDynBufferHandleCreate_
#define MesBufferHandleReset    MesBufferHandleReset_
#define MesHandleFree           MesHandleFree_
#define NdrMesTypeAlignSize2    NdrMesTypeAlignSize2_
#define NdrMesTypeEncode2       NdrMesTypeEncode2_
#define NdrMesTypeDecode2       NdrMesTypeDecode2_
#define I_RpcMapWin32Status     I_RpcMapWin32Status_

/* MIDL_user_allocate/free — defined in rcg_rpc_stubs.c, not as macros */

#endif /* RCG_BOF_COMPAT_H */
