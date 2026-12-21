/*
 * bof_impersonate.h -- Cross-session SYSTEM token impersonation.
 *
 * Many credential-access LSA calls require SeTcbPrivilege, which only
 * SYSTEM holds.  bof_impersonate_system() steals a SYSTEM token from
 * winlogon.exe so an elevated Administrator can make those calls.
 */
#ifndef RCG_BOF_IMPERSONATE_H
#define RCG_BOF_IMPERSONATE_H

#include <winsock2.h>
#include <windows.h>

/* Impersonate SYSTEM by stealing winlogon.exe's token.
 * Returns 1 on success, 0 on failure.
 * Requires the caller to hold SeDebugPrivilege (elevated admin). */
typedef struct {
    HANDLE prior_token;
    int active;
} BOF_IMPERSONATION;

int  bof_impersonate_system(BOF_IMPERSONATION *state);

/* Save the current thread token, then impersonate the supplied token. */
int  bof_impersonate_token(HANDLE token, BOF_IMPERSONATION *state);

/* Restore the exact prior thread token, or remove impersonation if there
 * was none. Returns 0 if restoration fails, leaving state available to retry. */
int bof_revert(BOF_IMPERSONATION *state);

#endif /* RCG_BOF_IMPERSONATE_H */
