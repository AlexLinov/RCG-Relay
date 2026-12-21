#ifndef RCG_BOF_UTIL_H
#define RCG_BOF_UTIL_H

#include <winsock2.h>
#include <windows.h>

/*
 * Freestanding replacements. These are non-static and unprefixed on purpose:
 * GCC emits implicit calls to memcpy/memset for struct assignment and array
 * initialisation no matter how many -fno-builtin flags are passed, and with
 * -nostdlib there is nothing to satisfy them. Defining them here keeps the
 * final object free of unresolved CRT imports.
 */
void *memcpy(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int   memcmp(const void *a, const void *b, size_t n);

/* Volatile writes prevent the compiler from removing secret cleanup. */
void bof_secure_zero(void *dst, size_t n);

size_t bof_strlen(const char *s);
size_t bof_wcslen(const wchar_t *s);

/*
 * Narrow a counted UTF-16 run into ASCII, replacing anything non-printable
 * with '.'. Always NUL-terminates within cap.
 *
 * This exists because BeaconPrintf's %S handling is not portable: loaders
 * back it with different printf implementations and some drop wide strings
 * entirely. Converting up front and only ever passing %s keeps output
 * identical on every C2.
 *
 * wchars is a COUNT OF CHARACTERS, not bytes -- LSA_UNICODE_STRING.Length
 * is in bytes, so divide by sizeof(wchar_t) at the call site.
 */
void bof_wstr_to_ascii(char *out, size_t cap, const wchar_t *in, size_t wchars);

/* Format a LUID as the suite's canonical 0xHIGH:0xLOW form. */
void bof_luid_format(char *out, size_t cap, LUID luid);

/* Lowercase hex encode. Needs cap >= 2*n + 1. */
void bof_hex_encode(char *out, size_t cap, const unsigned char *in, size_t n);

/* Unsigned long to decimal string. */
void bof_uint_to_str(char *out, size_t cap, unsigned long val);

/* Parse "0xHIGH:0xLOW" into a LUID. Returns 1 on success, 0 on failure. */
int bof_luid_parse(LUID *luid, const char *s);

/* Decode hex string into bytes. Returns bytes decoded, or -1 on error.
 * Stops at the first non-hex character, so NUL terminators are safe. */
int bof_hex_decode(unsigned char *out, size_t cap,
                   const char *hex, size_t hexlen);

#endif /* RCG_BOF_UTIL_H */
