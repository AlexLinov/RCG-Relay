/*
 * bof_api.h -- Cobalt Strike BOF ABI (the universal baseline).
 *
 * Every C2 claiming CS-BOF compatibility implements these exports.
 * Nothing outside this header may be assumed to exist at runtime.
 *
 * Declared DECLSPEC_IMPORT so the compiler emits __imp_BeaconXxx, which is
 * the symbol form every COFF loader resolves.
 */
#ifndef RCG_BOF_API_H
#define RCG_BOF_API_H

#include <winsock2.h>
#include <windows.h>

/* ---- callback types (beacon.h) ---- */
#define CALLBACK_OUTPUT      0x0
#define CALLBACK_OUTPUT_OEM  0x1e
#define CALLBACK_ERROR       0x0d
#define CALLBACK_OUTPUT_UTF8 0x20

typedef struct {
    char *original; /* original buffer, kept so the loader can free it */
    char *buffer;   /* current read cursor */
    int   length;   /* bytes remaining */
    int   size;     /* total buffer size */
} datap;

typedef struct {
    char *original;
    char *buffer;
    int   length;
    int   size;
} formatp;

/* ---- argument unpacking ---- */
DECLSPEC_IMPORT void   BeaconDataParse(datap *parser, char *buffer, int size);
DECLSPEC_IMPORT int    BeaconDataInt(datap *parser);
DECLSPEC_IMPORT short  BeaconDataShort(datap *parser);
DECLSPEC_IMPORT int    BeaconDataLength(datap *parser);
DECLSPEC_IMPORT char  *BeaconDataExtract(datap *parser, int *size);

/* ---- output ---- */
DECLSPEC_IMPORT void   BeaconPrintf(int type, const char *fmt, ...);
DECLSPEC_IMPORT void   BeaconOutput(int type, const char *data, int len);

/* ---- token / context ---- */
DECLSPEC_IMPORT BOOL   BeaconIsAdmin(void);

/*
 * Deliberately NOT used by this suite: BeaconFormat*, BeaconUseToken,
 * BeaconRevertToken, BeaconSpawn*, BeaconInjec*. Support for them varies
 * between loaders. Declaring an unused __imp_ symbol costs nothing, but
 * *calling* one that a loader does not export is an instant crash, so the
 * suite stays inside the set above.
 */

#endif /* RCG_BOF_API_H */
