#ifndef RCG_BOF_OUTPUT_H
#define RCG_BOF_OUTPUT_H

#include "bof_api.h"

/*
 * Output goes through BeaconPrintf with plain %s/%d only.
 *
 * Width and precision specifiers (%-18s) are deliberately avoided: loaders
 * back BeaconPrintf with whatever printf they happen to have, and the
 * narrower ones ignore field widths. Columns are therefore padded here, in
 * our own code, so a table looks identical on Cobalt Strike, Adaptix,
 * Sliver and the local test runner.
 */
#define bof_print(...) BeaconPrintf(CALLBACK_OUTPUT, __VA_ARGS__)
#define bof_error(...) BeaconPrintf(CALLBACK_ERROR, __VA_ARGS__)

typedef struct {
    char  *buf;
    size_t cap;
    size_t len;
} bof_row;

void        bof_row_begin(bof_row *r, char *buf, size_t cap);
/* Append val, space-padded to width, followed by two spaces of gutter.
 * A value longer than width is truncated to width-1 and marked with '~'. */
void        bof_row_add(bof_row *r, const char *val, size_t width);
const char *bof_row_cstr(const bof_row *r);

#endif /* RCG_BOF_OUTPUT_H */
