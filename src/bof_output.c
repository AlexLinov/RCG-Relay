#include "bof_output.h"
#include "bof_util.h"

#define ROW_GUTTER 2

void bof_row_begin(bof_row *r, char *buf, size_t cap)
{
    r->buf = buf;
    r->cap = cap;
    r->len = 0;
    if (cap) buf[0] = '\0';
}

void bof_row_add(bof_row *r, const char *val, size_t width)
{
    size_t vlen, i, emit;

    if (!r || !r->buf || r->cap == 0) return;
    if (!val) val = "";

    vlen = bof_strlen(val);
    emit = vlen;

    if (emit > width) emit = (width > 0) ? width - 1 : 0;

    for (i = 0; i < emit; i++) {
        if (r->len + 1 >= r->cap) goto done;
        r->buf[r->len++] = val[i];
    }

    /* truncation marker */
    if (vlen > width && width > 0) {
        if (r->len + 1 < r->cap) r->buf[r->len++] = '~';
    }

    /* pad out to the column width, then the gutter */
    for (i = (vlen > width ? width : vlen); i < width + ROW_GUTTER; i++) {
        if (r->len + 1 >= r->cap) goto done;
        r->buf[r->len++] = ' ';
    }

done:
    r->buf[(r->len < r->cap) ? r->len : r->cap - 1] = '\0';
}

const char *bof_row_cstr(const bof_row *r)
{
    return (r && r->buf) ? r->buf : "";
}
