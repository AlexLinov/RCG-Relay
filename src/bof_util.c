#include "bof_util.h"

void *memcpy(void *dst, const void *src, size_t n)
{
    unsigned char       *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
    return dst;
}

void *memset(void *dst, int c, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    while (n--) *d++ = (unsigned char)c;
    return dst;
}

void bof_secure_zero(void *dst, size_t n)
{
    volatile unsigned char *p = (volatile unsigned char *)dst;
    while (n--) *p++ = 0;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    while (n--) {
        if (*x != *y) return (int)*x - (int)*y;
        x++; y++;
    }
    return 0;
}

size_t bof_strlen(const char *s)
{
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

size_t bof_wcslen(const wchar_t *s)
{
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

void bof_wstr_to_ascii(char *out, size_t cap, const wchar_t *in, size_t wchars)
{
    size_t i = 0;

    if (!out || cap == 0) return;
    if (!in) { out[0] = '\0'; return; }

    for (; i < wchars && i + 1 < cap; i++) {
        wchar_t w = in[i];
        if (w == 0) break;
        out[i] = (w >= 0x20 && w < 0x7f) ? (char)w : '.';
    }
    out[i] = '\0';
}

void bof_luid_format(char *out, size_t cap, LUID luid)
{
    static const char hexd[] = "0123456789abcdef";
    char  tmp[32];
    size_t n = 0, i;
    unsigned long parts[2];
    int p;

    if (!out || cap == 0) return;

    parts[0] = (unsigned long)luid.HighPart;
    parts[1] = (unsigned long)luid.LowPart;

    for (p = 0; p < 2; p++) {
        unsigned long v = parts[p];
        size_t start;
        int nib;

        if (n + 2 < sizeof(tmp)) { tmp[n++] = '0'; tmp[n++] = 'x'; }

        start = n;
        /* emit nibbles high-to-low, skipping leading zeroes */
        for (nib = 7; nib >= 0; nib--) {
            unsigned d = (unsigned)((v >> (nib * 4)) & 0xf);
            if (d == 0 && n == start && nib != 0) continue;
            if (n + 1 < sizeof(tmp)) tmp[n++] = hexd[d];
        }
        if (p == 0 && n + 1 < sizeof(tmp)) tmp[n++] = ':';
    }

    for (i = 0; i < n && i + 1 < cap; i++) out[i] = tmp[i];
    out[(i < cap) ? i : cap - 1] = '\0';
}

void bof_hex_encode(char *out, size_t cap, const unsigned char *in, size_t n)
{
    static const char hexd[] = "0123456789abcdef";
    size_t i, o = 0;

    if (!out || cap == 0) return;
    if (!in) { out[0] = '\0'; return; }

    for (i = 0; i < n && o + 2 < cap; i++) {
        out[o++] = hexd[(in[i] >> 4) & 0xf];
        out[o++] = hexd[in[i] & 0xf];
    }
    out[o] = '\0';
}

static int bof_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int bof_luid_parse(LUID *luid, const char *s)
{
    unsigned long high = 0, low = 0;
    const char *p = s;

    if (!s || !luid) return 0;

    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    while (*p && *p != ':') {
        int d = bof_hex_nibble(*p);
        if (d < 0) return 0;
        high = (high << 4) | (unsigned long)d;
        p++;
    }
    if (*p == ':') {
        /* colon format: 0xHIGH:0xLOW */
        p++;
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
        while (*p) {
            int d = bof_hex_nibble(*p);
            if (d < 0) return 0;
            low = (low << 4) | (unsigned long)d;
            p++;
        }
    } else {
        /* single hex value: 0xNNNNNN */
        low = high;
        high = 0;
    }

    luid->HighPart = (LONG)high;
    luid->LowPart  = (ULONG)low;
    return 1;
}

int bof_hex_decode(unsigned char *out, size_t cap,
                   const char *hex, size_t hexlen)
{
    size_t i, o = 0;

    if (!out || !hex) return -1;

    for (i = 0; i + 1 < hexlen && o < cap; i += 2) {
        int hi = bof_hex_nibble(hex[i]);
        int lo = bof_hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) break;
        out[o++] = (unsigned char)((hi << 4) | lo);
    }
    return (int)o;
}

void bof_uint_to_str(char *out, size_t cap, unsigned long val)
{
    char  tmp[12];
    int   n = 0, i;

    if (!out || cap == 0) return;

    if (val == 0) { tmp[n++] = '0'; }
    else { while (val) { tmp[n++] = '0' + (char)(val % 10); val /= 10; } }

    for (i = 0; i < n && (size_t)i + 1 < cap; i++)
        out[i] = tmp[n - 1 - i];
    out[(i < (int)cap) ? i : (int)cap - 1] = '\0';
}
