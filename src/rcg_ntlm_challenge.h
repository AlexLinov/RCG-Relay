#ifndef RCG_NTLM_CHALLENGE_H
#define RCG_NTLM_CHALLENGE_H

#define RCG_NTLM_CHALLENGE_SIZE 8
#define RCG_NTLMV1_DEFAULT_CHALLENGE_HEX "1122334455667788"

static int rcg_ntlm_challenge_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/*
 * NTLMv1 is deliberately pinned to the challenge used by the public
 * precomputed tables. The supplied argument remains in the BOF interface for
 * packing compatibility, but only NTLMv2 consumes it.
 */
static int rcg_ntlm_select_challenge(
    int version,
    const char *supplied,
    int supplied_len,
    unsigned char out[RCG_NTLM_CHALLENGE_SIZE])
{
    const char *hex;
    int hex_len;
    int i;

    if (!out)
        return 0;

    if (version == 1) {
        hex = RCG_NTLMV1_DEFAULT_CHALLENGE_HEX;
        hex_len = sizeof(RCG_NTLMV1_DEFAULT_CHALLENGE_HEX) - 1;
    } else if (version == 2) {
        if (!supplied)
            return 0;

        /* Support packed strings both with and without a counted NUL. */
        if (supplied_len == 17 && supplied[16] == '\0')
            hex_len = 16;
        else if (supplied_len == 16)
            hex_len = 16;
        else
            return 0;
        hex = supplied;
    } else {
        return 0;
    }

    if (hex_len != RCG_NTLM_CHALLENGE_SIZE * 2)
        return 0;

    for (i = 0; i < RCG_NTLM_CHALLENGE_SIZE; i++) {
        int hi = rcg_ntlm_challenge_nibble(hex[i * 2]);
        int lo = rcg_ntlm_challenge_nibble(hex[i * 2 + 1]);

        if (hi < 0 || lo < 0)
            return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 1;
}

#endif /* RCG_NTLM_CHALLENGE_H */
