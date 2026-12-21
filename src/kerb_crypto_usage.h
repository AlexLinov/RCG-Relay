#ifndef RCG_KERB_CRYPTO_USAGE_H
#define RCG_KERB_CRYPTO_USAGE_H

/*
 * RFC 4757 uses Microsoft RC4-HMAC derivation values that differ from the
 * corresponding RFC 4120 key-usage numbers for three operations.
 *
 * Keep this helper independent of Windows types so the mapping can receive
 * host-unit coverage. Enctypes 23 and 24 are RC4-HMAC and RC4-HMAC-EXP.
 */
static int kerb_effective_key_usage(int etype, int key_usage)
{
    if (etype != 23 && etype != 24)
        return key_usage;

    switch (key_usage) {
    case 3:  return 8;   /* AS-REP encrypted part */
    case 9:  return 8;   /* TGS-REP encrypted part with subkey */
    case 23: return 13;  /* GSS acceptor-sign compatibility */
    default: return key_usage;
    }
}

#endif /* RCG_KERB_CRYPTO_USAGE_H */
