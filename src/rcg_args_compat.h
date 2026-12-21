#ifndef RCG_ARGS_COMPAT_H
#define RCG_ARGS_COMPAT_H

/* AdaptixC2 Base64-decodes bare "enum" to 7a 7b a6 before BOF dispatch. */
static int rcg_is_adaptix_decoded_enum(const char *args, int alen)
{
    const unsigned char *p = (const unsigned char *)args;

    return p && alen == 3 &&
           p[0] == 0x7a && p[1] == 0x7b && p[2] == 0xa6;
}

#endif /* RCG_ARGS_COMPAT_H */
