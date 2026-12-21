/*
 * asn1_got.c -- MSASN1 Global Offset Table for BOF COFF loaders.
 *
 * Many COFF loaders (Adaptix, etc.) allocate a fixed-size function
 * pointer table for external symbol relocations. The ASN.1 codec
 * files generate hundreds of calls to the same ~50 msasn1.dll
 * functions, and each call site creates a separate table entry.
 * This overflows the table on large BOFs.
 *
 * This file resolves each MSASN1 import ONCE into a function pointer
 * variable. All call sites then go through the local pointer (no
 * external relocation). Net: ~1100 __imp_ relocations become ~50.
 */

#define ASN1_GOT_IMPL 1
#include "bof_compat.h"
#include "asn1_dfr.h"

/* ---- BER encoders ---- */
ASN1int32_t (WINAPI *_gASN1BEREncExplicitTag)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t*);
ASN1int32_t (WINAPI *_gASN1BEREncEndOfContents)(ASN1encoding_t, ASN1uint32_t);
ASN1int32_t (WINAPI *_gASN1BEREncS32)(ASN1encoding_t, ASN1uint32_t, ASN1int32_t);
ASN1int32_t (WINAPI *_gASN1BEREncU32)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t);
ASN1int32_t (WINAPI *_gASN1BEREncOctetString)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t*);
ASN1int32_t (WINAPI *_gASN1BEREncBitString)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t*);
ASN1int32_t (WINAPI *_gASN1BEREncGeneralizedTime)(ASN1encoding_t, ASN1uint32_t, ASN1generalizedtime_t*);
ASN1int32_t (WINAPI *_gASN1BEREncObjectIdentifier2)(ASN1encoding_t, ASN1uint32_t, ASN1objectidentifier2_t*);
ASN1int32_t (WINAPI *_gASN1BEREncOpenType)(ASN1encoding_t, ASN1open_t*);
ASN1int32_t (WINAPI *_gASN1BEREncCharString)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1char_t*);
ASN1int32_t (WINAPI *_gASN1BEREncBool)(ASN1encoding_t, ASN1uint32_t, ASN1bool_t);
ASN1int32_t (WINAPI *_gASN1BEREncSX)(ASN1encoding_t, ASN1uint32_t, ASN1intx_t*);
ASN1int32_t (WINAPI *_gASN1BEREncObjectIdentifier)(ASN1encoding_t, ASN1uint32_t, ASN1objectidentifier_t*);
void         (WINAPI *_gASN1BEREncRemoveZeroBits)(ASN1uint32_t*, ASN1octet_t*);
void         (WINAPI *_gASN1EncSetError)(ASN1encoding_t, ASN1error_e);

/* ---- BER decoders ---- */
ASN1int32_t (WINAPI *_gASN1BERDecExplicitTag)(ASN1decoding_t, ASN1uint32_t, ASN1decoding_t*, ASN1octet_t**);
ASN1int32_t (WINAPI *_gASN1BERDecEndOfContents)(ASN1decoding_t, ASN1decoding_t, ASN1octet_t*);
ASN1int32_t (WINAPI *_gASN1BERDecS32Val)(ASN1decoding_t, ASN1uint32_t, ASN1int32_t*);
ASN1int32_t (WINAPI *_gASN1BERDecU32Val)(ASN1decoding_t, ASN1uint32_t, ASN1uint32_t*);
ASN1int32_t (WINAPI *_gASN1BERDecOctetString)(ASN1decoding_t, ASN1uint32_t, ASN1octetstring_t*);
ASN1int32_t (WINAPI *_gASN1BERDecOctetString2)(ASN1decoding_t, ASN1uint32_t, ASN1octetstring_t*);
ASN1int32_t (WINAPI *_gASN1BERDecBitString2)(ASN1decoding_t, ASN1uint32_t, ASN1bitstring_t*);
ASN1int32_t (WINAPI *_gASN1BERDecGeneralizedTime)(ASN1decoding_t, ASN1uint32_t, ASN1generalizedtime_t*);
ASN1int32_t (WINAPI *_gASN1BERDecObjectIdentifier2)(ASN1decoding_t, ASN1uint32_t, ASN1objectidentifier2_t*);
ASN1int32_t (WINAPI *_gASN1BERDecOpenType2)(ASN1decoding_t, ASN1open_t*);
ASN1int32_t (WINAPI *_gASN1BERDecPeekTag)(ASN1decoding_t, ASN1uint32_t*);
ASN1int32_t (WINAPI *_gASN1BERDecNotEndOfContents)(ASN1decoding_t, ASN1octet_t*);
ASN1int32_t (WINAPI *_gASN1BERDecSkip)(ASN1decoding_t);
ASN1int32_t (WINAPI *_gASN1BERDecCharString)(ASN1decoding_t, ASN1uint32_t, ASN1charstring_t*);
ASN1int32_t (WINAPI *_gASN1BERDecBool)(ASN1decoding_t, ASN1uint32_t, ASN1bool_t*);
ASN1int32_t (WINAPI *_gASN1BERDecBitString)(ASN1decoding_t, ASN1uint32_t, ASN1bitstring_t*);
ASN1int32_t (WINAPI *_gASN1BERDecObjectIdentifier)(ASN1decoding_t, ASN1uint32_t, ASN1objectidentifier_t*);
ASN1int32_t (WINAPI *_gASN1BERDecOpenType)(ASN1decoding_t, ASN1open_t*);
ASN1int32_t (WINAPI *_gASN1BERDecSXVal)(ASN1decoding_t, ASN1uint32_t, ASN1intx_t*);
ASN1int32_t (WINAPI *_gASN1BERDecZeroCharString)(ASN1decoding_t, ASN1uint32_t, ASN1ztcharstring_t*);
void         (WINAPI *_gASN1DecSetError)(ASN1decoding_t, ASN1error_e);

/* ---- alloc / free helpers ---- */
void* (WINAPI *_gASN1DecAlloc)(ASN1decoding_t, ASN1uint32_t);
void  (WINAPI *_gASN1Free)(void*);
void  (WINAPI *_gASN1octetstring_free)(ASN1octetstring_t*);
void  (WINAPI *_gASN1bitstring_free)(ASN1bitstring_t*);
void  (WINAPI *_gASN1charstring_free)(ASN1charstring_t*);
void  (WINAPI *_gASN1intx_free)(ASN1intx_t*);
void  (WINAPI *_gASN1objectidentifier_free)(ASN1objectidentifier_t*);
void  (WINAPI *_gASN1open_free)(ASN1open_t*);
void  (WINAPI *_gASN1ztcharstring_free)(ASN1ztcharstring_t*);

void asn1_got_init(void)
{
    _gASN1BEREncExplicitTag      = MSASN1$ASN1BEREncExplicitTag;
    _gASN1BEREncEndOfContents    = MSASN1$ASN1BEREncEndOfContents;
    _gASN1BEREncS32              = MSASN1$ASN1BEREncS32;
    _gASN1BEREncU32              = MSASN1$ASN1BEREncU32;
    _gASN1BEREncOctetString      = MSASN1$ASN1BEREncOctetString;
    _gASN1BEREncBitString        = MSASN1$ASN1BEREncBitString;
    _gASN1BEREncGeneralizedTime  = MSASN1$ASN1BEREncGeneralizedTime;
    _gASN1BEREncObjectIdentifier2 = MSASN1$ASN1BEREncObjectIdentifier2;
    _gASN1BEREncOpenType         = MSASN1$ASN1BEREncOpenType;
    _gASN1BEREncCharString       = MSASN1$ASN1BEREncCharString;
    _gASN1BEREncBool             = MSASN1$ASN1BEREncBool;
    _gASN1BEREncSX               = MSASN1$ASN1BEREncSX;
    _gASN1BEREncObjectIdentifier = MSASN1$ASN1BEREncObjectIdentifier;
    _gASN1BEREncRemoveZeroBits   = MSASN1$ASN1BEREncRemoveZeroBits;
    _gASN1EncSetError            = MSASN1$ASN1EncSetError;

    _gASN1BERDecExplicitTag      = MSASN1$ASN1BERDecExplicitTag;
    _gASN1BERDecEndOfContents    = MSASN1$ASN1BERDecEndOfContents;
    _gASN1BERDecS32Val           = MSASN1$ASN1BERDecS32Val;
    _gASN1BERDecU32Val           = MSASN1$ASN1BERDecU32Val;
    _gASN1BERDecOctetString      = MSASN1$ASN1BERDecOctetString;
    _gASN1BERDecOctetString2     = MSASN1$ASN1BERDecOctetString2;
    _gASN1BERDecBitString2       = MSASN1$ASN1BERDecBitString2;
    _gASN1BERDecGeneralizedTime  = MSASN1$ASN1BERDecGeneralizedTime;
    _gASN1BERDecObjectIdentifier2 = MSASN1$ASN1BERDecObjectIdentifier2;
    _gASN1BERDecOpenType2        = MSASN1$ASN1BERDecOpenType2;
    _gASN1BERDecPeekTag          = MSASN1$ASN1BERDecPeekTag;
    _gASN1BERDecNotEndOfContents = MSASN1$ASN1BERDecNotEndOfContents;
    _gASN1BERDecSkip             = MSASN1$ASN1BERDecSkip;
    _gASN1BERDecCharString       = MSASN1$ASN1BERDecCharString;
    _gASN1BERDecBool             = MSASN1$ASN1BERDecBool;
    _gASN1BERDecBitString        = MSASN1$ASN1BERDecBitString;
    _gASN1BERDecObjectIdentifier = MSASN1$ASN1BERDecObjectIdentifier;
    _gASN1BERDecOpenType         = MSASN1$ASN1BERDecOpenType;
    _gASN1BERDecSXVal            = MSASN1$ASN1BERDecSXVal;
    _gASN1BERDecZeroCharString   = MSASN1$ASN1BERDecZeroCharString;
    _gASN1DecSetError            = MSASN1$ASN1DecSetError;

    _gASN1DecAlloc               = MSASN1$ASN1DecAlloc;
    _gASN1Free                   = MSASN1$ASN1Free;
    _gASN1octetstring_free       = MSASN1$ASN1octetstring_free;
    _gASN1bitstring_free         = MSASN1$ASN1bitstring_free;
    _gASN1charstring_free        = MSASN1$ASN1charstring_free;
    _gASN1intx_free              = MSASN1$ASN1intx_free;
    _gASN1objectidentifier_free  = MSASN1$ASN1objectidentifier_free;
    _gASN1open_free              = MSASN1$ASN1open_free;
    _gASN1ztcharstring_free      = MSASN1$ASN1ztcharstring_free;
}
