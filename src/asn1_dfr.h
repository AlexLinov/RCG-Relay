/*
 * asn1_dfr.h -- DFR declarations for msasn1.dll BER encode/decode functions.
 *
 * Include AFTER asn1_base.h so ASN.1 types are available.
 * The COFF loader resolves these from msasn1.dll at load time.
 */
#ifndef RCG_ASN1_DFR_H
#define RCG_ASN1_DFR_H

#include "bof_dfr.h"
#include "asn1_base.h"

/* ---- BER encoders ---- */
DFR_MANUAL(MSASN1, ASN1BEREncExplicitTag,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1uint32_t, ASN1uint32_t*);
DFR_MANUAL(MSASN1, ASN1BEREncEndOfContents,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1uint32_t);
DFR_MANUAL(MSASN1, ASN1BEREncS32,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1uint32_t, ASN1int32_t);
DFR_MANUAL(MSASN1, ASN1BEREncU32,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1uint32_t, ASN1uint32_t);
DFR_MANUAL(MSASN1, ASN1BEREncOctetString,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t*);
DFR_MANUAL(MSASN1, ASN1BEREncBitString,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t*);
DFR_MANUAL(MSASN1, ASN1BEREncGeneralizedTime,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1uint32_t, ASN1generalizedtime_t*);
DFR_MANUAL(MSASN1, ASN1BEREncObjectIdentifier2,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1uint32_t, ASN1objectidentifier2_t*);
DFR_MANUAL(MSASN1, ASN1BEREncOpenType,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1open_t*);
DFR_MANUAL(MSASN1, ASN1BEREncCharString,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1char_t*);

/* ---- BER decoders ---- */
DFR_MANUAL(MSASN1, ASN1BERDecExplicitTag,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1decoding_t*, ASN1octet_t**);
DFR_MANUAL(MSASN1, ASN1BERDecEndOfContents,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1decoding_t, ASN1octet_t*);
DFR_MANUAL(MSASN1, ASN1BERDecS32Val,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1int32_t*);
DFR_MANUAL(MSASN1, ASN1BERDecU32Val,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1uint32_t*);
DFR_MANUAL(MSASN1, ASN1BERDecOctetString,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1octetstring_t*);
DFR_MANUAL(MSASN1, ASN1BERDecOctetString2,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1octetstring_t*);
DFR_MANUAL(MSASN1, ASN1BERDecBitString2,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1bitstring_t*);
DFR_MANUAL(MSASN1, ASN1BERDecGeneralizedTime,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1generalizedtime_t*);
DFR_MANUAL(MSASN1, ASN1BERDecObjectIdentifier2,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1objectidentifier2_t*);
DFR_MANUAL(MSASN1, ASN1BERDecOpenType2,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1open_t*);
DFR_MANUAL(MSASN1, ASN1BERDecPeekTag,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t*);
DFR_MANUAL(MSASN1, ASN1BERDecNotEndOfContents,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1octet_t*);
DFR_MANUAL(MSASN1, ASN1BERDecSkip,
    ASN1int32_t, WINAPI, ASN1decoding_t);
DFR_MANUAL(MSASN1, ASN1BERDecCharString,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1charstring_t*);

/* ---- additional BER encoders ---- */
DFR_MANUAL(MSASN1, ASN1BEREncBool,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1uint32_t, ASN1bool_t);
DFR_MANUAL(MSASN1, ASN1BEREncSX,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1uint32_t, ASN1intx_t*);
DFR_MANUAL(MSASN1, ASN1BEREncObjectIdentifier,
    ASN1int32_t, WINAPI, ASN1encoding_t, ASN1uint32_t, ASN1objectidentifier_t*);
DFR_MANUAL(MSASN1, ASN1BEREncRemoveZeroBits,
    void, WINAPI, ASN1uint32_t*, ASN1octet_t*);
DFR_MANUAL(MSASN1, ASN1EncSetError,
    void, WINAPI, ASN1encoding_t, ASN1error_e);

/* ---- additional BER decoders ---- */
DFR_MANUAL(MSASN1, ASN1BERDecBool,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1bool_t*);
DFR_MANUAL(MSASN1, ASN1BERDecBitString,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1bitstring_t*);
DFR_MANUAL(MSASN1, ASN1BERDecObjectIdentifier,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1objectidentifier_t*);
DFR_MANUAL(MSASN1, ASN1BERDecOpenType,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1open_t*);
DFR_MANUAL(MSASN1, ASN1BERDecSXVal,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1intx_t*);
DFR_MANUAL(MSASN1, ASN1BERDecZeroCharString,
    ASN1int32_t, WINAPI, ASN1decoding_t, ASN1uint32_t, ASN1ztcharstring_t*);
DFR_MANUAL(MSASN1, ASN1DecSetError,
    void, WINAPI, ASN1decoding_t, ASN1error_e);

/* ---- alloc / free helpers ---- */
DFR_MANUAL(MSASN1, ASN1DecAlloc,
    void*, WINAPI, ASN1decoding_t, ASN1uint32_t);
DFR_MANUAL(MSASN1, ASN1Free,
    void, WINAPI, void*);
DFR_MANUAL(MSASN1, ASN1octetstring_free,
    void, WINAPI, ASN1octetstring_t*);
DFR_MANUAL(MSASN1, ASN1bitstring_free,
    void, WINAPI, ASN1bitstring_t*);
DFR_MANUAL(MSASN1, ASN1charstring_free,
    void, WINAPI, ASN1charstring_t*);
DFR_MANUAL(MSASN1, ASN1intx_free,
    void, WINAPI, ASN1intx_t*);
DFR_MANUAL(MSASN1, ASN1objectidentifier_free,
    void, WINAPI, ASN1objectidentifier_t*);
DFR_MANUAL(MSASN1, ASN1open_free,
    void, WINAPI, ASN1open_t*);
DFR_MANUAL(MSASN1, ASN1ztcharstring_free,
    void, WINAPI, ASN1ztcharstring_t*);

/* ---- GOT-based call dispatch ----
 * COFF loaders allocate a fixed-size function pointer table for external
 * relocations. The generated ASN.1 codecs produce ~1100 calls to ~46
 * msasn1.dll functions — each a separate __imp_ relocation that eats a
 * table slot. We resolve each import ONCE into a local function pointer
 * and route all calls through it. asn1_got.c (ASN1_GOT_IMPL) needs
 * the DFR symbols directly; everyone else calls through the pointers. */

#ifdef ASN1_GOT_IMPL

/* asn1_got.c: macros point directly to DFR imports */
#define ASN1BEREncExplicitTag      MSASN1$ASN1BEREncExplicitTag
#define ASN1BEREncEndOfContents    MSASN1$ASN1BEREncEndOfContents
#define ASN1BEREncS32              MSASN1$ASN1BEREncS32
#define ASN1BEREncU32              MSASN1$ASN1BEREncU32
#define ASN1BEREncOctetString      MSASN1$ASN1BEREncOctetString
#define ASN1BEREncBitString        MSASN1$ASN1BEREncBitString
#define ASN1BEREncGeneralizedTime  MSASN1$ASN1BEREncGeneralizedTime
#define ASN1BEREncObjectIdentifier2 MSASN1$ASN1BEREncObjectIdentifier2
#define ASN1BEREncOpenType         MSASN1$ASN1BEREncOpenType
#define ASN1BEREncCharString       MSASN1$ASN1BEREncCharString
#define ASN1BEREncBool             MSASN1$ASN1BEREncBool
#define ASN1BEREncSX               MSASN1$ASN1BEREncSX
#define ASN1BEREncObjectIdentifier MSASN1$ASN1BEREncObjectIdentifier
#define ASN1BEREncRemoveZeroBits   MSASN1$ASN1BEREncRemoveZeroBits
#define ASN1EncSetError            MSASN1$ASN1EncSetError

#define ASN1BERDecExplicitTag      MSASN1$ASN1BERDecExplicitTag
#define ASN1BERDecEndOfContents    MSASN1$ASN1BERDecEndOfContents
#define ASN1BERDecS32Val           MSASN1$ASN1BERDecS32Val
#define ASN1BERDecU32Val           MSASN1$ASN1BERDecU32Val
#define ASN1BERDecOctetString      MSASN1$ASN1BERDecOctetString
#define ASN1BERDecOctetString2     MSASN1$ASN1BERDecOctetString2
#define ASN1BERDecBitString2       MSASN1$ASN1BERDecBitString2
#define ASN1BERDecGeneralizedTime  MSASN1$ASN1BERDecGeneralizedTime
#define ASN1BERDecObjectIdentifier2 MSASN1$ASN1BERDecObjectIdentifier2
#define ASN1BERDecOpenType2        MSASN1$ASN1BERDecOpenType2
#define ASN1BERDecPeekTag          MSASN1$ASN1BERDecPeekTag
#define ASN1BERDecNotEndOfContents MSASN1$ASN1BERDecNotEndOfContents
#define ASN1BERDecSkip             MSASN1$ASN1BERDecSkip
#define ASN1BERDecCharString       MSASN1$ASN1BERDecCharString
#define ASN1BERDecBool             MSASN1$ASN1BERDecBool
#define ASN1BERDecBitString        MSASN1$ASN1BERDecBitString
#define ASN1BERDecObjectIdentifier MSASN1$ASN1BERDecObjectIdentifier
#define ASN1BERDecOpenType         MSASN1$ASN1BERDecOpenType
#define ASN1BERDecSXVal            MSASN1$ASN1BERDecSXVal
#define ASN1BERDecZeroCharString   MSASN1$ASN1BERDecZeroCharString
#define ASN1DecSetError            MSASN1$ASN1DecSetError

#define ASN1DecAlloc               MSASN1$ASN1DecAlloc
#define ASN1Free                   MSASN1$ASN1Free
#define ASN1octetstring_free       MSASN1$ASN1octetstring_free
#define ASN1bitstring_free         MSASN1$ASN1bitstring_free
#define ASN1charstring_free        MSASN1$ASN1charstring_free
#define ASN1intx_free              MSASN1$ASN1intx_free
#define ASN1objectidentifier_free  MSASN1$ASN1objectidentifier_free
#define ASN1open_free              MSASN1$ASN1open_free
#define ASN1ztcharstring_free      MSASN1$ASN1ztcharstring_free

#else /* !ASN1_GOT_IMPL — everyone else calls through GOT pointers */

extern ASN1int32_t (WINAPI *_gASN1BEREncExplicitTag)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t*);
extern ASN1int32_t (WINAPI *_gASN1BEREncEndOfContents)(ASN1encoding_t, ASN1uint32_t);
extern ASN1int32_t (WINAPI *_gASN1BEREncS32)(ASN1encoding_t, ASN1uint32_t, ASN1int32_t);
extern ASN1int32_t (WINAPI *_gASN1BEREncU32)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t);
extern ASN1int32_t (WINAPI *_gASN1BEREncOctetString)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t*);
extern ASN1int32_t (WINAPI *_gASN1BEREncBitString)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t*);
extern ASN1int32_t (WINAPI *_gASN1BEREncGeneralizedTime)(ASN1encoding_t, ASN1uint32_t, ASN1generalizedtime_t*);
extern ASN1int32_t (WINAPI *_gASN1BEREncObjectIdentifier2)(ASN1encoding_t, ASN1uint32_t, ASN1objectidentifier2_t*);
extern ASN1int32_t (WINAPI *_gASN1BEREncOpenType)(ASN1encoding_t, ASN1open_t*);
extern ASN1int32_t (WINAPI *_gASN1BEREncCharString)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1char_t*);
extern ASN1int32_t (WINAPI *_gASN1BEREncBool)(ASN1encoding_t, ASN1uint32_t, ASN1bool_t);
extern ASN1int32_t (WINAPI *_gASN1BEREncSX)(ASN1encoding_t, ASN1uint32_t, ASN1intx_t*);
extern ASN1int32_t (WINAPI *_gASN1BEREncObjectIdentifier)(ASN1encoding_t, ASN1uint32_t, ASN1objectidentifier_t*);
extern void         (WINAPI *_gASN1BEREncRemoveZeroBits)(ASN1uint32_t*, ASN1octet_t*);
extern void         (WINAPI *_gASN1EncSetError)(ASN1encoding_t, ASN1error_e);

extern ASN1int32_t (WINAPI *_gASN1BERDecExplicitTag)(ASN1decoding_t, ASN1uint32_t, ASN1decoding_t*, ASN1octet_t**);
extern ASN1int32_t (WINAPI *_gASN1BERDecEndOfContents)(ASN1decoding_t, ASN1decoding_t, ASN1octet_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecS32Val)(ASN1decoding_t, ASN1uint32_t, ASN1int32_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecU32Val)(ASN1decoding_t, ASN1uint32_t, ASN1uint32_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecOctetString)(ASN1decoding_t, ASN1uint32_t, ASN1octetstring_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecOctetString2)(ASN1decoding_t, ASN1uint32_t, ASN1octetstring_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecBitString2)(ASN1decoding_t, ASN1uint32_t, ASN1bitstring_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecGeneralizedTime)(ASN1decoding_t, ASN1uint32_t, ASN1generalizedtime_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecObjectIdentifier2)(ASN1decoding_t, ASN1uint32_t, ASN1objectidentifier2_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecOpenType2)(ASN1decoding_t, ASN1open_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecPeekTag)(ASN1decoding_t, ASN1uint32_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecNotEndOfContents)(ASN1decoding_t, ASN1octet_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecSkip)(ASN1decoding_t);
extern ASN1int32_t (WINAPI *_gASN1BERDecCharString)(ASN1decoding_t, ASN1uint32_t, ASN1charstring_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecBool)(ASN1decoding_t, ASN1uint32_t, ASN1bool_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecBitString)(ASN1decoding_t, ASN1uint32_t, ASN1bitstring_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecObjectIdentifier)(ASN1decoding_t, ASN1uint32_t, ASN1objectidentifier_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecOpenType)(ASN1decoding_t, ASN1open_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecSXVal)(ASN1decoding_t, ASN1uint32_t, ASN1intx_t*);
extern ASN1int32_t (WINAPI *_gASN1BERDecZeroCharString)(ASN1decoding_t, ASN1uint32_t, ASN1ztcharstring_t*);
extern void         (WINAPI *_gASN1DecSetError)(ASN1decoding_t, ASN1error_e);

extern void* (WINAPI *_gASN1DecAlloc)(ASN1decoding_t, ASN1uint32_t);
extern void  (WINAPI *_gASN1Free)(void*);
extern void  (WINAPI *_gASN1octetstring_free)(ASN1octetstring_t*);
extern void  (WINAPI *_gASN1bitstring_free)(ASN1bitstring_t*);
extern void  (WINAPI *_gASN1charstring_free)(ASN1charstring_t*);
extern void  (WINAPI *_gASN1intx_free)(ASN1intx_t*);
extern void  (WINAPI *_gASN1objectidentifier_free)(ASN1objectidentifier_t*);
extern void  (WINAPI *_gASN1open_free)(ASN1open_t*);
extern void  (WINAPI *_gASN1ztcharstring_free)(ASN1ztcharstring_t*);

void asn1_got_init(void);

#define ASN1BEREncExplicitTag      (*_gASN1BEREncExplicitTag)
#define ASN1BEREncEndOfContents    (*_gASN1BEREncEndOfContents)
#define ASN1BEREncS32              (*_gASN1BEREncS32)
#define ASN1BEREncU32              (*_gASN1BEREncU32)
#define ASN1BEREncOctetString      (*_gASN1BEREncOctetString)
#define ASN1BEREncBitString        (*_gASN1BEREncBitString)
#define ASN1BEREncGeneralizedTime  (*_gASN1BEREncGeneralizedTime)
#define ASN1BEREncObjectIdentifier2 (*_gASN1BEREncObjectIdentifier2)
#define ASN1BEREncOpenType         (*_gASN1BEREncOpenType)
#define ASN1BEREncCharString       (*_gASN1BEREncCharString)
#define ASN1BEREncBool             (*_gASN1BEREncBool)
#define ASN1BEREncSX               (*_gASN1BEREncSX)
#define ASN1BEREncObjectIdentifier (*_gASN1BEREncObjectIdentifier)
#define ASN1BEREncRemoveZeroBits   (*_gASN1BEREncRemoveZeroBits)
#define ASN1EncSetError            (*_gASN1EncSetError)

#define ASN1BERDecExplicitTag      (*_gASN1BERDecExplicitTag)
#define ASN1BERDecEndOfContents    (*_gASN1BERDecEndOfContents)
#define ASN1BERDecS32Val           (*_gASN1BERDecS32Val)
#define ASN1BERDecU32Val           (*_gASN1BERDecU32Val)
#define ASN1BERDecOctetString      (*_gASN1BERDecOctetString)
#define ASN1BERDecOctetString2     (*_gASN1BERDecOctetString2)
#define ASN1BERDecBitString2       (*_gASN1BERDecBitString2)
#define ASN1BERDecGeneralizedTime  (*_gASN1BERDecGeneralizedTime)
#define ASN1BERDecObjectIdentifier2 (*_gASN1BERDecObjectIdentifier2)
#define ASN1BERDecOpenType2        (*_gASN1BERDecOpenType2)
#define ASN1BERDecPeekTag          (*_gASN1BERDecPeekTag)
#define ASN1BERDecNotEndOfContents (*_gASN1BERDecNotEndOfContents)
#define ASN1BERDecSkip             (*_gASN1BERDecSkip)
#define ASN1BERDecCharString       (*_gASN1BERDecCharString)
#define ASN1BERDecBool             (*_gASN1BERDecBool)
#define ASN1BERDecBitString        (*_gASN1BERDecBitString)
#define ASN1BERDecObjectIdentifier (*_gASN1BERDecObjectIdentifier)
#define ASN1BERDecOpenType         (*_gASN1BERDecOpenType)
#define ASN1BERDecSXVal            (*_gASN1BERDecSXVal)
#define ASN1BERDecZeroCharString   (*_gASN1BERDecZeroCharString)
#define ASN1DecSetError            (*_gASN1DecSetError)

#define ASN1DecAlloc               (*_gASN1DecAlloc)
#define ASN1Free                   (*_gASN1Free)
#define ASN1octetstring_free       (*_gASN1octetstring_free)
#define ASN1bitstring_free         (*_gASN1bitstring_free)
#define ASN1charstring_free        (*_gASN1charstring_free)
#define ASN1intx_free              (*_gASN1intx_free)
#define ASN1objectidentifier_free  (*_gASN1objectidentifier_free)
#define ASN1open_free              (*_gASN1open_free)
#define ASN1ztcharstring_free      (*_gASN1ztcharstring_free)

#endif /* ASN1_GOT_IMPL */

/* lstrlenA — used by ASN.1 codecs, map to DFR-compatible strlen */
#define lstrlenA(s)  ((int)dg_strlen(s))

/* DER wrappers — DER encoding for Kerberos (DER is a subset of BER) */
#define ASN1DEREncOctetString      ASN1BEREncOctetString
#define ASN1DEREncBitString        ASN1BEREncBitString
#define ASN1DEREncCharString       ASN1BEREncCharString
#define ASN1DEREncGeneralizedTime  ASN1BEREncGeneralizedTime
#define ASN1DEREncOctetString2     ASN1BEREncOctetString

/* Module-level functions (already in bof_dfr.h) */
#define ASN1_CreateModule     ASN1_CreateModule_
#define ASN1_CloseModule      ASN1_CloseModule_
#define ASN1_CreateEncoder    ASN1_CreateEncoder_
#define ASN1_CloseEncoder     ASN1_CloseEncoder_
#define ASN1_CreateDecoder    ASN1_CreateDecoder_
#define ASN1_CloseDecoder     ASN1_CloseDecoder_
#define ASN1_Encode           ASN1_Encode_
#define ASN1_Decode           ASN1_Decode_
#define ASN1_FreeEncoded      ASN1_FreeEncoded_
#define ASN1_FreeDecoded      ASN1_FreeDecoded_

#endif /* RCG_ASN1_DFR_H */
