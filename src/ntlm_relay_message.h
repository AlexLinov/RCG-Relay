#ifndef RCG_NTLM_RELAY_MESSAGE_H
#define RCG_NTLM_RELAY_MESSAGE_H

#include <stddef.h>
#include <stdint.h>

#define RCG_NTLM_TYPE1_SIZE 32

size_t rcg_ntlm_build_type1(uint8_t *output, size_t capacity);

int rcg_ntlm_parse_type2(
    const uint8_t *message,
    size_t message_length,
    uint8_t challenge[8],
    uint32_t *flags);

int rcg_ntlm_get_target_info(
    const uint8_t *message,
    size_t message_length,
    const uint8_t **target_info,
    size_t *target_info_length);

size_t rcg_ntlm_build_type3(
    const wchar_t *domain,
    const wchar_t *username,
    const wchar_t *workstation,
    const uint8_t *lm_response,
    size_t lm_response_length,
    const uint8_t *nt_response,
    size_t nt_response_length,
    uint32_t type2_flags,
    uint8_t *output,
    size_t capacity);

size_t rcg_base64_encoded_size(size_t input_length);
size_t rcg_base64_encode(
    const uint8_t *input,
    size_t input_length,
    char *output,
    size_t capacity);
size_t rcg_base64_decode(
    const char *input,
    size_t input_length,
    uint8_t *output,
    size_t capacity);

#endif
