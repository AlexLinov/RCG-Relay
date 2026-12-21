#include "ntlm_relay_message.h"

#define NTLMSSP_NEGOTIATE_UNICODE                  0x00000001u
#define NTLMSSP_REQUEST_TARGET                     0x00000004u
#define NTLMSSP_NEGOTIATE_NTLM                     0x00000200u
#define NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY 0x00080000u
#define NTLMSSP_NEGOTIATE_TARGET_INFO              0x00800000u
#define NTLMSSP_NEGOTIATE_128                       0x20000000u
#define NTLMSSP_NEGOTIATE_56                        0x80000000u

#define RCG_NTLM_TYPE1_FLAGS ( \
    NTLMSSP_NEGOTIATE_UNICODE | \
    NTLMSSP_REQUEST_TARGET | \
    NTLMSSP_NEGOTIATE_NTLM | \
    NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY | \
    NTLMSSP_NEGOTIATE_TARGET_INFO | \
    NTLMSSP_NEGOTIATE_128 | \
    NTLMSSP_NEGOTIATE_56)

static const uint8_t ntlm_signature[8] = {
    'N', 'T', 'L', 'M', 'S', 'S', 'P', 0
};

static void copy_bytes(uint8_t *destination, const uint8_t *source, size_t length)
{
    size_t index;

    for (index = 0; index < length; index++)
        destination[index] = source[index];
}

static void zero_bytes(uint8_t *destination, size_t length)
{
    size_t index;

    for (index = 0; index < length; index++)
        destination[index] = 0;
}

static int bytes_equal(
    const uint8_t *left,
    const uint8_t *right,
    size_t length)
{
    size_t index;

    for (index = 0; index < length; index++) {
        if (left[index] != right[index])
            return 0;
    }
    return 1;
}

static size_t utf16_length(const wchar_t *value)
{
    size_t length = 0;

    if (!value)
        return 0;
    while (value[length])
        length++;
    return length;
}

static void write_u16(uint8_t *buffer, uint16_t value)
{
    buffer[0] = (uint8_t)(value & 0xffu);
    buffer[1] = (uint8_t)((value >> 8) & 0xffu);
}

static void write_u32(uint8_t *buffer, uint32_t value)
{
    buffer[0] = (uint8_t)(value & 0xffu);
    buffer[1] = (uint8_t)((value >> 8) & 0xffu);
    buffer[2] = (uint8_t)((value >> 16) & 0xffu);
    buffer[3] = (uint8_t)((value >> 24) & 0xffu);
}

static uint32_t read_u32(const uint8_t *buffer)
{
    return (uint32_t)buffer[0] |
           ((uint32_t)buffer[1] << 8) |
           ((uint32_t)buffer[2] << 16) |
           ((uint32_t)buffer[3] << 24);
}

static uint16_t read_u16(const uint8_t *buffer)
{
    return (uint16_t)buffer[0] | ((uint16_t)buffer[1] << 8);
}

static void write_security_buffer(
    uint8_t *buffer,
    size_t length,
    size_t offset)
{
    write_u16(buffer, (uint16_t)length);
    write_u16(buffer + 2, (uint16_t)length);
    write_u32(buffer + 4, (uint32_t)offset);
}

static void write_utf16le(uint8_t *output, const wchar_t *input, size_t length)
{
    size_t index;

    for (index = 0; index < length; index++) {
        uint16_t code_unit = (uint16_t)input[index];
        output[index * 2] = (uint8_t)code_unit;
        output[index * 2 + 1] = (uint8_t)(code_unit >> 8);
    }
}

size_t rcg_ntlm_build_type1(uint8_t *output, size_t capacity)
{
    if (!output || capacity < RCG_NTLM_TYPE1_SIZE)
        return 0;

    zero_bytes(output, RCG_NTLM_TYPE1_SIZE);
    copy_bytes(output, ntlm_signature, sizeof(ntlm_signature));
    write_u32(output + 8, 1);
    write_u32(output + 12, RCG_NTLM_TYPE1_FLAGS);
    return RCG_NTLM_TYPE1_SIZE;
}

int rcg_ntlm_parse_type2(
    const uint8_t *message,
    size_t message_length,
    uint8_t challenge[8],
    uint32_t *flags)
{
    if (!message || !challenge || !flags || message_length < 32)
        return 0;
    if (!bytes_equal(message, ntlm_signature, sizeof(ntlm_signature)) ||
        read_u32(message + 8) != 2)
        return 0;

    *flags = read_u32(message + 20);
    copy_bytes(challenge, message + 24, 8);
    return 1;
}

int rcg_ntlm_get_target_info(
    const uint8_t *message,
    size_t message_length,
    const uint8_t **target_info,
    size_t *target_info_length)
{
    const uint8_t *info;
    size_t info_length;
    size_t info_offset;
    size_t offset = 0;
    int saw_end = 0;

    if (!message || !target_info || !target_info_length ||
        message_length < 48 ||
        !bytes_equal(message, ntlm_signature, sizeof(ntlm_signature)) ||
        read_u32(message + 8) != 2)
        return 0;

    *target_info = NULL;
    *target_info_length = 0;
    info_length = read_u16(message + 40);
    info_offset = read_u32(message + 44);
    if (!info_length || info_offset > message_length ||
        info_length > message_length - info_offset)
        return 0;

    info = message + info_offset;
    while (offset + 4 <= info_length) {
        uint16_t av_id = read_u16(info + offset);
        size_t av_length = read_u16(info + offset + 2);

        offset += 4;
        if (av_length > info_length - offset)
            return 0;
        if (av_id == 0) {
            if (av_length || offset != info_length)
                return 0;
            saw_end = 1;
            break;
        }
        offset += av_length;
    }

    if (!saw_end)
        return 0;
    *target_info = info;
    *target_info_length = info_length;
    return 1;
}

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
    size_t capacity)
{
    size_t domain_chars = utf16_length(domain);
    size_t username_chars = utf16_length(username);
    size_t workstation_chars = utf16_length(workstation);
    size_t domain_length = domain_chars * 2;
    size_t username_length = username_chars * 2;
    size_t workstation_length = workstation_chars * 2;
    size_t domain_offset = 64;
    size_t username_offset = domain_offset + domain_length;
    size_t workstation_offset = username_offset + username_length;
    size_t lm_offset = workstation_offset + workstation_length;
    size_t nt_offset = lm_offset + lm_response_length;
    size_t total_length = nt_offset + nt_response_length;
    uint32_t response_flags = RCG_NTLM_TYPE1_FLAGS;

    if (!output || !domain || !username || !workstation ||
        !lm_response || !nt_response)
        return 0;
    if (domain_length > 0xffffu || username_length > 0xffffu ||
        workstation_length > 0xffffu || lm_response_length > 0xffffu ||
        nt_response_length > 0xffffu || total_length > capacity ||
        total_length > 0xffffffffu)
        return 0;

    if (!(type2_flags & NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY))
        response_flags &= ~NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY;
    if (!(type2_flags & NTLMSSP_NEGOTIATE_128))
        response_flags &= ~NTLMSSP_NEGOTIATE_128;
    if (!(type2_flags & NTLMSSP_NEGOTIATE_56))
        response_flags &= ~NTLMSSP_NEGOTIATE_56;

    zero_bytes(output, total_length);
    copy_bytes(output, ntlm_signature, sizeof(ntlm_signature));
    write_u32(output + 8, 3);
    write_security_buffer(output + 12, lm_response_length, lm_offset);
    write_security_buffer(output + 20, nt_response_length, nt_offset);
    write_security_buffer(output + 28, domain_length, domain_offset);
    write_security_buffer(output + 36, username_length, username_offset);
    write_security_buffer(
        output + 44, workstation_length, workstation_offset);
    write_security_buffer(output + 52, 0, total_length);
    write_u32(output + 60, response_flags);

    write_utf16le(output + domain_offset, domain, domain_chars);
    write_utf16le(output + username_offset, username, username_chars);
    write_utf16le(output + workstation_offset, workstation, workstation_chars);
    copy_bytes(output + lm_offset, lm_response, lm_response_length);
    copy_bytes(output + nt_offset, nt_response, nt_response_length);
    return total_length;
}

size_t rcg_base64_encoded_size(size_t input_length)
{
    size_t groups;

    if (input_length > SIZE_MAX - 2)
        return 0;
    groups = (input_length + 2) / 3;
    if (groups > SIZE_MAX / 4)
        return 0;
    return 4 * groups;
}

size_t rcg_base64_encode(
    const uint8_t *input,
    size_t input_length,
    char *output,
    size_t capacity)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t required = rcg_base64_encoded_size(input_length);
    size_t input_offset = 0;
    size_t output_offset = 0;

    if ((!input && input_length) || !output || !required ||
        capacity <= required)
        return 0;

    while (input_offset + 3 <= input_length) {
        uint32_t value = ((uint32_t)input[input_offset] << 16) |
                         ((uint32_t)input[input_offset + 1] << 8) |
                         input[input_offset + 2];
        output[output_offset++] = alphabet[(value >> 18) & 0x3f];
        output[output_offset++] = alphabet[(value >> 12) & 0x3f];
        output[output_offset++] = alphabet[(value >> 6) & 0x3f];
        output[output_offset++] = alphabet[value & 0x3f];
        input_offset += 3;
    }

    if (input_offset < input_length) {
        uint32_t value = (uint32_t)input[input_offset] << 16;
        output[output_offset++] = alphabet[(value >> 18) & 0x3f];
        if (input_offset + 1 < input_length) {
            value |= (uint32_t)input[input_offset + 1] << 8;
            output[output_offset++] = alphabet[(value >> 12) & 0x3f];
            output[output_offset++] = alphabet[(value >> 6) & 0x3f];
        } else {
            output[output_offset++] = alphabet[(value >> 12) & 0x3f];
            output[output_offset++] = '=';
        }
        output[output_offset++] = '=';
    }

    output[output_offset] = '\0';
    return output_offset;
}

static int base64_value(char value)
{
    if (value >= 'A' && value <= 'Z')
        return value - 'A';
    if (value >= 'a' && value <= 'z')
        return value - 'a' + 26;
    if (value >= '0' && value <= '9')
        return value - '0' + 52;
    if (value == '+')
        return 62;
    if (value == '/')
        return 63;
    return -1;
}

size_t rcg_base64_decode(
    const char *input,
    size_t input_length,
    uint8_t *output,
    size_t capacity)
{
    size_t input_offset;
    size_t output_offset = 0;

    if (!input || !output || input_length == 0 || input_length % 4 != 0)
        return 0;

    for (input_offset = 0; input_offset < input_length; input_offset += 4) {
        int first = base64_value(input[input_offset]);
        int second = base64_value(input[input_offset + 1]);
        int third = input[input_offset + 2] == '=' ? -2 :
                    base64_value(input[input_offset + 2]);
        int fourth = input[input_offset + 3] == '=' ? -2 :
                     base64_value(input[input_offset + 3]);
        uint32_t value;

        if (first < 0 || second < 0 || third == -1 || fourth == -1 ||
            (third == -2 && fourth != -2) ||
            ((third == -2 || fourth == -2) &&
             input_offset + 4 != input_length))
            return 0;

        value = ((uint32_t)first << 18) | ((uint32_t)second << 12);
        if (third >= 0)
            value |= (uint32_t)third << 6;
        if (fourth >= 0)
            value |= (uint32_t)fourth;

        if (output_offset >= capacity)
            return 0;
        output[output_offset++] = (uint8_t)(value >> 16);
        if (third >= 0) {
            if (output_offset >= capacity)
                return 0;
            output[output_offset++] = (uint8_t)(value >> 8);
        }
        if (fourth >= 0) {
            if (output_offset >= capacity)
                return 0;
            output[output_offset++] = (uint8_t)value;
        }
    }
    return output_offset;
}
