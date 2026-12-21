#include "ntlm_relay_message.h"

#include <assert.h>
#include <string.h>

static unsigned read_u16(const uint8_t *data)
{
    return (unsigned)data[0] | ((unsigned)data[1] << 8);
}

static unsigned read_u32(const uint8_t *data)
{
    return (unsigned)data[0] | ((unsigned)data[1] << 8) |
           ((unsigned)data[2] << 16) | ((unsigned)data[3] << 24);
}

int main(void)
{
    const wchar_t domain[] = { L'C', 0x00d6, L'R', L'P', 0 };
    const wchar_t user[] = { L'j', L'o', L's', 0x00e9, 0x4e2d,
                             0xd83d, 0xde00, 0 };
    uint8_t lm[24] = {0};
    uint8_t nt[32] = {0};
    uint8_t message[256];
    size_t length;
    unsigned domain_offset, user_offset;

    memset(message, 0xaa, sizeof(message));
    length = rcg_ntlm_build_type3(domain, user, L"", lm, sizeof(lm),
                                   nt, sizeof(nt), 0, message,
                                   sizeof(message));
    assert(length == 64 + 8 + 14 + sizeof(lm) + sizeof(nt));
    assert(read_u16(message + 28) == 8);
    assert(read_u16(message + 36) == 14);
    domain_offset = read_u32(message + 32);
    user_offset = read_u32(message + 40);
    assert(domain_offset == 64);
    assert(user_offset == 72);
    assert(message[domain_offset + 0] == 'C');
    assert(message[domain_offset + 1] == 0);
    assert(message[domain_offset + 2] == 0xd6);
    assert(message[domain_offset + 3] == 0);
    assert(message[user_offset + 6] == 0xe9);
    assert(message[user_offset + 7] == 0);
    assert(message[user_offset + 8] == 0x2d);
    assert(message[user_offset + 9] == 0x4e);
    assert(message[user_offset + 10] == 0x3d);
    assert(message[user_offset + 11] == 0xd8);
    assert(message[user_offset + 12] == 0x00);
    assert(message[user_offset + 13] == 0xde);
    assert(rcg_ntlm_build_type3(domain, user, L"", lm, sizeof(lm),
                                nt, sizeof(nt), 0, message,
                                length - 1) == 0);
    return 0;
}
