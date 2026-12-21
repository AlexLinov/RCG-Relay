#include "rcg_args_compat.h"

#include <assert.h>

int main(void)
{
    const char adaptix_decoded_enum[] = { 0x7a, 0x7b, (char)0xa6 };
    const char raw_enum[] = "enum";
    const char raw_enum_verbose[] = "enum verbose";
    const char packed_enum[] = {
        0x09, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x00, 0x00,
        'e', 'n', 'u', 'm', 0x00
    };
    const char near_match[] = { 0x7a, 0x7b, (char)0xa7 };
    const char extended_match[] = { 0x7a, 0x7b, (char)0xa6, 0x00 };

    assert(rcg_is_adaptix_decoded_enum(adaptix_decoded_enum,
                                        sizeof(adaptix_decoded_enum)));
    assert(!rcg_is_adaptix_decoded_enum(raw_enum, sizeof(raw_enum) - 1));
    assert(!rcg_is_adaptix_decoded_enum(raw_enum_verbose,
                                         sizeof(raw_enum_verbose) - 1));
    assert(!rcg_is_adaptix_decoded_enum(packed_enum, sizeof(packed_enum)));
    assert(!rcg_is_adaptix_decoded_enum(near_match, sizeof(near_match)));
    assert(!rcg_is_adaptix_decoded_enum(extended_match,
                                         sizeof(extended_match)));
    assert(!rcg_is_adaptix_decoded_enum(0, 0));
    return 0;
}
