// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/keyringtext.h"

#include <cstdint>
#include <vector>

namespace passwords::shell {

namespace {

constexpr char32_t kReplacement = 0xfffd;

// The next code point, or U+FFFD for a byte that does not start a valid
// sequence (which is then skipped alone).
char32_t next(std::string_view text, size_t& i)
{
    const auto byte = static_cast<unsigned char>(text[i]);
    size_t length = 0;
    char32_t code = 0;
    if (byte < 0x80) {
        ++i;
        return byte;
    } else if ((byte & 0xe0) == 0xc0) {
        length = 2;
        code = byte & 0x1f;
    } else if ((byte & 0xf0) == 0xe0) {
        length = 3;
        code = byte & 0x0f;
    } else if ((byte & 0xf8) == 0xf0) {
        length = 4;
        code = byte & 0x07;
    } else {
        ++i;
        return kReplacement;
    }
    if (i + length > text.size()) {
        ++i;
        return kReplacement;
    }
    for (size_t k = 1; k < length; ++k) {
        const auto continuation = static_cast<unsigned char>(text[i + k]);
        if ((continuation & 0xc0) != 0x80) {
            ++i;
            return kReplacement;
        }
        code = code << 6 | (continuation & 0x3f);
    }
    const char32_t minimum = length == 2 ? 0x80 : length == 3 ? 0x800 : 0x10000;
    if (code < minimum || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
        ++i;
        return kReplacement;
    }
    i += length;
    return code;
}

void append(std::string& out, char32_t code)
{
    if (code < 0x80) {
        out += char(code);
    } else if (code < 0x800) {
        out += char(0xc0 | (code >> 6));
        out += char(0x80 | (code & 0x3f));
    } else if (code < 0x10000) {
        out += char(0xe0 | (code >> 12));
        out += char(0x80 | ((code >> 6) & 0x3f));
        out += char(0x80 | (code & 0x3f));
    } else {
        out += char(0xf0 | (code >> 18));
        out += char(0x80 | ((code >> 12) & 0x3f));
        out += char(0x80 | ((code >> 6) & 0x3f));
        out += char(0x80 | (code & 0x3f));
    }
}

bool isBidiControl(char32_t code)
{
    return (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069) || code == 0x200e
        || code == 0x200f || code == 0x061c;
}

bool isBreakOrControl(char32_t code)
{
    return code < 0x20 || (code >= 0x7f && code <= 0x9f) || code == 0x2028 || code == 0x2029;
}

} // namespace

std::string shownText(std::string_view text, size_t maxCharacters)
{
    std::vector<char32_t> codes;
    size_t i = 0;
    while (i < text.size()) {
        const char32_t code = next(text, i);
        if (isBidiControl(code))
            continue;
        codes.push_back(isBreakOrControl(code) ? char32_t(' ') : code);
    }
    const bool cut = codes.size() > maxCharacters;
    if (cut)
        codes.resize(maxCharacters > 0 ? maxCharacters - 1 : 0);
    std::string out;
    out.reserve(codes.size() + 3);
    for (const char32_t code : codes)
        append(out, code);
    if (cut)
        append(out, 0x2026);
    return out;
}

} // namespace passwords::shell
