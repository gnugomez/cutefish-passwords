// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/display_text.h"

#include <cstdint>
#include <vector>

namespace passwords::browser {

static constexpr char32_t kReplacement = 0xFFFD;

// The next code point of `text` from `at`, which it advances; U+FFFD for a
// byte that does not start a valid, shortest sequence.
static char32_t nextCodePoint(std::string_view text, size_t& at)
{
    const uint8_t lead = uint8_t(text[at++]);
    if (lead < 0x80)
        return lead;
    size_t length = 0;
    char32_t value = 0;
    char32_t minimum = 0;
    if ((lead & 0xE0) == 0xC0) {
        length = 1;
        value = lead & 0x1F;
        minimum = 0x80;
    } else if ((lead & 0xF0) == 0xE0) {
        length = 2;
        value = lead & 0x0F;
        minimum = 0x800;
    } else if ((lead & 0xF8) == 0xF0) {
        length = 3;
        value = lead & 0x07;
        minimum = 0x10000;
    } else {
        return kReplacement;
    }
    if (at + length > text.size())
        return kReplacement;
    for (size_t i = 0; i < length; ++i) {
        const uint8_t next = uint8_t(text[at + i]);
        if ((next & 0xC0) != 0x80)
            return kReplacement;
        value = (value << 6) | (next & 0x3F);
    }
    at += length;
    if (value < minimum || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF))
        return kReplacement;
    return value;
}

static void appendUtf8(std::string& out, char32_t c)
{
    if (c < 0x80) {
        out.push_back(char(c));
    } else if (c < 0x800) {
        out.push_back(char(0xC0 | (c >> 6)));
        out.push_back(char(0x80 | (c & 0x3F)));
    } else if (c < 0x10000) {
        out.push_back(char(0xE0 | (c >> 12)));
        out.push_back(char(0x80 | ((c >> 6) & 0x3F)));
        out.push_back(char(0x80 | (c & 0x3F)));
    } else {
        out.push_back(char(0xF0 | (c >> 18)));
        out.push_back(char(0x80 | ((c >> 12) & 0x3F)));
        out.push_back(char(0x80 | ((c >> 6) & 0x3F)));
        out.push_back(char(0x80 | (c & 0x3F)));
    }
}

static bool isBidiControl(char32_t c)
{
    return (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069) || c == 0x200E || c == 0x200F
           || c == 0x061C;
}

static bool isLineBreaking(char32_t c)
{
    return c < 0x20 || (c >= 0x7F && c <= 0x9F) || c == 0x2028 || c == 0x2029;
}

std::string displayText(std::string_view text, size_t maxCharacters)
{
    std::vector<char32_t> characters;
    characters.reserve(text.size());
    size_t at = 0;
    while (at < text.size()) {
        const char32_t c = nextCodePoint(text, at);
        if (isBidiControl(c))
            continue;
        characters.push_back(isLineBreaking(c) ? U' ' : c);
    }
    size_t begin = 0;
    size_t end = characters.size();
    while (begin < end && characters[begin] == U' ')
        ++begin;
    while (end > begin && characters[end - 1] == U' ')
        --end;
    const bool cut = maxCharacters > 0 && end - begin > maxCharacters;
    if (cut) {
        end = begin + maxCharacters - 1;
        while (end > begin && characters[end - 1] == U' ')
            --end;
    }
    std::string out;
    out.reserve(end - begin + 3);
    for (size_t i = begin; i < end; ++i)
        appendUtf8(out, characters[i]);
    if (cut)
        appendUtf8(out, U'\u2026');
    return out;
}

} // namespace passwords::browser
