// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/casefold.h"

#include <cstdint>

namespace passwords::vault {

// Upper case at even code points, lower case at the odd one after it.
static bool isEvenPair(char32_t c, char32_t first, char32_t last)
{
    return c >= first && c <= last && c % 2 == 0;
}

// Upper case at odd code points, lower case at the even one after it.
static bool isOddPair(char32_t c, char32_t first, char32_t last)
{
    return c >= first && c <= last && c % 2 == 1;
}

static char32_t foldCodePoint(char32_t c)
{
    if (c < 0x80)
        return c >= 'A' && c <= 'Z' ? c + 0x20 : c;
    if (c < 0x100)
        return c >= 0xC0 && c <= 0xDE && c != 0xD7 ? c + 0x20 : c;

    if (c < 0x180) {
        switch (c) {
        case 0x130:
            return 'i';
        case 0x178:
            return 0xFF;
        case 0x17F:
            return 's';
        default:
            break;
        }
        if (isOddPair(c, 0x139, 0x148) || isOddPair(c, 0x179, 0x17E))
            return c + 1;
        if (isEvenPair(c, 0x100, 0x12F) || isEvenPair(c, 0x132, 0x137) || isEvenPair(c, 0x14A, 0x177))
            return c + 1;
        return c;
    }

    if (c < 0x250) {
        if (isOddPair(c, 0x1CD, 0x1DC))
            return c + 1;
        if (isEvenPair(c, 0x1DE, 0x1EF) || isEvenPair(c, 0x1F8, 0x21F) || isEvenPair(c, 0x222, 0x233))
            return c + 1;
        return c;
    }

    if (c >= 0x370 && c < 0x400) {
        if (c == 0x386)
            return 0x3AC;
        if (c >= 0x388 && c <= 0x38A)
            return c + 37;
        if (c == 0x38C)
            return 0x3CC;
        if (c == 0x38E || c == 0x38F)
            return c + 63;
        if (c >= 0x391 && c <= 0x3AB && c != 0x3A2)
            return c + 0x20;
        if (c == 0x3C2)
            return 0x3C3;
        if (isEvenPair(c, 0x3D8, 0x3EF))
            return c + 1;
        return c;
    }

    if (c >= 0x400 && c < 0x530) {
        if (c < 0x410)
            return c + 0x50;
        if (c < 0x430)
            return c + 0x20;
        if (c == 0x4C0)
            return 0x4CF;
        if (isOddPair(c, 0x4C1, 0x4CE))
            return c + 1;
        if (isEvenPair(c, 0x460, 0x481) || isEvenPair(c, 0x48A, 0x4BF) || isEvenPair(c, 0x4D0, 0x52F))
            return c + 1;
        return c;
    }

    if (c >= 0x1E00 && c < 0x1F00) {
        if (c == 0x1E9E)
            return 0xDF;
        if (isEvenPair(c, 0x1E00, 0x1E95) || isEvenPair(c, 0x1EA0, 0x1EFF))
            return c + 1;
        return c;
    }

    if (c >= 0xFF21 && c <= 0xFF3A)
        return c + 0x20;
    return c;
}

// The length of the sequence at `text` and its code point, or 0 when it is
// not valid UTF-8.
static size_t decode(const unsigned char* text, size_t size, char32_t& codePoint)
{
    const unsigned char lead = text[0];
    size_t length = 0;
    char32_t value = 0;
    if (lead >= 0xC2 && lead <= 0xDF) {
        length = 2;
        value = lead & 0x1F;
    } else if (lead >= 0xE0 && lead <= 0xEF) {
        length = 3;
        value = lead & 0x0F;
    } else if (lead >= 0xF0 && lead <= 0xF4) {
        length = 4;
        value = lead & 0x07;
    } else {
        return 0;
    }
    if (size < length)
        return 0;
    for (size_t i = 1; i < length; ++i) {
        if ((text[i] & 0xC0) != 0x80)
            return 0;
        value = (value << 6) | (text[i] & 0x3F);
    }
    if ((length == 3 && value < 0x800) || (length == 4 && (value < 0x10000 || value > 0x10FFFF)))
        return 0;
    codePoint = value;
    return length;
}

static char* encode(char32_t c, char* out)
{
    if (c < 0x80) {
        *out++ = char(c);
    } else if (c < 0x800) {
        *out++ = char(0xC0 | (c >> 6));
        *out++ = char(0x80 | (c & 0x3F));
    } else if (c < 0x10000) {
        *out++ = char(0xE0 | (c >> 12));
        *out++ = char(0x80 | ((c >> 6) & 0x3F));
        *out++ = char(0x80 | (c & 0x3F));
    } else {
        *out++ = char(0xF0 | (c >> 18));
        *out++ = char(0x80 | ((c >> 12) & 0x3F));
        *out++ = char(0x80 | ((c >> 6) & 0x3F));
        *out++ = char(0x80 | (c & 0x3F));
    }
    return out;
}

void foldCase(std::string_view text, std::string& out)
{
    // No folded code point is longer in UTF-8 than the one it replaces, so
    // the text's own size is enough.
    out.resize(text.size());
    char* write = out.data();
    const auto* bytes = reinterpret_cast<const unsigned char*>(text.data());
    const size_t size = text.size();
    size_t i = 0;
    while (i < size) {
        const unsigned char byte = bytes[i];
        if (byte < 0x80) {
            *write++ = byte >= 'A' && byte <= 'Z' ? char(byte + 0x20) : char(byte);
            ++i;
            continue;
        }
        char32_t codePoint = 0;
        const size_t length = decode(bytes + i, size - i, codePoint);
        if (length == 0) {
            *write++ = char(byte);
            ++i;
            continue;
        }
        const char32_t folded = foldCodePoint(codePoint);
        if (folded == codePoint) {
            for (size_t k = 0; k < length; ++k)
                *write++ = text[i + k];
        } else {
            write = encode(folded, write);
        }
        i += length;
    }
    out.resize(size_t(write - out.data()));
}

std::string foldCase(std::string_view text)
{
    std::string out;
    out.reserve(text.size());
    foldCase(text, out);
    return out;
}

// The next folded code point of `text` from `i`, which it advances. A byte
// that is not valid UTF-8 counts as a code point of its own value.
static char32_t nextFolded(std::string_view text, size_t& i)
{
    const auto* bytes = reinterpret_cast<const unsigned char*>(text.data());
    const unsigned char byte = bytes[i];
    if (byte < 0x80) {
        ++i;
        return byte >= 'A' && byte <= 'Z' ? byte + 0x20 : byte;
    }
    char32_t codePoint = 0;
    const size_t length = decode(bytes + i, text.size() - i, codePoint);
    if (length == 0) {
        ++i;
        return byte;
    }
    i += length;
    return foldCodePoint(codePoint);
}

int compareFolded(std::string_view a, std::string_view b)
{
    size_t i = 0;
    size_t j = 0;
    while (i < a.size() && j < b.size()) {
        const char32_t x = nextFolded(a, i);
        const char32_t y = nextFolded(b, j);
        if (x != y)
            return x < y ? -1 : 1;
    }
    if (i < a.size())
        return 1;
    if (j < b.size())
        return -1;
    return 0;
}

} // namespace passwords::vault
