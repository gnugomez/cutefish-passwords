// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/cbor.h"

namespace passwords::browser::cbor {

static void appendHead(std::string& out, uint8_t major, uint64_t argument)
{
    const uint8_t type = uint8_t(major << 5);
    if (argument < 24) {
        out.push_back(char(type | argument));
        return;
    }
    int bytes = 8;
    uint8_t info = 27;
    if (argument <= 0xff) {
        bytes = 1;
        info = 24;
    } else if (argument <= 0xffff) {
        bytes = 2;
        info = 25;
    } else if (argument <= 0xffffffff) {
        bytes = 4;
        info = 26;
    }
    out.push_back(char(type | info));
    for (int i = bytes - 1; i >= 0; --i)
        out.push_back(char(argument >> (8 * i) & 0xff));
}

void appendInteger(std::string& out, int64_t value)
{
    if (value >= 0)
        appendHead(out, 0, uint64_t(value));
    else
        appendHead(out, 1, uint64_t(-(value + 1)));
}

void appendBytes(std::string& out, std::string_view bytes)
{
    appendHead(out, 2, bytes.size());
    out.append(bytes);
}

void appendText(std::string& out, std::string_view text)
{
    appendHead(out, 3, text.size());
    out.append(text);
}

void appendMap(std::string& out, size_t pairs)
{
    appendHead(out, 5, pairs);
}

} // namespace passwords::browser::cbor
