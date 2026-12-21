// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/csv.h"

#include <array>
#include <cstdint>

namespace passwords::vault {

static constexpr std::string_view kByteOrderMark = "\xEF\xBB\xBF";

// The line of the first byte that is not well-formed UTF-8 (overlong
// forms, surrogates and code points past U+10FFFF included); 0 when all is.
static size_t firstInvalidUtf8Line(std::string_view text)
{
    size_t line = 1;
    size_t i = 0;
    while (i < text.size()) {
        const auto byte = uint8_t(text[i]);
        if (byte == '\n' || (byte == '\r' && (i + 1 >= text.size() || text[i + 1] != '\n')))
            ++line;
        if (byte < 0x80) {
            ++i;
            continue;
        }
        size_t length = 0;
        uint32_t minimum = 0;
        uint32_t codePoint = 0;
        if ((byte & 0xE0) == 0xC0) {
            length = 2;
            minimum = 0x80;
            codePoint = byte & 0x1F;
        } else if ((byte & 0xF0) == 0xE0) {
            length = 3;
            minimum = 0x800;
            codePoint = byte & 0x0F;
        } else if ((byte & 0xF8) == 0xF0) {
            length = 4;
            minimum = 0x10000;
            codePoint = byte & 0x07;
        } else {
            return line;
        }
        if (i + length > text.size())
            return line;
        for (size_t k = 1; k < length; ++k) {
            const auto next = uint8_t(text[i + k]);
            if ((next & 0xC0) != 0x80)
                return line;
            codePoint = (codePoint << 6) | (next & 0x3F);
        }
        if (codePoint < minimum || codePoint > 0x10FFFF || (codePoint >= 0xD800 && codePoint <= 0xDFFF))
            return line;
        i += length;
    }
    return 0;
}

char detectCsvDelimiter(std::string_view text)
{
    if (text.starts_with(kByteOrderMark))
        text.remove_prefix(kByteOrderMark.size());
    constexpr std::array<char, 3> candidates{',', ';', '\t'};
    std::array<size_t, 3> counts{};
    bool quoted = false;
    for (const char c : text) {
        if (c == '"') {
            quoted = !quoted;
            continue;
        }
        if (!quoted && (c == '\n' || c == '\r'))
            break;
        if (quoted)
            continue;
        for (size_t k = 0; k < candidates.size(); ++k)
            counts[k] += c == candidates[k] ? 1 : 0;
    }
    size_t best = 0;
    for (size_t k = 1; k < candidates.size(); ++k) {
        if (counts[k] > counts[best])
            best = k;
    }
    return candidates[best];
}

CsvResult parseCsv(std::string_view text, char delimiter)
{
    CsvResult result;
    if (text.starts_with(kByteOrderMark))
        text.remove_prefix(kByteOrderMark.size());
    if (const size_t line = firstInvalidUtf8Line(text)) {
        result.error = CsvError{CsvError::Kind::NotUtf8, line};
        return result;
    }
    if (delimiter == 0)
        delimiter = detectCsvDelimiter(text);

    std::vector<std::string> row;
    std::string field;
    size_t line = 1;
    size_t rowLine = 1;
    // Whether the row has anything yet: a delimiter or a character.
    bool rowStarted = false;
    // Nothing of the current field read yet.
    bool atFieldStart = true;
    const auto endField = [&] {
        row.push_back(std::move(field));
        field.clear();
    };
    const auto endRow = [&] {
        if (rowStarted) {
            endField();
            result.table.rows.push_back(std::move(row));
            result.table.lines.push_back(rowLine);
        }
        row.clear();
        field.clear();
        rowStarted = false;
    };

    size_t i = 0;
    while (i < text.size()) {
        const char c = text[i];
        if (!rowStarted)
            rowLine = line;
        if (c == '"' && atFieldStart) {
            rowStarted = true;
            atFieldStart = false;
            const size_t startLine = line;
            ++i;
            bool closed = false;
            while (i < text.size()) {
                const char q = text[i];
                if (q == '"') {
                    if (i + 1 < text.size() && text[i + 1] == '"') {
                        field += '"';
                        i += 2;
                        continue;
                    }
                    ++i;
                    closed = true;
                    break;
                }
                if (q == '\r') {
                    field += '\n';
                    ++line;
                    i += (i + 1 < text.size() && text[i + 1] == '\n') ? 2 : 1;
                    continue;
                }
                if (q == '\n')
                    ++line;
                field += q;
                ++i;
            }
            if (!closed) {
                result.error = CsvError{CsvError::Kind::UnterminatedQuote, startLine};
                return result;
            }
            // Spaces after the closing quote are let go; anything else is an
            // error.
            while (i < text.size() && text[i] == ' ')
                ++i;
            if (i < text.size() && text[i] != delimiter && text[i] != '\n' && text[i] != '\r') {
                result.error = CsvError{CsvError::Kind::TextAfterQuote, line};
                return result;
            }
            continue;
        }
        if (c == delimiter) {
            rowStarted = true;
            atFieldStart = true;
            endField();
            ++i;
            continue;
        }
        if (c == '\r' || c == '\n') {
            atFieldStart = true;
            endRow();
            ++line;
            i += (c == '\r' && i + 1 < text.size() && text[i + 1] == '\n') ? 2 : 1;
            continue;
        }
        rowStarted = true;
        atFieldStart = false;
        field += c;
        ++i;
    }
    endRow();
    return result;
}

} // namespace passwords::vault
