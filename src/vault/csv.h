// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Comma-separated values as RFC 4180 has them, read as leniently as the
// files password apps export: UTF-8 with or without a byte order mark;
// lines ended by CRLF, LF or CR; fields quoted or not, a quote inside a
// quoted field doubled, line breaks inside one kept as LF. A quote in the
// middle of an unquoted field is taken as text. A line with nothing on it
// is no row. The delimiter is a comma, a semicolon or a tab.
namespace passwords::vault {

struct CsvTable
{
    std::vector<std::vector<std::string>> rows;
    // The line each row starts on, counted from 1, for messages.
    std::vector<size_t> lines;
};

struct CsvError
{
    enum class Kind {
        // The text is not UTF-8.
        NotUtf8,
        // A quoted field runs to the end of the file.
        UnterminatedQuote,
        // A character after the closing quote of a field, before the next
        // delimiter or line end.
        TextAfterQuote,
    };

    bool operator==(const CsvError&) const = default;

    Kind kind;
    size_t line = 0;
};

struct CsvResult
{
    CsvTable table;
    // Set: the table holds the rows before the line named.
    std::optional<CsvError> error;
};

// The delimiter of the first line: whichever of comma, semicolon and tab
// appears most outside quotes, a comma when none does.
char detectCsvDelimiter(std::string_view text);

// `delimiter` 0 detects it.
CsvResult parseCsv(std::string_view text, char delimiter = 0);

} // namespace passwords::vault
