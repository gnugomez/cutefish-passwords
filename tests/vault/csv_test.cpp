// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/csv.h"

#include <gtest/gtest.h>

using namespace passwords::vault;

using Rows = std::vector<std::vector<std::string>>;

TEST(Csv, ReadsPlainRows)
{
    const CsvResult result = parseCsv("Title,URL\nMail,https://mail.example\n");
    ASSERT_FALSE(result.error);
    EXPECT_EQ(result.table.rows, (Rows{{"Title", "URL"}, {"Mail", "https://mail.example"}}));
    EXPECT_EQ(result.table.lines, (std::vector<size_t>{1, 2}));
}

TEST(Csv, SkipsTheByteOrderMarkAndTakesEveryLineEnd)
{
    const CsvResult result = parseCsv("\xEF\xBB\xBFTitle,User\r\na,b\rc,d\ne,f");
    ASSERT_FALSE(result.error);
    EXPECT_EQ(result.table.rows, (Rows{{"Title", "User"}, {"a", "b"}, {"c", "d"}, {"e", "f"}}));
    EXPECT_EQ(result.table.lines, (std::vector<size_t>{1, 2, 3, 4}));
}

TEST(Csv, QuotedFieldsKeepDelimitersQuotesAndLineBreaks)
{
    const CsvResult result =
        parseCsv("Title,Notes\n\"Bank, savings\",\"first line\r\nsecond \"\"quoted\"\" line\nthird\"\nnext,\"\"\n");
    ASSERT_FALSE(result.error);
    ASSERT_EQ(result.table.rows.size(), 3u);
    EXPECT_EQ(result.table.rows[1][0], "Bank, savings");
    EXPECT_EQ(result.table.rows[1][1], "first line\nsecond \"quoted\" line\nthird");
    EXPECT_EQ(result.table.rows[2], (std::vector<std::string>{"next", ""}));
    // The row after a field over three lines starts on the fifth.
    EXPECT_EQ(result.table.lines, (std::vector<size_t>{1, 2, 5}));
}

TEST(Csv, KeepsEmptyFieldsAndSkipsEmptyLines)
{
    const CsvResult result = parseCsv("a,,c\n\n\n,,\n,\n");
    ASSERT_FALSE(result.error);
    EXPECT_EQ(result.table.rows, (Rows{{"a", "", "c"}, {"", "", ""}, {"", ""}}));
    EXPECT_EQ(result.table.lines, (std::vector<size_t>{1, 4, 5}));
}

TEST(Csv, AQuoteInsideAnUnquotedFieldIsText)
{
    const CsvResult result = parseCsv("say \"hi\",x\n");
    ASSERT_FALSE(result.error);
    EXPECT_EQ(result.table.rows, (Rows{{"say \"hi\"", "x"}}));
}

TEST(Csv, AnUnterminatedQuoteNamesItsLine)
{
    const CsvResult result = parseCsv("a,b\nc,\"open\nstill open\n");
    ASSERT_TRUE(result.error);
    EXPECT_EQ(*result.error, (CsvError{CsvError::Kind::UnterminatedQuote, 2}));
    EXPECT_EQ(result.table.rows, (Rows{{"a", "b"}}));
}

TEST(Csv, TextAfterAClosingQuoteIsAnError)
{
    const CsvResult result = parseCsv("\"a\"b,c\n");
    ASSERT_TRUE(result.error);
    EXPECT_EQ(result.error->kind, CsvError::Kind::TextAfterQuote);
    // Spaces after it are let go.
    const CsvResult spaced = parseCsv("\"a\"  ,c\n");
    ASSERT_FALSE(spaced.error);
    EXPECT_EQ(spaced.table.rows, (Rows{{"a", "c"}}));
}

TEST(Csv, RefusesTextThatIsNotUtf8)
{
    for (const char* text : {"a,b\n\xff,c\n", "a,b\nc,\xC0\xAF\n", "a,b\nc,\xED\xA0\x80\n", "a,b\nc,\xE2\x82\n"}) {
        const CsvResult result = parseCsv(text);
        ASSERT_TRUE(result.error) << "case " << text[4];
        EXPECT_EQ(*result.error, (CsvError{CsvError::Kind::NotUtf8, 2}));
    }
    const CsvResult accented = parseCsv("Caf\xC3\xA9,\xF0\x9F\x94\x91\n");
    ASSERT_FALSE(accented.error);
    EXPECT_EQ(accented.table.rows[0][1], "\xF0\x9F\x94\x91");
}

TEST(Csv, DetectsTheDelimiterOutsideQuotes)
{
    EXPECT_EQ(detectCsvDelimiter("a,b,c\n"), ',');
    EXPECT_EQ(detectCsvDelimiter("a;b;c\nx,y,z,w\n"), ';');
    EXPECT_EQ(detectCsvDelimiter("a\tb\n"), '\t');
    EXPECT_EQ(detectCsvDelimiter("\"a;b;c;d\",x\n"), ',');
    EXPECT_EQ(detectCsvDelimiter("single\n"), ',');
    const CsvResult result = parseCsv("Title;Password\n\"x;y\";z\n");
    ASSERT_FALSE(result.error);
    EXPECT_EQ(result.table.rows, (Rows{{"Title", "Password"}, {"x;y", "z"}}));
}

TEST(Csv, EmptyTextHasNoRows)
{
    EXPECT_TRUE(parseCsv("").table.rows.empty());
    EXPECT_TRUE(parseCsv("\xEF\xBB\xBF").table.rows.empty());
    EXPECT_TRUE(parseCsv("\r\n\n").table.rows.empty());
}
