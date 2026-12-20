// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/encoding.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::kdbx;

TEST(TimeEncodingTest, UnixEpochIsSecondsSinceYearOne)
{
    EXPECT_EQ(encodeTime(0), "APeRdw4AAAA=");
    EXPECT_EQ(decodeTime("APeRdw4AAAA="), 0);
}

TEST(TimeEncodingTest, TimesFromAnIndependentImplementation)
{
    EXPECT_EQ(decodeTime("uNq54g4AAAA="), 1797776312);
    EXPECT_EQ(encodeTime(1797776313), "udq54g4AAAA=");
}

TEST(TimeEncodingTest, RoundTrips)
{
    for (const model::Time time : {model::Time(-62135596800), model::Time(-1), model::Time(1), model::Time(253402300799)})
        EXPECT_EQ(decodeTime(encodeTime(time)), time);
}

TEST(TimeEncodingTest, AcceptsIsoText)
{
    EXPECT_EQ(decodeTime("1970-01-01T00:00:00Z"), 0);
    EXPECT_EQ(decodeTime("2024-02-29T12:34:56Z"), 1709210096);
    EXPECT_EQ(decodeTime("2024-02-29T14:34:56+02:00"), 1709210096);
    EXPECT_EQ(decodeTime("2024-02-29T12:34:56.123Z"), 1709210096);
    EXPECT_EQ(decodeTime("2024-02-29T12:34:56"), 1709210096);
    EXPECT_EQ(decodeTime("0001-01-01T00:00:00Z"), -62135596800);
}

TEST(TimeEncodingTest, RefusesGarbage)
{
    for (const char* text : {"", "not a time", "AAAA", "2024-13-01T00:00:00Z", "2024-01-01T25:00:00Z", "2024-01-01Tx"})
        EXPECT_FALSE(decodeTime(text)) << text;
}

TEST(UuidEncodingTest, RoundTripsAndRefusesWrongLengths)
{
    model::Uuid uuid;
    for (size_t i = 0; i < 16; ++i)
        uuid.bytes[i] = uint8_t(i * 17);
    EXPECT_EQ(decodeUuid(encodeUuid(uuid)), uuid);
    EXPECT_EQ(encodeUuid(model::Uuid()), "AAAAAAAAAAAAAAAAAAAAAA==");
    EXPECT_FALSE(decodeUuid("AAAA"));
    EXPECT_FALSE(decodeUuid("!!!"));
}

TEST(BytesEncodingTest, Base64AndHex)
{
    EXPECT_EQ(encodeBase64("hello"), "aGVsbG8=");
    EXPECT_EQ(decodeBase64("aGVs\nbG8="), "hello");
    EXPECT_FALSE(decodeBase64("a*b"));
    EXPECT_EQ(encodeHex(std::string("\x01\xab", 2)), "01ab");
    EXPECT_EQ(decodeHex("01 AB"), std::string("\x01\xab", 2));
    EXPECT_FALSE(decodeHex("0"));
    EXPECT_FALSE(decodeHex("0g"));
}

TEST(ValueEncodingTest, BoolsAndIntegers)
{
    EXPECT_EQ(decodeBool("True"), true);
    EXPECT_EQ(decodeBool("false"), false);
    EXPECT_FALSE(decodeBool("maybe"));
    EXPECT_EQ(decodeInteger(" -42 "), -42);
    EXPECT_FALSE(decodeInteger("4x"));
    EXPECT_FALSE(decodeInteger(""));
}
