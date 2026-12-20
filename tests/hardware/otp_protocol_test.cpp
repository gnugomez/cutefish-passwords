// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fake_device.h"

#include <gtest/gtest.h>

using namespace passwords::hardware;
using namespace passwords::hardware::test;

// The vectors below were computed independently of this code from the
// protocol's description: the frame, its CRC, the reports it is cut into,
// and the HMAC-SHA1 a slot answers.
static const std::string kSeed = "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc";

static std::vector<std::string> writes(const FakeDevice& device)
{
    std::vector<std::string> out;
    for (const std::string& entry : device.log) {
        if (entry.starts_with("w:"))
            out.push_back(entry.substr(2));
    }
    return out;
}

TEST(OtpProtocolTest, Crc16IsTheKeysVariant)
{
    const std::string text = "123456789";
    EXPECT_EQ(otp::crc16(reinterpret_cast<const uint8_t*>(text.data()), text.size()), 0x6f91);
}

TEST(OtpProtocolTest, PaddingOfAThirtyTwoByteSeed)
{
    const std::string padded = otp::paddedChallenge(unhex(kSeed));
    std::string expected = kSeed;
    for (int i = 0; i < 32; ++i)
        expected += "20";
    EXPECT_EQ(hex(padded), expected);
    EXPECT_EQ(otp::paddedChallenge(std::string(64, 'x')), std::string(64, 'x'));
}

TEST(OtpProtocolTest, FrameCarriesCommandAndCrcOfThePayload)
{
    const auto bytes = otp::frame(otp::kCommandHmacSlot2, otp::paddedChallenge(unhex(kSeed)));
    std::string expected = kSeed;
    for (int i = 0; i < 32; ++i)
        expected += "20";
    expected += "383d02000000";
    EXPECT_EQ(hex(bytes.data(), bytes.size()), expected);
}

TEST(OtpProtocolTest, ChallengeExchangesTheExactReports)
{
    FakeDevice device;
    const Response response = otp::challengeHmac(device, 2, unhex(kSeed), Interaction());
    ASSERT_EQ(response.error, Error::None) << response.detail;
    EXPECT_EQ(hex(response.bytes), "5a71d850c064878342ede85ae4bdd1c5d8d9edf6");
    EXPECT_FALSE(response.touched);

    const std::vector<std::string> expected{
        "030a11181f262d80", "343b424950575e81", "656c737a81888f82", "969da4abb2b9c083",
        "c7ced5dc20202084", "2020202020202085", "2020202020202086", "2020202020202087",
        "2020202020202088", "20383d0200000089", "000000000000008f",
    };
    EXPECT_EQ(writes(device), expected);
    // The status, a poll before each of the ten reports, then the four
    // slices of the answer and its end.
    EXPECT_EQ(device.reads, 1 + 10 + 5);
    EXPECT_EQ(device.log.at(0), "r:0005040307020000");
    EXPECT_EQ(device.log.at(21), "r:5a71d850c0648740");
    EXPECT_EQ(device.log.at(22), "r:8342ede85ae4bd41");
    EXPECT_EQ(device.log.at(23), "r:d1c5d8d9edf66b42");
    EXPECT_EQ(device.log.at(24), "r:9900000000000043");
}

TEST(OtpProtocolTest, FixedLengthSlotHashesAllSixtyFourBytes)
{
    FakeDevice device;
    device.key.variableLength = false;
    const Response response = otp::challengeHmac(device, 2, unhex(kSeed), Interaction());
    ASSERT_EQ(response.error, Error::None);
    EXPECT_EQ(hex(response.bytes), "17fa71541df2631e37a63f98c86cf66397a210fc");
}

TEST(OtpProtocolTest, SeedEndingInThePadByteLosesItToo)
{
    // What the key does with such a seed: every program sends the same 64
    // bytes, so every one gets the same answer.
    std::string seed;
    for (int i = 1; i <= 32; ++i)
        seed.push_back(char(i));
    FakeDevice device;
    const Response response = otp::challengeHmac(device, 2, seed, Interaction());
    ASSERT_EQ(response.error, Error::None);
    EXPECT_EQ(hex(response.bytes), "013fad23886bdd06e9ced5b41c1f2cf4ce79d295");
}

TEST(OtpProtocolTest, SerialNumberIsBigEndian)
{
    FakeDevice device;
    Error error = Error::Failed;
    const std::optional<uint32_t> serial = otp::readSerial(device, error);
    ASSERT_TRUE(serial);
    EXPECT_EQ(error, Error::None);
    EXPECT_EQ(*serial, 12345678u);
    const std::vector<std::string> expected{"0000000000000080", "00106b5b00000089", "000000000000008f"};
    EXPECT_EQ(writes(device), expected);
}

TEST(OtpProtocolTest, EmptySlotIsNotChallenged)
{
    FakeDevice device;
    device.touchLevel = otp::kSlot1Valid;
    const Response response = otp::challengeHmac(device, 2, unhex(kSeed), Interaction());
    EXPECT_EQ(response.error, Error::NotConfigured);
    EXPECT_TRUE(writes(device).empty());
}

TEST(OtpProtocolTest, TouchIsAskedForOnceAndWaitedFor)
{
    FakeDevice device;
    device.touchPolls = 4;
    int asked = 0;
    Interaction interaction;
    interaction.touchNeeded = [&] { ++asked; };
    const Response response = otp::challengeHmac(device, 2, unhex(kSeed), interaction);
    ASSERT_EQ(response.error, Error::None);
    EXPECT_TRUE(response.touched);
    EXPECT_EQ(asked, 1);
    EXPECT_EQ(hex(response.bytes), "5a71d850c064878342ede85ae4bdd1c5d8d9edf6");
}

TEST(OtpProtocolTest, CallerThatWillNotWaitGetsWouldBlockAndTheKeyIsReset)
{
    FakeDevice device;
    device.touchPolls = 4;
    Interaction interaction;
    interaction.mayBlock = false;
    const Response response = otp::challengeHmac(device, 2, unhex(kSeed), interaction);
    EXPECT_EQ(response.error, Error::WouldBlock);
    EXPECT_TRUE(response.bytes.empty());
    EXPECT_EQ(writes(device).back(), "000000000000008f");
}

TEST(OtpProtocolTest, CancelWhileWaitingForTouchResetsTheKey)
{
    FakeDevice device;
    device.touchForever = true;
    Interaction interaction;
    interaction.cancelled = makeCancelFlag();
    interaction.touchNeeded = [&] { interaction.cancelled->store(true); };
    const Response response = otp::challengeHmac(device, 2, unhex(kSeed), interaction);
    EXPECT_EQ(response.error, Error::Cancelled);
    EXPECT_EQ(device.dummies, 1);
}

TEST(OtpProtocolTest, UnplugWhileWaitingForTouchFails)
{
    FakeDevice device;
    device.touchForever = true;
    device.unplugAfterReads = 15;
    const Response response = otp::challengeHmac(device, 2, unhex(kSeed), Interaction());
    EXPECT_EQ(response.error, Error::Failed);
    EXPECT_TRUE(response.bytes.empty());
}

TEST(OtpProtocolTest, KeyGivingUpOnTheTouchIsATimeout)
{
    FakeDevice device;
    device.touchPolls = 2;
    device.touchTimesOut = true;
    const Response response = otp::challengeHmac(device, 2, unhex(kSeed), Interaction());
    EXPECT_EQ(response.error, Error::TouchTimeout);
}

TEST(OtpProtocolTest, AnswerWithABadCrcIsRefused)
{
    FakeDevice device;
    device.corruptCrc = true;
    const Response response = otp::challengeHmac(device, 2, unhex(kSeed), Interaction());
    EXPECT_EQ(response.error, Error::Failed);
    EXPECT_TRUE(response.bytes.empty());
}

TEST(OtpProtocolTest, UnpluggedKeyFails)
{
    FakeDevice device;
    device.unplugged = true;
    EXPECT_EQ(otp::challengeHmac(device, 2, unhex(kSeed), Interaction()).error, Error::Failed);
    EXPECT_FALSE(otp::readStatus(device));
}

TEST(OtpProtocolTest, OversizedChallengeIsRefusedBeforeTheKey)
{
    FakeDevice device;
    EXPECT_EQ(otp::challengeHmac(device, 2, std::string(65, 'x'), Interaction()).error, Error::Failed);
    EXPECT_EQ(device.reads, 0);
}
