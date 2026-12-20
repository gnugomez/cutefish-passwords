// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/codec.h"
#include "browser/envelope.h"
#include "browser/framing.h"

#include <gtest/gtest.h>

#include <cstring>

using namespace passwords::browser;

namespace {

template<size_t N>
std::array<uint8_t, N> fromHex(std::string_view hex)
{
    std::array<uint8_t, N> out{};
    for (size_t i = 0; i < N; ++i)
        out[i] = uint8_t(std::stoi(std::string(hex.substr(i * 2, 2)), nullptr, 16));
    return out;
}

std::string bytesFromHex(std::string_view hex)
{
    std::string out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(char(std::stoi(std::string(hex.substr(i, 2)), nullptr, 16)));
    return out;
}

// Made with the reference NaCl implementation (libsodium 1.0.22's
// crypto_scalarmult_curve25519_base, crypto_box_easy and sodium_increment).
constexpr std::string_view kAliceSecret = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
constexpr std::string_view kAlicePublic = "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c";
constexpr std::string_view kBobSecret = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
constexpr std::string_view kBobPublic = "605a725d2a4adfeeb1a29e17edd621c1b7593ee8cdbc44ac6c4ab6e2f805d23c";
constexpr std::string_view kNonce = "101112131415161718191a1b1c1d1e1f2021222324252627";
constexpr std::string_view kBoxes[][2] = {
    {"", "1324aaece7f39d3d8e324dc7092c2143"},
    {R"({"action":"get-databasehash"})",
     "49c5b4fa46a343169d5dca1008c2257550a539835e8ede2776bec8672c313bb9d7dd873352451f65c04c9e603f"},
    {"The quick brown fox jumps over the lazy dog",
     "937e96d068c3ffac27125840b1a92fb97fef3dc05b92d82a3fa48872263278fdd0c69e715943177dd21f993427a6312552a34fd1ac296be915e38c"},
};
constexpr std::string_view kIncremented = "111112131415161718191a1b1c1d1e1f2021222324252627";
constexpr std::string_view kCarryIncremented = "000001000000000000000000000000000000000000000000";

} // namespace

TEST(Envelope, PublicKeysMatchTheReference)
{
    const envelope::KeyPair alice = envelope::keyPairFromSecret(fromHex<32>(kAliceSecret));
    const envelope::KeyPair bob = envelope::keyPairFromSecret(fromHex<32>(kBobSecret));
    EXPECT_EQ(alice.publicKey, fromHex<32>(kAlicePublic));
    EXPECT_EQ(bob.publicKey, fromHex<32>(kBobPublic));
}

TEST(Envelope, SealMatchesTheReference)
{
    const envelope::Nonce nonce = fromHex<24>(kNonce);
    for (const auto& [plaintext, box] : kBoxes) {
        const std::string sealed =
                envelope::seal(plaintext, nonce, fromHex<32>(kBobPublic), fromHex<32>(kAliceSecret));
        EXPECT_EQ(encodeHex(sealed), box) << plaintext;
    }
}

TEST(Envelope, OpensTheReferenceBoxesFromEitherSide)
{
    const envelope::Nonce nonce = fromHex<24>(kNonce);
    for (const auto& [plaintext, box] : kBoxes) {
        const std::optional<std::string> opened =
                envelope::open(bytesFromHex(box), nonce, fromHex<32>(kAlicePublic), fromHex<32>(kBobSecret));
        ASSERT_TRUE(opened.has_value());
        EXPECT_EQ(*opened, plaintext);
    }
}

TEST(Envelope, RefusesAnythingTampered)
{
    const envelope::Nonce nonce = fromHex<24>(kNonce);
    const std::string box = bytesFromHex(kBoxes[1][1]);
    for (size_t i = 0; i < box.size(); ++i) {
        std::string changed = box;
        changed[i] = char(changed[i] ^ 0x01);
        EXPECT_FALSE(envelope::open(changed, nonce, fromHex<32>(kAlicePublic), fromHex<32>(kBobSecret))) << i;
    }
    envelope::Nonce other = nonce;
    other[23] ^= 1;
    EXPECT_FALSE(envelope::open(box, other, fromHex<32>(kAlicePublic), fromHex<32>(kBobSecret)));
    EXPECT_FALSE(envelope::open(box, nonce, fromHex<32>(kBobPublic), fromHex<32>(kBobSecret)));
    EXPECT_FALSE(envelope::open(box.substr(0, 15), nonce, fromHex<32>(kAlicePublic), fromHex<32>(kBobSecret)));
    EXPECT_FALSE(envelope::open("", nonce, fromHex<32>(kAlicePublic), fromHex<32>(kBobSecret)));
}

TEST(Envelope, RoundTripsBetweenFreshKeys)
{
    const envelope::KeyPair a = envelope::generateKeyPair();
    const envelope::KeyPair b = envelope::generateKeyPair();
    EXPECT_NE(a.publicKey, b.publicKey);
    EXPECT_EQ(envelope::keyPairFromSecret(a.secretKey).publicKey, a.publicKey);
    envelope::Nonce nonce{};
    nonce[3] = 9;
    const std::string message(100000, 'x');
    const std::string box = envelope::seal(message, nonce, b.publicKey, a.secretKey);
    EXPECT_EQ(box.size(), message.size() + envelope::kMacBytes);
    EXPECT_EQ(envelope::open(box, nonce, a.publicKey, b.secretKey), message);
}

TEST(Envelope, IncrementIsLittleEndianLikeTheReference)
{
    EXPECT_EQ(envelope::increment(fromHex<24>(kNonce)), fromHex<24>(kIncremented));
    envelope::Nonce carry{};
    carry[0] = 0xff;
    carry[1] = 0xff;
    EXPECT_EQ(envelope::increment(carry), fromHex<24>(kCarryIncremented));
    envelope::Nonce full;
    full.fill(0xff);
    EXPECT_EQ(envelope::increment(full), envelope::Nonce{});
}

TEST(Envelope, ReadsOnlyExactBase64Keys)
{
    const envelope::PublicKey key = fromHex<32>(kAlicePublic);
    const std::string text = envelope::toBase64(key);
    EXPECT_EQ(text.size(), 44u);
    EXPECT_EQ(envelope::publicKeyFromBase64(text), key);
    EXPECT_FALSE(envelope::publicKeyFromBase64(text.substr(0, 43)));
    EXPECT_FALSE(envelope::publicKeyFromBase64(text + "AAAA"));
    EXPECT_FALSE(envelope::publicKeyFromBase64(""));
    EXPECT_FALSE(envelope::nonceFromBase64(text));
    EXPECT_EQ(envelope::nonceFromBase64(envelope::toBase64(fromHex<24>(kNonce))), fromHex<24>(kNonce));
}

TEST(Codec, Base64IsStrict)
{
    EXPECT_EQ(encodeBase64(""), "");
    EXPECT_EQ(encodeBase64("f"), "Zg==");
    EXPECT_EQ(encodeBase64("fo"), "Zm8=");
    EXPECT_EQ(encodeBase64("foo"), "Zm9v");
    EXPECT_EQ(encodeBase64("\xfb\xff"), "+/8=");
    EXPECT_EQ(decodeBase64("Zm9vYg=="), "foob");
    EXPECT_EQ(decodeBase64(""), "");
    EXPECT_FALSE(decodeBase64("Zm9vYg"));
    EXPECT_FALSE(decodeBase64("Zm9vYg="));
    EXPECT_FALSE(decodeBase64("Zm9vYh=="));
    EXPECT_FALSE(decodeBase64("Zm9v Yg=="));
    EXPECT_FALSE(decodeBase64("Zm9v\nYg=="));
    EXPECT_FALSE(decodeBase64("Zm-_"));
    EXPECT_FALSE(decodeBase64("Zg==Zg=="));
    EXPECT_FALSE(decodeBase64("===="));
}

TEST(Codec, Base64UrlTakesUnpaddedOrPadded)
{
    EXPECT_EQ(encodeBase64Url("\xfb\xff"), "-_8");
    EXPECT_EQ(decodeBase64Url("-_8"), "\xfb\xff");
    EXPECT_EQ(decodeBase64Url("-_8="), "\xfb\xff");
    EXPECT_FALSE(decodeBase64Url("+/8"));
    EXPECT_FALSE(decodeBase64Url("-_9"));
    EXPECT_FALSE(decodeBase64Url("A"));
    EXPECT_FALSE(decodeBase64Url("-_8=="));
    for (int length = 0; length < 70; ++length) {
        std::string bytes;
        for (int i = 0; i < length; ++i)
            bytes.push_back(char(i * 37 + 11));
        EXPECT_EQ(decodeBase64Url(encodeBase64Url(bytes)), bytes);
        EXPECT_EQ(decodeBase64(encodeBase64(bytes)), bytes);
    }
}

TEST(Codec, UuidHexAndHashes)
{
    passwords::model::Uuid uuid{};
    for (size_t i = 0; i < uuid.bytes.size(); ++i)
        uuid.bytes[i] = uint8_t(0xa0 + i);
    const std::string hex = uuidToHex(uuid);
    EXPECT_EQ(hex, "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
    EXPECT_EQ(uuidFromHex(hex), uuid);
    EXPECT_EQ(uuidFromHex("A0A1A2A3A4A5A6A7A8A9AAABACADAEAF"), uuid);
    EXPECT_FALSE(uuidFromHex(hex.substr(1)));
    EXPECT_FALSE(uuidFromHex("a0a1a2a3-a4a5-a6a7-a8a9-aaabacadaeaf"));
    EXPECT_FALSE(uuidFromHex("g0a1a2a3a4a5a6a7a8a9aaabacadaeaf"));
    EXPECT_EQ(encodeHex(sha256Bytes("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_TRUE(constantTimeEquals("abc", "abc"));
    EXPECT_FALSE(constantTimeEquals("abc", "abd"));
    EXPECT_FALSE(constantTimeEquals("abc", "abcd"));
}

TEST(Framing, FramesAndReadsInPieces)
{
    const std::string a = frame("{\"a\":1}");
    ASSERT_EQ(a.size(), 4u + 7u);
    uint32_t length = 0;
    std::memcpy(&length, a.data(), 4);
    EXPECT_EQ(length, 7u);

    FrameReader reader;
    const std::string stream = a + frame("[]") + frame("x");
    for (char c : stream)
        reader.append(std::string_view(&c, 1));
    EXPECT_EQ(reader.next(), "{\"a\":1}");
    EXPECT_EQ(reader.next(), "[]");
    EXPECT_EQ(reader.next(), "x");
    EXPECT_FALSE(reader.next());
    EXPECT_FALSE(reader.failed());
    EXPECT_EQ(reader.buffered(), 0u);
}

TEST(Framing, RefusesEmptyAndOversizedMessagesForGood)
{
    EXPECT_EQ(frame(std::string(kMaxMessageBytes + 1, 'x')), "");
    EXPECT_EQ(frame(std::string(kMaxMessageBytes, 'x')).size(), kMaxMessageBytes + 4);

    FrameReader zero;
    zero.append(std::string(4, '\0'));
    EXPECT_FALSE(zero.next());
    EXPECT_TRUE(zero.failed());
    zero.append(frame("ok"));
    EXPECT_FALSE(zero.next());

    FrameReader huge;
    const uint32_t big = uint32_t(kMaxMessageBytes + 1);
    huge.append(std::string(reinterpret_cast<const char*>(&big), 4));
    EXPECT_FALSE(huge.next());
    EXPECT_TRUE(huge.failed());

    // The header after a good message is checked before anything else
    // arrives, so a peer cannot make the reader wait on 4 GiB.
    FrameReader late;
    const uint32_t max = 0xffffffffu;
    late.append(frame("ok") + std::string(reinterpret_cast<const char*>(&max), 4));
    EXPECT_EQ(late.next(), "ok");
    EXPECT_FALSE(late.next());
    EXPECT_TRUE(late.failed());
}

TEST(Framing, KeepsAtMostOnePartialMessage)
{
    FrameReader reader;
    const std::string message = frame(std::string(1000, 'y'));
    reader.append(message.substr(0, 500));
    EXPECT_FALSE(reader.next());
    EXPECT_EQ(reader.buffered(), 500u);
    reader.append(message.substr(500));
    EXPECT_EQ(reader.next(), std::string(1000, 'y'));
    EXPECT_EQ(reader.buffered(), 0u);
}
