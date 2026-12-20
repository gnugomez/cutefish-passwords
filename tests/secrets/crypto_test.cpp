// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/crypto.h"

#include <gtest/gtest.h>

using namespace passwords::secrets;
using crypto::Bytes;

namespace {

Bytes hex(const std::string& text)
{
    Bytes bytes;
    for (size_t i = 0; i + 1 < text.size(); i += 2)
        bytes.push_back(uint8_t(std::stoi(text.substr(i, 2), nullptr, 16)));
    return bytes;
}

std::string toHex(const Bytes& bytes)
{
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (const uint8_t byte : bytes) {
        text += digits[byte >> 4];
        text += digits[byte & 0xf];
    }
    return text;
}

// Computed independently from RFC 2409's prime and RFC 5869's definition
// with arbitrary-precision integers and HMAC-SHA256.
const char* kPrivateA = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const char* kPrivateB = "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";
const char* kPublicA =
    "457120764f3a1e6fd58103e41a4093a6c8bc1d97cb8759de41c21afdd2d3048a5ef3d88ce24aa6ba4fe30bcfb0b0f75abf1a8aeaff3723f1"
    "bf53740c902005e1199fabad7c538e94a7034fd585339a02f3634893f748929d2a7257643e398130541ae64124c17d4507a97f1cbebeb7b9"
    "33642b8df479eb59e36cfeffbf1671dd";
const char* kPublicB =
    "0cfaaafb160cda22c4b61bc983d934b3953eaf41645c7936908b573e512116d5ad177dbb3e5bdd566fa953af8fecd9edca184a033f917e75"
    "17bff399a6a8aa01240321ff82be7d764f9f7cbb4151aec400f2925aa1cbccc3e6108751f2a9e31a5c1c0a7d6396cd79f178ae67608c5318"
    "b180106c6f7d4c5cf0c2ab54a3286d2b";
const char* kShared =
    "a8aea6c2abe04a3722dfe9f38a0a53472e3ce7ed32bbef7b88aff82fea5a18e86d21a80161f59f7802fe1046a19595fe285de7c8908822f5"
    "d0a604b765b38b2d06bc045f74b0c74886a0c24a4ee0e8a3f961bc0be44280796786789c5e0972ae5155c402f345f2846db80dfaba2abba8"
    "aaab28f89f7865197e66980d75518335";
const char* kSessionKey = "5d8124262036ed218dc0ab3d8b3bf568";

TEST(Crypto, PublicValuesOfTheSecondOakleyGroup)
{
    EXPECT_EQ(toHex(crypto::DhKeyPair::fromPrivateValue(hex(kPrivateA)).publicValue()), kPublicA);
    // Leading zero bytes are kept: 128 bytes always.
    const Bytes publicB = crypto::DhKeyPair::fromPrivateValue(hex(kPrivateB)).publicValue();
    EXPECT_EQ(publicB.size(), 128u);
    EXPECT_EQ(toHex(publicB), kPublicB);
}

TEST(Crypto, AgreementAndSessionKeyKnownAnswer)
{
    const auto a = crypto::DhKeyPair::fromPrivateValue(hex(kPrivateA));
    const auto b = crypto::DhKeyPair::fromPrivateValue(hex(kPrivateB));
    EXPECT_EQ(toHex(a.agree(hex(kPublicB)).value()), kShared);
    EXPECT_EQ(toHex(b.agree(hex(kPublicA)).value()), kShared);
    EXPECT_EQ(toHex(a.deriveKey(hex(kPublicB)).value()), kSessionKey);
    EXPECT_EQ(toHex(b.deriveKey(hex(kPublicA)).value()), kSessionKey);
}

TEST(Crypto, PeerValueWithoutLeadingZerosAgreesTheSame)
{
    const auto a = crypto::DhKeyPair::fromPrivateValue(hex(kPrivateA));
    // The public value of B starts with 0x0c: a client may send 128 bytes
    // or the minimal encoding, which is the same integer.
    Bytes minimal = hex(kPublicB);
    ASSERT_EQ(minimal.front(), 0x0c);
    EXPECT_EQ(toHex(a.deriveKey(minimal).value()), kSessionKey);
    Bytes padded(1, 0);
    padded.insert(padded.end(), minimal.begin(), minimal.end());
    EXPECT_FALSE(a.deriveKey(padded)) << "longer than the prime";
}

TEST(Crypto, RefusesValuesOutsideTheGroup)
{
    const auto a = crypto::DhKeyPair::generate();
    EXPECT_FALSE(a.agree({}));
    EXPECT_FALSE(a.agree({0}));
    EXPECT_FALSE(a.agree({1}));
    // p - 1 and p.
    Bytes p = hex("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3"
                  "CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5"
                  "AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF");
    EXPECT_FALSE(a.agree(p));
    p.back() = 0xfe;
    EXPECT_FALSE(a.agree(p));
    p.back() = 0xfd;
    EXPECT_TRUE(a.agree(p));
}

TEST(Crypto, TwoGeneratedPairsAgree)
{
    const auto a = crypto::DhKeyPair::generate();
    const auto b = crypto::DhKeyPair::generate();
    EXPECT_EQ(a.deriveKey(b.publicValue()), b.deriveKey(a.publicValue()));
    EXPECT_NE(a.publicValue(), b.publicValue());
}

TEST(Crypto, HkdfRfc5869TestCase1)
{
    const Bytes okm = crypto::hkdfSha256(hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), hex("000102030405060708090a0b0c"),
                                         hex("f0f1f2f3f4f5f6f7f8f9"), 42);
    EXPECT_EQ(toHex(okm), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
}

TEST(Crypto, HkdfRfc5869TestCase3EmptySaltAndInfo)
{
    const Bytes okm = crypto::hkdfSha256(hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), {}, {}, 42);
    EXPECT_EQ(toHex(okm), "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
}

TEST(Crypto, AesCbcSp800_38aVectorAndPadding)
{
    // SP 800-38A, F.2.1 CBC-AES128.Encrypt: four whole blocks, then a full
    // block of PKCS#7 padding.
    const Bytes key = hex("2b7e151628aed2a6abf7158809cf4f3c");
    const Bytes iv = hex("000102030405060708090a0b0c0d0e0f");
    const Bytes plain = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
    const std::string text(plain.begin(), plain.end());
    const Bytes encrypted = crypto::encrypt(key, iv, text).value();
    ASSERT_EQ(encrypted.size(), 80u);
    EXPECT_EQ(toHex(Bytes(encrypted.begin(), encrypted.begin() + 64)),
              "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
              "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7");
    EXPECT_EQ(crypto::decrypt(key, iv, encrypted).value(), text);
}

TEST(Crypto, PaddingOfShortAndEmptyValues)
{
    const Bytes key = crypto::randomBytes(16);
    const Bytes iv = crypto::randomBytes(16);
    EXPECT_EQ(crypto::encrypt(key, iv, "").value().size(), 16u);
    EXPECT_EQ(crypto::encrypt(key, iv, "fifteen bytes!!").value().size(), 16u);
    EXPECT_EQ(crypto::encrypt(key, iv, "sixteen bytes!!!").value().size(), 32u);
    EXPECT_EQ(crypto::decrypt(key, iv, crypto::encrypt(key, iv, "").value()).value(), "");
}

TEST(Crypto, RefusesWhatDoesNotDecrypt)
{
    const Bytes key = crypto::randomBytes(16);
    const Bytes iv = crypto::randomBytes(16);
    Bytes encrypted = crypto::encrypt(key, iv, "a secret").value();
    EXPECT_FALSE(crypto::decrypt(key, iv, Bytes(encrypted.begin(), encrypted.end() - 1)));
    EXPECT_FALSE(crypto::decrypt(key, Bytes(15), encrypted));
    EXPECT_FALSE(crypto::decrypt(Bytes(15), iv, encrypted));
    EXPECT_FALSE(crypto::decrypt(key, iv, {}));
    // A wrong key leaves a padding that, almost always, does not check.
    int refused = 0;
    for (int i = 0; i < 16; ++i)
        refused += !crypto::decrypt(crypto::randomBytes(16), iv, encrypted).has_value();
    EXPECT_GE(refused, 12);
}

} // namespace
