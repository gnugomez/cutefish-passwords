// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/totp.h"

#include "support.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::vault;
using Algorithm = TotpConfig::Algorithm;

static const std::string kSha1Key = "12345678901234567890";
static const std::string kSha256Key = "12345678901234567890123456789012";
static const std::string kSha512Key = "1234567890123456789012345678901234567890123456789012345678901234";

static TotpConfig config(const std::string& secret, Algorithm algorithm, int digits = 8, int period = 30)
{
    TotpConfig config;
    config.secret = secret;
    config.algorithm = algorithm;
    config.digits = digits;
    config.period = period;
    return config;
}

TEST(TotpTest, Rfc6238Vectors)
{
    struct Vector
    {
        model::Time time;
        const char* sha1;
        const char* sha256;
        const char* sha512;
    };
    const Vector vectors[] = {
        {59, "94287082", "46119246", "90693936"},
        {1111111109, "07081804", "68084774", "25091201"},
        {1111111111, "14050471", "67062674", "99943326"},
        {1234567890, "89005924", "91819424", "93441116"},
        {2000000000, "69279037", "90698825", "38618901"},
        {20000000000, "65353130", "77737706", "47863826"},
    };
    for (const Vector& vector : vectors) {
        EXPECT_EQ(totpCode(config(kSha1Key, Algorithm::Sha1), vector.time), vector.sha1) << vector.time;
        EXPECT_EQ(totpCode(config(kSha256Key, Algorithm::Sha256), vector.time), vector.sha256) << vector.time;
        EXPECT_EQ(totpCode(config(kSha512Key, Algorithm::Sha512), vector.time), vector.sha512) << vector.time;
    }
}

TEST(TotpTest, Rfc4226Vectors)
{
    const char* expected[] = {"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"};
    for (uint64_t counter = 0; counter < 10; ++counter)
        EXPECT_EQ(hotpCode(kSha1Key, Algorithm::Sha1, 6, counter), expected[counter]) << counter;
    // The truncated values of appendix D, before the last modulo.
    EXPECT_EQ(hotpCode(kSha1Key, Algorithm::Sha1, 9, 0), "284755224");
    EXPECT_EQ(hotpCode(kSha1Key, Algorithm::Sha1, 9, 2), "137359152");
    // A period of one second makes the counter the time itself.
    EXPECT_EQ(totpCode(config(kSha1Key, Algorithm::Sha1, 6, 1), 3), "969429");
}

TEST(TotpTest, UnusableConfigurations)
{
    EXPECT_EQ(hotpCode("", Algorithm::Sha1, 6, 0), "");
    EXPECT_EQ(hotpCode(kSha1Key, Algorithm::Sha1, 0, 0), "");
    EXPECT_EQ(hotpCode(kSha1Key, Algorithm::Sha1, 10, 0), "");
    EXPECT_EQ(totpCode(config(kSha1Key, Algorithm::Sha1, 6, 0), 100), "");
}

TEST(TotpTest, SecondsRemaining)
{
    const TotpConfig thirty = config(kSha1Key, Algorithm::Sha1, 6, 30);
    EXPECT_EQ(totpSecondsRemaining(thirty, 0), 30);
    EXPECT_EQ(totpSecondsRemaining(thirty, 1), 29);
    EXPECT_EQ(totpSecondsRemaining(thirty, 29), 1);
    EXPECT_EQ(totpSecondsRemaining(thirty, 30), 30);
    EXPECT_EQ(totpSecondsRemaining(thirty, -1), 1);
    EXPECT_EQ(totpSecondsRemaining(config(kSha1Key, Algorithm::Sha1, 6, 60), 1234567890), 30);
}

TEST(TotpTest, Base32)
{
    EXPECT_EQ(base32Encode(kSha1Key), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    EXPECT_EQ(base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), kSha1Key);
    EXPECT_EQ(base32Decode("gezd gnbv gy3t qojq gezd gnbv gy3t qojq"), kSha1Key);
    EXPECT_EQ(base32Encode("f"), "MY");
    EXPECT_EQ(base32Decode("MY======"), "f");
    EXPECT_EQ(base32Decode("MY"), "f");
    EXPECT_EQ(base32Decode("MZXW6YQ="), "foob");
    EXPECT_EQ(base32Decode("MZXW6YTBOI"), "foobar");
    EXPECT_EQ(base32Decode(""), "");
    EXPECT_EQ(base32Decode("M1"), std::nullopt);
    EXPECT_EQ(base32Decode("MY=A"), std::nullopt);
    EXPECT_EQ(base32Decode("M"), std::nullopt);
    EXPECT_EQ(base32Decode("MZX"), std::nullopt);
    EXPECT_EQ(base32Decode("MZXW6Y"), std::nullopt);
}

TEST(TotpTest, ParsesUri)
{
    const std::optional<TotpConfig> parsed =
        parseOtpAuthUri("otpauth://totp/Example%20Co:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example%20Co");
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->secret, kSha1Key);
    EXPECT_EQ(parsed->issuer, "Example Co");
    EXPECT_EQ(parsed->account, "alice@example.com");
    EXPECT_EQ(parsed->algorithm, Algorithm::Sha1);
    EXPECT_EQ(parsed->digits, 6);
    EXPECT_EQ(parsed->period, 30);
}

TEST(TotpTest, ParsesEveryParameter)
{
    const std::optional<TotpConfig> parsed =
        parseOtpAuthUri("OTPAUTH://TOTP/alice?SECRET=gezdgnbvgy3tqojq%3D%3D%3D%3D&Algorithm=sha256&digits=8&period=60&issuer=Label+Co");
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->secret, "1234567890");
    EXPECT_EQ(parsed->algorithm, Algorithm::Sha256);
    EXPECT_EQ(parsed->digits, 8);
    EXPECT_EQ(parsed->period, 60);
    EXPECT_EQ(parsed->issuer, "Label+Co");
    EXPECT_EQ(parsed->account, "alice");

    const std::optional<TotpConfig> spaced = parseOtpAuthUri(" otpauth://totp/Issuer:%20bob?secret=GEZD%20GNBV&algorithm=SHA512 ");
    ASSERT_TRUE(spaced);
    EXPECT_EQ(spaced->issuer, "Issuer");
    EXPECT_EQ(spaced->account, "bob");
    EXPECT_EQ(spaced->algorithm, Algorithm::Sha512);

    // The issuer parameter wins over the label's; unknown parameters are ignored.
    const std::optional<TotpConfig> issuer = parseOtpAuthUri("otpauth://totp/Old:carol?secret=GEZDGNBV&issuer=New&image=x&&#frag");
    ASSERT_TRUE(issuer);
    EXPECT_EQ(issuer->issuer, "New");
}

TEST(TotpTest, RejectsMalformedUris)
{
    const char* rejected[] = {
        "",
        "http://totp/a?secret=GEZDGNBV",
        "otpauth://hotp/a?secret=GEZDGNBV&counter=1",
        "otpauth://totp/a",
        "otpauth://totp/a?issuer=x",
        "otpauth://totp/a?secret=",
        "otpauth://totp/a?secret=GEZ1",
        "otpauth://totp/a?secret=GEZDGNBV&digits=5",
        "otpauth://totp/a?secret=GEZDGNBV&digits=9",
        "otpauth://totp/a?secret=GEZDGNBV&digits=six",
        "otpauth://totp/a?secret=GEZDGNBV&period=0",
        "otpauth://totp/a?secret=GEZDGNBV&period=-30",
        "otpauth://totp/a?secret=GEZDGNBV&period=86401",
        "otpauth://totp/a?secret=GEZDGNBV&algorithm=MD5",
        "otpauth://totp/a%2?secret=GEZDGNBV",
        "otpauth://totp/a?secret=GEZDGNBV&issuer=%ZZ",
        "otpauth://totp/a?secret=GEZDGNBV&encoder=other",
    };
    for (const char* uri : rejected)
        EXPECT_EQ(parseOtpAuthUri(uri), std::nullopt) << uri;
}

TEST(TotpTest, UriRoundTrip)
{
    TotpConfig original = config(kSha256Key, Algorithm::Sha256, 7, 45);
    original.issuer = "Ex:ample & Co";
    original.account = "dave@example.com";
    const std::string uri = toOtpAuthUri(original);
    EXPECT_TRUE(uri.starts_with("otpauth://totp/Ex%3Aample%20%26%20Co:dave%40example.com?secret=")) << uri;
    EXPECT_EQ(parseOtpAuthUri(uri), original);

    TotpConfig bare = config(kSha1Key, Algorithm::Sha1, 6, 30);
    bare.account = "eve";
    EXPECT_EQ(toOtpAuthUri(bare), "otpauth://totp/eve?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30&digits=6&algorithm=SHA1");
    EXPECT_EQ(parseOtpAuthUri(toOtpAuthUri(bare)), bare);
}

TEST(TotpTest, ConfigFromOtpField)
{
    model::Entry entry = test::makeEntry("Site", "frank");
    EXPECT_EQ(totpConfig(entry), std::nullopt);
    entry.setValue(model::fields::Otp, "otpauth://totp/Site:frank?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8", true);
    const std::optional<TotpConfig> parsed = totpConfig(entry);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->digits, 8);
    EXPECT_EQ(totpCode(*parsed, 59), "94287082");
}

TEST(TotpTest, ConfigFromSeedAndSettings)
{
    model::Entry entry = test::makeEntry("Site", "grace");
    entry.setValue(kTotpSeedField, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", true);
    std::optional<TotpConfig> parsed = totpConfig(entry);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->period, 30);
    EXPECT_EQ(parsed->digits, 6);
    EXPECT_EQ(parsed->issuer, "Site");
    EXPECT_EQ(parsed->account, "grace");

    entry.setValue(kTotpSettingsField, "30;8");
    parsed = totpConfig(entry);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(totpCode(*parsed, 1111111109), "07081804");

    entry.setValue(kTotpSettingsField, "60;7");
    parsed = totpConfig(entry);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->period, 60);
    EXPECT_EQ(parsed->digits, 7);

    // A different encoder, or anything else unknown, gives no code rather than a wrong one.
    for (const char* settings : {"30;S", "30", "30;6;x", "0;6", "30;12"}) {
        entry.setValue(kTotpSettingsField, settings);
        EXPECT_EQ(totpConfig(entry), std::nullopt) << settings;
    }

    entry.setValue(kTotpSettingsField, "30;6");
    entry.setValue(kTotpSeedField, "not base32!");
    EXPECT_EQ(totpConfig(entry), std::nullopt);
}

TEST(TotpTest, OtpFieldWinsOverSeed)
{
    model::Entry entry = test::makeEntry("Site");
    entry.setValue(kTotpSeedField, "GEZDGNBV");
    entry.setValue(model::fields::Otp, "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=60");
    const std::optional<TotpConfig> parsed = totpConfig(entry);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->period, 60);
    EXPECT_EQ(parsed->secret, kSha1Key);

    // An unreadable otp field falls back to the pair.
    entry.setValue(model::fields::Otp, "garbage");
    ASSERT_TRUE(totpConfig(entry));
    EXPECT_EQ(totpConfig(entry)->secret, "12345");
}

static model::Entry timeOtpEntry(std::string_view key, const std::string& value)
{
    model::Entry entry;
    entry.setValue(model::fields::Title, "Site");
    entry.setValue(model::fields::UserName, "alice");
    entry.strings.push_back({std::string(key), value, true});
    return entry;
}

TEST(TotpTest, ConfigFromEveryTimeOtpSecretForm)
{
    const std::string key = "12345678901234567890";
    const model::Entry forms[] = {
        timeOtpEntry(kTimeOtpSecretField, key),
        timeOtpEntry(kTimeOtpSecretHexField, "3132333435363738393031323334353637383930"),
        timeOtpEntry(kTimeOtpSecretBase32Field, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
        timeOtpEntry(kTimeOtpSecretBase64Field, "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA="),
    };
    for (const model::Entry& entry : forms) {
        const std::optional<TotpConfig> parsed = totpConfig(entry);
        ASSERT_TRUE(parsed) << entry.strings.back().key;
        EXPECT_EQ(parsed->secret, key);
        EXPECT_EQ(parsed->algorithm, Algorithm::Sha1);
        EXPECT_EQ(parsed->digits, 6);
        EXPECT_EQ(parsed->period, 30);
        EXPECT_EQ(parsed->issuer, "Site");
        EXPECT_EQ(parsed->account, "alice");
    }
}

TEST(TotpTest, TimeOtpSettings)
{
    model::Entry entry = timeOtpEntry(kTimeOtpSecretBase32Field, "GEZDGNBVGY3TQOJQ");
    entry.strings.push_back({std::string(kTimeOtpLengthField), "8", true});
    entry.strings.push_back({std::string(kTimeOtpPeriodField), "60", true});
    entry.strings.push_back({std::string(kTimeOtpAlgorithmField), "HMAC-SHA-512", true});
    std::optional<TotpConfig> parsed = totpConfig(entry);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->digits, 8);
    EXPECT_EQ(parsed->period, 60);
    EXPECT_EQ(parsed->algorithm, Algorithm::Sha512);

    entry.setValue(kTimeOtpAlgorithmField, "HMAC-SHA-256");
    EXPECT_EQ(totpConfig(entry)->algorithm, Algorithm::Sha256);
    entry.setValue(kTimeOtpAlgorithmField, "HMAC-MD5");
    EXPECT_FALSE(totpConfig(entry));
    entry.setValue(kTimeOtpAlgorithmField, "");
    entry.setValue(kTimeOtpLengthField, "12");
    EXPECT_FALSE(totpConfig(entry));
    entry.setValue(kTimeOtpLengthField, "6");
    entry.setValue(kTimeOtpPeriodField, "0");
    EXPECT_FALSE(totpConfig(entry));
}

TEST(TotpTest, FirstTimeOtpSecretFormDecides)
{
    model::Entry entry = timeOtpEntry(kTimeOtpSecretBase32Field, "GEZDGNBVGY3TQOJQ");
    entry.strings.push_back({std::string(kTimeOtpSecretHexField), "41", true});
    EXPECT_EQ(totpConfig(entry)->secret, "A");
    entry.setValue(kTimeOtpSecretHexField, "4");
    EXPECT_FALSE(totpConfig(entry));
    entry.setValue(kTimeOtpSecretHexField, "");
    EXPECT_EQ(totpConfig(entry)->secret, "1234567890");
}

TEST(TotpTest, PrecedenceOfTheConventions)
{
    model::Entry entry = timeOtpEntry(kTimeOtpSecretField, "timeotp");
    entry.setValue(std::string(kTotpSeedField), base32Encode("seed"));
    EXPECT_EQ(totpConfig(entry)->secret, "timeotp");

    entry.setValue(std::string(model::fields::Otp), "otpauth://totp/x?secret=" + base32Encode("uri"));
    EXPECT_EQ(totpConfig(entry)->secret, "uri");

    // An unusable form gives way to the next.
    entry.setValue(std::string(model::fields::Otp), "otpauth://hotp/x?secret=AAAA");
    EXPECT_EQ(totpConfig(entry)->secret, "timeotp");
    entry.setValue(kTimeOtpAlgorithmField, "HMAC-MD5");
    EXPECT_EQ(totpConfig(entry)->secret, "seed");
}

TEST(TotpTest, SetTotpWritesOnlyTheOtpField)
{
    model::Entry entry = timeOtpEntry(kTimeOtpSecretBase32Field, "GEZDGNBVGY3TQOJQ");
    entry.strings.push_back({std::string(kTimeOtpPeriodField), "60", true});
    entry.setValue(std::string(kTotpSeedField), "AAAA");
    entry.setValue(std::string(kTotpSettingsField), "30;6");
    entry.setValue(std::string(model::fields::Otp), "stale");
    entry.setValue("Other", "kept");

    TotpConfig wanted = config("new key", Algorithm::Sha256, 8, 45);
    wanted.issuer = "Issuer";
    wanted.account = "alice";
    setTotp(entry, wanted);
    std::vector<std::string> keys;
    for (const model::StringField& field : entry.strings)
        keys.push_back(field.key);
    EXPECT_EQ(keys, (std::vector<std::string>{"Title", "UserName", "otp", "Other"}));
    EXPECT_TRUE(entry.field(model::fields::Otp)->isProtected);
    EXPECT_EQ(totpConfig(entry), wanted);

    model::Entry fresh;
    setTotp(fresh, wanted);
    ASSERT_TRUE(fresh.field(model::fields::Otp));
    EXPECT_TRUE(fresh.field(model::fields::Otp)->isProtected);
}

TEST(TotpTest, ClearTotpRemovesEveryConvention)
{
    model::Entry entry;
    entry.setValue("Other", "kept");
    for (std::string_view key : {model::fields::Otp, kTotpSeedField, kTotpSettingsField, kTimeOtpSecretField, kTimeOtpSecretHexField,
                                 kTimeOtpSecretBase32Field, kTimeOtpSecretBase64Field, kTimeOtpLengthField, kTimeOtpPeriodField,
                                 kTimeOtpAlgorithmField}) {
        EXPECT_TRUE(isTotpField(key)) << key;
        entry.setValue(key, "x");
    }
    clearTotp(entry);
    ASSERT_EQ(entry.strings.size(), 1u);
    EXPECT_EQ(entry.strings[0].key, "Other");
    EXPECT_FALSE(totpConfig(entry));

    EXPECT_FALSE(isTotpField("Other"));
    EXPECT_FALSE(isTotpField("TimeOtp-Secret-Base16"));
    EXPECT_FALSE(isTotpField("OTP"));
}

TEST(TotpTest, AnOverlongSecretGivesNoCodeAndNoException)
{
    // Longer than the library's HMAC accepts; it threw past every caller.
    const std::string longest(kTotpMaxSecretBytes, 'k');
    const std::string tooLong(8250, 'k');
    EXPECT_FALSE(hotpCode(longest, TotpConfig::Algorithm::Sha1, 6, 1).empty());
    EXPECT_TRUE(hotpCode(tooLong, TotpConfig::Algorithm::Sha1, 6, 1).empty());
    EXPECT_TRUE(hotpCode(std::string(kTotpMaxSecretBytes + 1, 'k'), TotpConfig::Algorithm::Sha512, 8, 1).empty());

    TotpConfig config;
    config.secret = tooLong;
    EXPECT_TRUE(totpCode(config, 1000).empty());
}

TEST(TotpTest, EveryFormRefusesAnOverlongSecret)
{
    const std::string encoded = base32Encode(std::string(kTotpMaxSecretBytes + 1, 'k'));
    const std::string fits = base32Encode(std::string(kTotpMaxSecretBytes, 'k'));
    EXPECT_FALSE(parseOtpAuthUri("otpauth://totp/Example?secret=" + encoded));
    EXPECT_TRUE(parseOtpAuthUri("otpauth://totp/Example?secret=" + fits));

    model::Entry entry;
    entry.setValue(model::fields::Otp, "otpauth://totp/Example?secret=" + encoded, true);
    EXPECT_FALSE(totpConfig(entry));

    model::Entry legacy;
    legacy.setValue(std::string(kTotpSeedField), encoded, true);
    EXPECT_FALSE(totpConfig(legacy));

    for (const std::string_view field : {kTimeOtpSecretField, kTimeOtpSecretBase32Field}) {
        model::Entry timeOtp;
        timeOtp.setValue(std::string(field),
                         field == kTimeOtpSecretField ? std::string(kTotpMaxSecretBytes + 1, 'k') : encoded, true);
        EXPECT_FALSE(totpConfig(timeOtp));
    }
    model::Entry hex;
    hex.setValue(std::string(kTimeOtpSecretHexField), std::string(2 * (kTotpMaxSecretBytes + 1), 'a'), true);
    EXPECT_FALSE(totpConfig(hex));
    model::Entry base64;
    base64.setValue(std::string(kTimeOtpSecretBase64Field), std::string(4 * 400, 'A'), true);
    EXPECT_FALSE(totpConfig(base64));
}
