// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/cbor.h"
#include "browser/codec.h"
#include "browser/passkey.h"
#include "browser/passkey_entry.h"
#include "browser/public_suffix.h"

#include "browser_support.h"
#include "psl_fixture.h"
#include "test_cbor.h"

#include <botan/data_src.h>
#include <botan/ecdsa.h>
#include <botan/pk_keys.h>
#include <botan/pubkey.h>
#include <botan/rsa.h>
#include <botan/x509_key.h>

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::browser;
using passwords::browser::test::Value;
namespace tcbor = passwords::browser::test::cbor;

namespace {

const PublicSuffixList& suffixes()
{
    static const PublicSuffixList list = PublicSuffixList::parse(test::kSuffixFixture);
    return list;
}

const passkey::OriginRules kRules{&suffixes(), false};

constexpr std::string_view kChallenge = "dGhpcyBpcyBhIGNoYWxsZW5nZSE";
constexpr std::string_view kUserId = "dXNlci0xMjM";

Value creationOptions(std::vector<int> algorithms = {-7})
{
    Value::Array parameters;
    for (int alg : algorithms) {
        Value parameter = Value::object();
        parameter.insert("type", "public-key");
        parameter.insert("alg", alg);
        parameters.push_back(parameter);
    }
    Value rp = Value::object();
    rp.insert("id", "example.com");
    rp.insert("name", "Example");
    Value user = Value::object();
    user.insert("id", std::string(kUserId));
    user.insert("name", "alice");
    user.insert("displayName", "Alice");
    Value options = Value::object();
    options.insert("challenge", std::string(kChallenge));
    options.insert("rp", rp);
    options.insert("user", user);
    options.insert("pubKeyCredParams", Value(parameters));
    return options;
}

Value requestOptions(std::vector<std::string> allow = {})
{
    Value options = Value::object();
    options.insert("challenge", std::string(kChallenge));
    options.insert("rpId", "example.com");
    if (!allow.empty()) {
        Value::Array list;
        for (const std::string& id : allow) {
            Value descriptor = Value::object();
            descriptor.insert("type", "public-key");
            descriptor.insert("id", id);
            list.push_back(descriptor);
        }
        options.insert("allowCredentials", Value(list));
    }
    return options;
}

std::string decoded(const Value& value)
{
    return decodeBase64Url(value.toString()).value_or("<invalid>");
}

std::unique_ptr<Botan::Public_Key> spkiKey(const std::string& der)
{
    Botan::DataSource_Memory source(reinterpret_cast<const uint8_t*>(der.data()), der.size());
    return Botan::X509::load_key(source);
}

bool verify(const Botan::Public_Key& key, int alg, const std::string& message, const std::string& signature)
{
    std::unique_ptr<Botan::PK_Verifier> verifier;
    if (alg == -7)
        verifier = std::make_unique<Botan::PK_Verifier>(key, "SHA-256", Botan::Signature_Format::DerSequence);
    else if (alg == -8)
        verifier = std::make_unique<Botan::PK_Verifier>(key, "Pure");
    else
        verifier = std::make_unique<Botan::PK_Verifier>(key, "PKCS1v15(SHA-256)");
    return verifier->verify_message(reinterpret_cast<const uint8_t*>(message.data()), message.size(),
                                    reinterpret_cast<const uint8_t*>(signature.data()), signature.size());
}

std::string bytesOf(const std::vector<uint8_t>& data)
{
    return std::string(reinterpret_cast<const char*>(data.data()), data.size());
}

std::string bigEndian(const Botan::BigInt& value)
{
    std::vector<uint8_t> out(value.bytes());
    value.serialize_to(out);
    return bytesOf(out);
}

// Checks a registration the way a relying party does, and returns the
// credential's public key.
std::unique_ptr<Botan::Public_Key> checkRegistration(const passkey::Registration& registration, int alg)
{
    const Value& response = registration.response;
    EXPECT_EQ(response["type"].toString(), "public-key");
    EXPECT_EQ(response["authenticatorAttachment"].toString(), "platform");
    EXPECT_EQ(response["id"].toString(), registration.credential.credentialId);
    EXPECT_EQ(decoded(response["id"]).size(), 32u);
    const Value& inner = response["response"];
    EXPECT_EQ(inner["publicKeyAlgorithm"].toInt(), alg);

    const Value clientData = test::parse(decoded(inner["clientDataJSON"]));
    EXPECT_EQ(clientData["type"].toString(), "webauthn.create");
    EXPECT_EQ(clientData["challenge"].toString(), kChallenge);
    EXPECT_EQ(clientData["origin"].toString(), "https://www.example.com");
    EXPECT_EQ(clientData["crossOrigin"].toBool(true), false);

    const std::optional<tcbor::Item> attestation = tcbor::decode(decoded(inner["attestationObject"]));
    EXPECT_TRUE(attestation);
    if (!attestation)
        return nullptr;
    EXPECT_EQ(attestation->find("fmt")->bytes, "none");
    EXPECT_EQ(attestation->find("attStmt")->kind, tcbor::Item::Kind::Map);
    EXPECT_TRUE(attestation->find("attStmt")->pairs.empty());
    const std::string authData = attestation->find("authData")->bytes;
    EXPECT_EQ(decoded(inner["authenticatorData"]), authData);

    EXPECT_EQ(authData.substr(0, 32), sha256Bytes("example.com"));
    const uint8_t flags = uint8_t(authData[32]);
    EXPECT_EQ(flags, passkey::kUserPresent | passkey::kUserVerified | passkey::kBackupEligible
                             | passkey::kBackupState | passkey::kAttestedData);
    EXPECT_EQ(authData.substr(33, 4), std::string(4, '\0'));
    EXPECT_EQ(authData.substr(37, 16), std::string(16, '\0'));
    const size_t idLength = size_t(uint8_t(authData[53])) << 8 | uint8_t(authData[54]);
    EXPECT_EQ(idLength, 32u);
    EXPECT_EQ(authData.substr(55, idLength), decoded(response["id"]));

    tcbor::Reader reader(std::string_view(authData).substr(55 + idLength));
    const std::optional<tcbor::Item> cose = reader.read();
    EXPECT_TRUE(cose && reader.atEnd());
    if (!cose)
        return nullptr;
    EXPECT_EQ(cose->find(3)->integer(), alg);

    std::unique_ptr<Botan::Public_Key> key = spkiKey(decoded(inner["publicKey"]));
    EXPECT_TRUE(key);
    if (!key)
        return nullptr;
    if (alg == -7) {
        EXPECT_EQ(cose->pairs.size(), 5u);
        EXPECT_EQ(cose->find(1)->integer(), 2);
        EXPECT_EQ(cose->find(-1)->integer(), 1);
        const std::string point = bytesOf(key->raw_public_key_bits());
        EXPECT_EQ(point, "\x04" + cose->find(-2)->bytes + cose->find(-3)->bytes);
        EXPECT_EQ(cose->find(-2)->bytes.size(), 32u);
    } else if (alg == -8) {
        EXPECT_EQ(cose->pairs.size(), 4u);
        EXPECT_EQ(cose->find(1)->integer(), 1);
        EXPECT_EQ(cose->find(-1)->integer(), 6);
        EXPECT_EQ(bytesOf(key->raw_public_key_bits()), cose->find(-2)->bytes);
    } else {
        EXPECT_EQ(cose->pairs.size(), 4u);
        EXPECT_EQ(cose->find(1)->integer(), 3);
        const auto* rsa = dynamic_cast<const Botan::RSA_PublicKey*>(key.get());
        EXPECT_TRUE(rsa);
        if (rsa) {
            EXPECT_EQ(rsa->key_length(), 2048u);
            EXPECT_EQ(bigEndian(rsa->get_n()), cose->find(-1)->bytes);
            EXPECT_EQ(bigEndian(rsa->get_e()), cose->find(-2)->bytes);
        }
    }
    return key;
}

} // namespace

class PasskeyAlgorithms : public testing::TestWithParam<int>
{
};

TEST_P(PasskeyAlgorithms, RegistersAndSignsVerifiably)
{
    const int alg = GetParam();
    const passkey::Parsed<passkey::CreationOptions> creation =
            passkey::parseCreationOptions(creationOptions({alg}), "https://www.example.com", kRules);
    ASSERT_TRUE(creation.value);
    const std::optional<passkey::Registration> registration = passkey::createCredential(*creation.value);
    ASSERT_TRUE(registration);
    EXPECT_EQ(registration->credential.relyingParty, "example.com");
    EXPECT_EQ(registration->credential.userHandle, kUserId);
    EXPECT_EQ(registration->credential.userName, "alice");
    EXPECT_TRUE(registration->credential.privateKeyPem.starts_with("-----BEGIN PRIVATE KEY-----"));
    const std::unique_ptr<Botan::Public_Key> key = checkRegistration(*registration, alg);
    ASSERT_TRUE(key);

    const passkey::Parsed<passkey::RequestOptions> request = passkey::parseRequestOptions(
            requestOptions({registration->credential.credentialId}), "https://www.example.com", kRules);
    ASSERT_TRUE(request.value);
    const std::optional<Value> assertion = passkey::getAssertion(*request.value, registration->credential);
    ASSERT_TRUE(assertion);
    EXPECT_EQ((*assertion)["id"].toString(), registration->credential.credentialId);
    EXPECT_EQ((*assertion)["type"].toString(), "public-key");
    const Value& inner = (*assertion)["response"];
    EXPECT_EQ(inner["userHandle"].toString(), kUserId);
    const std::string clientData = decoded(inner["clientDataJSON"]);
    EXPECT_EQ(test::parse(clientData)["type"].toString(), "webauthn.get");
    const std::string authData = decoded(inner["authenticatorData"]);
    ASSERT_EQ(authData.size(), 37u);
    EXPECT_EQ(authData.substr(0, 32), sha256Bytes("example.com"));
    EXPECT_EQ(uint8_t(authData[32]),
              passkey::kUserPresent | passkey::kUserVerified | passkey::kBackupEligible | passkey::kBackupState);
    const std::string signature = decoded(inner["signature"]);
    EXPECT_TRUE(verify(*key, alg, authData + sha256Bytes(clientData), signature));
    EXPECT_FALSE(verify(*key, alg, authData + sha256Bytes(clientData + " "), signature));
}

INSTANTIATE_TEST_SUITE_P(All, PasskeyAlgorithms, testing::Values(-7, -8, -257));

// What other programs that read the same entries require of the stored form.
TEST_P(PasskeyAlgorithms, StoresTheCredentialInTheFormOthersRead)
{
    Value options = creationOptions({GetParam()});
    Value user = options["user"];
    user.insert("id", std::string(kUserId) + "=");
    options.insert("user", user);
    const passkey::Parsed<passkey::CreationOptions> creation =
            passkey::parseCreationOptions(options, "https://www.example.com", kRules);
    ASSERT_TRUE(creation.value);
    const std::optional<passkey::Registration> registration = passkey::createCredential(*creation.value);
    ASSERT_TRUE(registration);
    const passkey::Credential& credential = registration->credential;

    EXPECT_EQ(credential.userHandle, kUserId);
    for (const std::string& text : {credential.credentialId, credential.userHandle}) {
        EXPECT_FALSE(text.empty());
        EXPECT_EQ(text.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"), std::string::npos)
                << text;
    }

    // PKCS #8 PEM: the label, base 64 in lines of 64 columns, a final newline.
    const std::string& pem = credential.privateKeyPem;
    const std::string begin = "-----BEGIN PRIVATE KEY-----\n";
    const std::string end = "-----END PRIVATE KEY-----\n";
    ASSERT_TRUE(pem.starts_with(begin));
    ASSERT_TRUE(pem.ends_with(end));
    std::vector<std::string> lines;
    for (size_t start = begin.size(); start < pem.size() - end.size();) {
        const size_t newline = pem.find('\n', start);
        ASSERT_NE(newline, std::string::npos);
        lines.push_back(pem.substr(start, newline - start));
        start = newline + 1;
    }
    ASSERT_FALSE(lines.empty());
    for (size_t i = 0; i < lines.size(); ++i) {
        if (i + 1 < lines.size())
            EXPECT_EQ(lines[i].size(), 64u) << i;
        else
            EXPECT_LE(lines[i].size(), 64u);
        EXPECT_EQ(lines[i].find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="), std::string::npos);
    }
}

TEST(Passkey, PrefersEs256ThenTheRelyingPartysOrder)
{
    auto first = [](std::vector<int> algorithms) {
        const auto parsed = passkey::parseCreationOptions(creationOptions(algorithms), "https://example.com", kRules);
        return parsed.value ? int(parsed.value->algorithms.front()) : int(parsed.error);
    };
    EXPECT_EQ(first({-8, -7}), -7);
    EXPECT_EQ(first({-35, -257, -7}), -7);
    EXPECT_EQ(first({-8, -257}), -8);
    EXPECT_EQ(first({-257, -8}), -257);
    EXPECT_EQ(first({}), -7);
    EXPECT_EQ(first({-35, -36}), int(protocol::Error::PasskeysNoSupportedAlgorithms));
}

TEST(Passkey, ChecksOriginsAndRelyingPartyIds)
{
    using protocol::Error;
    auto error = [](std::string_view origin, Value rpId, const passkey::OriginRules& rules = kRules) {
        Value options = creationOptions();
        Value rp = Value::object();
        rp.insert("id", rpId);
        options.insert("rp", rp);
        const auto parsed = passkey::parseCreationOptions(options, origin, rules);
        return parsed.value ? std::optional<Error>() : std::optional<Error>(parsed.error);
    };
    EXPECT_EQ(error("https://example.com", "example.com"), std::nullopt);
    EXPECT_EQ(error("https://www.example.com", "example.com"), std::nullopt);
    EXPECT_EQ(error("https://www.example.com", "EXAMPLE.com"), std::nullopt);
    EXPECT_EQ(error("https://www.example.com", nullptr), std::nullopt);
    EXPECT_EQ(error("https://a.b.example.co.uk", "b.example.co.uk"), std::nullopt);
    EXPECT_EQ(error("https://example.com", "www.example.com"), Error::PasskeysDomainRpIdMismatch);
    EXPECT_EQ(error("https://example.com", "other.com"), Error::PasskeysDomainRpIdMismatch);
    EXPECT_EQ(error("https://example.com", "com"), Error::PasskeysDomainRpIdMismatch);
    EXPECT_EQ(error("https://example.co.uk", "co.uk"), Error::PasskeysDomainRpIdMismatch);
    EXPECT_EQ(error("https://alice.pages.example.io", "pages.example.io"), Error::PasskeysDomainRpIdMismatch);
    EXPECT_EQ(error("https://notexample.com", "example.com"), Error::PasskeysDomainRpIdMismatch);
    EXPECT_EQ(error("https://www.example.com", "example.com", {nullptr, false}), Error::PasskeysDomainRpIdMismatch);
    EXPECT_EQ(error("https://example.com", 5), Error::PasskeysDomainRpIdMismatch);
    EXPECT_EQ(error("http://example.com", "example.com"), Error::PasskeysOriginNotAllowed);
    EXPECT_EQ(error("https://example.com/", "example.com"), Error::PasskeysOriginNotAllowed);
    EXPECT_EQ(error("https://example.com:443", "example.com"), Error::PasskeysOriginNotAllowed);
    EXPECT_EQ(error("https://user@example.com", "example.com"), Error::PasskeysOriginNotAllowed);
    EXPECT_EQ(error("https://1.2.3.4", "1.2.3.4"), Error::PasskeysDomainIsNotValid);
    EXPECT_EQ(error("http://localhost", "localhost"), Error::PasskeysOriginNotAllowed);
    EXPECT_EQ(error("http://localhost", "localhost", {&suffixes(), true}), std::nullopt);
    EXPECT_EQ(error("http://app.localhost:3000", "app.localhost", {&suffixes(), true}), std::nullopt);
    EXPECT_EQ(error("http://example.com", "example.com", {&suffixes(), true}), Error::PasskeysOriginNotAllowed);
    EXPECT_TRUE(passkey::isOriginAllowed("https://example.com:8443", kRules));
    EXPECT_FALSE(passkey::isOriginAllowed("", kRules));
    EXPECT_FALSE(passkey::isOriginAllowed("null", kRules));
}

TEST(Passkey, ChecksChallengesAndUsers)
{
    using protocol::Error;
    auto error = [](const std::function<void(Value&)>& change) {
        Value options = creationOptions();
        change(options);
        const auto parsed = passkey::parseCreationOptions(options, "https://example.com", kRules);
        return parsed.value ? std::optional<Error>() : std::optional<Error>(parsed.error);
    };
    auto user = [](Value id) {
        return [id](Value& options) {
            Value u = Value::object();
            u.insert("id", id);
            u.insert("name", "n");
            options.insert("user", u);
        };
    };
    EXPECT_EQ(error([](Value& o) { o.insert("challenge", "c2hvcnQ"); }), Error::PasskeysInvalidChallenge);
    EXPECT_EQ(error([](Value& o) { o.insert("challenge", "dGhpcyBpcyBhIGNoYWxsZW5nZSE="); }),
              Error::PasskeysInvalidChallenge);
    EXPECT_EQ(error([](Value& o) { o.insert("challenge", "dGhpcyBpcyBhI+NoYWxsZW5nZSE"); }),
              Error::PasskeysInvalidChallenge);
    EXPECT_EQ(error([](Value& o) { o.insert("challenge", 12345); }), Error::PasskeysInvalidChallenge);
    EXPECT_EQ(error([](Value& o) { o.insert("challenge", std::string(2000, 'A')); }), Error::PasskeysInvalidChallenge);
    EXPECT_EQ(error(user("")), Error::PasskeysInvalidUserId);
    EXPECT_EQ(error(user(encodeBase64Url(std::string(65, 'u')))), Error::PasskeysInvalidUserId);
    EXPECT_EQ(error(user(encodeBase64Url(std::string(64, 'u')))), std::nullopt);
    EXPECT_EQ(error(user("not base64!")), Error::PasskeysInvalidUserId);
    EXPECT_EQ(error([](Value& o) {
                  Value u = Value::object();
                  u.insert("id", std::string(kUserId));
                  u.insert("name", "evil\nname");
                  o.insert("user", u);
              }),
              Error::PasskeysInvalidUserId);
    EXPECT_EQ(error([](Value& o) {
                  Value selection = Value::object();
                  selection.insert("authenticatorAttachment", "bluetooth");
                  o.insert("authenticatorSelection", selection);
              }),
              Error::PasskeysWaitForLifetimer);
    EXPECT_EQ(error([](Value& o) { o.insert("excludeCredentials", "x"); }), Error::PasskeysUnknownError);
    EXPECT_EQ(error([](Value& o) { o.insert("pubKeyCredParams", Value(Value::Array(300, Value::object()))); }),
              Error::PasskeysNoSupportedAlgorithms);
}

TEST(Passkey, ReadsCredentialListsAndTimeouts)
{
    Value options = requestOptions({encodeBase64Url("id-1"), "%%%", encodeBase64Url("id-2")});
    Value list = options["allowCredentials"];
    Value hybrid = Value::object();
    hybrid.insert("type", "public-key");
    hybrid.insert("id", encodeBase64Url("id-3"));
    hybrid.insert("transports", Value(Value::Array{Value("hybrid")}));
    Value::Array items = list.toArray();
    items.push_back(hybrid);
    options.insert("allowCredentials", Value(items));
    options.insert("timeout", 60000);
    const auto parsed = passkey::parseRequestOptions(options, "https://example.com", kRules);
    ASSERT_TRUE(parsed.value);
    EXPECT_EQ(parsed.value->allowCredentials, (std::vector<std::string>{"id-1", "id-2"}));
    EXPECT_TRUE(parsed.value->allowListGiven);
    EXPECT_EQ(parsed.value->timeout, std::chrono::milliseconds(60000));

    options.insert("timeout", 1);
    EXPECT_EQ(passkey::parseRequestOptions(options, "https://example.com", kRules).value->timeout,
              std::chrono::milliseconds(30000));
    options.insert("allowCredentials", Value(Value::Array(257, Value::object())));
    EXPECT_FALSE(passkey::parseRequestOptions(options, "https://example.com", kRules).value);

    const auto empty = passkey::parseRequestOptions(requestOptions(), "https://example.com", kRules);
    ASSERT_TRUE(empty.value);
    EXPECT_FALSE(empty.value->allowListGiven);
}

TEST(Passkey, ClientDataEscapesWhatItQuotes)
{
    const std::string json = passkey::clientDataJson("webauthn.get", "abc", "https://a\"b");
    EXPECT_EQ(test::parse(json)["origin"].toString(), "https://a\"b");
    EXPECT_EQ(passkey::clientDataJson("webauthn.create", "Y2g", "https://example.com"),
              R"({"type":"webauthn.create","challenge":"Y2g","origin":"https://example.com","crossOrigin":false})");
}

TEST(Passkey, RefusesBrokenStoredKeys)
{
    const auto request = passkey::parseRequestOptions(requestOptions(), "https://example.com", kRules);
    ASSERT_TRUE(request.value);
    passkey::Credential credential;
    credential.credentialId = encodeBase64Url("x");
    credential.relyingParty = "example.com";
    credential.privateKeyPem = "-----BEGIN PRIVATE KEY-----\nnonsense\n-----END PRIVATE KEY-----\n";
    EXPECT_FALSE(passkey::getAssertion(*request.value, credential));
    credential.privateKeyPem = std::string(20000, 'A');
    EXPECT_FALSE(passkey::getAssertion(*request.value, credential));
    credential.privateKeyPem.clear();
    EXPECT_FALSE(passkey::getAssertion(*request.value, credential));
}

TEST(Cbor, EncodesInShortestForm)
{
    auto encoded = [](int64_t value) {
        std::string out;
        cbor::appendInteger(out, value);
        return encodeHex(out);
    };
    EXPECT_EQ(encoded(0), "00");
    EXPECT_EQ(encoded(23), "17");
    EXPECT_EQ(encoded(24), "1818");
    EXPECT_EQ(encoded(255), "18ff");
    EXPECT_EQ(encoded(256), "190100");
    EXPECT_EQ(encoded(65536), "1a00010000");
    EXPECT_EQ(encoded(-1), "20");
    EXPECT_EQ(encoded(-7), "26");
    EXPECT_EQ(encoded(-8), "27");
    EXPECT_EQ(encoded(-257), "390100");
    EXPECT_EQ(encoded(-24), "37");
    EXPECT_EQ(encoded(-25), "3818");
    std::string out;
    cbor::appendMap(out, 1);
    cbor::appendText(out, "fmt");
    cbor::appendBytes(out, std::string(300, 'b'));
    const std::optional<tcbor::Item> item = tcbor::decode(out);
    ASSERT_TRUE(item);
    EXPECT_EQ(item->find("fmt")->bytes, std::string(300, 'b'));
}

TEST(PasskeyEntry, StoresTheFieldsTheWayTheReferenceDoes)
{
    passkey::Credential credential;
    credential.credentialId = "Y3JlZA";
    credential.privateKeyPem = "-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----\n";
    credential.relyingParty = "example.com";
    credential.userHandle = "dXNlcg";
    credential.userName = "alice";
    model::Entry entry = newPasskeyEntry(credential, "Example", "https://example.com");
    EXPECT_EQ(entry.value(model::fields::Title), "Example (Passkey)");
    EXPECT_EQ(entry.value(model::fields::UserName), "alice");
    EXPECT_EQ(entry.value(model::fields::Url), "https://example.com");
    EXPECT_EQ(entry.iconId, 13);
    EXPECT_EQ(entry.tags, (std::vector<std::string>{"Passkey"}));
    auto field = [&](std::string_view key) -> const model::StringField* {
        for (const model::StringField& f : entry.strings) {
            if (f.key == key)
                return &f;
        }
        return nullptr;
    };
    struct Expected
    {
        std::string_view key;
        std::string_view value;
        bool isProtected;
    };
    for (const Expected& expected : {
                 Expected{"KPEX_PASSKEY_USERNAME", "alice", false},
                 Expected{"KPEX_PASSKEY_CREDENTIAL_ID", "Y3JlZA", true},
                 Expected{"KPEX_PASSKEY_PRIVATE_KEY_PEM", credential.privateKeyPem, true},
                 Expected{"KPEX_PASSKEY_RELYING_PARTY", "example.com", false},
                 Expected{"KPEX_PASSKEY_USER_HANDLE", "dXNlcg", true},
                 Expected{"KPEX_PASSKEY_FLAG_BE", "1", false},
                 Expected{"KPEX_PASSKEY_FLAG_BS", "1", false},
         }) {
        const model::StringField* f = field(expected.key);
        ASSERT_TRUE(f) << expected.key;
        EXPECT_EQ(f->value, expected.value) << expected.key;
        EXPECT_EQ(f->isProtected, expected.isProtected) << expected.key;
    }
    EXPECT_TRUE(hasPasskey(entry));
    const std::optional<passkey::Credential> read = readPasskey(entry);
    ASSERT_TRUE(read);
    EXPECT_EQ(read->credentialId, "Y3JlZA");
    EXPECT_EQ(read->userHandle, "dXNlcg");

    entry.setValue(std::string(passkey_fields::GeneratedUserId), "b3RoZXI");
    EXPECT_EQ(passkeyCredentialId(entry), "b3RoZXI");
    entry.setValue(std::string(passkey_fields::BackupEligible), "0");
    EXPECT_FALSE(readPasskey(entry)->backupEligible);

    model::Entry plain = test::login("plain", "https://example.com");
    EXPECT_FALSE(hasPasskey(plain));
    EXPECT_FALSE(readPasskey(plain));
    writePasskey(plain, credential);
    EXPECT_TRUE(readPasskey(plain));
    EXPECT_EQ(plain.value(model::fields::Password), "hunter2");
}

TEST(PasskeyEntry, WritesWhatAnotherProgramWouldAddOnItsNextSave)
{
    passkey::Credential credential;
    credential.credentialId = "Y3JlZA";
    credential.privateKeyPem = "-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----\n";
    credential.relyingParty = "example.com";
    credential.userHandle = "dXNlcg";
    credential.userName = "alice";

    const model::Entry created = newPasskeyEntry(credential, "Example", "https://example.com");
    const model::StringField* alternative = created.field(passkey_fields::AlternativeUserName);
    ASSERT_TRUE(alternative);
    EXPECT_EQ(alternative->value, "alice");
    EXPECT_FALSE(alternative->isProtected);
    EXPECT_EQ(created.value(model::fields::UserName), "alice");

    // An entry without a user name takes the passkey's; a login keeps its own.
    model::Entry empty;
    empty.setValue(model::fields::UserName, "");
    writePasskey(empty, credential);
    EXPECT_EQ(empty.value(model::fields::UserName), "alice");
    model::Entry login = test::login("Login", "https://example.com", "alice@example.com");
    writePasskey(login, credential);
    EXPECT_EQ(login.value(model::fields::UserName), "alice@example.com");
    EXPECT_EQ(login.value(passkey_fields::AlternativeUserName), "alice");
    EXPECT_EQ(passkeyUserName(login), "alice");

    // A second write leaves one of each field.
    credential.userName = "bob";
    writePasskey(login, credential);
    int count = 0;
    for (const model::StringField& field : login.strings)
        count += field.key == passkey_fields::AlternativeUserName;
    EXPECT_EQ(count, 1);
    EXPECT_EQ(passkeyUserName(login), "bob");
}
