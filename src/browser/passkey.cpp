// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/passkey.h"

#include "browser/cbor.h"
#include "browser/codec.h"
#include "browser/public_suffix.h"
#include "browser/url_match.h"

#include <botan/bigint.h>
#include <botan/data_src.h>
#include <botan/ec_group.h>
#include <botan/ecdsa.h>
#include <botan/ed25519.h>
#include <botan/pk_keys.h>
#include <botan/pkcs8.h>
#include <botan/pubkey.h>
#include <botan/rsa.h>
#include <botan/system_rng.h>

#include <algorithm>
#include <memory>

using cutefish::base::json::Value;

namespace passwords::browser::passkey {

using protocol::Error;

static constexpr size_t kCredentialIdBytes = 32;
static constexpr size_t kMinChallengeCharacters = 16;
static constexpr size_t kMaxChallengeCharacters = 1024;
static constexpr size_t kMaxUserIdBytes = 64;
static constexpr size_t kMaxNameBytes = 1024;
static constexpr size_t kMaxCredentialList = 256;
static constexpr size_t kMaxCredentialIdBytes = 1023;
static constexpr size_t kMaxPemBytes = 16 * 1024;
static constexpr size_t kRsaBits = 2048;
static constexpr std::chrono::milliseconds kMinTimeout{15000};
static constexpr std::chrono::milliseconds kDefaultTimeout{30000};
static constexpr std::chrono::milliseconds kMaxTimeout{120000};

static bool isLocalhost(std::string_view host)
{
    return host == "localhost" || host.ends_with(".localhost");
}

// The host of an acceptable origin; nullopt for any other.
static std::optional<std::string> originHost(std::string_view origin, const OriginRules& rules)
{
    const std::optional<Url> url = parseUrl(origin);
    if (!url || url->hasUserInfo || url->origin() != origin)
        return std::nullopt;
    if (url->scheme == "https")
        return url->host;
    if (url->scheme == "http" && rules.allowLocalhost && isLocalhost(url->host))
        return url->host;
    return std::nullopt;
}

bool isOriginAllowed(std::string_view origin, const OriginRules& rules)
{
    return originHost(origin, rules).has_value();
}

static bool isValidDomain(std::string_view host)
{
    return hostKind(host) == HostKind::Domain && !host.ends_with('.');
}

static std::string lowered(std::string_view text)
{
    std::string out(text);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z')
            c = char(c + 0x20);
    }
    return out;
}

// The RP ID for the request, or the error that refuses it.
static Parsed<std::string> relyingParty(const Value& requested, std::string_view origin, const OriginRules& rules)
{
    const std::optional<std::string> host = originHost(origin, rules);
    if (!host)
        return {std::nullopt, Error::PasskeysOriginNotAllowed};
    if (!isValidDomain(*host))
        return {std::nullopt, Error::PasskeysDomainIsNotValid};
    if (requested.isNull())
        return {*host, Error::PasskeysUnknownError};
    if (!requested.isString())
        return {std::nullopt, Error::PasskeysDomainRpIdMismatch};

    const std::string rpId = lowered(requested.toString());
    if (rpId == *host)
        return {rpId, Error::PasskeysUnknownError};
    if (!isValidDomain(rpId) || !host->ends_with("." + rpId) || !rules.suffixes)
        return {std::nullopt, Error::PasskeysDomainRpIdMismatch};
    // A registrable suffix: at least the host's registrable domain, never
    // a public suffix.
    const std::optional<std::string> site = rules.suffixes->registrableDomain(*host);
    if (!site || (rpId != *site && !rpId.ends_with("." + *site)))
        return {std::nullopt, Error::PasskeysDomainRpIdMismatch};
    return {rpId, Error::PasskeysUnknownError};
}

static bool isPrintable(std::string_view text)
{
    for (char c : text) {
        if (uint8_t(c) < 0x20 || uint8_t(c) == 0x7f)
            return false;
    }
    return true;
}

static std::optional<std::string> challengeOf(const Value& publicKey)
{
    const Value& challenge = publicKey["challenge"];
    if (!challenge.isString())
        return std::nullopt;
    const std::string text = challenge.toString();
    if (text.size() < kMinChallengeCharacters || text.size() > kMaxChallengeCharacters)
        return std::nullopt;
    if (!decodeBase64Url(text) || text.find('=') != std::string::npos)
        return std::nullopt;
    return text;
}

static std::chrono::milliseconds timeoutOf(const Value& publicKey)
{
    const Value& timeout = publicKey["timeout"];
    if (!timeout.isNumber())
        return kDefaultTimeout;
    const std::chrono::milliseconds requested(timeout.toInt());
    if (requested < kMinTimeout || requested > kMaxTimeout)
        return kDefaultTimeout;
    return requested;
}

// Decoded IDs from a list of credential descriptors; nullopt when the
// list is malformed or too long.
static std::optional<std::vector<std::string>> credentialIds(const Value& list, bool checkTransports, bool* any)
{
    std::vector<std::string> ids;
    *any = false;
    if (list.isNull())
        return ids;
    if (!list.isArray() || list.size() > kMaxCredentialList)
        return std::nullopt;
    for (const Value& descriptor : list.toArray()) {
        *any = true;
        if (!descriptor.isObject() || descriptor["type"].toString() != "public-key")
            continue;
        const std::optional<std::string> id = decodeBase64Url(descriptor["id"].toString());
        if (!id || id->empty() || id->size() > kMaxCredentialIdBytes)
            continue;
        if (checkTransports && descriptor["transports"].isArray() && descriptor["transports"].size() > 0) {
            bool usable = false;
            for (const Value& transport : descriptor["transports"].toArray()) {
                const std::string name = transport.toString();
                usable = usable || name == "internal" || name == "usb" || name == "nfc";
            }
            if (!usable)
                continue;
        }
        ids.push_back(*id);
    }
    return ids;
}

Parsed<CreationOptions> parseCreationOptions(const Value& publicKey, std::string_view origin, const OriginRules& rules)
{
    if (!publicKey.isObject() || publicKey.size() == 0)
        return {std::nullopt, Error::PasskeysEmptyPublicKey};

    CreationOptions options;
    const std::optional<std::string> challenge = challengeOf(publicKey);
    if (!challenge)
        return {std::nullopt, Error::PasskeysInvalidChallenge};
    options.challenge = *challenge;

    const Value& user = publicKey["user"];
    const std::string userId = user["id"].toString();
    const std::optional<std::string> userBytes = decodeBase64Url(userId);
    if (!user.isObject() || !userBytes || userBytes->empty() || userBytes->size() > kMaxUserIdBytes)
        return {std::nullopt, Error::PasskeysInvalidUserId};
    // Stored as other programs expect it: unpadded.
    options.userId = encodeBase64Url(*userBytes);
    options.userName = user["name"].toString();
    options.userDisplayName = user["displayName"].toString();
    if (options.userName.size() > kMaxNameBytes || options.userDisplayName.size() > kMaxNameBytes
        || !isPrintable(options.userName) || !isPrintable(options.userDisplayName))
        return {std::nullopt, Error::PasskeysInvalidUserId};

    const Value& rp = publicKey["rp"];
    Parsed<std::string> rpId = relyingParty(rp["id"], origin, rules);
    if (!rpId.value)
        return {std::nullopt, rpId.error};
    options.origin = std::string(origin);
    options.rpId = *rpId.value;
    options.rpName = rp["name"].toString();
    if (options.rpName.size() > kMaxNameBytes || !isPrintable(options.rpName))
        options.rpName.clear();

    const Value& parameters = publicKey["pubKeyCredParams"];
    if (parameters.isNull() || (parameters.isArray() && parameters.size() == 0)) {
        options.algorithms = {Algorithm::Es256, Algorithm::Rs256};
    } else if (parameters.isArray() && parameters.size() <= kMaxCredentialList) {
        for (const Value& parameter : parameters.toArray()) {
            if (parameter["type"].toString() != "public-key" || !parameter["alg"].isNumber())
                continue;
            const int64_t alg = parameter["alg"].toInt();
            for (Algorithm supported : {Algorithm::Es256, Algorithm::EdDsa, Algorithm::Rs256}) {
                if (alg == int(supported) && std::find(options.algorithms.begin(), options.algorithms.end(), supported)
                            == options.algorithms.end())
                    options.algorithms.push_back(supported);
            }
        }
    }
    if (options.algorithms.empty())
        return {std::nullopt, Error::PasskeysNoSupportedAlgorithms};
    // Some devices that open the same file use only ES256 credentials.
    const auto es256 = std::find(options.algorithms.begin(), options.algorithms.end(), Algorithm::Es256);
    if (es256 != options.algorithms.end())
        std::rotate(options.algorithms.begin(), es256, es256 + 1);

    const Value& selection = publicKey["authenticatorSelection"];
    options.authenticatorAttachment = selection["authenticatorAttachment"].toString();
    if (!options.authenticatorAttachment.empty() && options.authenticatorAttachment != "platform"
        && options.authenticatorAttachment != "cross-platform")
        return {std::nullopt, Error::PasskeysWaitForLifetimer};
    if (options.authenticatorAttachment.empty())
        options.authenticatorAttachment = "platform";

    bool any = false;
    const std::optional<std::vector<std::string>> excluded = credentialIds(publicKey["excludeCredentials"], false, &any);
    if (!excluded)
        return {std::nullopt, Error::PasskeysUnknownError};
    options.excludeCredentials = *excluded;

    options.credProps = publicKey["extensions"]["credProps"].toBool();
    options.timeout = timeoutOf(publicKey);
    return {std::move(options), Error::PasskeysUnknownError};
}

Parsed<RequestOptions> parseRequestOptions(const Value& publicKey, std::string_view origin, const OriginRules& rules)
{
    if (!publicKey.isObject() || publicKey.size() == 0)
        return {std::nullopt, Error::PasskeysEmptyPublicKey};

    RequestOptions options;
    const std::optional<std::string> challenge = challengeOf(publicKey);
    if (!challenge)
        return {std::nullopt, Error::PasskeysInvalidChallenge};
    options.challenge = *challenge;

    Parsed<std::string> rpId = relyingParty(publicKey["rpId"], origin, rules);
    if (!rpId.value)
        return {std::nullopt, rpId.error};
    options.origin = std::string(origin);
    options.rpId = *rpId.value;

    const std::optional<std::vector<std::string>> allowed =
            credentialIds(publicKey["allowCredentials"], true, &options.allowListGiven);
    if (!allowed)
        return {std::nullopt, Error::PasskeysUnknownError};
    options.allowCredentials = *allowed;
    options.timeout = timeoutOf(publicKey);
    return {std::move(options), Error::PasskeysUnknownError};
}

static void appendJsonString(std::string& out, std::string_view text)
{
    out += Value(text).serialize();
}

std::string clientDataJson(std::string_view type, std::string_view challenge, std::string_view origin)
{
    std::string out = "{\"type\":";
    appendJsonString(out, type);
    out += ",\"challenge\":";
    appendJsonString(out, challenge);
    out += ",\"origin\":";
    appendJsonString(out, origin);
    out += ",\"crossOrigin\":false}";
    return out;
}

std::string authenticatorData(std::string_view rpId, uint8_t flags, uint32_t counter, std::string_view attestedCredentialData)
{
    std::string out = sha256Bytes(rpId);
    out.push_back(char(flags));
    for (int shift = 24; shift >= 0; shift -= 8)
        out.push_back(char(counter >> shift & 0xff));
    out.append(attestedCredentialData);
    return out;
}

static std::string bytesOf(const std::vector<uint8_t>& data)
{
    return std::string(reinterpret_cast<const char*>(data.data()), data.size());
}

struct GeneratedKey
{
    std::unique_ptr<Botan::Private_Key> key;
    // The COSE_Key of its public half.
    std::string cosePublicKey;
};

static std::optional<GeneratedKey> generateKey(Algorithm algorithm)
{
    Botan::System_RNG rng;
    GeneratedKey generated;
    std::string& cose = generated.cosePublicKey;
    switch (algorithm) {
    case Algorithm::Es256: {
        auto key = std::make_unique<Botan::ECDSA_PrivateKey>(rng, Botan::EC_Group::from_name("secp256r1"));
        // The uncompressed point: 0x04, then x and y of 32 bytes each.
        const std::string point = bytesOf(key->raw_public_key_bits());
        if (point.size() != 65 || point[0] != 0x04)
            return std::nullopt;
        cbor::appendMap(cose, 5);
        cbor::appendInteger(cose, 1);
        cbor::appendInteger(cose, 2);
        cbor::appendInteger(cose, 3);
        cbor::appendInteger(cose, int(Algorithm::Es256));
        cbor::appendInteger(cose, -1);
        cbor::appendInteger(cose, 1);
        cbor::appendInteger(cose, -2);
        cbor::appendBytes(cose, std::string_view(point).substr(1, 32));
        cbor::appendInteger(cose, -3);
        cbor::appendBytes(cose, std::string_view(point).substr(33, 32));
        generated.key = std::move(key);
        break;
    }
    case Algorithm::EdDsa: {
        auto key = std::make_unique<Botan::Ed25519_PrivateKey>(rng);
        const std::string point = bytesOf(key->raw_public_key_bits());
        if (point.size() != 32)
            return std::nullopt;
        cbor::appendMap(cose, 4);
        cbor::appendInteger(cose, 1);
        cbor::appendInteger(cose, 1);
        cbor::appendInteger(cose, 3);
        cbor::appendInteger(cose, int(Algorithm::EdDsa));
        cbor::appendInteger(cose, -1);
        cbor::appendInteger(cose, 6);
        cbor::appendInteger(cose, -2);
        cbor::appendBytes(cose, point);
        generated.key = std::move(key);
        break;
    }
    case Algorithm::Rs256: {
        auto key = std::make_unique<Botan::RSA_PrivateKey>(rng, kRsaBits, 65537);
        cbor::appendMap(cose, 4);
        cbor::appendInteger(cose, 1);
        cbor::appendInteger(cose, 3);
        cbor::appendInteger(cose, 3);
        cbor::appendInteger(cose, int(Algorithm::Rs256));
        cbor::appendInteger(cose, -1);
        cbor::appendBytes(cose, bytesOf(key->get_n().serialize()));
        cbor::appendInteger(cose, -2);
        cbor::appendBytes(cose, bytesOf(key->get_e().serialize()));
        generated.key = std::move(key);
        break;
    }
    }
    return generated;
}

static Value extensionResults(bool credProps)
{
    Value results = Value::object();
    if (credProps) {
        Value properties = Value::object();
        properties.insert("rk", true);
        results.insert("credProps", std::move(properties));
    }
    return results;
}

std::optional<Registration> createCredential(const CreationOptions& options)
{
    if (options.algorithms.empty())
        return std::nullopt;
    const Algorithm algorithm = options.algorithms.front();

    std::optional<GeneratedKey> generated;
    std::string credentialId(kCredentialIdBytes, '\0');
    std::string pem;
    std::string spki;
    try {
        generated = generateKey(algorithm);
        if (!generated)
            return std::nullopt;
        Botan::System_RNG rng;
        rng.randomize(reinterpret_cast<uint8_t*>(credentialId.data()), credentialId.size());
        pem = Botan::PKCS8::PEM_encode(*generated->key);
        spki = bytesOf(generated->key->public_key()->subject_public_key());
    } catch (const std::exception&) {
        return std::nullopt;
    }

    // Attested credential data: an all-zero AAGUID (what "none"
    // attestation allows), the ID's length, the ID and the public key.
    std::string attested(16, '\0');
    attested.push_back(char(credentialId.size() >> 8));
    attested.push_back(char(credentialId.size() & 0xff));
    attested += credentialId;
    attested += generated->cosePublicKey;

    const uint8_t flags = kUserPresent | kUserVerified | kBackupEligible | kBackupState | kAttestedData;
    const std::string authData = authenticatorData(options.rpId, flags, 0, attested);

    std::string attestationObject;
    cbor::appendMap(attestationObject, 3);
    cbor::appendText(attestationObject, "fmt");
    cbor::appendText(attestationObject, "none");
    cbor::appendText(attestationObject, "attStmt");
    cbor::appendMap(attestationObject, 0);
    cbor::appendText(attestationObject, "authData");
    cbor::appendBytes(attestationObject, authData);

    const std::string clientData = clientDataJson("webauthn.create", options.challenge, options.origin);
    const std::string id = encodeBase64Url(credentialId);

    Value response = Value::object();
    response.insert("attestationObject", encodeBase64Url(attestationObject));
    response.insert("clientDataJSON", encodeBase64Url(clientData));
    response.insert("clientExtensionResults", extensionResults(options.credProps));
    response.insert("authenticatorData", encodeBase64Url(authData));
    response.insert("publicKey", encodeBase64Url(spki));
    response.insert("publicKeyAlgorithm", int(algorithm));

    Registration registration;
    registration.response = Value::object();
    registration.response.insert("authenticatorAttachment", options.authenticatorAttachment);
    registration.response.insert("id", id);
    registration.response.insert("response", std::move(response));
    registration.response.insert("type", "public-key");

    registration.credential.credentialId = id;
    registration.credential.privateKeyPem = std::move(pem);
    registration.credential.relyingParty = options.rpId;
    registration.credential.userHandle = options.userId;
    registration.credential.userName = options.userName;
    return registration;
}

// The signature over `message` in the form WebAuthn expects for the key's
// algorithm; nullopt for another kind of key.
static std::optional<std::string> sign(std::string_view pem, std::string_view message)
{
    if (pem.empty() || pem.size() > kMaxPemBytes)
        return std::nullopt;
    try {
        Botan::DataSource_Memory source(pem);
        const std::unique_ptr<Botan::Private_Key> key = Botan::PKCS8::load_key(source);
        Botan::System_RNG rng;
        std::unique_ptr<Botan::PK_Signer> signer;
        const std::string name = key->algo_name();
        if (name == "ECDSA") {
            const auto* ec = dynamic_cast<const Botan::ECDSA_PrivateKey*>(key.get());
            if (!ec || ec->domain() != Botan::EC_Group::from_name("secp256r1"))
                return std::nullopt;
            signer = std::make_unique<Botan::PK_Signer>(*key, rng, "SHA-256", Botan::Signature_Format::DerSequence);
        } else if (name == "Ed25519") {
            signer = std::make_unique<Botan::PK_Signer>(*key, rng, "Pure");
        } else if (name == "RSA") {
            signer = std::make_unique<Botan::PK_Signer>(*key, rng, "PKCS1v15(SHA-256)");
        } else {
            return std::nullopt;
        }
        const std::vector<uint8_t> signature =
                signer->sign_message(reinterpret_cast<const uint8_t*>(message.data()), message.size(), rng);
        return bytesOf(signature);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::optional<Value> getAssertion(const RequestOptions& options, const Credential& credential)
{
    uint8_t flags = kUserPresent | kUserVerified;
    if (credential.backupEligible)
        flags |= kBackupEligible;
    if (credential.backupState)
        flags |= kBackupState;
    const std::string authData = authenticatorData(options.rpId, flags, 0);
    const std::string clientData = clientDataJson("webauthn.get", options.challenge, options.origin);

    const std::optional<std::string> signature = sign(credential.privateKeyPem, authData + sha256Bytes(clientData));
    if (!signature)
        return std::nullopt;

    Value response = Value::object();
    response.insert("authenticatorData", encodeBase64Url(authData));
    response.insert("clientDataJSON", encodeBase64Url(clientData));
    response.insert("clientExtensionResults", extensionResults(false));
    response.insert("signature", encodeBase64Url(*signature));
    response.insert("userHandle", credential.userHandle);

    Value assertion = Value::object();
    assertion.insert("authenticatorAttachment", "platform");
    assertion.insert("id", credential.credentialId);
    assertion.insert("response", std::move(response));
    assertion.insert("type", "public-key");
    return assertion;
}

std::optional<std::string> decodedCredentialId(std::string_view credentialId)
{
    std::optional<std::string> bytes = decodeBase64Url(credentialId);
    if (!bytes || bytes->empty())
        return std::nullopt;
    return bytes;
}

} // namespace passwords::browser::passkey
