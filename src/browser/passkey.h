// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "browser/protocol.h"

#include "base/json.h"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// A software WebAuthn authenticator for the browser protocol. The extension
// hands over the page's options with every binary value in unpadded
// base64url; this side checks them, builds clientDataJSON itself, creates
// or uses the credential and returns a PublicKeyCredential in the same
// encoding. Attestation is always "none".
namespace passwords::browser {

class PublicSuffixList;

namespace passkey {

// COSE algorithm identifiers.
enum class Algorithm : int {
    Es256 = -7,
    EdDsa = -8,
    Rs256 = -257,
};

// Authenticator data flags.
inline constexpr uint8_t kUserPresent = 0x01;
inline constexpr uint8_t kUserVerified = 0x04;
inline constexpr uint8_t kBackupEligible = 0x08;
inline constexpr uint8_t kBackupState = 0x10;
inline constexpr uint8_t kAttestedData = 0x40;

// What an entry holds of a passkey.
struct Credential
{
    // Unpadded base64url, as stored.
    std::string credentialId;
    // PKCS #8, PEM.
    std::string privateKeyPem;
    std::string relyingParty;
    // Unpadded base64url of the user handle the relying party chose.
    std::string userHandle;
    std::string userName;
    bool backupEligible = true;
    bool backupState = true;
};

// Where the request may come from: an https origin with a domain name, or
// with `allowLocalhost` an http origin on localhost or a name under
// "localhost". The origin must be written as browsers serialize it.
struct OriginRules
{
    const PublicSuffixList* suffixes = nullptr;
    bool allowLocalhost = false;
};

// For the action layer: the origin is acceptable at all (else the request
// is refused with PasskeysInvalidUrlProvided).
bool isOriginAllowed(std::string_view origin, const OriginRules& rules);

struct CreationOptions
{
    std::string origin;
    std::string rpId;
    std::string rpName;
    // As sent: unpadded base64url.
    std::string challenge;
    // Unpadded base64url, whether the page padded it or not.
    std::string userId;
    std::string userName;
    std::string userDisplayName;
    // Those this side supports: ES256 first when the relying party accepts
    // it, since some devices that open the same file use no other kind;
    // then in the relying party's order of preference.
    std::vector<Algorithm> algorithms;
    // Decoded credential IDs.
    std::vector<std::string> excludeCredentials;
    std::string authenticatorAttachment;
    bool credProps = false;
    std::chrono::milliseconds timeout{30000};
};

struct RequestOptions
{
    std::string origin;
    std::string rpId;
    std::string challenge;
    // Decoded credential IDs of an acceptable type and transport.
    std::vector<std::string> allowCredentials;
    // The page named credentials, acceptable or not: an empty
    // allowCredentials then means none can be used.
    bool allowListGiven = false;
    std::chrono::milliseconds timeout{30000};
};

template<typename T>
struct Parsed
{
    std::optional<T> value;
    protocol::Error error = protocol::Error::PasskeysUnknownError;
};

// The RP ID is the origin's host or a registrable suffix of it; without a
// public suffix list only the host itself.
Parsed<CreationOptions> parseCreationOptions(const cutefish::base::json::Value& publicKey, std::string_view origin,
                                             const OriginRules& rules);
Parsed<RequestOptions> parseRequestOptions(const cutefish::base::json::Value& publicKey, std::string_view origin,
                                           const OriginRules& rules);

// The relying party's serialization of collected client data, in the
// order WebAuthn fixes.
std::string clientDataJson(std::string_view type, std::string_view challenge, std::string_view origin);

// SHA-256 of the RP ID, the flags, the counter (big-endian), then the
// attested credential data if any.
std::string authenticatorData(std::string_view rpId, uint8_t flags, uint32_t counter,
                              std::string_view attestedCredentialData = {});

struct Registration
{
    Credential credential;
    // The PublicKeyCredential for the extension.
    cutefish::base::json::Value response;
};

// A new key pair of the first algorithm in the options and a random
// 32-byte credential ID. Nullopt when key generation fails.
std::optional<Registration> createCredential(const CreationOptions& options);

// Signs for the credential. Nullopt when its key cannot be read or is not
// of a supported kind.
std::optional<cutefish::base::json::Value> getAssertion(const RequestOptions& options, const Credential& credential);

// The decoded ID; nullopt when it is not base64url.
std::optional<std::string> decodedCredentialId(std::string_view credentialId);

} // namespace passkey
} // namespace passwords::browser
