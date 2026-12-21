// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// Time-based one-time passwords: RFC 6238 over RFC 4226.
namespace passwords::vault {

struct TotpConfig
{
    enum class Algorithm { Sha1, Sha256, Sha512 };

    bool operator==(const TotpConfig&) const = default;

    // The raw key bytes.
    std::string secret;
    Algorithm algorithm = Algorithm::Sha1;
    int digits = 6;
    // Seconds.
    int period = 30;
    std::string issuer;
    std::string account;
};

inline constexpr int kTotpMinDigits = 6;
inline constexpr int kTotpMaxDigits = 8;
inline constexpr int kTotpMaxPeriod = 24 * 60 * 60;
// Far more than any issuer uses (RFC 4226 asks for 16 bytes, 20 is usual),
// and within every HMAC key length the library takes.
inline constexpr size_t kTotpMaxSecretBytes = 1024;

// The custom fields an older convention keeps a key in: the base 32 seed,
// and "<period>;<digits>".
inline constexpr std::string_view kTotpSeedField = "TOTP Seed";
inline constexpr std::string_view kTotpSettingsField = "TOTP Settings";

// The fields of the native convention of another family of programs, all
// of them protected: the key as UTF-8 text, hex, base 32 or base 64 (the
// first present is used), and the code length, period and HMAC algorithm
// ("HMAC-SHA-1", "HMAC-SHA-256" or "HMAC-SHA-512") when not the defaults.
inline constexpr std::string_view kTimeOtpSecretField = "TimeOtp-Secret";
inline constexpr std::string_view kTimeOtpSecretHexField = "TimeOtp-Secret-Hex";
inline constexpr std::string_view kTimeOtpSecretBase32Field = "TimeOtp-Secret-Base32";
inline constexpr std::string_view kTimeOtpSecretBase64Field = "TimeOtp-Secret-Base64";
inline constexpr std::string_view kTimeOtpLengthField = "TimeOtp-Length";
inline constexpr std::string_view kTimeOtpPeriodField = "TimeOtp-Period";
inline constexpr std::string_view kTimeOtpAlgorithmField = "TimeOtp-Algorithm";

// RFC 4648 base 32 in either case, with spaces anywhere and the padding
// optional; nullopt for any other character or an impossible length.
std::optional<std::string> base32Decode(std::string_view text);
// Upper case, without padding.
std::string base32Encode(std::string_view bytes);

// otpauth://totp/[Issuer:]Account?secret=...&issuer=&algorithm=&digits=&period=
// The scheme, type, parameter names and algorithm are case-insensitive;
// the label and values are percent-decoded ("+" stays a plus). Defaults
// are SHA1, 6 digits and 30 seconds. Nullopt for HOTP, a missing or
// invalid secret, one longer than kTotpMaxSecretBytes, digits outside 6-8, a period outside 1 s-24 h, a bad
// escape, or an encoder parameter (a variant code this does not produce).
std::optional<TotpConfig> parseOtpAuthUri(std::string_view uri);
std::string toOtpAuthUri(const TotpConfig& config);

// From the entry's otp field holding an otpauth URI, else from the TimeOtp
// fields, else from the older seed and settings pair; the issuer and
// account of the last two are the entry's title and user name. Nullopt
// when none gives a valid key (one of 1 to kTotpMaxSecretBytes bytes): a form whose key, length, period or
// algorithm is invalid gives way to the next, and settings that ask for
// anything but a period and a digit count give none.
std::optional<TotpConfig> totpConfig(const model::Entry& entry);

// Every field any of the conventions above keeps a key or its settings in.
bool isTotpField(std::string_view key);

// Writes the configuration as an otpauth URI into the protected otp field,
// and removes every other field of the conventions, so that no stale key
// in another form outlives it. Other programs that want their own form
// derive it from the otp field.
void setTotp(model::Entry& entry, const TotpConfig& config);
// Removes every field of the conventions.
void clearTotp(model::Entry& entry);

// RFC 4226, zero-padded; empty for an empty key, one longer than
// kTotpMaxSecretBytes, digits outside 1-9, or any failure of the library.
std::string hotpCode(std::string_view secret, TotpConfig::Algorithm algorithm, int digits, uint64_t counter);
// Empty when the configuration is unusable.
std::string totpCode(const TotpConfig& config, model::Time now);
// From 1 to the period: how long the current code stays valid.
int totpSecondsRemaining(const TotpConfig& config, model::Time now);

} // namespace passwords::vault
