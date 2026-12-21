// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/totp.h"

#include <botan/base64.h>
#include <botan/mac.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <memory>

namespace passwords::vault {

static constexpr std::string_view kBase32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
static constexpr std::string_view kScheme = "otpauth://";

static char lowerAscii(char c)
{
    return c >= 'A' && c <= 'Z' ? char(c + 0x20) : c;
}

static bool equalsIgnoringCase(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (lowerAscii(a[i]) != lowerAscii(b[i]))
            return false;
    }
    return true;
}

static std::string_view trimmed(std::string_view text)
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t' || text.front() == '\n' || text.front() == '\r'))
        text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\n' || text.back() == '\r'))
        text.remove_suffix(1);
    return text;
}

static std::optional<int> parseInt(std::string_view text)
{
    int value = 0;
    const char* end = text.data() + text.size();
    const auto [rest, error] = std::from_chars(text.data(), end, value);
    if (text.empty() || error != std::errc() || rest != end || text.front() == '-')
        return std::nullopt;
    return value;
}

static int hexValue(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    c = lowerAscii(c);
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

static std::optional<std::string> percentDecode(std::string_view text)
{
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '%') {
            out.push_back(text[i]);
            continue;
        }
        if (i + 2 >= text.size())
            return std::nullopt;
        const int high = hexValue(text[i + 1]);
        const int low = hexValue(text[i + 2]);
        if (high < 0 || low < 0)
            return std::nullopt;
        out.push_back(char(high * 16 + low));
        i += 2;
    }
    return out;
}

static std::string percentEncode(std::string_view text)
{
    static constexpr std::string_view hex = "0123456789ABCDEF";
    std::string out;
    for (const char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        const bool unreserved = (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9')
            || byte == '-' || byte == '.' || byte == '_' || byte == '~';
        if (unreserved) {
            out.push_back(c);
        } else {
            out.push_back('%');
            out.push_back(hex[byte >> 4]);
            out.push_back(hex[byte & 0x0F]);
        }
    }
    return out;
}

static std::string_view algorithmName(TotpConfig::Algorithm algorithm)
{
    switch (algorithm) {
    case TotpConfig::Algorithm::Sha1:
        return "SHA1";
    case TotpConfig::Algorithm::Sha256:
        return "SHA256";
    case TotpConfig::Algorithm::Sha512:
        return "SHA512";
    }
    return "SHA1";
}

static const char* macName(TotpConfig::Algorithm algorithm)
{
    switch (algorithm) {
    case TotpConfig::Algorithm::Sha1:
        return "HMAC(SHA-1)";
    case TotpConfig::Algorithm::Sha256:
        return "HMAC(SHA-256)";
    case TotpConfig::Algorithm::Sha512:
        return "HMAC(SHA-512)";
    }
    return "HMAC(SHA-1)";
}

static std::optional<TotpConfig::Algorithm> parseAlgorithm(std::string_view text)
{
    for (const TotpConfig::Algorithm algorithm : {TotpConfig::Algorithm::Sha1, TotpConfig::Algorithm::Sha256, TotpConfig::Algorithm::Sha512}) {
        if (equalsIgnoringCase(text, algorithmName(algorithm)))
            return algorithm;
    }
    return std::nullopt;
}

static bool validDigits(int digits)
{
    return digits >= kTotpMinDigits && digits <= kTotpMaxDigits;
}

static bool validPeriod(int period)
{
    return period >= 1 && period <= kTotpMaxPeriod;
}

static bool validSecret(const std::optional<std::string>& secret)
{
    return secret && !secret->empty() && secret->size() <= kTotpMaxSecretBytes;
}

std::optional<std::string> base32Decode(std::string_view text)
{
    std::string bytes;
    uint32_t buffer = 0;
    int bits = 0;
    size_t symbols = 0;
    bool padding = false;
    for (const char c : text) {
        if (c == ' ')
            continue;
        if (c == '=') {
            padding = true;
            continue;
        }
        if (padding)
            return std::nullopt;
        uint32_t value = 0;
        if (c >= 'A' && c <= 'Z')
            value = c - 'A';
        else if (c >= 'a' && c <= 'z')
            value = c - 'a';
        else if (c >= '2' && c <= '7')
            value = c - '2' + 26;
        else
            return std::nullopt;
        buffer = (buffer << 5) | value;
        bits += 5;
        ++symbols;
        if (bits >= 8) {
            bits -= 8;
            bytes.push_back(char((buffer >> bits) & 0xFF));
        }
    }
    // 1, 3 and 6 symbols of a group of 8 cannot end a whole number of bytes.
    const size_t rest = symbols % 8;
    if (rest == 1 || rest == 3 || rest == 6)
        return std::nullopt;
    return bytes;
}

std::string base32Encode(std::string_view bytes)
{
    std::string out;
    uint32_t buffer = 0;
    int bits = 0;
    for (const char c : bytes) {
        buffer = (buffer << 8) | static_cast<unsigned char>(c);
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(kBase32Alphabet[(buffer >> bits) & 0x1F]);
        }
    }
    if (bits > 0)
        out.push_back(kBase32Alphabet[(buffer << (5 - bits)) & 0x1F]);
    return out;
}

std::optional<TotpConfig> parseOtpAuthUri(std::string_view uri)
{
    uri = trimmed(uri);
    if (uri.size() < kScheme.size() || !equalsIgnoringCase(uri.substr(0, kScheme.size()), kScheme))
        return std::nullopt;
    uri.remove_prefix(kScheme.size());
    if (const size_t hash = uri.find('#'); hash != std::string_view::npos)
        uri = uri.substr(0, hash);

    const size_t slash = uri.find('/');
    if (slash == std::string_view::npos || !equalsIgnoringCase(uri.substr(0, slash), "totp"))
        return std::nullopt;
    const std::string_view rest = uri.substr(slash + 1);
    const size_t question = rest.find('?');
    if (question == std::string_view::npos)
        return std::nullopt;

    // A literal colon separates the issuer from the account, so that an
    // escaped one can stand inside the issuer; without one, an escaped
    // colon separates them.
    TotpConfig config;
    const std::string_view rawLabel = rest.substr(0, question);
    const size_t rawColon = rawLabel.find(':');
    const std::optional<std::string> label = percentDecode(rawLabel);
    const std::optional<std::string> rawIssuer = percentDecode(rawLabel.substr(0, rawColon));
    if (!label || !rawIssuer)
        return std::nullopt;
    if (rawColon != std::string_view::npos) {
        const std::optional<std::string> account = percentDecode(rawLabel.substr(rawColon + 1));
        if (!account)
            return std::nullopt;
        config.issuer = *rawIssuer;
        config.account = std::string(trimmed(*account));
    } else if (const size_t colon = label->find(':'); colon != std::string::npos) {
        config.issuer = label->substr(0, colon);
        config.account = std::string(trimmed(std::string_view(*label).substr(colon + 1)));
    } else {
        config.account = *label;
    }

    bool hasSecret = false;
    std::string_view query = rest.substr(question + 1);
    while (!query.empty()) {
        const size_t ampersand = query.find('&');
        const std::string_view pair = query.substr(0, ampersand);
        query = ampersand == std::string_view::npos ? std::string_view() : query.substr(ampersand + 1);
        if (pair.empty())
            continue;
        const size_t equals = pair.find('=');
        const std::string_view key = pair.substr(0, equals);
        const std::optional<std::string> value = percentDecode(equals == std::string_view::npos ? std::string_view() : pair.substr(equals + 1));
        if (!value)
            return std::nullopt;

        if (equalsIgnoringCase(key, "secret")) {
            const std::optional<std::string> secret = base32Decode(*value);
            if (!validSecret(secret))
                return std::nullopt;
            config.secret = *secret;
            hasSecret = true;
        } else if (equalsIgnoringCase(key, "issuer")) {
            if (!value->empty())
                config.issuer = *value;
        } else if (equalsIgnoringCase(key, "algorithm")) {
            const std::optional<TotpConfig::Algorithm> algorithm = parseAlgorithm(*value);
            if (!algorithm)
                return std::nullopt;
            config.algorithm = *algorithm;
        } else if (equalsIgnoringCase(key, "digits")) {
            const std::optional<int> digits = parseInt(*value);
            if (!digits || !validDigits(*digits))
                return std::nullopt;
            config.digits = *digits;
        } else if (equalsIgnoringCase(key, "period")) {
            const std::optional<int> period = parseInt(*value);
            if (!period || !validPeriod(*period))
                return std::nullopt;
            config.period = *period;
        } else if (equalsIgnoringCase(key, "encoder")) {
            if (!value->empty())
                return std::nullopt;
        }
    }
    if (!hasSecret)
        return std::nullopt;
    return config;
}

std::string toOtpAuthUri(const TotpConfig& config)
{
    std::string uri(kScheme);
    uri += "totp/";
    if (!config.issuer.empty()) {
        uri += percentEncode(config.issuer);
        uri += ':';
    }
    uri += percentEncode(config.account);
    uri += "?secret=";
    uri += base32Encode(config.secret);
    uri += "&period=";
    uri += std::to_string(config.period);
    uri += "&digits=";
    uri += std::to_string(config.digits);
    uri += "&algorithm=";
    uri += algorithmName(config.algorithm);
    if (!config.issuer.empty()) {
        uri += "&issuer=";
        uri += percentEncode(config.issuer);
    }
    return uri;
}

static std::optional<TotpConfig> legacyConfig(const model::Entry& entry)
{
    const std::string_view seed = trimmed(entry.value(kTotpSeedField));
    if (seed.empty())
        return std::nullopt;
    if (std::optional<TotpConfig> config = parseOtpAuthUri(seed))
        return config;

    const std::optional<std::string> secret = base32Decode(seed);
    if (!validSecret(secret))
        return std::nullopt;
    TotpConfig config;
    config.secret = *secret;
    config.issuer = std::string(entry.value(model::fields::Title));
    config.account = std::string(entry.value(model::fields::UserName));

    const std::string_view settings = trimmed(entry.value(kTotpSettingsField));
    if (settings.empty())
        return config;
    const size_t semicolon = settings.find(';');
    if (semicolon == std::string_view::npos)
        return std::nullopt;
    const std::optional<int> period = parseInt(settings.substr(0, semicolon));
    const std::optional<int> digits = parseInt(settings.substr(semicolon + 1));
    if (!period || !digits || !validPeriod(*period) || !validDigits(*digits))
        return std::nullopt;
    config.period = *period;
    config.digits = *digits;
    return config;
}

static std::optional<std::string> hexDecode(std::string_view text)
{
    std::string bytes;
    int high = -1;
    for (const char c : text) {
        if (c == ' ')
            continue;
        const int value = hexValue(c);
        if (value < 0)
            return std::nullopt;
        if (high < 0) {
            high = value;
        } else {
            bytes.push_back(char(high * 16 + value));
            high = -1;
        }
    }
    if (high >= 0)
        return std::nullopt;
    return bytes;
}

static std::optional<std::string> base64Decode(std::string_view text)
{
    try {
        const Botan::secure_vector<uint8_t> bytes = Botan::base64_decode(text, true);
        return std::string(bytes.begin(), bytes.end());
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

// The secret of the first TimeOtp form present; nullopt when there is none
// or it does not decode.
static std::optional<std::string> timeOtpSecret(const model::Entry& entry)
{
    if (const model::StringField* field = entry.field(kTimeOtpSecretField); field && !field->value.empty())
        return field->value;
    if (const model::StringField* field = entry.field(kTimeOtpSecretHexField); field && !trimmed(field->value).empty())
        return hexDecode(trimmed(field->value));
    if (const model::StringField* field = entry.field(kTimeOtpSecretBase32Field); field && !trimmed(field->value).empty())
        return base32Decode(trimmed(field->value));
    if (const model::StringField* field = entry.field(kTimeOtpSecretBase64Field); field && !trimmed(field->value).empty())
        return base64Decode(trimmed(field->value));
    return std::nullopt;
}

static std::optional<TotpConfig::Algorithm> parseTimeOtpAlgorithm(std::string_view text)
{
    if (text.empty() || equalsIgnoringCase(text, "HMAC-SHA-1"))
        return TotpConfig::Algorithm::Sha1;
    if (equalsIgnoringCase(text, "HMAC-SHA-256"))
        return TotpConfig::Algorithm::Sha256;
    if (equalsIgnoringCase(text, "HMAC-SHA-512"))
        return TotpConfig::Algorithm::Sha512;
    return std::nullopt;
}

static std::optional<TotpConfig> timeOtpConfig(const model::Entry& entry)
{
    const std::optional<std::string> secret = timeOtpSecret(entry);
    if (!validSecret(secret))
        return std::nullopt;
    TotpConfig config;
    config.secret = *secret;
    config.issuer = std::string(entry.value(model::fields::Title));
    config.account = std::string(entry.value(model::fields::UserName));

    const std::string_view length = trimmed(entry.value(kTimeOtpLengthField));
    if (!length.empty()) {
        const std::optional<int> digits = parseInt(length);
        if (!digits || !validDigits(*digits))
            return std::nullopt;
        config.digits = *digits;
    }
    const std::string_view periodText = trimmed(entry.value(kTimeOtpPeriodField));
    if (!periodText.empty()) {
        const std::optional<int> period = parseInt(periodText);
        if (!period || !validPeriod(*period))
            return std::nullopt;
        config.period = *period;
    }
    const std::optional<TotpConfig::Algorithm> algorithm = parseTimeOtpAlgorithm(trimmed(entry.value(kTimeOtpAlgorithmField)));
    if (!algorithm)
        return std::nullopt;
    config.algorithm = *algorithm;
    return config;
}

std::optional<TotpConfig> totpConfig(const model::Entry& entry)
{
    const std::string_view otp = entry.value(model::fields::Otp);
    if (!otp.empty()) {
        if (std::optional<TotpConfig> config = parseOtpAuthUri(otp))
            return config;
    }
    if (std::optional<TotpConfig> config = timeOtpConfig(entry))
        return config;
    return legacyConfig(entry);
}

static constexpr std::array<std::string_view, 10> kTotpFields = {
    model::fields::Otp,
    kTotpSeedField,
    kTotpSettingsField,
    kTimeOtpSecretField,
    kTimeOtpSecretHexField,
    kTimeOtpSecretBase32Field,
    kTimeOtpSecretBase64Field,
    kTimeOtpLengthField,
    kTimeOtpPeriodField,
    kTimeOtpAlgorithmField,
};

bool isTotpField(std::string_view key)
{
    return std::find(kTotpFields.begin(), kTotpFields.end(), key) != kTotpFields.end();
}

void clearTotp(model::Entry& entry)
{
    std::erase_if(entry.strings, [](const model::StringField& field) { return isTotpField(field.key); });
}

void setTotp(model::Entry& entry, const TotpConfig& config)
{
    std::erase_if(entry.strings, [](const model::StringField& field) {
        return isTotpField(field.key) && field.key != model::fields::Otp;
    });
    for (model::StringField& field : entry.strings) {
        if (field.key == model::fields::Otp) {
            field.value = toOtpAuthUri(config);
            field.isProtected = true;
            return;
        }
    }
    entry.strings.push_back({std::string(model::fields::Otp), toOtpAuthUri(config), true});
}

std::string hotpCode(std::string_view secret, TotpConfig::Algorithm algorithm, int digits, uint64_t counter)
{
    if (secret.empty() || secret.size() > kTotpMaxSecretBytes || digits < 1 || digits > 9)
        return {};

    // The secret comes from the file, an import or a sync peer: whatever
    // the library refuses gives no code rather than an exception.
    Botan::secure_vector<uint8_t> digest;
    try {
        std::unique_ptr<Botan::MessageAuthenticationCode> mac =
            Botan::MessageAuthenticationCode::create_or_throw(macName(algorithm));
        mac->set_key(reinterpret_cast<const uint8_t*>(secret.data()), secret.size());
        std::array<uint8_t, 8> message{};
        for (int i = 7; i >= 0; --i) {
            message[i] = uint8_t(counter & 0xFF);
            counter >>= 8;
        }
        mac->update(message.data(), message.size());
        digest = mac->final();
    } catch (const std::exception&) {
        return {};
    }
    if (digest.size() < 20)
        return {};

    // RFC 4226 section 5.3, dynamic truncation.
    const size_t offset = digest.back() & 0x0F;
    const uint32_t binary = (uint32_t(digest[offset] & 0x7F) << 24) | (uint32_t(digest[offset + 1]) << 16)
        | (uint32_t(digest[offset + 2]) << 8) | uint32_t(digest[offset + 3]);
    uint32_t modulus = 1;
    for (int i = 0; i < digits; ++i)
        modulus *= 10;
    std::string code = std::to_string(binary % modulus);
    code.insert(0, size_t(digits) - code.size(), '0');
    return code;
}

std::string totpCode(const TotpConfig& config, model::Time now)
{
    if (config.period <= 0)
        return {};
    const uint64_t counter = now > 0 ? uint64_t(now / config.period) : 0;
    return hotpCode(config.secret, config.algorithm, config.digits, counter);
}

int totpSecondsRemaining(const TotpConfig& config, model::Time now)
{
    if (config.period <= 0)
        return 0;
    model::Time elapsed = now % config.period;
    if (elapsed < 0)
        elapsed += config.period;
    return config.period - int(elapsed);
}

} // namespace passwords::vault
