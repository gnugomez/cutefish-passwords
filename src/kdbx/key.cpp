// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/kdbx.h"

#include "kdbx/bytes.h"
#include "kdbx/encoding.h"
#include "kdbx/kdf.h"
#include "kdbx/xml_node.h"

#include <botan/block_cipher.h>
#include <botan/hash.h>
#include <botan/mem_ops.h>
#include <botan/pwdhash.h>
#include <botan/system_rng.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>

namespace passwords::kdbx {

static constexpr size_t SeedLength = 32;
// The largest key file read as XML; larger files are hashed.
static constexpr size_t MaxXmlKeyFile = 1024 * 1024;

static std::array<uint8_t, 32> sha256(std::string_view bytes)
{
    auto hash = Botan::HashFunction::create_or_throw("SHA-256");
    hash->update(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    std::array<uint8_t, 32> digest{};
    hash->final(digest.data());
    return digest;
}


static std::optional<std::array<uint8_t, 32>> toKey(std::string& bytes)
{
    if (bytes.size() != 32) {
        scrub(bytes);
        return std::nullopt;
    }
    std::array<uint8_t, 32> key{};
    std::memcpy(key.data(), bytes.data(), 32);
    scrub(bytes);
    return key;
}

enum class XmlKeyFile { NotXml, Damaged, Read };

// The two XML formats: version 1.0 with a base64 key, and version 2.0 with
// a hex key and the first four bytes of its SHA-256 as a check.
static XmlKeyFile readXmlKeyFile(std::string_view bytes, std::array<uint8_t, 32>& key)
{
    std::string_view start = trimmed(bytes);
    if (start.starts_with("\xEF\xBB\xBF"))
        start.remove_prefix(3);
    if (!start.starts_with("<") || bytes.size() > MaxXmlKeyFile)
        return XmlKeyFile::NotXml;

    XmlNode root;
    try {
        root = parseXml(bytes, nullptr);
    } catch (const std::exception&) {
        return XmlKeyFile::NotXml;
    }
    if (root.name != "KeyFile")
        return XmlKeyFile::NotXml;

    const XmlNode* meta = root.child("Meta");
    const XmlNode* version = meta ? meta->child("Version") : nullptr;
    const XmlNode* keyNode = root.child("Key");
    const XmlNode* data = keyNode ? keyNode->child("Data") : nullptr;
    if (!version || !data)
        return XmlKeyFile::Damaged;

    const std::string_view versionText = trimmed(version->text);
    std::optional<std::string> decoded;
    if (versionText == "1.0" || versionText == "1.00") {
        decoded = decodeBase64(data->text);
    } else if (versionText == "2.0" || versionText == "2.00") {
        decoded = decodeHex(data->text);
        const std::string* hashText = data->attribute("Hash");
        const std::optional<std::string> check = hashText ? decodeHex(*hashText) : std::nullopt;
        if (decoded && check) {
            const std::array<uint8_t, 32> digest = sha256(*decoded);
            if (check->size() != 4 || std::memcmp(check->data(), digest.data(), 4) != 0)
                scrub(*decoded);
        }
    } else {
        return XmlKeyFile::Damaged;
    }
    if (!decoded)
        return XmlKeyFile::Damaged;
    const std::optional<std::array<uint8_t, 32>> result = toKey(*decoded);
    if (!result)
        return XmlKeyFile::Damaged;
    key = *result;
    return XmlKeyFile::Read;
}

static bool isHex(std::string_view bytes)
{
    for (const char c : bytes) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return false;
    }
    return true;
}

void CompositeKey::setPassword(std::string_view password)
{
    m_password = sha256(password);
}

bool CompositeKey::setKeyFile(std::string_view bytes)
{
    clearKeyFile();

    std::array<uint8_t, 32> key{};
    switch (readXmlKeyFile(bytes, key)) {
    case XmlKeyFile::Read:
        m_keyFile = key;
        Botan::secure_scrub_memory(key.data(), key.size());
        return true;
    case XmlKeyFile::Damaged:
        return false;
    case XmlKeyFile::NotXml:
        break;
    }

    if (bytes.size() == 32) {
        std::memcpy(key.data(), bytes.data(), 32);
    } else if (bytes.size() == 64 && isHex(bytes)) {
        std::string decoded = decodeHex(bytes).value_or(std::string());
        const std::optional<std::array<uint8_t, 32>> hexKey = toKey(decoded);
        if (!hexKey)
            return false;
        key = *hexKey;
    } else {
        key = sha256(bytes);
    }
    m_keyFile = key;
    Botan::secure_scrub_memory(key.data(), key.size());
    return true;
}

void CompositeKey::clearPassword()
{
    if (m_password)
        Botan::secure_scrub_memory(m_password->data(), m_password->size());
    m_password.reset();
}

void CompositeKey::clearKeyFile()
{
    if (m_keyFile)
        Botan::secure_scrub_memory(m_keyFile->data(), m_keyFile->size());
    m_keyFile.reset();
}

bool CompositeKey::matchesPassword(std::string_view password) const
{
    if (!m_password)
        return false;
    std::array<uint8_t, 32> typed = sha256(password);
    const bool same = Botan::constant_time_compare(typed.data(), m_password->data(), typed.size());
    Botan::secure_scrub_memory(typed.data(), typed.size());
    return same;
}

void CompositeKey::setChallengeResponse(std::string_view response)
{
    clearChallengeResponse();
    m_response = sha256(response);
}

void CompositeKey::clearChallengeResponse()
{
    if (m_response)
        Botan::secure_scrub_memory(m_response->data(), m_response->size());
    m_response.reset();
}

std::array<uint8_t, 32> CompositeKey::hash() const
{
    auto hash = Botan::HashFunction::create_or_throw("SHA-256");
    if (m_password)
        hash->update(m_password->data(), m_password->size());
    if (m_keyFile)
        hash->update(m_keyFile->data(), m_keyFile->size());
    if (m_response)
        hash->update(m_response->data(), m_response->size());
    std::array<uint8_t, 32> digest{};
    hash->final(digest.data());
    return digest;
}

// A byte of flags (1: password, 2: key file), then both hashes, zeros for a
// part not given.
static constexpr size_t PartsLength = 1 + 2 * 32;

std::string CompositeKey::parts() const
{
    std::string bytes(PartsLength, '\0');
    bytes[0] = char((m_password ? 1 : 0) | (m_keyFile ? 2 : 0));
    if (m_password)
        std::memcpy(bytes.data() + 1, m_password->data(), 32);
    if (m_keyFile)
        std::memcpy(bytes.data() + 1 + 32, m_keyFile->data(), 32);
    return bytes;
}

bool CompositeKey::setParts(std::string_view parts)
{
    if (parts.size() != PartsLength || (uint8_t(parts[0]) & ~3u) != 0)
        return false;
    clearPassword();
    clearKeyFile();
    if (parts[0] & 1) {
        m_password.emplace();
        std::memcpy(m_password->data(), parts.data() + 1, 32);
    }
    if (parts[0] & 2) {
        m_keyFile.emplace();
        std::memcpy(m_keyFile->data(), parts.data() + 1 + 32, 32);
    }
    return true;
}

void CompositeKey::clear()
{
    clearPassword();
    clearKeyFile();
    clearChallengeResponse();
}

std::string createKeyFile()
{
    std::string key(32, '\0');
    Botan::system_rng().randomize(reinterpret_cast<uint8_t*>(key.data()), key.size());
    const std::array<uint8_t, 32> digest = sha256(key);
    std::string hex = encodeHex(key);
    scrub(key);
    std::string check = encodeHex(std::string_view(reinterpret_cast<const char*>(digest.data()), 4));
    const auto upper = [](char c) { return char(std::toupper(uint8_t(c))); };
    std::ranges::transform(hex, hex.begin(), upper);
    std::ranges::transform(check, check.begin(), upper);

    std::string file;
    file.reserve(512);
    file += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<KeyFile>\n"
            "    <Meta>\n"
            "        <Version>2.0</Version>\n"
            "    </Meta>\n"
            "    <Key>\n"
            "        <Data Hash=\"";
    file += check;
    file += "\">";
    for (size_t group = 0; group < 8; ++group) {
        file += group % 4 == 0 ? "\n            " : " ";
        file.append(hex, group * 8, 8);
    }
    scrub(hex);
    file += "\n"
            "        </Data>\n"
            "    </Key>\n"
            "</KeyFile>\n";
    return file;
}

CompositeKey::~CompositeKey()
{
    clear();
}

KdfParameters KdfParameters::createDefault()
{
    KdfParameters parameters;
    parameters.seed.resize(SeedLength);
    Botan::system_rng().randomize(reinterpret_cast<uint8_t*>(parameters.seed.data()), parameters.seed.size());
    return parameters;
}

KdfParameters KdfParameters::createCalibrated()
{
    static constexpr double kTargetSeconds = 0.75;
    static constexpr uint64_t kMinPasses = 8;
    static constexpr uint64_t kMaxPasses = 1000;
    static const uint64_t passes = [] {
        KdfParameters probe = createDefault();
        probe.iterations = 2;
        CompositeKey key;
        key.setPassword("calibration");
        const auto start = std::chrono::steady_clock::now();
        Result<TransformedKey> derived = deriveKey(key, probe);
        const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        if (!derived || seconds <= 0)
            return KdfParameters().iterations;
        derived.value->clear();
        const double perPass = seconds / double(probe.iterations);
        return std::clamp(uint64_t(kTargetSeconds / perPass), kMinPasses, kMaxPasses);
    }();
    KdfParameters parameters = createDefault();
    parameters.iterations = passes;
    return parameters;
}

KdfStrength kdfStrength(const KdfParameters& parameters)
{
    if (parameters.type == KdfType::AesKdf)
        return parameters.iterations < kMinRecommendedAesKdfRounds ? KdfStrength::Weak : KdfStrength::Fine;
    if (parameters.memoryBytes > kRecommendedMaxArgon2Memory)
        return KdfStrength::Heavy;
    // The reader caps memory and passes, so the product does not overflow.
    if (parameters.memoryBytes < kMinRecommendedArgon2Memory
        || parameters.memoryBytes * parameters.iterations < kMinRecommendedArgon2Work)
        return KdfStrength::Weak;
    return KdfStrength::Fine;
}

KdfParameters KdfParameters::withNewSeed() const
{
    KdfParameters parameters = *this;
    parameters.seed.assign(seed.size() < SeedLength ? SeedLength : seed.size(), '\0');
    Botan::system_rng().randomize(reinterpret_cast<uint8_t*>(parameters.seed.data()), parameters.seed.size());
    return parameters;
}

void TransformedKey::clear()
{
    Botan::secure_scrub_memory(key.data(), key.size());
}

static void deriveAes(const std::array<uint8_t, 32>& composite, const KdfParameters& parameters,
                      std::array<uint8_t, 32>& out)
{
    auto cipher = Botan::BlockCipher::create_or_throw("AES-256");
    cipher->set_key(reinterpret_cast<const uint8_t*>(parameters.seed.data()), parameters.seed.size());
    Botan::secure_vector<uint8_t> block(composite.begin(), composite.end());
    for (uint64_t round = 0; round < parameters.iterations; ++round)
        cipher->encrypt_n(block.data(), block.data(), 2);
    auto hash = Botan::HashFunction::create_or_throw("SHA-256");
    hash->update(block);
    hash->final(out.data());
}

static void deriveArgon2(const std::array<uint8_t, 32>& composite, const KdfParameters& parameters,
                         std::array<uint8_t, 32>& out)
{
    // The library computes only version 1.3; 1.0 differs in how blocks are
    // overwritten and cannot be had from it.
    if (parameters.argon2Version != 0x13)
        fail(ErrorCode::UnsupportedKdf, "Argon2 version 1.0 is not available");
    const char* name = parameters.type == KdfType::Argon2d ? "Argon2d" : "Argon2id";
    auto family = Botan::PasswordHashFamily::create_or_throw(name);
    auto argon2 = family->from_params(size_t(parameters.memoryBytes / 1024), size_t(parameters.iterations),
                                      size_t(parameters.parallelism));
    argon2->derive_key(out.data(), out.size(), reinterpret_cast<const char*>(composite.data()), composite.size(),
                       reinterpret_cast<const uint8_t*>(parameters.seed.data()), parameters.seed.size());
}

Result<TransformedKey> deriveKey(const CompositeKey& key, const KdfParameters& parameters)
{
    Result<TransformedKey> result;
    std::array<uint8_t, 32> composite = key.hash();
    try {
        validateKdf(parameters);
        TransformedKey transformed;
        transformed.kdf = parameters;
        if (parameters.type == KdfType::AesKdf)
            deriveAes(composite, parameters, transformed.key);
        else
            deriveArgon2(composite, parameters, transformed.key);
        result.value = std::move(transformed);
        transformed.clear();
    } catch (const FormatError& error) {
        result.error = {error.code(), error.detail()};
    } catch (const std::exception& error) {
        result.error = {ErrorCode::UnsupportedKdf, error.what()};
    }
    Botan::secure_scrub_memory(composite.data(), composite.size());
    return result;
}

} // namespace passwords::kdbx
