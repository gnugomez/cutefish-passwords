// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/generator.h"

#include <botan/system_rng.h>

#include <algorithm>
#include <cmath>
#include <vector>

namespace passwords::vault {

static constexpr std::string_view kUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
static constexpr std::string_view kLower = "abcdefghijklmnopqrstuvwxyz";
static constexpr std::string_view kDigits = "0123456789";
static constexpr std::string_view kSymbols = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
// In Latin-1, without the multiplication and division signs.
static constexpr std::string_view kAccented =
    "\xC0\xC1\xC2\xC3\xC4\xC5\xC6\xC7\xC8\xC9\xCA\xCB\xCC\xCD\xCE\xCF"
    "\xD0\xD1\xD2\xD3\xD4\xD5\xD6\xD8\xD9\xDA\xDB\xDC\xDD\xDE\xDF"
    "\xE0\xE1\xE2\xE3\xE4\xE5\xE6\xE7\xE8\xE9\xEA\xEB\xEC\xED\xEE\xEF"
    "\xF0\xF1\xF2\xF3\xF4\xF5\xF6\xF8\xF9\xFA\xFB\xFC\xFD\xFE\xFF";
static constexpr std::string_view kAmbiguous = "0Oo1Il|";

// Whole-password draws before placing one character of each class by hand;
// only reached when a class is a tiny share of the alphabet.
static constexpr int kCoverageAttempts = 1000;

RandomBytes systemRandom()
{
    return [](uint8_t* data, size_t size) {
        Botan::system_rng().randomize(data, size);
    };
}

uint32_t uniformBelow(uint32_t bound, const RandomBytes& random)
{
    // The largest multiple of bound that fits in 32 bits; draws at or above
    // it are thrown away so that every remainder is equally likely.
    const uint64_t range = uint64_t(1) << 32;
    const uint64_t limit = range - range % bound;
    while (true) {
        uint8_t bytes[4];
        random(bytes, sizeof bytes);
        const uint64_t value = uint64_t(bytes[0]) | uint64_t(bytes[1]) << 8 | uint64_t(bytes[2]) << 16 | uint64_t(bytes[3]) << 24;
        if (value < limit)
            return uint32_t(value % bound);
    }
}

static std::vector<std::string> classPools(const GeneratorOptions& options)
{
    std::vector<std::string> pools;
    const auto add = [&](bool enabled, std::string_view characters) {
        if (!enabled)
            return;
        std::string pool;
        for (const char c : characters) {
            if (options.excludeAmbiguous && kAmbiguous.find(c) != std::string_view::npos)
                continue;
            if (options.excluded.find(c) != std::string::npos)
                continue;
            pool.push_back(c);
        }
        if (!pool.empty())
            pools.push_back(std::move(pool));
    };
    add(options.upper, kUpper);
    add(options.lower, kLower);
    add(options.digits, kDigits);
    add(options.symbols, kSymbols);
    add(options.accented, kAccented);
    return pools;
}

static int clampedLength(const GeneratorOptions& options)
{
    return std::min(options.length, kMaxPasswordLength);
}

std::string passwordAlphabet(const GeneratorOptions& options)
{
    std::string alphabet;
    for (const std::string& pool : classPools(options))
        alphabet += pool;
    return alphabet;
}

std::string utf8FromLatin1(std::string_view text)
{
    std::string result;
    for (const char c : text) {
        const auto value = static_cast<unsigned char>(c);
        if (value < 0x80) {
            result.push_back(c);
        } else {
            result.push_back(char(0xC0 | value >> 6));
            result.push_back(char(0x80 | (value & 0x3F)));
        }
    }
    return result;
}

static bool coversEveryPool(std::string_view password, const std::vector<std::string>& pools)
{
    for (const std::string& pool : pools) {
        if (password.find_first_of(pool) == std::string_view::npos)
            return false;
    }
    return true;
}

std::string generatePassword(const GeneratorOptions& options, const RandomBytes& random)
{
    const std::vector<std::string> pools = classPools(options);
    std::string alphabet;
    for (const std::string& pool : pools)
        alphabet += pool;
    const int length = clampedLength(options);
    if (alphabet.empty() || length <= 0)
        return {};

    const auto pick = [&](std::string_view from) {
        return from[uniformBelow(uint32_t(from.size()), random)];
    };

    // Drawing whole passwords until one covers every class is exactly
    // uniform over the passwords that do.
    const bool mustCover = size_t(length) >= pools.size();
    std::string password(size_t(length), '\0');
    for (int attempt = 0; attempt < kCoverageAttempts; ++attempt) {
        for (char& c : password)
            c = pick(alphabet);
        if (!mustCover || coversEveryPool(password, pools))
            return utf8FromLatin1(password);
    }

    for (size_t i = 0; i < password.size(); ++i)
        password[i] = i < pools.size() ? pick(pools[i]) : pick(alphabet);
    for (size_t i = password.size() - 1; i > 0; --i)
        std::swap(password[i], password[uniformBelow(uint32_t(i + 1), random)]);
    return utf8FromLatin1(password);
}

std::string generatePassword(const GeneratorOptions& options)
{
    return generatePassword(options, systemRandom());
}

double entropyBits(const GeneratorOptions& options)
{
    const size_t size = passwordAlphabet(options).size();
    const int length = clampedLength(options);
    if (size == 0 || length <= 0)
        return 0;
    return length * std::log2(double(size));
}

// The code points of UTF-8 text; a byte that is not valid UTF-8 counts as
// one of its own value.
static std::vector<char32_t> codePoints(std::string_view text)
{
    std::vector<char32_t> out;
    size_t i = 0;
    while (i < text.size()) {
        const auto lead = static_cast<unsigned char>(text[i]);
        size_t length = 1;
        char32_t value = lead;
        if (lead >= 0xC2 && lead <= 0xDF) {
            length = 2;
            value = lead & 0x1F;
        } else if (lead >= 0xE0 && lead <= 0xEF) {
            length = 3;
            value = lead & 0x0F;
        } else if (lead >= 0xF0 && lead <= 0xF4) {
            length = 4;
            value = lead & 0x07;
        }
        bool valid = i + length <= text.size();
        for (size_t k = 1; valid && k < length; ++k) {
            const auto byte = static_cast<unsigned char>(text[i + k]);
            valid = (byte & 0xC0) == 0x80;
            value = (value << 6) | (byte & 0x3F);
        }
        if (!valid) {
            length = 1;
            value = lead;
        }
        out.push_back(value);
        i += length;
    }
    return out;
}

double estimateBits(std::string_view password)
{
    const std::vector<char32_t> characters = codePoints(password);
    bool lower = false;
    bool upper = false;
    bool digit = false;
    bool symbol = false;
    bool other = false;
    double count = 0;
    for (size_t i = 0; i < characters.size(); ++i) {
        const char32_t c = characters[i];
        if (c >= 'a' && c <= 'z')
            lower = true;
        else if (c >= 'A' && c <= 'Z')
            upper = true;
        else if (c >= '0' && c <= '9')
            digit = true;
        else if (c >= 0x20 && c < 0x7F)
            symbol = true;
        else
            other = true;

        if (i > 0) {
            const char32_t previous = characters[i - 1];
            if (c == previous || c == previous + 1 || c + 1 == previous) {
                count += 0.25;
                continue;
            }
            if (std::find(characters.begin(), characters.begin() + i, c) != characters.begin() + i) {
                count += 0.5;
                continue;
            }
        }
        count += 1;
    }
    const int pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (other ? 100 : 0);
    if (pool == 0)
        return 0;
    return count * std::log2(double(pool));
}

Strength strengthForBits(double bits)
{
    if (bits < 50)
        return Strength::Weak;
    if (bits < 70)
        return Strength::Fair;
    if (bits < 90)
        return Strength::Good;
    return Strength::Strong;
}

Strength estimateStrength(std::string_view password)
{
    return strengthForBits(estimateBits(password));
}

} // namespace passwords::vault
