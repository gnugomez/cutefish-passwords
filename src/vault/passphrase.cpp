// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/passphrase.h"

#include <algorithm>
#include <cmath>
#include <vector>

namespace passwords::vault {

static int clampedWords(const PassphraseOptions& options)
{
    return std::clamp(options.words, 0, kMaxPassphraseWords);
}

static GeneratorOptions noClasses(const PassphraseOptions& options)
{
    GeneratorOptions classes;
    classes.upper = classes.lower = classes.digits = classes.symbols = false;
    classes.excludeAmbiguous = true;
    classes.excluded = std::string(kSmallMarks) + options.separator;
    return classes;
}

// The characters each one added is drawn from, in Latin-1; none empty.
static std::vector<std::string> addedPools(const PassphraseOptions& options)
{
    std::vector<std::string> pools;
    const auto add = [&](bool enabled, bool GeneratorOptions::*characterClass) {
        if (!enabled)
            return;
        GeneratorOptions classes = noClasses(options);
        classes.*characterClass = true;
        std::string pool = passwordAlphabet(classes);
        if (!pool.empty())
            pools.push_back(std::move(pool));
    };
    add(options.addUpper, &GeneratorOptions::upper);
    add(options.addLower, &GeneratorOptions::lower);
    add(options.addDigit, &GeneratorOptions::digits);
    add(options.addSymbol, &GeneratorOptions::symbols);
    add(options.addAccented, &GeneratorOptions::accented);
    return pools;
}

static std::string saltPool(const PassphraseOptions& options)
{
    if (options.salt == Salt::None)
        return {};
    GeneratorOptions classes = noClasses(options);
    classes.upper = classes.lower = classes.digits = true;
    return passwordAlphabet(classes);
}

static void capitalize(char& c)
{
    if (c >= 'a' && c <= 'z')
        c = char(c - 'a' + 'A');
}

static void hackerify(std::string& word)
{
    static constexpr std::string_view letters = "aeiostAEIOST";
    static constexpr std::string_view digits = "431057431057";
    for (char& c : word) {
        const size_t index = letters.find(c);
        if (index != std::string_view::npos)
            c = digits[index];
    }
}

std::string generatePassphrase(const PassphraseOptions& options, const RandomBytes& random)
{
    const std::span<const std::string_view> list = passphraseWords(options.list);
    const int count = clampedWords(options);
    if (count == 0)
        return {};
    const auto below = [&](size_t bound) { return size_t(uniformBelow(uint32_t(bound), random)); };

    std::vector<std::string> words;
    for (int i = 0; i < count; ++i) {
        std::string word(list[below(list.size())]);
        if (options.casing == Casing::Upper || (options.casing == Casing::Random && below(2) == 1))
            std::for_each(word.begin(), word.end(), capitalize);
        else if (options.casing == Casing::Title)
            capitalize(word.front());
        words.push_back(std::move(word));
    }
    if (options.hackerify == Hackerify::EveryWord)
        std::for_each(words.begin(), words.end(), hackerify);
    else if (options.hackerify == Hackerify::OneWord)
        hackerify(words[below(words.size())]);

    // Never before a word's first letter, which starts it for the eye.
    const auto insert = [&](std::string_view pool) {
        std::string& word = words[below(words.size())];
        const size_t position = 1 + below(word.size());
        word.insert(word.begin() + ptrdiff_t(position), pool[below(pool.size())]);
    };
    for (const std::string& pool : addedPools(options))
        insert(pool);

    const std::string pool = saltPool(options);
    if (!pool.empty() && options.salt == Salt::Sprinkled) {
        for (int i = 0; i < kSaltLength; ++i)
            insert(pool);
    } else if (!pool.empty()) {
        std::string salt;
        for (int i = 0; i < kSaltLength; ++i)
            salt.push_back(pool[below(pool.size())]);
        words.insert(options.salt == Salt::Start ? words.begin() : words.end(), std::move(salt));
    }

    std::string passphrase;
    for (size_t i = 0; i < words.size(); ++i)
        passphrase += (i > 0 ? options.separator : std::string()) + words[i];
    return utf8FromLatin1(passphrase);
}

std::string generatePassphrase(const PassphraseOptions& options)
{
    return generatePassphrase(options, systemRandom());
}

double entropyBits(const PassphraseOptions& options)
{
    const int count = clampedWords(options);
    if (count == 0)
        return 0;
    double bits = count * std::log2(double(passphraseWords(options.list).size()));
    if (options.casing == Casing::Random)
        bits += count;
    for (const std::string& pool : addedPools(options))
        bits += std::log2(double(pool.size()));
    if (const std::string pool = saltPool(options); !pool.empty())
        bits += kSaltLength * std::log2(double(pool.size()));
    return bits;
}

} // namespace passwords::vault
