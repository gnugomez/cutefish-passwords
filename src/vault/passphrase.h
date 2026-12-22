// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "vault/generator.h"

#include <span>
#include <string>
#include <string_view>

// Passwords of random words, which are easy to read, say and type.
namespace passwords::vault {

// Each of lower case ASCII letters, its words once, and none the start of
// another, so passphrases without a separator stay distinct.
enum class WordList {
    // 7772 words of up to 9 letters.
    Long,
    // 1295 words of up to 5 letters, quicker to type.
    Short,
    // 1295 words that no typing slip or two turns into another, each with
    // its own first three letters.
    Distinct,
};
std::span<const std::string_view> passphraseWords(WordList list = WordList::Long);

enum class Casing {
    Lower,
    Upper,
    // The first letter of every word a capital.
    Title,
    // Each word in lower or upper case.
    Random,
};

// Letters changed for the digits that look like them.
enum class Hackerify {
    None,
    OneWord,
    EveryWord,
};

// A few random letters and digits besides the words.
enum class Salt {
    None,
    Start,
    End,
    // Each inside some word.
    Sprinkled,
};

struct PassphraseOptions
{
    int words = 6;
    WordList list = WordList::Long;
    // ASCII.
    std::string separator = "-";
    Casing casing = Casing::Lower;
    // One character of each class turned on goes inside some word, for sites
    // that ask for one. Never one that reads alike or is in the separator.
    bool addUpper = false;
    bool addLower = false;
    bool addDigit = false;
    bool addSymbol = false;
    bool addAccented = false;
    Hackerify hackerify = Hackerify::None;
    Salt salt = Salt::None;
};

// Longer requests are cut to this.
inline constexpr int kMaxPassphraseWords = 64;
inline constexpr int kSaltLength = 4;

// Punctuation that is hard to tell apart on a screen.
inline constexpr std::string_view kSmallMarks = "`'\",.;:";

// In UTF-8, each word drawn on its own, uniformly. Empty for 0 words or less.
std::string generatePassphrase(const PassphraseOptions& options);
std::string generatePassphrase(const PassphraseOptions& options, const RandomBytes& random);

// log2 of how many ways the words, their random casing, and the characters
// added can be drawn. Where those characters land and which word is
// hackerified aren't counted, so the passphrase holds no less than this.
double entropyBits(const PassphraseOptions& options);

} // namespace passwords::vault
