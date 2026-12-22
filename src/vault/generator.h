// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

// Random passwords, and a rough strength estimate for a strength bar.
namespace passwords::vault {

struct GeneratorOptions
{
    int length = 20;
    bool upper = true;
    bool lower = true;
    bool digits = true;
    // ASCII punctuation: !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~
    bool symbols = true;
    // The accented letters of Latin-1, À to ÿ.
    bool accented = false;
    // Leaves out 0 O o 1 I l and |.
    bool excludeAmbiguous = false;
    // ASCII characters never to use.
    std::string excluded;
};

// Longer requests are cut to this.
inline constexpr int kMaxPasswordLength = 1024;

// Fills `size` bytes at `data` with independent, uniformly random bytes.
using RandomBytes = std::function<void(uint8_t* data, size_t size)>;

// The operating system's generator, through Botan.
RandomBytes systemRandom();

// Uniform in [0, bound) without modulo bias; `bound` must not be 0.
uint32_t uniformBelow(uint32_t bound, const RandomBytes& random);

// Every character the options allow, in class order, a byte each in Latin-1.
std::string passwordAlphabet(const GeneratorOptions& options);

// In UTF-8. Uniform over the strings of the allowed alphabet that hold at least one
// character of every enabled class with characters left, when the length
// allows it. Empty when no character is allowed or the length is 0 or less.
std::string generatePassword(const GeneratorOptions& options);
std::string generatePassword(const GeneratorOptions& options, const RandomBytes& random);

// Latin-1 text in UTF-8.
std::string utf8FromLatin1(std::string_view text);

// log2(alphabet size) × length, for what the options generate.
double entropyBits(const GeneratorOptions& options);

enum class Strength { Weak, Fair, Good, Strong };

// A deterministic guess, not a measure of how hard a password is to crack:
// it knows no dictionaries or common passwords.
//
// The pool is the sum of the classes present: 26 lower case, 26 upper
// case, 10 digits, 33 for ASCII punctuation and space, 100 for anything
// else. Each character counts 1, or 0.5 when it appeared earlier, or 0.25
// when it repeats the character before it or is one code point above or
// below it. The estimate is that count × log2(pool).
double estimateBits(std::string_view password);

// Weak below 50 bits, Fair below 70, Good below 90, Strong from 90.
Strength strengthForBits(double bits);
Strength estimateStrength(std::string_view password);

} // namespace passwords::vault
