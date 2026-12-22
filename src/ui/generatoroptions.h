// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace passwords::ui {

enum class CharacterClass {
    UpperCase,
    LowerCase,
    Digits,
    Symbols,
    // The accented letters of Latin-1.
    Accented,
};
inline constexpr CharacterClass kCharacterClasses[] = {
    CharacterClass::UpperCase, CharacterClass::LowerCase, CharacterClass::Digits,
    CharacterClass::Symbols,   CharacterClass::Accented,
};

// What the password generator's controls are set to.
struct GeneratorViewOptions
{
    enum class Kind {
        // Random words, easy to read and type.
        Words,
        Characters,
    };
    enum class WordList {
        Long,
        Short,
        Distinct,
    };
    enum class Casing {
        Title,
        Lower,
        Upper,
        // Each word in one or the other.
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
        Sprinkled,
    };

    static constexpr int minimumWords = 3;
    static constexpr int maximumWords = 10;
    static constexpr int maximumSeparatorLength = 8;
    static constexpr int minimumLength = 4;
    static constexpr int maximumLength = 64;

    bool operator==(const GeneratorViewOptions&) const = default;

    Kind kind = Kind::Words;

    int words = 6;
    WordList wordList = WordList::Long;
    // Printable ASCII; empty for none.
    std::string separator = "-";
    Casing casing = Casing::Title;
    // One character of each goes inside some word.
    std::set<CharacterClass> added;
    Hackerify hackerify = Hackerify::None;
    Salt salt = Salt::None;

    int length = 20;
    bool upperCase = true;
    bool lowerCase = true;
    bool digits = true;
    bool symbols = true;
    bool accented = false;
    // Leaves out characters that read alike, such as 0 and O, or l and 1.
    bool avoidLookAlike = true;
    // Characters never to use, as excludableCharacters() gives them.
    std::string excluded;
};

bool hasClass(const GeneratorViewOptions& options, CharacterClass characterClass);
int classCount(const GeneratorViewOptions& options);

// The options with the class turned on or off; turning off the last class
// that is on leaves the options as they were.
GeneratorViewOptions withClass(GeneratorViewOptions options, CharacterClass characterClass, bool on);

// The length kept within the generator's range.
GeneratorViewOptions withLength(GeneratorViewOptions options, int length);
// And the number of words.
GeneratorViewOptions withWords(GeneratorViewOptions options, int words);

// With a character of the class added to the words, or without.
GeneratorViewOptions withAdded(GeneratorViewOptions options, CharacterClass characterClass, bool on);

// Whether the text can stand between words: printable ASCII, not too long.
bool isSeparator(std::string_view text);

// The characters of the text a password can hold, ASCII letters, digits and
// punctuation, each once.
std::string excludableCharacters(std::string_view text);

// The options as the settings file holds them; what it lacks or spells
// otherwise reads as the default.
std::string generatorPreference(const GeneratorViewOptions& options);
GeneratorViewOptions generatorOptionsFromPreference(std::string_view text);

// UTF-8 text a character at a time.
std::vector<std::string_view> charactersOf(std::string_view text);

// The password in lines of at most `columns` characters, its words whole
// where the options tell them apart.
std::vector<std::string> passwordLines(std::string_view password, const GeneratorViewOptions& options, int columns);

} // namespace passwords::ui
