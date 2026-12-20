// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

namespace passwords::ui {

// What the password generator's controls are set to.
struct GeneratorViewOptions
{
    static constexpr int minimumLength = 4;
    static constexpr int maximumLength = 64;

    bool operator==(const GeneratorViewOptions&) const = default;

    int length = 20;
    bool upperCase = true;
    bool lowerCase = true;
    bool digits = true;
    bool symbols = true;
    // Leaves out characters that read alike, such as 0 and O, or l and 1.
    bool avoidLookAlike = false;
};

enum class CharacterClass {
    UpperCase,
    LowerCase,
    Digits,
    Symbols,
};

bool hasClass(const GeneratorViewOptions& options, CharacterClass characterClass);
int classCount(const GeneratorViewOptions& options);

// The options with the class turned on or off; turning off the last class
// that is on leaves the options as they were.
GeneratorViewOptions withClass(GeneratorViewOptions options, CharacterClass characterClass, bool on);

// The length kept within the generator's range.
GeneratorViewOptions withLength(GeneratorViewOptions options, int length);

} // namespace passwords::ui
