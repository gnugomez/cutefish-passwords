// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/generatoroptions.h"

#include <algorithm>

namespace passwords::ui {

static bool& member(GeneratorViewOptions& options, CharacterClass characterClass)
{
    switch (characterClass) {
    case CharacterClass::UpperCase:
        return options.upperCase;
    case CharacterClass::LowerCase:
        return options.lowerCase;
    case CharacterClass::Digits:
        return options.digits;
    case CharacterClass::Symbols:
        return options.symbols;
    }
    return options.lowerCase;
}

bool hasClass(const GeneratorViewOptions& options, CharacterClass characterClass)
{
    GeneratorViewOptions copy = options;
    return member(copy, characterClass);
}

int classCount(const GeneratorViewOptions& options)
{
    return int(options.upperCase) + int(options.lowerCase) + int(options.digits) + int(options.symbols);
}

GeneratorViewOptions withClass(GeneratorViewOptions options, CharacterClass characterClass, bool on)
{
    bool& value = member(options, characterClass);
    if (!on && value && classCount(options) == 1)
        return options;
    value = on;
    return options;
}

GeneratorViewOptions withLength(GeneratorViewOptions options, int length)
{
    options.length = std::clamp(length, GeneratorViewOptions::minimumLength, GeneratorViewOptions::maximumLength);
    return options;
}

} // namespace passwords::ui
