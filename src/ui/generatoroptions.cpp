// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/generatoroptions.h"

#include <algorithm>
#include <charconv>
#include <optional>
#include <utility>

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
    case CharacterClass::Accented:
        return options.accented;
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
    return int(options.upperCase) + int(options.lowerCase) + int(options.digits) + int(options.symbols)
           + int(options.accented);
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

GeneratorViewOptions withWords(GeneratorViewOptions options, int words)
{
    options.words = std::clamp(words, GeneratorViewOptions::minimumWords, GeneratorViewOptions::maximumWords);
    return options;
}

GeneratorViewOptions withAdded(GeneratorViewOptions options, CharacterClass characterClass, bool on)
{
    if (on)
        options.added.insert(characterClass);
    else
        options.added.erase(characterClass);
    return options;
}

bool isSeparator(std::string_view text)
{
    return text.size() <= size_t(GeneratorViewOptions::maximumSeparatorLength)
           && std::all_of(text.begin(), text.end(), [](char c) { return c >= ' ' && c < 0x7F; });
}

std::string excludableCharacters(std::string_view text)
{
    std::string characters;
    for (const char c : text) {
        if (c > ' ' && c < 0x7F && characters.find(c) == std::string::npos)
            characters.push_back(c);
    }
    return characters;
}

using Options = GeneratorViewOptions;

template<typename T>
struct Named
{
    T value;
    std::string_view name;
};

static constexpr Named<Options::Kind> kKinds[] = {
    {Options::Kind::Words, "words"},
    {Options::Kind::Characters, "characters"},
};
static constexpr Named<Options::WordList> kWordLists[] = {
    {Options::WordList::Long, "long"},
    {Options::WordList::Short, "short"},
    {Options::WordList::Distinct, "distinct"},
};
static constexpr Named<Options::Casing> kCasings[] = {
    {Options::Casing::Title, "title"},
    {Options::Casing::Lower, "lower"},
    {Options::Casing::Upper, "upper"},
    {Options::Casing::Random, "random"},
};
static constexpr Named<Options::Hackerify> kHackerify[] = {
    {Options::Hackerify::None, "none"},
    {Options::Hackerify::OneWord, "one"},
    {Options::Hackerify::EveryWord, "every"},
};
static constexpr Named<Options::Salt> kSalts[] = {
    {Options::Salt::None, "none"},
    {Options::Salt::Start, "start"},
    {Options::Salt::End, "end"},
    {Options::Salt::Sprinkled, "sprinkled"},
};
static constexpr Named<CharacterClass> kClasses[] = {
    {CharacterClass::UpperCase, "upper"},   {CharacterClass::LowerCase, "lower"},
    {CharacterClass::Digits, "digits"},     {CharacterClass::Symbols, "symbols"},
    {CharacterClass::Accented, "accented"},
};

template<typename T, size_t N>
static std::string nameOf(T value, const Named<T> (&names)[N])
{
    for (const Named<T>& named : names) {
        if (named.value == value)
            return std::string(named.name);
    }
    return {};
}

template<typename T, size_t N>
static void read(T& target, std::string_view name, const Named<T> (&names)[N])
{
    for (const Named<T>& named : names) {
        if (named.name == name)
            target = named.value;
    }
}

// In hexadecimal, as the settings file gives some punctuation a meaning.
static std::string hexadecimal(std::string_view text)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (const char c : text) {
        result.push_back(digits[static_cast<unsigned char>(c) >> 4]);
        result.push_back(digits[static_cast<unsigned char>(c) & 0x0F]);
    }
    return result;
}

static std::optional<int> number(std::string_view text, int base = 10)
{
    int value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (error != std::errc() || end != text.data() + text.size())
        return std::nullopt;
    return value;
}

// Nothing when it is not hexadecimal.
static std::optional<std::string> fromHexadecimal(std::string_view text)
{
    if (text.size() % 2 != 0)
        return std::nullopt;
    std::string result;
    for (size_t i = 0; i < text.size(); i += 2) {
        const std::optional<int> value = number(text.substr(i, 2), 16);
        if (!value || *value < 0)
            return std::nullopt;
        result.push_back(char(*value));
    }
    return result;
}

std::string generatorPreference(const GeneratorViewOptions& options)
{
    std::string text;
    const auto add = [&text](std::string_view name, const std::string& value) {
        text += (text.empty() ? "" : " ") + std::string(name) + ":" + value;
    };
    add("kind", nameOf(options.kind, kKinds));
    add("words", std::to_string(options.words));
    add("list", nameOf(options.wordList, kWordLists));
    add("separator", hexadecimal(options.separator));
    add("casing", nameOf(options.casing, kCasings));
    for (const CharacterClass characterClass : options.added)
        add("add", nameOf(characterClass, kClasses));
    add("hackerify", nameOf(options.hackerify, kHackerify));
    add("salt", nameOf(options.salt, kSalts));
    add("length", std::to_string(options.length));
    for (const Named<CharacterClass>& named : kClasses)
        add(named.name, hasClass(options, named.value) ? "1" : "0");
    add("avoidLookAlike", options.avoidLookAlike ? "1" : "0");
    add("excluded", hexadecimal(options.excluded));
    return text;
}

GeneratorViewOptions generatorOptionsFromPreference(std::string_view text)
{
    GeneratorViewOptions options;
    const auto flag = [](bool& target, std::string_view value) {
        if (value == "0" || value == "1")
            target = value == "1";
    };
    while (!text.empty()) {
        const std::string_view item = text.substr(0, text.find(' '));
        text.remove_prefix(std::min(text.size(), item.size() + 1));
        const size_t colon = item.find(':');
        if (colon == std::string_view::npos)
            continue;
        const std::string_view name = item.substr(0, colon);
        const std::string_view value = item.substr(colon + 1);
        if (name == "kind") {
            read(options.kind, value, kKinds);
        } else if (name == "words") {
            options = withWords(options, number(value).value_or(options.words));
        } else if (name == "list") {
            read(options.wordList, value, kWordLists);
        } else if (name == "separator") {
            const std::optional<std::string> separator = fromHexadecimal(value);
            if (separator && isSeparator(*separator))
                options.separator = *separator;
        } else if (name == "casing") {
            read(options.casing, value, kCasings);
        } else if (name == "add") {
            for (const Named<CharacterClass>& named : kClasses) {
                if (named.name == value)
                    options.added.insert(named.value);
            }
        } else if (name == "hackerify") {
            read(options.hackerify, value, kHackerify);
        } else if (name == "salt") {
            read(options.salt, value, kSalts);
        } else if (name == "length") {
            options = withLength(options, number(value).value_or(options.length));
        } else if (name == "avoidLookAlike") {
            flag(options.avoidLookAlike, value);
        } else if (name == "excluded") {
            options.excluded = excludableCharacters(fromHexadecimal(value).value_or(std::string()));
        } else {
            for (const Named<CharacterClass>& named : kClasses) {
                if (named.name == name)
                    flag(member(options, named.value), value);
            }
        }
    }
    if (classCount(options) == 0)
        options.lowerCase = true;
    return options;
}

std::vector<std::string_view> charactersOf(std::string_view text)
{
    std::vector<std::string_view> characters;
    while (!text.empty()) {
        size_t size = 1;
        while (size < text.size() && (static_cast<unsigned char>(text[size]) & 0xC0) == 0x80)
            ++size;
        characters.push_back(text.substr(0, size));
        text.remove_prefix(size);
    }
    return characters;
}

std::vector<std::string> passwordLines(std::string_view password, const GeneratorViewOptions& options, int columns)
{
    const std::vector<std::string_view> characters = charactersOf(password);
    const size_t width = size_t(std::max(columns, 1));
    // Whether a word starts at the character.
    const auto startsWord = [&](size_t i) {
        if (options.separator.empty())
            return options.casing == Options::Casing::Title && characters[i] >= "A" && characters[i] <= "Z";
        const size_t offset = size_t(characters[i].data() - password.data());
        return password.substr(0, offset).ends_with(options.separator);
    };
    std::vector<std::string> lines;
    for (size_t start = 0; start < characters.size();) {
        size_t end = std::min(start + width, characters.size());
        if (options.kind == Options::Kind::Words && end < characters.size()) {
            size_t whole = end;
            while (whole > start && !startsWord(whole))
                --whole;
            if (whole > start)
                end = whole;
        }
        std::string line;
        for (; start < end; ++start)
            line += characters[start];
        lines.push_back(std::move(line));
    }
    return lines;
}

} // namespace passwords::ui
