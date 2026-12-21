// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/commands.h"

#include <utility>

namespace passwords::app {

SplitCommand splitCommand(std::string_view line)
{
    SplitCommand result;
    if (line.find_first_of("\n\r") != std::string_view::npos) {
        result.problem = CommandProblem::SeveralLines;
        return result;
    }
    std::string word;
    // A quote opens a word even when nothing is in it.
    bool inWord = false;
    size_t i = 0;
    while (i < line.size()) {
        const char c = line[i];
        if (c == ' ' || c == '\t') {
            if (inWord)
                result.words.push_back(std::exchange(word, {}));
            inWord = false;
            ++i;
            continue;
        }
        inWord = true;
        if (c == '\\') {
            if (i + 1 >= line.size()) {
                result.problem = CommandProblem::TrailingBackslash;
                result.words.clear();
                return result;
            }
            word.push_back(line[i + 1]);
            i += 2;
            continue;
        }
        if (c == '\'') {
            const size_t end = line.find('\'', i + 1);
            if (end == std::string_view::npos) {
                result.problem = CommandProblem::OpenQuote;
                result.words.clear();
                return result;
            }
            word.append(line.substr(i + 1, end - i - 1));
            i = end + 1;
            continue;
        }
        if (c == '"') {
            ++i;
            bool closed = false;
            while (i < line.size()) {
                const char inner = line[i];
                if (inner == '"') {
                    closed = true;
                    ++i;
                    break;
                }
                if (inner == '\\' && i + 1 < line.size() && (line[i + 1] == '"' || line[i + 1] == '\\')) {
                    word.push_back(line[i + 1]);
                    i += 2;
                    continue;
                }
                word.push_back(inner);
                ++i;
            }
            if (!closed) {
                result.problem = CommandProblem::OpenQuote;
                result.words.clear();
                return result;
            }
            continue;
        }
        word.push_back(c);
        ++i;
    }
    if (inWord)
        result.words.push_back(std::move(word));
    if (result.words.empty())
        result.problem = CommandProblem::Empty;
    return result;
}

CommandProblem checkCommand(std::string_view line)
{
    const SplitCommand split = splitCommand(line);
    if (split.problem != CommandProblem::None)
        return split.problem;
    for (const std::string& word : split.words) {
        if (word.find(kFilePlaceholder) != std::string::npos)
            return CommandProblem::None;
    }
    return CommandProblem::NoFile;
}

std::vector<std::string> withFile(const std::vector<std::string>& words, const std::string& file)
{
    std::vector<std::string> result;
    result.reserve(words.size());
    for (const std::string& word : words) {
        std::string replaced;
        size_t from = 0;
        for (size_t at = word.find(kFilePlaceholder); at != std::string::npos;
             at = word.find(kFilePlaceholder, from)) {
            replaced.append(word, from, at - from);
            replaced.append(file);
            from = at + kFilePlaceholder.size();
        }
        replaced.append(word, from);
        result.push_back(std::move(replaced));
    }
    return result;
}

std::string lastLines(std::string_view text, size_t count)
{
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r'))
        text.remove_suffix(1);
    if (count == 0)
        return {};
    size_t start = text.size();
    size_t found = 0;
    while (start > 0) {
        const size_t newline = text.rfind('\n', start - 1);
        if (newline == std::string_view::npos) {
            start = 0;
            break;
        }
        if (++found == count) {
            start = newline + 1;
            break;
        }
        start = newline;
    }
    return std::string(text.substr(start));
}

} // namespace passwords::app
