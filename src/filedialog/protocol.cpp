// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "filedialog/protocol.h"

#include <algorithm>
#include <charconv>

namespace passwords::filedialog {

namespace {

constexpr std::string_view kModeOption = "--mode";
constexpr std::string_view kTitleOption = "--title";
constexpr std::string_view kAcceptLabelOption = "--accept-label";
// A filter's name; the patterns after it are its own.
constexpr std::string_view kFilterOption = "--filter";
constexpr std::string_view kPatternOption = "--pattern";
constexpr std::string_view kCurrentNameOption = "--current-name";
constexpr std::string_view kCurrentFolderOption = "--current-folder";
constexpr std::string_view kParentWindowOption = "--parent-window";
constexpr std::string_view kParentProcessOption = "--parent-process";

constexpr std::string_view kChosen = "chosen";
constexpr std::string_view kCancelled = "cancelled";
constexpr std::string_view kFailed = "failed";

constexpr std::string_view modeName(Mode mode)
{
    switch (mode) {
    case Mode::OpenFile:
        return "open-file";
    case Mode::OpenFiles:
        return "open-files";
    case Mode::OpenFolder:
        return "open-folder";
    case Mode::SaveFile:
        return "save-file";
    }
    return {};
}

std::optional<Mode> modeNamed(std::string_view name)
{
    for (const Mode mode : {Mode::OpenFile, Mode::OpenFiles, Mode::OpenFolder, Mode::SaveFile}) {
        if (modeName(mode) == name)
            return mode;
    }
    return std::nullopt;
}

void addOption(std::vector<std::string>& arguments, std::string_view option, const std::string& value)
{
    if (value.empty())
        return;
    arguments.emplace_back(option);
    arguments.push_back(value);
}

void addField(std::string& output, std::string_view field)
{
    output.append(field);
    output.push_back('\0');
}

} // namespace

std::vector<std::string> toArguments(const Request& request)
{
    std::vector<std::string> arguments;
    addOption(arguments, kModeOption, std::string(modeName(request.mode)));
    addOption(arguments, kTitleOption, request.title);
    addOption(arguments, kAcceptLabelOption, request.acceptLabel);
    for (const Filter& filter : request.filters) {
        arguments.emplace_back(kFilterOption);
        arguments.push_back(filter.name);
        for (const std::string& pattern : filter.patterns)
            addOption(arguments, kPatternOption, pattern);
    }
    addOption(arguments, kCurrentNameOption, request.currentName);
    addOption(arguments, kCurrentFolderOption, request.currentFolder);
    addOption(arguments, kParentWindowOption, request.parentWindow);
    if (request.parentProcess > 0)
        addOption(arguments, kParentProcessOption, std::to_string(request.parentProcess));
    return arguments;
}

std::optional<Request> fromArguments(const std::vector<std::string>& arguments)
{
    Request request;
    bool hasMode = false;
    for (size_t i = 0; i < arguments.size(); i += 2) {
        if (i + 1 >= arguments.size())
            return std::nullopt;
        const std::string_view option = arguments[i];
        const std::string& value = arguments[i + 1];
        if (option == kModeOption) {
            const std::optional<Mode> mode = modeNamed(value);
            if (!mode)
                return std::nullopt;
            request.mode = *mode;
            hasMode = true;
        } else if (option == kTitleOption) {
            request.title = value;
        } else if (option == kAcceptLabelOption) {
            request.acceptLabel = value;
        } else if (option == kFilterOption) {
            request.filters.push_back(Filter{value, {}});
        } else if (option == kPatternOption) {
            if (request.filters.empty())
                return std::nullopt;
            request.filters.back().patterns.push_back(value);
        } else if (option == kCurrentNameOption) {
            request.currentName = value;
        } else if (option == kCurrentFolderOption) {
            request.currentFolder = value;
        } else if (option == kParentWindowOption) {
            request.parentWindow = value;
        } else if (option == kParentProcessOption) {
            int process = 0;
            const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), process);
            if (error != std::errc() || end != value.data() + value.size() || process <= 0)
                return std::nullopt;
            request.parentProcess = process;
        } else {
            return std::nullopt;
        }
    }
    if (!hasMode)
        return std::nullopt;
    return request;
}

std::string encodeAnswer(const Answer& answer)
{
    std::string output;
    switch (answer.kind) {
    case Answer::Kind::Chosen:
        addField(output, kChosen);
        for (const std::string& path : answer.paths)
            addField(output, path);
        break;
    case Answer::Kind::Cancelled:
        addField(output, kCancelled);
        break;
    case Answer::Kind::Failed: {
        addField(output, kFailed);
        std::string detail = answer.detail;
        std::replace(detail.begin(), detail.end(), '\0', ' ');
        addField(output, detail);
        break;
    }
    }
    return output;
}

std::optional<Answer> decodeAnswer(std::string_view output)
{
    if (output.empty() || output.back() != '\0')
        return std::nullopt;
    std::vector<std::string_view> fields;
    size_t start = 0;
    while (start < output.size()) {
        const size_t end = output.find('\0', start);
        fields.push_back(output.substr(start, end - start));
        start = end + 1;
    }

    Answer answer;
    if (fields.front() == kChosen) {
        if (fields.size() < 2)
            return std::nullopt;
        answer.kind = Answer::Kind::Chosen;
        for (size_t i = 1; i < fields.size(); ++i) {
            if (!fields[i].starts_with('/'))
                return std::nullopt;
            answer.paths.emplace_back(fields[i]);
        }
        return answer;
    }
    if (fields.front() == kCancelled && fields.size() == 1) {
        answer.kind = Answer::Kind::Cancelled;
        return answer;
    }
    if (fields.front() == kFailed && fields.size() == 2) {
        answer.kind = Answer::Kind::Failed;
        answer.detail = std::string(fields[1]);
        return answer;
    }
    return std::nullopt;
}

} // namespace passwords::filedialog
