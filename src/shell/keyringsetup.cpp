// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/keyringsetup.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace passwords::shell {

namespace fs = std::filesystem;

std::string baseName(const std::string& path)
{
    return fs::path(path).filename().string();
}

std::string activationFilePath(const std::string& dataHome, const std::string& busName)
{
    if (dataHome.empty())
        return {};
    return dataHome + "/dbus-1/services/" + busName + ".service";
}

static bool readFile(const std::string& path, std::string& text)
{
    std::ifstream file(path, std::ios::binary);
    if (!file)
        return false;
    std::ostringstream buffer;
    buffer << file.rdbuf();
    text = buffer.str();
    return true;
}

// The program an Exec line starts, unquoted.
static std::string execProgram(const std::string& text)
{
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        if (line.rfind("Exec=", 0) != 0)
            continue;
        std::string value = line.substr(5);
        const size_t start = value.find_first_not_of(" \t");
        if (start == std::string::npos)
            return {};
        value = value.substr(start);
        if (value.front() == '\'' || value.front() == '"') {
            const size_t end = value.find(value.front(), 1);
            return end == std::string::npos ? value.substr(1) : value.substr(1, end - 1);
        }
        return value.substr(0, value.find_first_of(" \t"));
    }
    return {};
}

ActivationFile activationFileState(const std::string& path, const std::string& executable)
{
    std::error_code error;
    if (path.empty() || !fs::exists(fs::symlink_status(path, error)))
        return ActivationFile::Missing;
    std::string text;
    if (!readFile(path, text))
        return ActivationFile::Another;
    const std::string program = execProgram(text);
    if (!program.empty() && (program == executable || baseName(program) == baseName(executable)))
        return ActivationFile::Ours;
    return ActivationFile::Another;
}

static bool needsQuotes(const std::string& argument)
{
    if (argument.empty())
        return true;
    return std::any_of(argument.begin(), argument.end(), [](unsigned char c) {
        return !(std::isalnum(c) || c == '/' || c == '.' || c == '_' || c == '-' || c == '+' || c == '=' || c == ',');
    });
}

std::string activationFileText(const std::string& busName, const std::string& executable,
                               const std::vector<std::string>& arguments)
{
    std::string exec;
    std::vector<std::string> words{executable};
    words.insert(words.end(), arguments.begin(), arguments.end());
    for (const std::string& word : words) {
        if (word.find_first_of("'\n\r") != std::string::npos)
            return {};
        if (!exec.empty())
            exec += ' ';
        exec += needsQuotes(word) ? "'" + word + "'" : word;
    }
    return "# Written by Cutefish Passwords while it keeps other apps' secrets.\n"
           "[D-BUS Service]\n"
           "Name=" + busName + "\n"
           "Exec=" + exec + "\n";
}

FileResult installActivationFile(const std::string& path, const std::string& busName, const std::string& executable,
                                 const std::vector<std::string>& arguments)
{
    if (path.empty())
        return FileResult::Failed;
    const std::string text = activationFileText(busName, executable, arguments);
    if (text.empty())
        return FileResult::Failed;
    switch (activationFileState(path, executable)) {
    case ActivationFile::Another:
        return FileResult::OwnedByAnother;
    case ActivationFile::Ours: {
        std::string current;
        if (readFile(path, current) && current == text)
            return FileResult::Unchanged;
        break;
    }
    case ActivationFile::Missing:
        break;
    }
    std::error_code error;
    fs::create_directories(fs::path(path).parent_path(), error);
    const std::string temporary =
        (fs::path(path).parent_path() / (".~" + baseName(path) + "." + std::to_string(::getpid()) + ".tmp")).string();
    {
        std::ofstream file(temporary, std::ios::binary | std::ios::trunc);
        if (!file)
            return FileResult::Failed;
        file << text;
        file.close();
        if (!file) {
            fs::remove(temporary, error);
            return FileResult::Failed;
        }
    }
    ::chmod(temporary.c_str(), 0644);
    fs::rename(temporary, path, error);
    if (error) {
        fs::remove(temporary, error);
        return FileResult::Failed;
    }
    return FileResult::Done;
}

FileResult removeActivationFile(const std::string& path, const std::string& executable)
{
    switch (activationFileState(path, executable)) {
    case ActivationFile::Missing:
        return FileResult::Unchanged;
    case ActivationFile::Another:
        return FileResult::OwnedByAnother;
    case ActivationFile::Ours:
        break;
    }
    std::error_code error;
    fs::remove(path, error);
    return error ? FileResult::Failed : FileResult::Done;
}

std::vector<std::string> loginStartLines(const std::string& directory)
{
    std::vector<std::string> found;
    std::error_code error;
    if (directory.empty() || !fs::is_directory(directory, error))
        return found;
    std::vector<fs::path> files;
    for (const fs::directory_entry& entry : fs::directory_iterator(directory, error)) {
        if (entry.is_regular_file(error))
            files.push_back(entry.path());
    }
    std::sort(files.begin(), files.end());
    for (const fs::path& file : files) {
        std::ifstream in(file);
        std::string line;
        int number = 0;
        while (std::getline(in, line)) {
            ++number;
            const size_t start = line.find_first_not_of(" \t");
            if (start == std::string::npos || line[start] == '#')
                continue;
            std::istringstream words(line);
            std::string word;
            bool starts = false;
            while (words >> word)
                starts = starts || word == "auto_start";
            if (starts)
                found.push_back(file.string() + ":" + std::to_string(number) + ": " + line.substr(start));
        }
    }
    return found;
}

static std::string joined(const std::vector<std::string>& words)
{
    std::string text;
    for (const std::string& word : words) {
        if (!text.empty())
            text += ' ';
        text += word;
    }
    return text;
}

HandOverSteps handOverSteps(const ProviderInfo& provider)
{
    HandOverSteps steps;
    if (provider.units.empty())
        return steps;
    steps.commands.push_back("systemctl --user mask --now " + joined(provider.units));
    steps.backCommands.push_back("systemctl --user unmask " + joined(provider.units));
    // What starts the service on demand comes back first; it starts the rest.
    std::vector<std::string> starters;
    for (const std::string& unit : provider.units) {
        if (!unit.ends_with(".service"))
            starters.push_back(unit);
    }
    steps.backCommands.push_back("systemctl --user start " + joined(starters.empty() ? provider.units : starters));
    return steps;
}

} // namespace passwords::shell
