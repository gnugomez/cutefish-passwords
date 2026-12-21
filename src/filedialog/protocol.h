// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

// What the application and the file dialog helper say to each other. The
// application is not dumpable, which the desktop portal refuses in a
// caller, so each dialog runs in a helper process that is: the request
// travels in its arguments, the answer comes back on its standard output.
// Nothing secret passes either way: titles, filter names, a suggested file
// name, a folder, a window handle and the paths chosen.
namespace passwords::filedialog {

enum class Mode {
    OpenFile,
    OpenFiles,
    OpenFolder,
    SaveFile,
};

struct Filter
{
    std::string name;
    // Glob patterns such as "*.kdbx".
    std::vector<std::string> patterns;

    bool operator==(const Filter&) const = default;
};

struct Request
{
    Mode mode = Mode::OpenFile;
    std::string title;
    std::string acceptLabel;
    std::vector<Filter> filters;
    // Saving: the file name offered.
    std::string currentName;
    std::string currentFolder;
    // The window the dialog is kept over and modal to, as the portal takes
    // it ("wayland:<handle>"); empty for none.
    std::string parentWindow;
    // The process that started the helper, which ends with it; 0 for none.
    int parentProcess = 0;

    bool operator==(const Request&) const = default;
};

// The helper's arguments after the program's name, every value its own
// argument, and back: nullopt for an unknown option, a missing value or no
// mode.
std::vector<std::string> toArguments(const Request& request);
std::optional<Request> fromArguments(const std::vector<std::string>& arguments);

struct Answer
{
    enum class Kind {
        Chosen,
        Cancelled,
        Failed,
    };

    Kind kind = Kind::Cancelled;
    // Chosen: at least one, each an absolute local path.
    std::vector<std::string> paths;
    // Failed: what went wrong, for the log.
    std::string detail;

    bool operator==(const Answer&) const = default;
};

// The answer as the helper writes it: NUL-terminated fields, the kind
// first ("chosen", "cancelled" or "failed"), then each path or the detail.
// A path holds any byte but NUL; a NUL in a detail becomes a space.
std::string encodeAnswer(const Answer& answer);
// Everything the helper wrote, back to its answer; nullopt for anything
// else, such as output cut short inside a field. Output cut at a field's
// end reads as fewer paths, so only a helper that exited with status 0 is
// believed.
std::optional<Answer> decodeAnswer(std::string_view output);

} // namespace passwords::filedialog
