// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/trash.h"

#include <cerrno>
#include <cstdio>
#include <filesystem>
#include <string_view>

#include <fcntl.h>
#include <unistd.h>

namespace passwords::shell {

// The path as the specification has it: percent-encoded but for the
// characters a URL path keeps.
static std::string encodedPath(std::string_view path)
{
    static constexpr std::string_view kKept = "-._~/!$&'()*+,;=:@";
    std::string encoded;
    for (const char c : path) {
        const auto byte = static_cast<unsigned char>(c);
        if ((byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9')
            || kKept.find(c) != std::string_view::npos) {
            encoded += c;
        } else {
            char escape[4];
            std::snprintf(escape, sizeof escape, "%%%02X", byte);
            encoded += escape;
        }
    }
    return encoded;
}

static bool writeAll(int fd, std::string_view text)
{
    while (!text.empty()) {
        const ssize_t written = ::write(fd, text.data(), text.size());
        if (written < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        text.remove_prefix(size_t(written));
    }
    return true;
}

bool moveToTrash(const std::string& path, const std::string& trash, std::time_t now)
{
    namespace fs = std::filesystem;
    std::error_code error;
    if (trash.empty() || !fs::is_regular_file(path, error))
        return false;
    const fs::path files = fs::path(trash) / "files";
    const fs::path info = fs::path(trash) / "info";
    fs::create_directories(files, error);
    fs::create_directories(info, error);
    if (!fs::is_directory(files, error) || !fs::is_directory(info, error))
        return false;
    fs::permissions(trash, fs::perms::owner_all, fs::perm_options::replace, error);

    const fs::path original = fs::absolute(path, error);
    const std::string stem = original.stem().string();
    const std::string extension = original.extension().string();
    std::tm local{};
    ::localtime_r(&now, &local);
    char date[32];
    std::strftime(date, sizeof date, "%Y-%m-%dT%H:%M:%S", &local);
    const std::string content =
        "[Trash Info]\nPath=" + encodedPath(original.string()) + "\nDeletionDate=" + date + "\n";

    for (int n = 1; n < 1000; ++n) {
        const std::string name = n == 1 ? original.filename().string() : stem + " " + std::to_string(n) + extension;
        const fs::path infoFile = info / (name + ".trashinfo");
        // The info file is made first and exclusively: it reserves the name.
        const int fd = ::open(infoFile.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) {
            if (errno == EEXIST)
                continue;
            return false;
        }
        const bool written = writeAll(fd, content);
        ::close(fd);
        const fs::path target = files / name;
        if (written && !fs::exists(target, error) && ::rename(original.c_str(), target.c_str()) == 0)
            return true;
        ::unlink(infoFile.c_str());
        if (!written || !fs::exists(target, error))
            return false;
    }
    return false;
}

} // namespace passwords::shell
