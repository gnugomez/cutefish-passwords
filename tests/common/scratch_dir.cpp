// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "common/scratch_dir.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <stdlib.h>

namespace fs = std::filesystem;

namespace passwords::test {

ScratchDir::ScratchDir(const std::string& prefix)
{
    std::error_code error;
    const fs::path base = fs::temp_directory_path(error);
    std::string pattern = (base / (prefix + "-XXXXXX")).string();
    if (error || base.empty() || !base.is_absolute() || !::mkdtemp(pattern.data())) {
        std::fprintf(stderr, "cannot make a scratch directory under %s: %s\n", base.c_str(),
                     error ? error.message().c_str() : std::strerror(errno));
        std::abort();
    }
    m_path = pattern;
}

ScratchDir::~ScratchDir()
{
    std::error_code error;
    // Tests take permissions away to see a write fail; give them back so
    // that everything can go.
    fs::permissions(m_path, fs::perms::owner_all, error);
    for (auto it = fs::recursive_directory_iterator(m_path, fs::directory_options::skip_permission_denied, error);
         !error && it != fs::recursive_directory_iterator(); it.increment(error)) {
        if (it->is_directory(error) && !it->is_symlink(error))
            fs::permissions(it->path(), fs::perms::owner_all, fs::perm_options::add, error);
    }
    fs::remove_all(m_path, error);
}

} // namespace passwords::test
