// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <string>

namespace passwords::test {

// A folder of its own under the system's temporary folder, removed with
// everything in it when this goes. A folder that cannot be made ends the
// test program at once: no test may run with a path that is not its own.
class ScratchDir
{
public:
    explicit ScratchDir(const std::string& prefix = "passwords");
    ~ScratchDir();

    ScratchDir(const ScratchDir&) = delete;
    ScratchDir& operator=(const ScratchDir&) = delete;

    const std::string& path() const { return m_path; }
    std::string file(const std::string& name) const { return m_path + "/" + name; }

private:
    std::string m_path;
};

} // namespace passwords::test
