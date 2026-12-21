// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "shell/services.h"

#include <optional>

namespace passwords::shell {

// Opens addresses as Cutefish applications do: with what handles the
// scheme, through the application runtime.
class DesktopUrlOpener final : public UrlOpener
{
public:
    void open(const std::string& url) override;
    // Through the file manager's bus service, when one runs or can start.
    bool canRevealFolders() override;
    void revealFolder(const std::string& path) override;
    void revealFile(const std::string& path) override;

private:
    std::optional<bool> m_canReveal;
};

} // namespace passwords::shell
