// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "shell/services.h"

#include <memory>
#include <optional>

namespace cutefish::ui {
class FileChooser;
}

namespace passwords::shell {

// The desktop's file dialog through the portal, one at a time: a new
// request closes the dialog of the one before, which then answers nothing.
class PortalFileDialogs final : public FileDialogs
{
public:
    PortalFileDialogs();
    ~PortalFileDialogs() override;

    void choose(const Request& request, std::function<void(std::optional<std::string> path)> done) override;

private:
    std::unique_ptr<cutefish::ui::FileChooser> m_chooser;
};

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
