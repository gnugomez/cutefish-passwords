// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/environment.h"
#include "app/session_work.h"

#include <functional>
#include <optional>
#include <string>

namespace cutefish::ui {
class Window;
}

namespace passwords::app {
class ClipboardGuard;
class Preferences;
class Session;
}

// What the controllers take from the world besides the session, behind
// small interfaces, so that a test runs them headless and nothing it does
// opens a portal, a browser or the real clipboard.
namespace passwords::shell {

// The desktop's file dialog.
class FileDialogs
{
public:
    enum class Purpose {
        // An existing database.
        OpenDatabase,
        // Where a new database goes.
        CreateDatabase,
        KeyFile,
        // Where a new key file goes; `suggestedName` is its name.
        CreateKeyFile,
        // Where an attachment is written; `suggestedName` is its name.
        SaveAttachment,
        // A folder for the backups.
        BackupFolder,
        // A file to import: a CSV export or another database.
        ImportFile,
        // Where a copy of the database goes; `suggestedName` is its name.
        SaveCopy,
    };

    struct Request
    {
        Purpose purpose = Purpose::OpenDatabase;
        std::string suggestedName;
        // The dialog is kept over it; may be null.
        cutefish::ui::Window* parent = nullptr;
    };

    virtual ~FileDialogs() = default;

    // Calls `done` once, with the chosen path, or nullopt when the user
    // cancelled or the dialog failed; never when a newer request or
    // cancel() ended it first. The caller makes sure it may still be called
    // by then.
    virtual void choose(const Request& request, std::function<void(std::optional<std::string> path)> done) = 0;
    // Closes the dialog in progress, if any: the database locked, the
    // window closed or the application quits.
    virtual void cancel() {}
};

// Opens a web address in the user's browser.
class UrlOpener
{
public:
    virtual ~UrlOpener() = default;

    // Only ever given http and https addresses.
    virtual void open(const std::string& url) = 0;
    // Whether the desktop's file manager can be asked to show a folder.
    virtual bool canRevealFolders() { return false; }
    virtual void revealFolder(const std::string&) {}
    // Shows the file selected in its folder.
    virtual void revealFile(const std::string&) {}
};

struct Services
{
    app::Session& session;
    app::Preferences& preferences;
    app::ClipboardGuard& clipboard;
    FileDialogs& files;
    UrlOpener& urls;
    app::Clock clock;
    app::TimerFactory timers;
};

// The bus name of the instance using the settings file at `configPath`:
// the application's own for the default file (an empty path), else one of
// that file's alone, so that a run with other settings, as a test's, never
// reaches or stands in for the user's instance.
std::string instanceServiceName(const std::string& configPath);
// What tells the instance's names apart, as its bus name's ending; empty
// for the default settings file.
std::string instanceSuffix(const std::string& configPath);

// The address to open for an entry's URL field: http and https as they
// are, a bare host given https, anything else (another scheme, a blank
// field) nullopt.
std::optional<std::string> websiteAddress(const std::string& url);

// The password typed, with the key file and hardware key last used with
// the session's database. An empty password is none when a key file is
// there.
app::Credentials rememberedCredentials(const Services& services, std::string password);

} // namespace passwords::shell
