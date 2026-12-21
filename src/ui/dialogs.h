// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/signal.h"

#include <cstddef>
#include <functional>
#include <memory>
#include <string>

namespace cutefish::ui {
class ConfirmDialog;
class DialogWindow;
class Menu;
class Window;
}

namespace passwords::ui {

// Asks for a group's name, for a new group or a renamed one. Return or the
// confirming button accepts a name that is not blank; Escape or Cancel
// rejects. Names: "group:name", "group:place", "group:cancel",
// "group:accept".
class GroupNameDialog
{
public:
    enum class Mode {
        New,
        Rename,
    };

    // The parent group's name says where a new group goes.
    GroupNameDialog(cutefish::ui::Window* parent, Mode mode, std::string name = {}, std::string parentName = {});
    ~GroupNameDialog();

    GroupNameDialog(const GroupNameDialog&) = delete;
    GroupNameDialog& operator=(const GroupNameDialog&) = delete;

    void show();
    void close();
    bool isOpen() const;
    cutefish::ui::Window* window() const;

    // The name, trimmed; the dialog has closed.
    cutefish::base::Signal<std::string> accepted;
    cutefish::base::Signal<> rejected;

private:
    class Content;

    void finish(bool accept);

    cutefish::ui::Window* m_parent;
    Mode m_mode;
    std::string m_name;
    std::string m_parentName;
    std::unique_ptr<cutefish::ui::DialogWindow> m_dialog;
    Content* m_content = nullptr;
};

// The alerts that confirm what cannot be undone, red and with Cancel
// focused; the caller sets onAccepted and shows them.
std::unique_ptr<cutefish::ui::ConfirmDialog> deleteEntryConfirmation(cutefish::ui::Window* parent,
                                                                     const std::string& title);
// Delete Password in the editor: to Deleted when the database keeps deleted
// entries, else for good.
std::unique_ptr<cutefish::ui::ConfirmDialog> deletePasswordConfirmation(cutefish::ui::Window* parent,
                                                                        const std::string& title, bool recoverable);
std::unique_ptr<cutefish::ui::ConfirmDialog> emptyRecentlyDeletedConfirmation(cutefish::ui::Window* parent,
                                                                              size_t count);
// A group's entries and groups go to Deleted with it.
std::unique_ptr<cutefish::ui::ConfirmDialog> deleteGroupConfirmation(cutefish::ui::Window* parent,
                                                                     const std::string& name);
// The entry keeps its other fields; the site no longer accepts this sign-in.
std::unique_ptr<cutefish::ui::ConfirmDialog> deletePasskeyConfirmation(cutefish::ui::Window* parent,
                                                                       const std::string& site);
// Before the database is re-keyed with a hardware key: what losing it
// means, and the advice to set up a second key with the same secret.
std::unique_ptr<cutefish::ui::ConfirmDialog> addHardwareKeyConfirmation(cutefish::ui::Window* parent,
                                                                        const std::string& keyName);
// Before the hardware key is taken off: the password alone opens it then.
std::unique_ptr<cutefish::ui::ConfirmDialog> removeHardwareKeyConfirmation(cutefish::ui::Window* parent);
// Before a key file is added, or another one takes its place: losing it
// locks the database for good.
std::unique_ptr<cutefish::ui::ConfirmDialog> addKeyFileConfirmation(cutefish::ui::Window* parent,
                                                                    const std::string& fileName, bool replaces);
// Before the key file is taken off.
std::unique_ptr<cutefish::ui::ConfirmDialog> removeKeyFileConfirmation(cutefish::ui::Window* parent);
// After new credentials were saved: the `count` backups kept before still
// open with the old ones.
std::unique_ptr<cutefish::ui::ConfirmDialog> deleteOlderBackupsConfirmation(cutefish::ui::Window* parent,
                                                                             size_t count);
// After an import from a CSV file, which holds the passwords unprotected:
// moving it to the trash, or deleting it where there is no trash.
std::unique_ptr<cutefish::ui::ConfirmDialog> removeExportedFileConfirmation(cutefish::ui::Window* parent,
                                                                            const std::string& fileName,
                                                                            bool canTrash);
// Removing a browser's pairing from the database.
std::unique_ptr<cutefish::ui::ConfirmDialog> forgetPairingConfirmation(cutefish::ui::Window* parent,
                                                                       const std::string& name);
// Another program's connection to the browser is there: taking it over
// leaves that program unreachable from the browser.
std::unique_ptr<cutefish::ui::ConfirmDialog> replaceBrowserConnectionConfirmation(cutefish::ui::Window* parent,
                                                                                  const std::string& browser);
// Upload This Database: the upload command overwrites the other copy,
// whatever it holds.
std::unique_ptr<cutefish::ui::ConfirmDialog> replaceRemoteCopyConfirmation(cutefish::ui::Window* parent);

// What an entry's context menu offers; an action left empty, or a field the
// entry lacks, leaves its item disabled.
struct EntryMenuOptions
{
    bool hasUserName = false;
    bool hasPassword = false;
    bool hasVerificationCode = false;
    bool hasUrl = false;
    // In Deleted: Recover and Delete Permanently in place of Edit and Delete
    // Password, which moves it to Deleted.
    bool inRecentlyDeleted = false;
    // Add to Favourites, or Remove from Favourites.
    bool isFavourite = false;
    // Its recommendations were hidden: Show Security Recommendations.
    bool recommendationsHidden = false;

    std::function<void()> copyUserName;
    std::function<void()> copyPassword;
    std::function<void()> copyVerificationCode;
    std::function<void()> openWebsite;
    std::function<void()> toggleFavourite;
    std::function<void()> showRecommendations;
    std::function<void()> edit;
    std::function<void()> moveToRecentlyDeleted;
    std::function<void()> putBack;
    std::function<void()> deletePermanently;
};

std::unique_ptr<cutefish::ui::Menu> entryContextMenu(EntryMenuOptions options);

// A sidebar group's menu; the root group can be neither renamed nor deleted
// where the caller says so.
struct GroupMenuOptions
{
    bool canRename = true;
    bool canDelete = true;

    std::function<void()> newGroup;
    std::function<void()> rename;
    std::function<void()> remove;
};

std::unique_ptr<cutefish::ui::Menu> groupContextMenu(GroupMenuOptions options);

// Deleted's tile: Delete All Permanently, disabled while empty.
std::unique_ptr<cutefish::ui::Menu> recentlyDeletedContextMenu(bool isEmpty, std::function<void()> empty);

} // namespace passwords::ui
