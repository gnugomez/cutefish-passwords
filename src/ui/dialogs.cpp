// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/dialogs.h"

#include "ui/style.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/menu.h"
#include "ui/text_field.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;
using cutefish::i18n::trn;

namespace passwords::ui {

static constexpr double kDialogWidth = 340;
// Between the blocks of a dialog.
static constexpr double kBlockSpacing = 16;
static constexpr double kCaptionGap = 6;

static std::string trimmed(const std::string& text)
{
    const size_t first = text.find_first_not_of(" \t");
    if (first == std::string::npos)
        return {};
    const size_t last = text.find_last_not_of(" \t");
    return text.substr(first, last - first + 1);
}

// The name field, where the group goes, and the buttons at the end.
class GroupNameDialog::Content : public View
{
public:
    Content(GroupNameDialog& dialog, const std::string& name, const std::string& place, const std::string& accept)
    {
        field = addChild<TextField>(name);
        field->setName("group:name");
        field->setPlaceholder(tr("Name"));
        field->selectAll();
        field->onTextChanged = [this] { accepting->setEnabled(!trimmed(field->text()).empty()); };
        field->onAccepted = [&dialog] { dialog.finish(true); };
        caption = addChild<Label>(place);
        caption->setName("group:place");
        caption->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
        caption->setElide(Label::Elide::Middle);
        caption->setVisible(!place.empty());
        cancel = addChild<DialogButton>(tr("Cancel"));
        cancel->setName("group:cancel");
        cancel->onClicked = [&dialog] { dialog.finish(false); };
        accepting = addChild<DialogButton>(accept, true);
        accepting->setName("group:accept");
        accepting->onClicked = [&dialog] { dialog.finish(true); };
        accepting->setEnabled(!trimmed(name).empty());
    }

    TextField* field;
    Label* caption;
    DialogButton* cancel;
    DialogButton* accepting;

    double heightForWidth(double) const override
    {
        double height = std::ceil(field->sizeHint().height);
        if (caption->isVisible())
            height += kCaptionGap + std::ceil(caption->sizeHint().height);
        return height + kBlockSpacing + std::ceil(accepting->sizeHint().height);
    }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = geometry().width;
        double y = 0;
        const double fieldHeight = std::ceil(field->sizeHint().height);
        field->setGeometry({0, y, width, fieldHeight});
        y += fieldHeight;
        if (caption->isVisible()) {
            y += kCaptionGap;
            const double height = std::ceil(caption->sizeHint().height);
            caption->setColor(ColorId::DisabledText);
            caption->setGeometry({0, y, width, height});
            y += height;
        }
        y += kBlockSpacing;
        double right = width;
        for (DialogButton* button : {accepting, cancel}) {
            const SizeF size = button->sizeHint();
            right = snap(right - std::ceil(size.width), scale);
            button->setGeometry({right, y, std::ceil(size.width), size.height});
            right -= metrics::buttonSpacing;
        }
    }
};

GroupNameDialog::GroupNameDialog(Window* parent, Mode mode, std::string name, std::string parentName)
    : m_parent(parent)
    , m_mode(mode)
    , m_name(std::move(name))
    , m_parentName(std::move(parentName))
{
}

GroupNameDialog::~GroupNameDialog() = default;

void GroupNameDialog::show()
{
    if (isOpen()) {
        m_dialog->window()->activate();
        return;
    }
    const bool isNew = m_mode == Mode::New;
    m_dialog = std::make_unique<DialogWindow>(m_parent, isNew ? tr("New Group") : tr("Rename Group"), kDialogWidth);
    m_dialog->setCloseVisible(false);
    const std::string place = isNew && !m_parentName.empty()
                                  ? format(tr("Inside “{group}”"), {{"group", m_parentName}})
                                  : std::string();
    m_content = m_dialog->setContent<Content>(*this, m_name, place, isNew ? tr("Create") : tr("Rename"));
    m_dialog->window()->addShortcut(NoModifier, key::Escape, [this] { finish(false); });
    m_dialog->onClosed = [this] { m_content = nullptr; };
    m_content->field->setFocus(FocusReason::Other);
    m_dialog->show();
}

void GroupNameDialog::finish(bool accept)
{
    if (!m_content)
        return;
    const std::string name = trimmed(m_content->field->text());
    if (accept && name.empty())
        return;
    close();
    if (accept)
        accepted.emit(name);
    else
        rejected.emit();
}

void GroupNameDialog::close()
{
    if (isOpen())
        m_dialog->close();
}

bool GroupNameDialog::isOpen() const
{
    return m_dialog && m_dialog->window();
}

Window* GroupNameDialog::window() const
{
    return m_dialog ? m_dialog->window() : nullptr;
}

static std::unique_ptr<ConfirmDialog> destructive(Window* parent, std::string title, std::string text,
                                                  std::string confirm)
{
    auto dialog = std::make_unique<ConfirmDialog>(parent, std::move(title), std::move(text));
    dialog->setConfirmText(std::move(confirm));
    dialog->setDestructive(true);
    return dialog;
}

std::unique_ptr<ConfirmDialog> deleteEntryConfirmation(Window* parent, const std::string& title)
{
    const std::string shown = title.empty() ? std::string(tr("Untitled")) : title;
    return destructive(parent, format(tr("Delete “{title}” Permanently?"), {{"title", shown}}),
                       tr("You can’t undo this action."), tr("Delete"));
}

std::unique_ptr<ConfirmDialog> deletePasswordConfirmation(Window* parent, const std::string& title, bool recoverable)
{
    const std::string shown = title.empty() ? std::string(tr("Untitled")) : title;
    return destructive(parent, format(tr("Delete “{title}”?"), {{"title", shown}}),
                       recoverable ? std::string(tr("You can recover it from Deleted."))
                                   : std::string(tr("You can’t undo this action.")),
                       tr("Delete Password"));
}

std::unique_ptr<ConfirmDialog> emptyRecentlyDeletedConfirmation(Window* parent, size_t count)
{
    const std::string text = count == 1 ? std::string(tr("The item in Deleted will be deleted. You can’t undo this action."))
                                        : format(tr("The {count} items in Deleted will be deleted. You can’t undo "
                                                    "this action."),
                                                 {{"count", std::to_string(count)}});
    return destructive(parent, tr("Delete All Items Permanently?"), text, tr("Delete All"));
}

std::unique_ptr<ConfirmDialog> deleteGroupConfirmation(Window* parent, const std::string& name)
{
    auto dialog = std::make_unique<ConfirmDialog>(parent, format(tr("Delete “{group}”?"), {{"group", name}}),
                                                  tr("Its passwords and groups move to Deleted, where you can recover them."));
    dialog->setConfirmText(tr("Delete"));
    dialog->setDestructive(true);
    return dialog;
}

std::unique_ptr<ConfirmDialog> addHardwareKeyConfirmation(Window* parent, const std::string& keyName)
{
    auto dialog = std::make_unique<ConfirmDialog>(
        parent, tr("Protect the Database with This Key?"),
        format(tr("From now on the database opens only with its password and {key}. If the key is lost or "
                  "broken, nobody can open the database, you included. Before you go on, set up a second key "
                  "with the same secret in its management tool and keep it somewhere safe."),
               {{"key", keyName}}));
    dialog->setConfirmText(tr("Protect"));
    return dialog;
}

std::unique_ptr<ConfirmDialog> removeHardwareKeyConfirmation(Window* parent)
{
    return destructive(parent, tr("Remove the Hardware Key?"),
                       tr("The password alone will open the database. Your key is asked one last time to make the "
                          "change."),
                       tr("Remove Key"));
}

std::unique_ptr<ConfirmDialog> addKeyFileConfirmation(Window* parent, const std::string& fileName, bool replaces)
{
    auto dialog = std::make_unique<ConfirmDialog>(
        parent, replaces ? tr("Use This Key File Instead?") : tr("Protect the Database with This Key File?"),
        format(tr("From now on the database opens only together with “{file}”. If the file is lost or changed, "
                  "nobody can open the database ever again, you included. Keep a copy of the file somewhere safe, "
                  "apart from the database."),
               {{"file", fileName}}));
    dialog->setConfirmText(tr("Use Key File"));
    return dialog;
}

std::unique_ptr<ConfirmDialog> removeKeyFileConfirmation(Window* parent)
{
    return destructive(parent, tr("Remove the Key File?"),
                       tr("The database will open without the key file, with what else opens it now."),
                       tr("Remove Key File"));
}

std::unique_ptr<ConfirmDialog> deleteOlderBackupsConfirmation(Window* parent, size_t count)
{
    auto dialog = destructive(
        parent, trn("Delete the Older Backup?", "Delete the Older Backups?", count),
        format(trn("The database is saved with its new protection, but its backup from before still opens the "
                   "way it used to. Delete that backup? The database itself is not changed, and new backups are "
                   "kept as before.",
                   "The database is saved with its new protection, but its {n} backups from before still open the "
                   "way they used to. Delete them? The database itself is not changed, and new backups are kept "
                   "as before.",
                   count),
               {{"n", std::to_string(count)}}),
        trn("Delete Backup", "Delete Backups", count));
    dialog->setCancelText(tr("Keep"));
    return dialog;
}

std::unique_ptr<ConfirmDialog> deletePasskeyConfirmation(Window* parent, const std::string& site)
{
    return destructive(parent, tr("Delete Passkey?"),
                       format(tr("You won’t be able to sign in to {site} with this passkey. Its account may still "
                                 "list it until you remove it there."),
                              {{"site", site}}),
                       tr("Delete"));
}

std::unique_ptr<ConfirmDialog> removeExportedFileConfirmation(Window* parent, const std::string& fileName,
                                                              bool canTrash)
{
    auto dialog = destructive(
        parent, tr("Remove the Exported File?"),
        format(canTrash ? tr("“{name}” holds every password in it unprotected. Now that they are in the database, "
                             "move it to the trash, then empty the trash.")
                        : tr("“{name}” holds every password in it unprotected. Now that they are in the database, "
                             "delete it. You can’t undo this action."),
               {{"name", fileName}}),
        canTrash ? tr("Move to Trash") : tr("Delete"));
    dialog->setCancelText(tr("Keep"));
    return dialog;
}

std::unique_ptr<ConfirmDialog> forgetPairingConfirmation(Window* parent, const std::string& name)
{
    return destructive(parent, format(tr("Remove the Pairing “{name}”?"), {{"name", name}}),
                       tr("The browser can’t fill in logins from this database until it is paired again."),
                       tr("Remove"));
}

std::unique_ptr<ConfirmDialog> replaceBrowserConnectionConfirmation(Window* parent, const std::string& browser)
{
    return destructive(parent, format(tr("Connect {browser} to Passwords?"), {{"browser", browser}}),
                       format(tr("Another app is connected to the browser extension in {browser}. Connecting "
                                 "Passwords disconnects that app, and turning this off later does not reconnect it."),
                              {{"browser", browser}}),
                       tr("Connect"));
}

std::unique_ptr<ConfirmDialog> replaceRemoteCopyConfirmation(Window* parent)
{
    return destructive(parent, tr("Replace the Other Copy?"),
                       tr("The upload command copies this database over the other copy without merging. Anything "
                          "only the other copy has is lost. Use Sync Now if the other copy has changes to keep."),
                       tr("Upload"));
}

static void addAction(Menu& menu, std::string text, const std::function<void()>& action, bool enabled = true,
                      std::string key = {})
{
    const size_t index = menu.addItem(std::move(text), action ? action : [] {});
    menu.setItemEnabled(index, enabled && bool(action));
    if (!key.empty())
        menu.setItemKeyEquivalent(index, std::move(key), ControlModifier);
}

std::unique_ptr<Menu> entryContextMenu(EntryMenuOptions options)
{
    auto menu = std::make_unique<Menu>();
    addAction(*menu, tr("Copy User Name"), options.copyUserName, options.hasUserName, "b");
    addAction(*menu, tr("Copy Password"), options.copyPassword, options.hasPassword, "c");
    addAction(*menu, tr("Copy Verification Code"), options.copyVerificationCode, options.hasVerificationCode, "t");
    menu->addSeparator();
    addAction(*menu, tr("Open Website"), options.openWebsite, options.hasUrl);
    menu->addSeparator();
    if (!options.inRecentlyDeleted) {
        addAction(*menu, options.isFavourite ? tr("Remove from Favorites") : tr("Add to Favorites"),
                  options.toggleFavourite);
        if (options.recommendationsHidden)
            addAction(*menu, tr("Show Security Recommendations"), options.showRecommendations);
        menu->addSeparator();
    }
    if (options.inRecentlyDeleted) {
        addAction(*menu, tr("Recover"), options.putBack);
        addAction(*menu, tr("Delete Permanently…"), options.deletePermanently);
    } else {
        addAction(*menu, tr("Edit"), options.edit);
        addAction(*menu, tr("Delete Password"), options.moveToRecentlyDeleted);
    }
    return menu;
}

std::unique_ptr<Menu> groupContextMenu(GroupMenuOptions options)
{
    auto menu = std::make_unique<Menu>();
    addAction(*menu, tr("New Group…"), options.newGroup);
    menu->addSeparator();
    addAction(*menu, tr("Rename…"), options.rename, options.canRename);
    addAction(*menu, tr("Delete…"), options.remove, options.canDelete);
    return menu;
}

std::unique_ptr<Menu> recentlyDeletedContextMenu(bool isEmpty, std::function<void()> empty)
{
    auto menu = std::make_unique<Menu>();
    addAction(*menu, tr("Delete All Permanently…"), empty, !isEmpty);
    return menu;
}

} // namespace passwords::ui
