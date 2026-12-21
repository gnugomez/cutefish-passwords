// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/detailrows.h"
#include "ui/preferencesdata.h"

#include "base/signal.h"
#include "ui/color_mixer.h"
#include "ui/scroll_view.h"
#include "ui/view.h"

#include <string>

namespace cutefish::ui {
class Button;
class Icon;
class Label;
}

namespace passwords::ui {

class SettingRow;

// What the Key File row of Database Settings asks for.
enum class KeyFileAction {
    // An existing file.
    Choose,
    // A new file, made for it.
    Create,
    Remove,
};

// The two commands of the Sync page.
enum class SyncCommand {
    Download,
    Upload,
};

enum class KeyringAction {
    Import,
    CancelImport,
    // The text given is put on the clipboard.
    Copy,
};

// What a Settings window's pages share: the data they show, and what they
// ask for. A page changes `data` and calls commit().
struct SettingsContext
{
    PreferencesData data;

    void commit() { changed.emit(data); }

    cutefish::base::Signal<PreferencesData> changed;
    // The Database Settings row of the application's General page.
    cutefish::base::Signal<> databaseSettingsRequested;
    // The name typed for the database, trimmed.
    cutefish::base::Signal<std::string> renameDatabaseRequested;
    cutefish::base::Signal<> changePasswordRequested;
    // Strengthen beside a weak key derivation.
    cutefish::base::Signal<> strengthenKdfRequested;
    cutefish::base::Signal<KeyFileAction> keyFileRequested;
    cutefish::base::Signal<> changeDatabaseRequested;
    cutefish::base::Signal<> newDatabaseRequested;
    cutefish::base::Signal<> revealDatabaseRequested;
    cutefish::base::Signal<> revealBackupsRequested;
    cutefish::base::Signal<> changeBackupFolderRequested;
    // A browser's switch: whether it may start the application's host.
    cutefish::base::Signal<std::string, bool> browserToggled;
    // Remove beside a pairing, by its name.
    cutefish::base::Signal<std::string> forgetPairingRequested;
    // Add… or Change… beside the hardware key.
    cutefish::base::Signal<> hardwareKeyRequested;
    cutefish::base::Signal<KeyringAction, std::string> keyringAction;
    cutefish::base::Signal<> importRequested;
    cutefish::base::Signal<> saveCopyRequested;
    // What was typed for a sync command, once its editing ended.
    cutefish::base::Signal<SyncCommand, std::string> syncCommandEdited;
    // The same while it is typed, so that what it allows shows at once.
    cutefish::base::Signal<SyncCommand, std::string> syncCommandTyped;
    cutefish::base::Signal<bool> syncAutomaticToggled;
    // In seconds.
    cutefish::base::Signal<int> syncTimeoutChosen;
    cutefish::base::Signal<> syncNowRequested;
    // Upload This Database, before any confirmation.
    cutefish::base::Signal<> uploadDatabaseRequested;
    // A page shows another of its own pages, as the Keyring's report.
    cutefish::base::Signal<> subPageChanged;
};

// A badge: a coloured rounded square under a white glyph, as the tiles of
// Settings' sidebar.
class Badge : public cutefish::ui::View
{
public:
    Badge(std::string glyph, cutefish::ui::ColorRecipe color, double size, double glyphSize = 16);

    cutefish::ui::SizeF sizeHint() const override { return {m_size, m_size}; }

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    cutefish::ui::ColorRecipe m_color;
    double m_size;
    double m_glyphSize;
    cutefish::ui::Icon* m_glyph;
};

// A state as a small dot: working, waiting on something, failing or off.
enum class StatusState {
    Off,
    On,
    Waiting,
    Problem,
};

// A row of state: its name at the start, a dot and the state's text at the
// end.
class StatusRow : public CardRow
{
public:
    explicit StatusRow(const std::string& name);

    cutefish::ui::Label* label() const { return m_label; }
    cutefish::ui::Label* value() const { return m_value; }
    void setState(StatusState state, std::string text);
    StatusState state() const { return m_state; }

    cutefish::ui::SizeF sizeHint() const override;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    cutefish::ui::Label* m_label;
    cutefish::ui::Label* m_value;
    StatusState m_state = StatusState::Off;
    cutefish::ui::RectF m_dot;
};

// A row with a title over a sentence or a path, and a button at the end
// while it is visible. Named `name` + "Row"; its detail `name` +
// "Detail", its button `name`.
class DetailRow : public CardRow
{
public:
    explicit DetailRow(const std::string& name);

    cutefish::ui::Label* title() const { return m_title; }
    cutefish::ui::Label* detail() const { return m_detail; }
    cutefish::ui::Button* button() const { return m_button; }
    // One line, elided in the middle, as a path; the default wraps.
    void setDetailIsPath(bool path);

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;

protected:
    void layout() override;

private:
    double textWidth(double width) const;

    cutefish::ui::Label* m_title;
    cutefish::ui::Label* m_detail;
    cutefish::ui::Button* m_button;
    bool m_path = false;
};

// A page's opening: its badge, title and what the feature does, in a card,
// for pages whose subject is not obvious.
class PageIntro : public cutefish::ui::View
{
public:
    PageIntro(const std::string& name, std::string glyph, cutefish::ui::ColorRecipe color);

    cutefish::ui::Label* title() const { return m_title; }
    cutefish::ui::Label* text() const { return m_text; }

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    double textWidth(double width) const;

    Badge* m_badge;
    cutefish::ui::Label* m_title;
    cutefish::ui::Label* m_text;
};

// A page's blocks one under another inside the page's margins: cards a
// section apart, a section's label and a footnote close to their card.
// Hidden blocks take no room.
class PageColumn : public cutefish::ui::View
{
public:
    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;

protected:
    void layout() override;
};

// A page of the Settings window: a scroll view the height of the window,
// its content running up under the floating header, painted opaque.
class SettingsPage : public cutefish::ui::ScrollView
{
public:
    SettingsPage(SettingsContext& context, const std::string& name);

    // The header's title while the page shows.
    virtual std::string title() const = 0;
    // Shows the context's data.
    virtual void update() = 0;
    virtual void retranslate() = 0;
    // Goes back from one of the page's own pages; false when on its first.
    virtual bool back() { return false; }
    virtual bool canGoBack() const { return false; }

protected:
    void paint(cutefish::ui::Painter& painter) override;

    template<typename T, typename... Args>
    T* add(Args&&... args)
    {
        return m_column->addChild<T>(std::forward<Args>(args)...);
    }
    PreferencesData& data() { return m_context.data; }
    // Asks the column to place its blocks again, after visibility changes.
    void relayout();

    SettingsContext& m_context;

private:
    PageColumn* m_column;
};

// Takes the row out of its card; it goes once the event being handled,
// which may be its own press, is done with it.
void removeLater(cutefish::ui::View* card, cutefish::ui::View* row);

// A value shown at a setting row's end, in the secondary colour.
cutefish::ui::Label* valueLabel(SettingRow* row, const std::string& name);

// "Never", "30 seconds", "5 minutes"…
std::string durationText(int seconds);
// "1 hour", "1 day", "1 week", "Until I Log Out" for 0…
std::string quickUnlockLifetimeText(int minutes);
// "24 KB", "1.2 MB"…
std::string byteSizeText(uint64_t bytes);
// A file's time of change, in the system's short date and time.
std::string savedDateText(int64_t seconds);

} // namespace passwords::ui
