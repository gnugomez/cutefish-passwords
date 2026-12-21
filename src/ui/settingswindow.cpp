// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/settingswindow.h"

#include "ui/keyringview.h"
#include "ui/settingspages.h"
#include "ui/style.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "ui/application.h"
#include "ui/color_provider.h"
#include "ui/header_backdrop.h"
#include "ui/header_button.h"
#include "ui/header_button_group.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/theme.h"
#include "ui/window.h"
#include "ui/window_controls.h"
#include "ui/window_header.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr double kHeaderHeight = 40;
static constexpr double kWidth = 780;
static constexpr double kHeight = 560;
static constexpr double kMinimumWidth = 640;
static constexpr double kMinimumHeight = 440;
static constexpr double kSidebarWidth = 200;
static constexpr double kSidebarMargin = 12;
static constexpr double kItemHeight = 34;
static constexpr double kItemSpacing = 2;
static constexpr double kItemBadge = 24;
// The sidebar's caption over the sections, in the Database Settings.
static constexpr double kCaptionHeight = 28;
// The titles of the header and sidebar, as Settings has them.
static constexpr double kTitlePoints = 10;
static constexpr double kItemPoints = 8;

struct SectionInfo
{
    SettingsSection section;
    const char* glyph;
    PasswordsColor color;
};

static const std::vector<SectionInfo>& sectionInfos()
{
    static const std::vector<SectionInfo> infos = {
        {SettingsSection::General, "settings-general", PasswordsColor::SettingsGeneral},
        {SettingsSection::Files, "settings-files", PasswordsColor::SettingsFiles},
        {SettingsSection::Browsers, "settings-browsers", PasswordsColor::SettingsBrowsers},
        {SettingsSection::Keyring, "settings-keyring", PasswordsColor::SettingsKeyring},
        {SettingsSection::DatabaseGeneral, "settings-general", PasswordsColor::SettingsGeneral},
        {SettingsSection::DatabaseSecurity, "settings-security", PasswordsColor::SettingsSecurity},
        {SettingsSection::DatabaseSync, "settings-sync", PasswordsColor::SettingsSync},
        {SettingsSection::DatabasePairings, "settings-browsers", PasswordsColor::SettingsBrowsers},
        {SettingsSection::ImportExport, "settings-import", PasswordsColor::SettingsImport},
    };
    return infos;
}

static std::string sectionTitle(SettingsSection section)
{
    switch (section) {
    case SettingsSection::General:
    case SettingsSection::DatabaseGeneral:
        return tr("General");
    case SettingsSection::DatabaseSecurity:
        return tr("Security");
    case SettingsSection::Files:
        return tr("Files");
    case SettingsSection::Browsers:
    case SettingsSection::DatabasePairings:
        return tr("Browsers");
    case SettingsSection::Keyring:
        return tr("Keyring");
    case SettingsSection::ImportExport:
        return tr("Import & Export");
    case SettingsSection::DatabaseSync:
        return tr("Sync");
    }
    return {};
}

static bool windowActive(const View* view)
{
    const Window* window = view->window();
    return !window || window->isActive();
}

// A section in the sidebar: its badge and title, with the press and
// current backgrounds of Settings' sidebar.
class SettingsSidebarItem : public View
{
public:
    explicit SettingsSidebarItem(const SectionInfo& info)
        : section(info.section)
    {
        setName("settings:section:" + settingsSectionId(info.section));
        m_badge = addChild<Badge>(info.glyph, info.color, kItemBadge);
        m_title = addChild<Label>(sectionTitle(info.section));
        m_title->setFontSize(metrics::points(kItemPoints));
        m_title->setElide(Label::Elide::Right);
    }

    const SettingsSection section;
    std::function<void()> onClicked;

    void setCurrent(bool current)
    {
        if (current == m_current)
            return;
        m_current = current;
        requestPaint();
    }

    bool acceptsPointer() const override { return true; }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double height = geometry().height;
        const double padding = (kItemHeight - kItemBadge) / 2;
        m_badge->setGeometry({padding, snap((height - kItemBadge) / 2, scale), kItemBadge, kItemBadge});
        const double x = padding + kItemBadge + 8;
        // 8pt text reads lighter than its colour, so the inactive grey leans
        // towards the text colour, as Settings' sidebar has it.
        const Theme& theme = Theme::current();
        const Color text = theme.text;
        const Color grey = theme.disabledText;
        const double weight = 0.35 * text.a / 255.0;
        const auto tint = [weight](uint8_t from, uint8_t to) { return uint8_t(std::lround(from + (to - from) * weight)); };
        m_title->setColor(windowActive(this) ? text
                                             : Color{tint(grey.r, text.r), tint(grey.g, text.g), tint(grey.b, text.b),
                                                     grey.a});
        const double titleHeight = m_title->sizeHint().height;
        const double baseline = snap(height / 2 + m_title->capHeight() / 2, scale);
        m_title->setGeometry({x, baseline - m_title->baselineOffset(), std::max(0.0, geometry().width - x - padding),
                              titleHeight});
    }

    void paint(Painter& painter) override
    {
        const Theme& theme = Theme::current();
        const RoundedShape shape{theme.mediumRadius, 0, themeCorners()};
        if (m_current)
            painter.drawRoundedRect(localRect(), shape, color(PasswordsColor::SidebarItemCurrentWash));
        if (m_pressed || m_current)
            painter.drawRoundedRect(localRect(), shape,
                                    m_pressed ? color(ColorId::ItemPressed) : color(PasswordsColor::SidebarItemCurrent));
    }

    void pointerPress(const PointerEvent& event) override
    {
        if (event.button != MouseButton::Left)
            return;
        m_pressed = true;
        requestPaint();
    }

    void pointerRelease(const PointerEvent& event) override
    {
        if (!m_pressed)
            return;
        m_pressed = false;
        requestPaint();
        if (localRect().contains(event.position) && onClicked)
            onClicked();
    }

private:
    Badge* m_badge;
    Label* m_title;
    bool m_current = false;
    bool m_pressed = false;
};

// The sections, under the window controls. Up and Down move through them
// while it has the keyboard.
class SettingsSidebar : public View
{
public:
    SettingsSidebar()
    {
        setName("settings:sidebar");
        caption = addChild<Label>();
        caption->setName("settings:caption");
        caption->setFontSize(metrics::points(kItemPoints));
        caption->setWeight(600);
        caption->setElide(Label::Elide::Right);
        caption->setVisible(false);
    }

    // Over the sections, what they belong to; empty for none.
    void setCaption(const std::string& text)
    {
        caption->setText(text);
        caption->setVisible(!text.empty());
        requestLayout();
    }

    Label* caption;

    void setSections(const std::vector<SettingsSection>& sections, SettingsSection current)
    {
        std::vector<std::shared_ptr<View>> old;
        for (SettingsSidebarItem* item : m_items)
            old.push_back(takeChild(item));
        if (!old.empty()) {
            if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
                loop->post([old = std::move(old)] {});
        }
        m_items.clear();
        for (const SectionInfo& info : sectionInfos()) {
            if (std::ranges::find(sections, info.section) == sections.end())
                continue;
            auto* item = addChild<SettingsSidebarItem>(info);
            const SettingsSection section = info.section;
            item->onClicked = [this, section] {
                setFocus(FocusReason::Mouse);
                if (onActivated)
                    onActivated(section);
            };
            item->setCurrent(section == current);
            m_items.push_back(item);
        }
        requestLayout();
    }

    void setCurrent(SettingsSection section)
    {
        for (SettingsSidebarItem* item : m_items)
            item->setCurrent(item->section == section);
        m_current = section;
    }

    std::function<void(SettingsSection)> onActivated;

    bool acceptsFocus() const override { return true; }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = std::max(0.0, geometry().width - 2 * kSidebarMargin);
        double y = kHeaderHeight + 4;
        if (caption->isVisible()) {
            // In line with the badges, a row of its own above them.
            const double x = kSidebarMargin + (kItemHeight - kItemBadge) / 2;
            const double baseline = snap(y + kCaptionHeight / 2 + caption->capHeight() / 2, scale);
            caption->setColor(ColorId::DisabledText);
            caption->setGeometry({x, baseline - caption->baselineOffset(), std::max(0.0, geometry().width - 2 * x),
                                  caption->sizeHint().height});
            y += kCaptionHeight;
        }
        for (SettingsSidebarItem* item : m_items) {
            item->setGeometry({kSidebarMargin, y, width, kItemHeight});
            y += kItemHeight + kItemSpacing;
        }
    }

    void paint(Painter& painter) override
    {
        painter.fillRect(localRect(), color(PasswordsColor::SidebarBackground));
        paintColumnEdge(painter, geometry().width, geometry().height);
    }

    bool keyPress(const KeyEvent& event) override
    {
        if (event.modifiers & (ControlModifier | AltModifier | SuperModifier) || m_items.empty())
            return false;
        if (event.key != key::Up && event.key != key::Down)
            return false;
        size_t index = 0;
        for (size_t i = 0; i < m_items.size(); ++i) {
            if (m_items[i]->section == m_current)
                index = i;
        }
        if (event.key == key::Up && index > 0)
            --index;
        else if (event.key == key::Down && index + 1 < m_items.size())
            ++index;
        if (m_items[index]->section != m_current && onActivated)
            onActivated(m_items[index]->section);
        return true;
    }

private:
    std::vector<SettingsSidebarItem*> m_items;
    SettingsSection m_current = SettingsSection::General;
};

// The header's own part, from the sidebar's edge: a back button while a
// page shows one of its own pages, and the page's title, its capitals
// centred on the window controls' line.
class SettingsHeaderBar : public View
{
public:
    SettingsHeaderBar()
    {
        backPlate = addChild<HeaderButtonGroup>();
        back = backPlate->addButton("chevron-left");
        back->setName("settings:back");
        title = addChild<Label>();
        title->setName("settings:title");
        title->setFontSize(metrics::points(kTitlePoints));
        title->setWeight(600);
        title->setElide(Label::Elide::Right);
    }

    HeaderButtonGroup* backPlate;
    HeaderButton* back;
    Label* title;

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const auto* header = static_cast<const WindowHeader*>(parent());
        const SizeF plate = backPlate->sizeHint();
        const double plateTop = snap(header->buttonsTop() - (plate.height - window_controls::kButton) / 2, scale);
        double x = snap(kSidebarWidth + plateTop, scale);
        if (backPlate->isVisible()) {
            backPlate->setGeometry({x, plateTop, plate.width, plate.height});
            x = snap(x + plate.width + Theme::current().smallSpacing, scale);
        } else {
            x = snap(kSidebarWidth + metrics::pagePadding, scale);
        }
        const double baseline = snap(plateTop + plate.height / 2 + title->capHeight() / 2, scale);
        title->setColor(windowActive(this) ? withAlpha(ColorId::Text, 0.85) : ColorRecipe(ColorId::DisabledText));
        title->setGeometry({x, baseline - title->baselineOffset(), std::max(0.0, geometry().width - x - 8),
                            title->sizeHint().height});
    }
};

class SettingsRoot : public View
{
public:
    SettingsRoot(SettingsContext& context, SettingsKind kind)
    {
        sidebar = addChild<SettingsSidebar>();
        pages = addChild<View>();
        pages->setClipsChildren(true);
        if (kind == SettingsKind::Application) {
            add(SettingsSection::General, pages->addChild<GeneralPage>(context));
            add(SettingsSection::Files, pages->addChild<FilesPage>(context));
            add(SettingsSection::Browsers, pages->addChild<BrowsersPage>(context));
            keyring = pages->addChild<KeyringView>(context);
            add(SettingsSection::Keyring, keyring);
        } else {
            add(SettingsSection::DatabaseGeneral, pages->addChild<DatabaseGeneralPage>(context));
            security = pages->addChild<DatabaseSecurityPage>(context);
            add(SettingsSection::DatabaseSecurity, security);
            add(SettingsSection::DatabaseSync, pages->addChild<SyncPage>(context));
            add(SettingsSection::DatabasePairings, pages->addChild<PairingsPage>(context));
            add(SettingsSection::ImportExport, pages->addChild<ImportExportPage>(context));
        }
        header = addChild<WindowHeader>(kHeaderHeight);
        header->setName("settings:header");
        header->setContentUnderButtons(true);
        bar = header->setContent<SettingsHeaderBar>();
    }

    SettingsPage* page(SettingsSection section) const
    {
        for (const auto& [each, page] : m_pages) {
            if (each == section)
                return page;
        }
        return m_pages.front().second;
    }

    void show(SettingsSection section)
    {
        SettingsPage* shown = page(section);
        for (const auto& [each, page] : m_pages)
            page->setVisible(page == shown);
        if (backdrop) {
            std::shared_ptr<View> old = takeChild(backdrop);
            if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
                loop->post([old] {});
        }
        backdrop = addChild<HeaderBackdrop>(shown);
        raiseChild(header);
        requestLayout();
    }

    void updatePages()
    {
        for (const auto& [section, page] : m_pages)
            page->update();
    }

    void retranslatePages()
    {
        for (const auto& [section, page] : m_pages)
            page->retranslate();
    }

    std::function<void()> onLayout;

    SettingsSidebar* sidebar;
    View* pages;
    // Null in the window that does not have them.
    KeyringView* keyring = nullptr;
    DatabaseSecurityPage* security = nullptr;
    HeaderBackdrop* backdrop = nullptr;
    WindowHeader* header;
    SettingsHeaderBar* bar;

    bool acceptsFocus() const override { return true; }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = geometry().width;
        const double height = geometry().height;
        const double left = snap(kSidebarWidth, scale);
        sidebar->setGeometry({0, 0, left, height});
        pages->setGeometry({left, 0, std::max(0.0, width - left), height});
        for (const auto& child : pages->children())
            child->setGeometry({0, 0, pages->geometry().width, height});
        if (backdrop)
            backdrop->setGeometry({left, 0, std::max(0.0, width - left), kHeaderHeight});
        header->setGeometry({0, 0, width, kHeaderHeight});
        bar->requestLayout();
        if (onLayout)
            onLayout();
    }

private:
    void add(SettingsSection section, SettingsPage* page) { m_pages.emplace_back(section, page); }

    std::vector<std::pair<SettingsSection, SettingsPage*>> m_pages;
};

SettingsWindow::SettingsWindow(Window* parent, SettingsKind kind)
    : m_parent(parent)
    , m_kind(kind)
    , m_section(firstSettingsSection(kind))
{
    m_subscriptions.push_back(m_context.subPageChanged.connect([this] { updateHeader(); }));
    m_subscriptions.push_back(Application::instance()->languageChanged.connect([this] {
        if (!m_root)
            return;
        updateTitle();
        m_root->retranslatePages();
        m_root->sidebar->setSections(sections(), m_section);
        updateHeader();
    }));
}

SettingsWindow::~SettingsWindow()
{
    m_subscriptions.clear();
    m_window.reset();
}

void SettingsWindow::setData(const PreferencesData& data)
{
    const std::vector<SettingsSection> before = sections();
    m_context.data = data;
    if (!m_root)
        return;
    const std::vector<SettingsSection> after = sections();
    if (after != before) {
        m_root->sidebar->setSections(after, m_section);
        if (std::ranges::find(after, m_section) == after.end())
            select(firstSettingsSection(m_kind), false);
    }
    updateTitle();
    m_root->updatePages();
    updateHeader();
}

std::string SettingsWindow::title() const
{
    if (m_kind == SettingsKind::Application)
        return tr("Settings");
    const std::string& name = m_context.data.database.name;
    return name.empty() ? std::string(tr("Database Settings"))
                        : format(tr("{database} — Database Settings"), {{"database", name}});
}

void SettingsWindow::updateTitle()
{
    if (!m_window)
        return;
    m_window->setTitle(title());
    m_root->sidebar->setCaption(m_kind == SettingsKind::Database ? m_context.data.database.name : std::string());
}

std::vector<SettingsSection> SettingsWindow::sections() const
{
    const PreferencesData& data = m_context.data;
    std::vector<SettingsSection> shown;
    for (const SectionInfo& info : sectionInfos()) {
        if (settingsKindOf(info.section) != m_kind)
            continue;
        if (info.section == SettingsSection::Browsers && !data.browsersAvailable)
            continue;
        if (info.section == SettingsSection::Keyring && !data.keyringAvailable)
            continue;
        if (info.section == SettingsSection::DatabaseSync && !data.sync.available)
            continue;
        shown.push_back(info.section);
    }
    return shown;
}

void SettingsWindow::setSection(SettingsSection section)
{
    select(section, false);
}

void SettingsWindow::select(SettingsSection section, bool told)
{
    const std::vector<SettingsSection> shown = sections();
    if (std::ranges::find(shown, section) == shown.end())
        section = firstSettingsSection(m_kind);
    const bool changed = section != m_section;
    m_section = section;
    if (m_root) {
        m_root->sidebar->setCurrent(section);
        m_root->show(section);
        updateHeader();
    }
    if (changed && told)
        sectionChanged.emit(section);
}

SettingsPage* SettingsWindow::currentPage() const
{
    return m_root ? m_root->page(m_section) : nullptr;
}

KeyringView* SettingsWindow::keyringView() const
{
    return m_root && m_section == SettingsSection::Keyring ? m_root->keyring : nullptr;
}

DatabaseSecurityPage* SettingsWindow::securityPage() const
{
    return m_root ? m_root->security : nullptr;
}

void SettingsWindow::showKeyring(KeyringView::Page page)
{
    if (!m_root || !m_root->keyring)
        return;
    select(SettingsSection::Keyring, false);
    m_root->keyring->setPage(page);
    updateHeader();
}

bool SettingsWindow::back()
{
    SettingsPage* page = currentPage();
    if (!page || !page->back())
        return false;
    updateHeader();
    return true;
}

void SettingsWindow::updateHeader()
{
    if (!m_root)
        return;
    SettingsPage* page = currentPage();
    m_root->bar->backPlate->setVisible(page && page->canGoBack());
    m_root->bar->title->setText(page ? page->title() : std::string());
    m_root->bar->requestLayout();
    m_root->requestLayout();
}

void SettingsWindow::updateBackground()
{
    if (!m_window)
        return;
    const Theme& theme = Theme::current();
    m_window->setBackgroundColor(color(m_window->isActive() ? ColorId::TranslucentWindowBackground
                                                            : ColorId::TranslucentWindowBackgroundInactive));
    const SizeF size = m_window->size();
    // Past the sidebar's edge by the corner's radius, so the opaque page
    // hides the blur's right corners.
    m_window->setBackgroundBlur({0, 0, std::min(size.width, kSidebarWidth + theme.windowRadius), size.height},
                                theme.windowRadius);
}

void SettingsWindow::build()
{
    registerGlyphs();
    m_window = std::make_unique<Window>();
    m_window->resize({kWidth, kHeight});
    m_window->setMinimumSize({kMinimumWidth, kMinimumHeight});
    m_window->setTransientParent(m_parent, false);
    auto root = std::make_unique<SettingsRoot>(m_context, m_kind);
    m_root = root.get();
    m_window->setContentView(std::move(root));
    updateTitle();
    m_root->sidebar->setSections(sections(), m_section);
    m_root->sidebar->onActivated = [this](SettingsSection section) { select(section, true); };
    m_root->bar->back->onClicked = [this] { back(); };
    m_root->onLayout = [this] { updateBackground(); };
    m_window->onActiveChanged = [this] {
        updateBackground();
        m_window->requestLayout();
        m_root->requestPaint();
    };
    m_window->onStatesChanged = [this] {
        updateBackground();
        m_root->requestLayout();
    };
    m_window->onCloseRequested = [this] { close(); };
    m_window->addShortcut(NoModifier, key::Escape, [this] {
        if (!back())
            close();
    });
    m_window->addShortcut(ControlModifier, key::letter('w'), [this] { close(); });
    m_window->addShortcut(AltModifier, key::Left, [this] { back(); });
    m_root->updatePages();
    select(m_section, false);
}

void SettingsWindow::show()
{
    if (m_window) {
        m_window->activate();
        return;
    }
    build();
    m_window->show();
}

void SettingsWindow::close()
{
    if (!m_window)
        return;
    // The window may be the one whose event got here; it goes once the
    // event is done with it.
    std::shared_ptr<Window> doomed(std::move(m_window));
    m_root = nullptr;
    if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
        loop->post([doomed] {});
}

bool SettingsWindow::isOpen() const
{
    return m_window != nullptr;
}

} // namespace passwords::ui
