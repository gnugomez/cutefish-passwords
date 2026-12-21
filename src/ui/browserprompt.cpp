// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/browserprompt.h"

#include "ui/detailrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "base/timer.h"
#include "ui/application.h"
#include "ui/check_box.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/icon.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/popup_glass.h"
#include "ui/scroll_view.h"
#include "ui/text_field.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>
#include <functional>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr double kWidth = 340;
static constexpr double kPadding = 16;
static constexpr double kIcon = 48;
static constexpr double kTitleSize = 15;
static constexpr double kSiteSize = 13;
static constexpr double kDetailSize = 12;
static constexpr double kBlockSpacing = 16;
// The list of items shows this many rows before it scrolls.
// Past this many the list scrolls, half a row showing below to say so.
static constexpr int kVisibleItems = 4;

// An entry to pick: its check box or radio button, its title over its account.
class ChoiceRow : public CardRow
{
public:
    ChoiceRow(size_t index, const PromptContent::Choice& choice, bool multiple, ButtonGroup* group)
    {
        setName("prompt:choice:" + std::to_string(index));
        setLayoutHints(fillingWidth());
        if (multiple) {
            toggle = addChild<CheckBox>();
        } else {
            auto* radio = addChild<RadioButton>();
            radio->setGroup(group);
            toggle = radio;
        }
        toggle->setName("prompt:choice:" + std::to_string(index) + ":toggle");
        toggle->setChecked(choice.checked);
        title = addChild<Label>(choice.title.empty() ? std::string(tr("Untitled")) : choice.title);
        title->setElide(Label::Elide::Right);
        detail = addChild<Label>(choice.detail);
        detail->setElide(Label::Elide::Right);
        detail->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
        detail->setVisible(!choice.detail.empty());
    }

    ToggleControl* toggle;
    Label* title;
    Label* detail;

    SizeF sizeHint() const override
    {
        return {0, detail->isVisible() ? metrics::twoLineRowHeight : metrics::rowHeight};
    }
    bool acceptsPointer() const override { return true; }

    std::function<void()> onClicked;

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double height = geometry().height;
        const SizeF box = toggle->sizeHint();
        const double x = metrics::cardHorizontalPadding;
        toggle->setGeometry({x, snap((height - box.height) / 2, scale), box.width, box.height});
        const double textX = x + box.width + metrics::rowSpacing;
        const double width = std::max(0.0, geometry().width - textX - metrics::cardHorizontalPadding);
        const double titleHeight = std::ceil(title->sizeHint().height);
        const double detailHeight = detail->isVisible() ? std::ceil(detail->sizeHint().height) : 0;
        const double top = snap((height - titleHeight - detailHeight) / 2, scale);
        title->setColor(ColorId::Text);
        detail->setColor(ColorId::DisabledText);
        title->setGeometry({textX, top, width, titleHeight});
        detail->setGeometry({textX, top + titleHeight, width, detailHeight});
    }

    void pointerPress(const PointerEvent&) override {}

    void pointerRelease(const PointerEvent& event) override
    {
        if (event.button == MouseButton::Left && localRect().contains(event.position) && onClicked)
            onClicked();
    }
};

// An item an app asks for, by its name.
class ItemRow : public CardRow
{
public:
    ItemRow(size_t index, const std::string& name)
    {
        setName("prompt:item:" + std::to_string(index));
        setLayoutHints(fillingWidth());
        label = addChild<Label>(name.empty() ? std::string(tr("Untitled")) : name);
        label->setElide(Label::Elide::Right);
    }

    Label* label;

    SizeF sizeHint() const override { return {0, metrics::rowHeight}; }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double height = std::ceil(label->sizeHint().height);
        label->setColor(ColorId::Text);
        label->setGeometry({metrics::cardHorizontalPadding, snap((geometry().height - height) / 2, scale),
                            std::max(0.0, geometry().width - 2 * metrics::cardHorizontalPadding), height});
    }
};

static Label* centredLabel(View* parent, const std::string& name, const std::string& text, double size, int weight)
{
    auto* label = parent->addChild<Label>(text);
    label->setName(name);
    label->setFontSize(size);
    label->setWeight(weight);
    label->setWrap(true);
    label->setWrapAnywhere(false);
    label->setTextAlignment(Label::TextAlignment::Center);
    label->setVisible(!text.empty());
    return label;
}

// The loop's timer, for a prompt given no factory.
class LoopGuardTimer final : public passwords::app::Timer
{
public:
    LoopGuardTimer()
    {
        m_timer.setSingleShot(true);
        m_timer.onTimeout = [this] {
            if (onTimeout)
                onTimeout();
        };
    }

    void start(std::chrono::milliseconds interval) override { m_timer.start(interval); }
    void stop() override { m_timer.stop(); }
    bool isActive() const override { return m_timer.isActive(); }

private:
    cutefish::base::Timer m_timer;
};

// Everything inside the card's padding, top to bottom.
class PromptDialog::Content : public View
{
public:
    Content(PromptDialog& dialog, const PromptContent& content, const std::string& iconName)
        : m_dialog(dialog)
    {
        setName("prompt");
        icon = addChild<ThemeIcon>(iconName, kIcon);
        icon->setName("prompt:icon");
        icon->setVisible(!iconName.empty());
        title = centredLabel(this, "prompt:title", content.title, kTitleSize, 700);
        site = centredLabel(this, "prompt:site", content.site, kSiteSize, 600);
        std::string detailText = content.host == content.site ? std::string() : content.host;
        host = centredLabel(this, "prompt:host", detailText, kDetailSize, 400);
        client = centredLabel(this, "prompt:client",
                              content.client.empty() ? std::string()
                                                     : cutefish::i18n::format(tr("Asked by “{browser}”"),
                                                                              {{"browser", content.client}}),
                              kDetailSize, 400);
        for (size_t i = 0; i < content.notes.size(); ++i) {
            Label* note = centredLabel(this, "prompt:note:" + std::to_string(i), content.notes[i], kDetailSize, 400);
            // Paths have no spaces to wrap at.
            note->setWrapAnywhere(true);
            notes.push_back(note);
        }
        warning = centredLabel(this, "prompt:warning", content.warning, kDetailSize, 600);
        message = centredLabel(this, "prompt:message", content.message, Theme::current().fontSize(), 400);

        name = addChild<TextField>(content.name);
        name->setName("prompt:name");
        name->setPlaceholder(content.namePlaceholder);
        name->setVisible(content.hasName);
        name->selectAll();
        name->onTextChanged = [this] { updateConfirm(); };
        if (!content.confirmsByPointerOnly)
            name->onAccepted = [&dialog] { dialog.finish(true); };
        password = addChild<TextField>();
        password->setName("prompt:password");
        password->setEchoMode(TextField::EchoMode::Password);
        password->setPlaceholder(content.passwordPlaceholder.empty() ? std::string(tr("Password"))
                                                                     : content.passwordPlaceholder);
        password->setVisible(content.hasPassword);
        password->onTextChanged = [this] { updateConfirm(); };
        password->onAccepted = [&dialog] { dialog.finish(true); };
        error = centredLabel(this, "prompt:error", {}, Theme::current().fontSize(), 400);

        choices = addChild<passwords::ui::Card>();
        choices->setName("prompt:choices");
        choices->setVisible(!content.choices.empty());
        for (size_t i = 0; i < content.choices.size(); ++i) {
            ChoiceRow* row = choices->addChild<ChoiceRow>(i, content.choices[i], content.multipleChoice, &group);
            row->toggle->onToggled = [this](bool) { updateConfirm(); };
            const bool multiple = content.multipleChoice;
            row->onClicked = [this, row, multiple] {
                if (multiple) {
                    row->toggle->setChecked(!row->toggle->isChecked());
                } else {
                    for (ChoiceRow* other : rows)
                        other->toggle->setChecked(other == row);
                }
                updateConfirm();
            };
            rows.push_back(row);
        }
        if (!rows.empty())
            rows.back()->setSeparatorVisible(false);
        items = addChild<ScrollView>();
        items->setName("prompt:items");
        items->setScrollDirections(false, true);
        items->setCornerRadius(Theme::current().bigRadius);
        items->setVisible(!content.items.empty());
        itemsCard = items->setContent<passwords::ui::Card>();
        for (size_t i = 0; i < content.items.size(); ++i)
            itemRows.push_back(itemsCard->addChild<ItemRow>(i, content.items[i]));
        if (!itemRows.empty())
            itemRows.back()->setSeparatorVisible(false);
        remember = addChild<CheckBox>(content.rememberText);
        remember->setName("prompt:remember");
        remember->setVisible(!content.rememberText.empty());
        alternative = addChild<DialogButton>(content.alternativeText);
        alternative->setName("prompt:alternative");
        alternative->setVisible(content.kind == PromptContent::Kind::AppAccess && !content.alternativeText.empty());
        alternative->onClicked = [&dialog] { dialog.finish(true, true); };
        cancel = addChild<DialogButton>(content.cancelText.empty() ? std::string(tr("Cancel")) : content.cancelText);
        cancel->setName("prompt:cancel");
        cancel->onClicked = [&dialog] { dialog.finish(false); };
        confirm = addChild<DialogButton>(content.confirmText.empty() ? std::string(tr("Allow")) : content.confirmText,
                                         !content.confirmsByPointerOnly);
        confirm->setName("prompt:confirm");
        confirm->onClicked = [&dialog] { dialog.finish(true); };
        updateConfirm();
    }

    ThemeIcon* icon;
    Label* title;
    Label* site;
    Label* host;
    Label* client;
    std::vector<Label*> notes;
    Label* warning;
    Label* message;
    TextField* name;
    TextField* password;
    Label* error;
    bool isNotice = false;
    passwords::ui::Card* choices;
    ButtonGroup group;
    std::vector<ChoiceRow*> rows;
    ScrollView* items;
    passwords::ui::Card* itemsCard;
    std::vector<ItemRow*> itemRows;
    CheckBox* remember;
    DialogButton* alternative;
    DialogButton* cancel;
    DialogButton* confirm;
    bool busy = false;

    std::vector<size_t> chosen() const
    {
        std::vector<size_t> indices;
        for (size_t i = 0; i < rows.size(); ++i) {
            if (rows[i]->toggle->isChecked())
                indices.push_back(i);
        }
        return indices;
    }

    bool canConfirm() const
    {
        if (busy || m_dialog.m_guarded)
            return false;
        if (name->isVisible() && name->text().find_first_not_of(" \t") == std::string::npos)
            return false;
        if (password->isVisible() && password->text().empty())
            return false;
        return rows.empty() || !chosen().empty();
    }

    void updateConfirm()
    {
        confirm->setEnabled(canConfirm());
        alternative->setEnabled(!busy && !m_dialog.m_guarded);
    }

    void setBusy(bool waiting)
    {
        busy = waiting;
        password->setEnabled(!waiting);
        updateConfirm();
    }

    void setError(const std::string& text, bool notice = false)
    {
        isNotice = notice;
        error->setText(text);
        error->setVisible(!text.empty());
        requestLayout();
    }

    double heightForWidth(double width) const override { return place(width, false); }

protected:
    void layout() override
    {
        title->setColor(ColorId::Text);
        site->setColor(ColorId::Text);
        host->setColor(ColorId::DisabledText);
        client->setColor(ColorId::DisabledText);
        for (Label* note : notes)
            note->setColor(ColorId::DisabledText);
        warning->setColor(accent::orange);
        message->setColor(ColorId::Text);
        error->setColor(isNotice ? ColorRecipe(ColorId::Text) : ColorRecipe(accent::red));
        place(geometry().width, true);
    }

private:
    PromptDialog& m_dialog;

    // Lays the blocks out, or only measures them; returns the height.
    double place(double width, bool apply) const
    {
        const double scale = scaleOf(this);
        double y = 0;
        bool first = true;
        const auto put = [&](View* view, double height, double gap, double x = 0, double w = -1) {
            if (!view->isVisible())
                return;
            y = snap(y + (first ? 0 : gap), scale);
            first = false;
            if (apply)
                view->setGeometry({x, y, w < 0 ? width : w, height});
            y += height;
        };
        const auto text = [&](Label* label, double gap) {
            if (label->isVisible())
                put(label, std::ceil(label->heightForWidth(width)), gap);
        };
        if (icon->isVisible())
            put(icon, kIcon, 0, snap((width - kIcon) / 2, scale), kIcon);
        text(title, 12);
        text(site, 4);
        text(host, 2);
        text(client, 2);
        for (Label* note : notes)
            text(note, 2);
        text(warning, 6);
        text(message, 10);
        put(name, std::ceil(name->sizeHint().height), kBlockSpacing);
        put(password, std::ceil(password->sizeHint().height), kBlockSpacing);
        text(error, 8);
        if (choices->isVisible())
            put(choices, std::ceil(choices->heightForWidth(width)), kBlockSpacing);
        if (items->isVisible()) {
            const double rows = std::ceil(itemsCard->heightForWidth(width));
            put(items, std::min(rows, (kVisibleItems + 0.5) * metrics::rowHeight), kBlockSpacing);
        }
        if (remember->isVisible()) {
            const SizeF box = remember->sizeHint();
            put(remember, std::ceil(box.height), kBlockSpacing, 0, std::min(width, std::ceil(box.width)));
        }
        // The buttons share the width, the confirming one at the end and
        // the alternative at the start.
        const double buttonHeight = std::ceil(confirm->sizeHint().height);
        y = snap(y + (first ? 0 : kBlockSpacing + 4), scale);
        if (apply) {
            std::vector<DialogButton*> buttons;
            if (alternative->isVisible())
                buttons.push_back(alternative);
            buttons.push_back(cancel);
            buttons.push_back(confirm);
            const double count = double(buttons.size());
            const double each = (width - (count - 1) * metrics::buttonSpacing) / count;
            for (size_t i = 0; i < buttons.size(); ++i) {
                const double left = i == 0 ? 0 : snap(double(i) * (each + metrics::buttonSpacing), scale);
                const double right = i + 1 == buttons.size() ? width : snap(double(i) * (each + metrics::buttonSpacing) + each, scale);
                buttons[i]->setGeometry({left, y, right - left, buttonHeight});
            }
        }
        return y + buttonHeight;
    }
};

// The window's body: the menus' glass, or the theme's fill where the
// compositor draws none, with the content inside its padding. The blur
// covers this rounded rect only.
class PromptDialog::Card : public View
{
public:
    explicit Card(std::unique_ptr<Content> content)
    {
        m_content = content.get();
        addChild(std::move(content));
    }

    bool acceptsPointer() const override { return true; }

    double heightForWidth(double width) const override
    {
        return std::ceil(m_content->heightForWidth(width - 2 * kPadding)) + 2 * kPadding;
    }

protected:
    void layout() override
    {
        const RectF area = localRect();
        m_content->setGeometry({kPadding, kPadding, std::max(0.0, area.width - 2 * kPadding),
                                std::max(0.0, area.height - 2 * kPadding)});
        if (window() && area.size() != m_blurred) {
            m_blurred = area.size();
            window()->setBackgroundBlur(area, Theme::current().windowRadius);
        }
    }

    void paint(Painter& painter) override
    {
        if (m_glass.update(*window()))
            return;
        const Theme& theme = Theme::current();
        painter.fillRoundedRect(localRect(), theme.windowRadius, theme.secondBackground);
    }

private:
    Content* m_content;
    PopupGlass m_glass;
    SizeF m_blurred;
};

PromptDialog::PromptDialog(PromptContent content, std::string iconName, app::TimerFactory timers)
    : m_content(std::move(content))
    , m_iconName(std::move(iconName))
    , m_timers(std::move(timers))
{
}

PromptDialog::~PromptDialog()
{
    m_answered = true;
    close();
}

void PromptDialog::show()
{
    if (isOpen() || m_answered)
        return;
    m_window = std::make_unique<Window>();
    m_window->setTitle(m_content.title);
    m_window->setSkipTaskbar(true);
    m_window->setUserResizable(false);
    // Over the browser that asked, which keeps the focus otherwise.
    m_window->setAlwaysOnTop(true);
    m_window->setResizeAroundCenter(true);
    const std::vector<Application::Screen> screens = Application::instance()->screens();
    const auto primary = std::find_if(screens.begin(), screens.end(),
                                      [](const Application::Screen& screen) { return screen.primary; });
    if (primary != screens.end())
        m_window->setPlacementAnchor(PlacementAnchor{primary->workArea, PopupAnchor::Center, PopupAnchor::Center});
    PopupGlass::prepare(*m_window);

    auto content = std::make_unique<Content>(*this, m_content, m_iconName);
    m_view = content.get();
    m_window->setContentView(std::make_unique<Card>(std::move(content)));
    m_window->addShortcut(NoModifier, key::Escape, [this] { finish(false); });
    if (!m_content.confirmsByPointerOnly)
        m_window->addShortcut(NoModifier, key::Return, [this] { finish(true); });
    // A prompt is never lost: whatever closes it answers no.
    m_window->onCloseRequested = [this] { finish(false); };
    m_view->setError(m_error, m_notice);
    m_view->setBusy(m_busy);
    m_window->resize({kWidth, 0});
    m_window->setFitsContentHeight(true);
    if (m_content.hasPassword)
        m_view->password->setFocus(FocusReason::Other);
    else if (m_content.hasName)
        m_view->name->setFocus(FocusReason::Other);
    // A focused button takes Space, which a user typing elsewhere presses
    // often: a guarded prompt leaves the focus for Tab to give.
    else if (!m_content.guardsInput)
        m_view->confirm->setFocus(FocusReason::Other);
    m_window->show();
    m_window->activate();
    if (m_content.guardsInput) {
        m_guarded = true;
        m_guard = m_timers ? m_timers() : std::make_unique<LoopGuardTimer>();
        m_guard->onTimeout = [this] {
            m_guarded = false;
            if (m_view)
                m_view->updateConfirm();
        };
        m_guard->start(kInputGuard);
        m_view->updateConfirm();
    }
}

void PromptDialog::finish(bool accept, bool alternative)
{
    if (!m_view || m_answered)
        return;
    if (accept && !m_view->canConfirm())
        return;
    if (accept && m_content.hasPassword) {
        std::string password = m_view->password->text();
        setBusy(true);
        passwordEntered.emit(std::move(password));
        return;
    }
    PromptAnswer answer;
    answer.accepted = accept;
    if (accept) {
        answer.name = m_view->name->text();
        answer.chosen = m_view->chosen();
        answer.remember = m_view->remember->isVisible() && m_view->remember->isChecked();
        answer.alternative = alternative && m_view->alternative->isVisible();
    }
    m_answered = true;
    close();
    answered.emit(std::move(answer));
}

void PromptDialog::showNotice(const std::string& text)
{
    m_error = text;
    m_notice = true;
    if (m_view)
        m_view->setError(text, true);
}

void PromptDialog::showError(const std::string& text)
{
    m_error = text;
    m_notice = false;
    m_busy = false;
    if (!m_view)
        return;
    m_view->password->setText({});
    m_view->setBusy(false);
    m_view->setError(text);
    m_view->password->setFocus(FocusReason::Other);
}

void PromptDialog::setBusy(bool busy)
{
    m_busy = busy;
    if (m_view)
        m_view->setBusy(busy);
}

void PromptDialog::close()
{
    if (!m_window)
        return;
    m_view = nullptr;
    // The prompt may be closing from its own event handling: the window
    // goes once that is over, off screen now.
    std::shared_ptr<Window> window(std::move(m_window));
    window->onCloseRequested = nullptr;
    window->hide();
    if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
        loop->post([window] {});
}

bool PromptDialog::isOpen() const
{
    return m_window != nullptr;
}

cutefish::ui::Window* PromptDialog::window() const
{
    return m_window.get();
}

} // namespace passwords::ui
