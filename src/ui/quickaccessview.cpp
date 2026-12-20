// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/quickaccessview.h"

#include "ui/style.h"
#include "ui/detailrows.h"
#include "ui/unlockform.h"
#include "ui/widgets.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/progress_bar.h"
#include "ui/search_field.h"
#include "ui/text_field.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

// The search field keeps the header's distance from the popup's edges.
static constexpr double kMargin = 10;
// The rows and their highlight keep a menu's margin, so the highlight's
// radius is the popup's less it.
static constexpr double kRowMargin = 5;
static constexpr double kRowHeight = 44;
static constexpr double kTile = 28;
static constexpr double kListGap = 6;
// The popup's name with New Password and Open Passwords at its end.
static constexpr double kTitleHeight = 34;
// Over the rows while they are not a search's results.
static constexpr double kSectionHeight = 22;
static constexpr double kHintsHeight = 30;
static constexpr double kHintSpacing = 10;
static constexpr double kHintKeyGap = 4;
static constexpr double kFormPadding = 16;
static constexpr double kFormGap = 10;
static constexpr double kStatusHeight = 20;
static constexpr double kBusySize = 16;

static double rowRadius()
{
    return Theme::current().windowRadius - kRowMargin;
}

static double smallFontSize()
{
    return std::max(1.0, Theme::current().fontSize() - 1);
}

// One result: its tile, its title and its subtitle, lit while selected.
class QuickAccessRow : public View
{
public:
    QuickAccessRow(QuickAccessView& view, size_t index, const EntryRow& row)
        : m_view(view)
        , m_index(index)
    {
        setName("quick:row:" + std::to_string(index));
        setTracksHover(true);
        m_tile = addChild<LetterTile>(kTile);
        m_tile->setText(row.title);
        m_title = addChild<Label>(row.title.empty() ? std::string(tr("Untitled")) : row.title);
        m_title->setElide(Label::Elide::Right);
        m_subtitle = addChild<Label>(row.subtitle);
        m_subtitle->setFontSize(smallFontSize());
        m_subtitle->setElide(Label::Elide::Right);
        m_subtitle->setVisible(!row.subtitle.empty());
    }

    void setSelected(bool selected)
    {
        if (selected == m_selected)
            return;
        m_selected = selected;
        m_tile->setSelected(selected);
        requestLayout();
        requestPaint();
    }

    bool acceptsPointer() const override { return true; }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double height = geometry().height;
        const double x = kMargin - kRowMargin;
        m_tile->setGeometry({x, snap((height - kTile) / 2, scale), kTile, kTile});
        const double textX = x + kTile + Theme::current().mediumSpacing;
        const double textWidth = std::max(0.0, geometry().width - textX - (kMargin - kRowMargin));
        const double titleHeight = std::ceil(m_title->sizeHint().height);
        const double subtitleHeight = m_subtitle->isVisible() ? std::ceil(m_subtitle->sizeHint().height) : 0;
        const double top = snap((height - titleHeight - subtitleHeight) / 2, scale);
        m_title->setColor(m_selected ? ColorRecipe(ColorId::HighlightedText) : ColorRecipe(ColorId::Text));
        m_subtitle->setColor(m_selected ? ColorRecipe(withAlpha(ColorId::HighlightedText, 0.8))
                                        : ColorRecipe(ColorId::DisabledText));
        m_title->setGeometry({textX, top, textWidth, titleHeight});
        m_subtitle->setGeometry({textX, top + titleHeight, textWidth, subtitleHeight});
    }

    void paint(Painter& painter) override
    {
        if (m_selected)
            painter.drawRoundedRect(localRect(), {rowRadius(), 0, themeCorners()}, color(ColorId::MenuHighlight));
    }

    void hoverChanged() override
    {
        if (isHovered())
            m_view.setSelectedIndex(m_index);
    }

    void pointerPress(const PointerEvent& event) override { m_pressed = event.button == MouseButton::Left; }

    void pointerRelease(const PointerEvent& event) override
    {
        if (m_pressed && localRect().contains(event.position))
            m_view.rowClicked(m_index);
        m_pressed = false;
    }

private:
    QuickAccessView& m_view;
    size_t m_index;
    bool m_selected = false;
    bool m_pressed = false;
    LetterTile* m_tile;
    Label* m_title;
    Label* m_subtitle;
};

// A key and what it does to the selected entry, which a click does too.
class QuickAccessView::Hint : public View
{
public:
    explicit Hint(std::string name)
    {
        setName(std::move(name));
        key = addChild<Label>();
        key->setFontSize(smallFontSize());
        key->setWeight(600);
        text = addChild<Label>();
        text->setFontSize(smallFontSize());
    }

    Label* key;
    Label* text;
    std::function<void()> onClicked;

    SizeF sizeHint() const override
    {
        const SizeF keySize = key->sizeHint();
        const SizeF textSize = text->sizeHint();
        return {std::ceil(keySize.width) + kHintKeyGap + std::ceil(textSize.width),
                std::ceil(std::max(keySize.height, textSize.height))};
    }

    bool acceptsPointer() const override { return true; }
    CursorShape cursorShape() const override { return CursorShape::Pointer; }

protected:
    void layout() override
    {
        const double keyWidth = std::ceil(key->sizeHint().width);
        // Faint while the selected entry has nothing for it.
        const ColorRecipe color = isEnabled() ? ColorRecipe(ColorId::DisabledText)
                                              : ColorRecipe(withAlpha(ColorId::DisabledText, 0.45));
        key->setColor(color);
        text->setColor(color);
        key->setGeometry({0, 0, keyWidth, geometry().height});
        text->setGeometry({keyWidth + kHintKeyGap, 0, std::max(0.0, geometry().width - keyWidth - kHintKeyGap),
                           geometry().height});
    }

    void pointerPress(const PointerEvent& event) override { m_pressed = event.button == MouseButton::Left; }

    void pointerRelease(const PointerEvent& event) override
    {
        if (m_pressed && localRect().contains(event.position) && onClicked)
            onClicked();
        m_pressed = false;
    }

private:
    bool m_pressed = false;
};

// The search field, which hands the list's keys to the popup before it
// would take Return itself.
class QuickAccessView::SearchBox : public SearchField
{
public:
    explicit SearchBox(QuickAccessView& view)
        : m_view(view)
    {
    }

protected:
    bool keyPress(const KeyEvent& event) override
    {
        if (m_view.searchKey(event))
            return true;
        return SearchField::keyPress(event);
    }

private:
    QuickAccessView& m_view;
};

QuickAccessView::QuickAccessView()
{
    setName("quick");
    m_title = addChild<Label>();
    m_title->setName("quick:title");
    m_title->setWeight(700);
    m_title->setElide(Label::Elide::Right);
    m_add = addChild<GlyphButton>("add");
    m_add->setName("quick:add");
    m_add->onClicked = [this] {
        newEntryRequested.emit();
        closeRequested.emit();
    };
    m_window = addChild<GlyphButton>("window");
    m_window->setName("quick:window");
    m_window->onClicked = [this] {
        openApplicationRequested.emit();
        closeRequested.emit();
    };
    m_section = addChild<Label>();
    m_section->setName("quick:section");
    m_section->setWeight(600);
    m_section->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
    m_section->setElide(Label::Elide::Right);
    m_search = addChild<SearchBox>(*this);
    m_search->setName("quick:search");
    m_search->setIconMetrics(8, 4, 4);
    m_search->onTextChanged = [this] {
        if (!m_settingSearch)
            searchTextChanged.emit(m_search->text());
    };
    m_empty = addChild<Label>();
    m_empty->setName("quick:empty");
    m_empty->setTextAlignment(Label::TextAlignment::Center);
    m_hintPassword = addChild<Hint>("quick:hint:password");
    m_hintPassword->onClicked = [this] { act(copyPasswordRequested); };
    m_hintUserName = addChild<Hint>("quick:hint:userName");
    m_hintUserName->onClicked = [this] { act(copyUserNameRequested); };
    m_hintCode = addChild<Hint>("quick:hint:code");
    m_hintCode->onClicked = [this] { act(copyVerificationCodeRequested); };
    m_hintOpen = addChild<Hint>("quick:hint:open");
    m_hintOpen->onClicked = [this] { act(showEntryRequested); };

    m_name = addChild<Label>();
    m_name->setName("quick:name");
    m_name->setWeight(600);
    m_name->setTextAlignment(Label::TextAlignment::Center);
    m_name->setElide(Label::Elide::Middle);
    m_form = std::make_unique<UnlockForm>(*this, "quick");
    m_form->onSubmit = [this](const std::string& password) { unlockRequested.emit(password); };
    m_form->onStateChanged = [this] { updateState(); };

    m_noDatabase = addChild<Label>();
    m_noDatabase->setName("quick:noDatabase");
    m_noDatabase->setWrap(true);
    m_openApp = addChild<DialogButton>(std::string(), true);
    m_openApp->setName("quick:openApp");
    m_openApp->onClicked = [this] {
        openApplicationRequested.emit();
        closeRequested.emit();
    };

    retranslate();
    updateState();
}

QuickAccessView::~QuickAccessView() = default;

void QuickAccessView::setState(State state)
{
    if (state == m_state)
        return;
    m_state = state;
    updateState();
    focus();
}

void QuickAccessView::setRows(std::vector<EntryRow> rows)
{
    if (rows.size() > maximumRows)
        rows.resize(maximumRows);
    m_rows = std::move(rows);
    m_selected = m_rows.empty() ? std::nullopt : std::optional<size_t>(0);
    rebuildRows();
}

void QuickAccessView::setSectionTitle(std::string title)
{
    m_section->setText(std::move(title));
    updateState();
}

const std::string& QuickAccessView::sectionTitle() const
{
    return m_section->text();
}

void QuickAccessView::setSelectedIndex(size_t index)
{
    if (index >= m_rows.size() || m_selected == index)
        return;
    m_selected = index;
    for (size_t i = 0; i < m_rowViews.size(); ++i)
        m_rowViews[i]->setSelected(i == index);
    updateHints();
}

void QuickAccessView::setDatabaseName(std::string name)
{
    m_name->setText(std::move(name));
    requestLayout();
}

void QuickAccessView::setCommandKeys(bool commandKeys)
{
    m_commandKeys = commandKeys;
    retranslate();
}

const std::string& QuickAccessView::searchText() const
{
    return m_search->text();
}

void QuickAccessView::prepare()
{
    m_settingSearch = true;
    m_search->setText({});
    m_settingSearch = false;
    if (!m_form->isBusy())
        m_form->reset();
    if (!m_rows.empty())
        setSelectedIndex(0);
    focus();
}

void QuickAccessView::focus()
{
    switch (m_state) {
    case State::Unlocked:
        m_search->setFocus(FocusReason::Other);
        break;
    case State::Locked:
        m_form->focus();
        break;
    case State::NoDatabase:
        m_openApp->setFocus(FocusReason::Other);
        break;
    }
}

void QuickAccessView::setBusy(bool busy)
{
    m_form->setBusy(busy);
}

bool QuickAccessView::isBusy() const
{
    return m_form->isBusy();
}

void QuickAccessView::showError(std::string message)
{
    m_form->showError(std::move(message));
}

void QuickAccessView::showNotice(std::string message)
{
    if (message.empty())
        m_form->clearNotice();
    else
        m_form->showNotice(std::move(message));
}

void QuickAccessView::retranslate()
{
    m_title->setText(tr("Passwords"));
    m_add->setToolTip(tr("New Password"));
    m_window->setToolTip(tr("Open Passwords"));
    m_search->setPlaceholder(tr("Search"));
    m_empty->setText(tr("No Results"));
    const std::string control = m_commandKeys ? "\u2318" : std::string(tr("Ctrl+"));
    const std::string enter = tr("Enter");
    m_hintPassword->key->setText(enter);
    m_hintPassword->text->setText(tr("Password"));
    m_hintUserName->key->setText(control + "B");
    m_hintUserName->text->setText(tr("User Name"));
    m_hintCode->key->setText(control + "T");
    m_hintCode->text->setText(tr("Code"));
    m_hintOpen->key->setText(control + enter);
    m_hintOpen->text->setText(tr("Show"));
    m_form->retranslate();
    m_noDatabase->setText(tr("Passwords has no database yet."));
    m_openApp->setText(tr("Open Passwords"));
    for (QuickAccessRow* row : m_rowViews)
        row->requestLayout();
    requestLayout();
}

bool QuickAccessView::searchKey(const KeyEvent& event)
{
    const uint32_t modifiers = event.modifiers & (ControlModifier | AltModifier | SuperModifier | ShiftModifier);
    switch (event.key) {
    case key::Up:
    case key::Down:
        if (modifiers != NoModifier || m_rows.empty())
            return modifiers == NoModifier;
        if (!m_selected)
            setSelectedIndex(0);
        else if (event.key == key::Down)
            setSelectedIndex(std::min(m_rows.size() - 1, *m_selected + 1));
        else
            setSelectedIndex(*m_selected == 0 ? 0 : *m_selected - 1);
        return true;
    case key::Return:
    case key::KeypadEnter:
        if (modifiers == NoModifier)
            act(copyPasswordRequested);
        else if (modifiers == ControlModifier)
            act(showEntryRequested);
        return true;
    case key::Escape:
        if (modifiers != NoModifier)
            return false;
        closeRequested.emit();
        return true;
    default:
        break;
    }
    if (modifiers == ControlModifier && event.key == key::letter('b')) {
        act(copyUserNameRequested);
        return true;
    }
    if (modifiers == ControlModifier && event.key == key::letter('t')) {
        act(copyVerificationCodeRequested);
        return true;
    }
    return false;
}

void QuickAccessView::act(cutefish::base::Signal<model::Uuid>& signal)
{
    if (m_state != State::Unlocked || !m_selected || *m_selected >= m_rows.size())
        return;
    const EntryRow& row = m_rows[*m_selected];
    if (&signal == &copyUserNameRequested && !row.hasUserName)
        return;
    if (&signal == &copyVerificationCodeRequested && !row.hasVerificationCode)
        return;
    const model::Uuid uuid = row.uuid;
    signal.emit(uuid);
    closeRequested.emit();
}

void QuickAccessView::rowClicked(size_t index)
{
    setSelectedIndex(index);
    act(copyPasswordRequested);
}

void QuickAccessView::rebuildRows()
{
    // A row's own click may be what changed the rows.
    std::vector<std::shared_ptr<View>> old;
    for (QuickAccessRow* row : m_rowViews)
        old.push_back(takeChild(row));
    if (!old.empty()) {
        if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
            loop->post([old = std::move(old)] {});
    }
    m_rowViews.clear();
    for (size_t i = 0; i < m_rows.size(); ++i) {
        QuickAccessRow* row = addChild<QuickAccessRow>(*this, i, m_rows[i]);
        row->setSelected(m_selected == i);
        row->setVisible(m_state == State::Unlocked);
        m_rowViews.push_back(row);
    }
    updateState();
}

void QuickAccessView::updateState()
{
    const bool unlocked = m_state == State::Unlocked;
    const bool locked = m_state == State::Locked;
    const bool none = m_state == State::NoDatabase;
    m_search->setVisible(unlocked);
    m_title->setVisible(unlocked);
    m_add->setVisible(unlocked);
    m_window->setVisible(unlocked);
    m_section->setVisible(unlocked && !m_section->text().empty() && !m_rows.empty());
    for (QuickAccessRow* row : m_rowViews)
        row->setVisible(unlocked);
    m_empty->setVisible(unlocked && m_rows.empty());
    m_name->setVisible(locked && !m_name->text().empty());
    m_form->password()->setVisible(locked);
    m_form->submit()->setVisible(locked);
    m_form->error()->setVisible(locked && !m_form->error()->text().empty() && !m_form->isBusy());
    m_form->busy()->setVisible(locked && m_form->isBusy());
    m_noDatabase->setVisible(none);
    m_openApp->setVisible(none);
    updateHints();
    requestLayout();
}

void QuickAccessView::updateHints()
{
    const bool unlocked = m_state == State::Unlocked;
    const EntryRow* row = m_selected && *m_selected < m_rows.size() ? &m_rows[*m_selected] : nullptr;
    m_hintPassword->setVisible(unlocked);
    m_hintOpen->setVisible(unlocked);
    m_hintUserName->setVisible(unlocked);
    m_hintCode->setVisible(unlocked);
    m_hintPassword->setEnabled(row != nullptr);
    m_hintOpen->setEnabled(row != nullptr);
    m_hintUserName->setEnabled(row && row->hasUserName);
    m_hintCode->setEnabled(row && row->hasVerificationCode);
    for (Hint* hint : {m_hintPassword, m_hintUserName, m_hintCode, m_hintOpen})
        hint->requestLayout();
}

double QuickAccessView::listTop() const
{
    return kTitleHeight + metrics::searchHeight + kListGap + (m_section->isVisible() ? kSectionHeight : 0);
}

double QuickAccessView::listHeight() const
{
    return std::max<size_t>(1, m_rows.size()) * kRowHeight;
}

SizeF QuickAccessView::sizeHint() const
{
    return {width, heightForWidth(width)};
}

double QuickAccessView::heightForWidth(double width) const
{
    const double inner = std::max(1.0, width - 2 * kFormPadding);
    switch (m_state) {
    case State::Unlocked:
        return listTop() + listHeight() + kRowMargin + kHintsHeight;
    case State::Locked: {
        double height = kFormPadding;
        if (m_name->isVisible())
            height += std::ceil(m_name->sizeHint().height) + kFormGap;
        height += std::ceil(m_form->password()->sizeHint().height) + kStatusHeight
                  + std::ceil(m_form->submit()->sizeHint().height);
        return height + kFormPadding;
    }
    case State::NoDatabase: {
        const double button = std::ceil(m_openApp->sizeHint().width);
        const double text = std::ceil(m_noDatabase->heightForWidth(std::max(1.0, inner - button - metrics::rowSpacing)));
        return kFormPadding + std::max(text, std::ceil(m_openApp->sizeHint().height)) + kFormPadding;
    }
    }
    return 0;
}

void QuickAccessView::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    if (m_state == State::Unlocked) {
        const double margin = snap(kMargin, scale);
        const double rowMargin = snap(kRowMargin, scale);
        // The title's capitals and the buttons' glyphs share a middle.
        const double middle = snap(kTitleHeight / 2 + 1, scale);
        const double button = metrics::glyphButton;
        double right = width - margin + glyphInset();
        for (GlyphButton* glyph : {m_window, m_add}) {
            right -= button;
            glyph->setGeometry({snap(right, scale), snap(middle - button / 2, scale), button, button});
        }
        const double titleX = margin + 4;
        const double titleBaseline = snap(middle + m_title->capHeight() / 2, scale);
        m_title->setColor(ColorId::Text);
        m_title->setGeometry({titleX, titleBaseline - m_title->baselineOffset(),
                              std::max(0.0, right - metrics::rowSpacing - titleX), m_title->sizeHint().height});
        m_search->setGeometry({margin, kTitleHeight, std::max(0.0, width - 2 * margin), metrics::searchHeight});
        double y = snap(kTitleHeight + metrics::searchHeight + kListGap, scale);
        if (m_section->isVisible()) {
            const double sectionHeight = std::ceil(m_section->sizeHint().height);
            m_section->setColor(ColorId::DisabledText);
            m_section->setGeometry({titleX, y + snap((kSectionHeight - sectionHeight) / 2, scale),
                                    std::max(0.0, width - 2 * titleX), sectionHeight});
            y += kSectionHeight;
        }
        for (QuickAccessRow* row : m_rowViews) {
            row->setGeometry({rowMargin, y, std::max(0.0, width - 2 * rowMargin), kRowHeight});
            y += kRowHeight;
        }
        const double emptyHeight = std::ceil(m_empty->sizeHint().height);
        m_empty->setColor(ColorId::DisabledText);
        m_empty->setGeometry({kMargin, y + snap((kRowHeight - emptyHeight) / 2, scale),
                              std::max(0.0, width - 2 * kMargin), emptyHeight});
        if (m_rows.empty())
            y += kRowHeight;
        y = snap(y + kRowMargin, scale);
        // Spread across the width; those that no longer fit drop from the end.
        const Hint* hints[] = {m_hintPassword, m_hintUserName, m_hintCode, m_hintOpen};
        const double available = std::max(0.0, width - 2 * kMargin);
        size_t shown = std::size(hints);
        double used = 0;
        for (;;) {
            used = 0;
            for (size_t i = 0; i < shown; ++i)
                used += hints[i]->sizeHint().width;
            if (shown <= 1 || used + kHintSpacing * double(shown - 1) <= available)
                break;
            --shown;
        }
        const double gap = shown > 1 ? std::max(kHintSpacing, (available - used) / double(shown - 1)) : 0;
        double x = kMargin;
        for (size_t i = 0; i < std::size(hints); ++i) {
            Hint* hint = const_cast<Hint*>(hints[i]);
            const SizeF size = hint->sizeHint();
            hint->setVisible(i < shown);
            hint->setGeometry({std::floor(x * scale) / scale, y + snap((kHintsHeight - size.height) / 2, scale), size.width,
                               size.height});
            x += size.width + gap;
        }
        return;
    }
    const double inner = std::max(0.0, width - 2 * kFormPadding);
    if (m_state == State::Locked) {
        double y = kFormPadding;
        if (m_name->isVisible()) {
            const double height = std::ceil(m_name->sizeHint().height);
            m_name->setColor(ColorId::Text);
            m_name->setGeometry({kFormPadding, y, inner, height});
            y += height + kFormGap;
        }
        TextField* password = m_form->password();
        const double fieldHeight = std::ceil(password->sizeHint().height);
        password->setGeometry({kFormPadding, y, inner, fieldHeight});
        y += fieldHeight;
        const double errorHeight = std::ceil(m_form->error()->sizeHint().height);
        m_form->error()->setGeometry({kFormPadding, y + snap((kStatusHeight - errorHeight) / 2, scale), inner,
                                      errorHeight});
        m_form->busy()->setGeometry({snap((width - kBusySize) / 2, scale),
                                     y + snap((kStatusHeight - kBusySize) / 2, scale), kBusySize, kBusySize});
        y += kStatusHeight;
        m_form->submit()->setGeometry({kFormPadding, y, inner, std::ceil(m_form->submit()->sizeHint().height)});
        return;
    }
    const SizeF button = m_openApp->sizeHint();
    const double buttonWidth = std::ceil(button.width);
    const double height = geometry().height;
    m_openApp->setGeometry({snap(width - kFormPadding - buttonWidth, scale), snap((height - button.height) / 2, scale),
                            buttonWidth, button.height});
    const double textWidth = std::max(0.0, inner - buttonWidth - metrics::rowSpacing);
    const double textHeight = std::ceil(m_noDatabase->heightForWidth(std::max(1.0, textWidth)));
    m_noDatabase->setColor(ColorId::Text);
    m_noDatabase->setGeometry({kFormPadding, snap((height - textHeight) / 2, scale), textWidth, textHeight});
}

void QuickAccessView::paint(Painter& painter)
{
    if (m_state != State::Unlocked)
        return;
    const double y = listTop() + listHeight() + kRowMargin;
    const double pixel = 1 / painter.scale();
    painter.drawHorizontalLine(kMargin, y - pixel, std::max(0.0, geometry().width - 2 * kMargin),
                               color(ColorId::MenuSeparator));
}

bool QuickAccessView::keyPress(const KeyEvent& event)
{
    if (event.key == key::Escape && event.modifiers == NoModifier) {
        closeRequested.emit();
        return true;
    }
    return false;
}

} // namespace passwords::ui
