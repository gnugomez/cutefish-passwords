// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/browserprompt.h"

#include "ui/detailrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/check_box.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/text_field.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>
#include <functional>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr double kDialogWidth = 380;
static constexpr double kBlockSpacing = 14;
static constexpr double kLineGap = 2;
static constexpr double kSiteSize = 17;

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

class PromptDialog::Content : public View
{
public:
    Content(PromptDialog& dialog, const PromptContent& content)
    {
        setName("prompt");
        site = addChild<Label>(content.site);
        site->setName("prompt:site");
        site->setFontSize(kSiteSize);
        site->setWeight(600);
        site->setElide(Label::Elide::Middle);
        site->setVisible(!content.site.empty());
        host = addChild<Label>(content.host);
        host->setName("prompt:host");
        host->setElide(Label::Elide::Middle);
        host->setVisible(!content.host.empty() && content.host != content.site);
        message = addChild<Label>(content.message);
        message->setName("prompt:message");
        message->setWrap(true);
        message->setWrapAnywhere(false);
        message->setVisible(!content.message.empty());
        name = addChild<TextField>(content.name);
        name->setName("prompt:name");
        name->setPlaceholder(content.namePlaceholder);
        name->setVisible(content.hasName);
        name->selectAll();
        name->onTextChanged = [this] { updateConfirm(); };
        name->onAccepted = [&dialog] { dialog.finish(true); };
        choices = addChild<Card>();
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
        remember = addChild<CheckBox>(content.rememberText);
        remember->setName("prompt:remember");
        remember->setVisible(!content.rememberText.empty());
        cancel = addChild<DialogButton>(content.cancelText.empty() ? std::string(tr("Cancel")) : content.cancelText);
        cancel->setName("prompt:cancel");
        cancel->onClicked = [&dialog] { dialog.finish(false); };
        confirm = addChild<DialogButton>(content.confirmText.empty() ? std::string(tr("Allow")) : content.confirmText, true);
        confirm->setName("prompt:confirm");
        confirm->onClicked = [&dialog] { dialog.finish(true); };
        updateConfirm();
    }

    Label* site;
    Label* host;
    Label* message;
    TextField* name;
    Card* choices;
    ButtonGroup group;
    std::vector<ChoiceRow*> rows;
    CheckBox* remember;
    DialogButton* cancel;
    DialogButton* confirm;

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
        if (name->isVisible() && name->text().find_first_not_of(" \t") == std::string::npos)
            return false;
        return rows.empty() || !chosen().empty();
    }

    void updateConfirm() { confirm->setEnabled(canConfirm()); }

    double heightForWidth(double width) const override
    {
        double height = 0;
        bool first = true;
        const auto block = [&](double blockHeight, double gap) {
            height += (first ? 0 : gap) + blockHeight;
            first = false;
        };
        if (site->isVisible())
            block(std::ceil(site->sizeHint().height), 0);
        if (host->isVisible())
            block(std::ceil(host->sizeHint().height), kLineGap);
        if (message->isVisible())
            block(std::ceil(message->heightForWidth(width)), kBlockSpacing / 2);
        if (name->isVisible())
            block(std::ceil(name->sizeHint().height), kBlockSpacing);
        if (choices->isVisible())
            block(std::ceil(choices->heightForWidth(width)), kBlockSpacing);
        if (remember->isVisible())
            block(std::ceil(remember->sizeHint().height), kBlockSpacing);
        block(std::ceil(confirm->sizeHint().height), kBlockSpacing + 4);
        return height;
    }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = geometry().width;
        double y = 0;
        bool first = true;
        const auto place = [&](View* view, double height, double gap) {
            y += first ? 0 : gap;
            first = false;
            view->setGeometry({0, snap(y, scale), width, height});
            y += height;
        };
        site->setColor(ColorId::Text);
        host->setColor(ColorId::DisabledText);
        message->setColor(ColorId::Text);
        if (site->isVisible())
            place(site, std::ceil(site->sizeHint().height), 0);
        if (host->isVisible())
            place(host, std::ceil(host->sizeHint().height), kLineGap);
        if (message->isVisible())
            place(message, std::ceil(message->heightForWidth(width)), kBlockSpacing / 2);
        if (name->isVisible())
            place(name, std::ceil(name->sizeHint().height), kBlockSpacing);
        if (choices->isVisible())
            place(choices, std::ceil(choices->heightForWidth(width)), kBlockSpacing);
        if (remember->isVisible()) {
            const SizeF box = remember->sizeHint();
            y += kBlockSpacing;
            remember->setGeometry({0, snap(y, scale), std::min(width, std::ceil(box.width)), std::ceil(box.height)});
            y += std::ceil(box.height);
        }
        y += kBlockSpacing + 4;
        double right = width;
        for (DialogButton* button : {confirm, cancel}) {
            const SizeF size = button->sizeHint();
            right = snap(right - std::ceil(size.width), scale);
            button->setGeometry({right, snap(y, scale), std::ceil(size.width), size.height});
            right -= metrics::buttonSpacing;
        }
    }
};

PromptDialog::PromptDialog(PromptContent content)
    : m_content(std::move(content))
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
    m_dialog = std::make_unique<DialogWindow>(nullptr, m_content.title, kDialogWidth);
    m_view = m_dialog->setContent<Content>(*this, m_content);
    Window* window = m_dialog->window();
    window->setBackgroundColor(ColorId::Background);
    // Over the browser that asked, which keeps the focus otherwise.
    window->setAlwaysOnTop(true);
    window->addShortcut(NoModifier, key::Escape, [this] { finish(false); });
    m_dialog->onClosed = [this] {
        keepState();
        m_view = nullptr;
        if (!m_answered) {
            m_answered = true;
            answered.emit(PromptAnswer{});
        }
    };
    if (m_content.hasName)
        m_view->name->setFocus(FocusReason::Other);
    else
        m_view->cancel->setFocus(FocusReason::Other);
    m_dialog->show();
    window->activate();
}

void PromptDialog::present()
{
    if (m_answered)
        return;
    if (isOpen()) {
        keepState();
        // A new window maps focused, where an old one may not take it back.
        std::unique_ptr<DialogWindow> old = std::move(m_dialog);
        old->onClosed = nullptr;
        m_view = nullptr;
        old->close();
    }
    show();
}

void PromptDialog::keepState()
{
    if (!m_view)
        return;
    m_content.name = m_view->name->text();
    for (size_t i = 0; i < m_view->rows.size() && i < m_content.choices.size(); ++i)
        m_content.choices[i].checked = m_view->rows[i]->toggle->isChecked();
}

void PromptDialog::finish(bool accept)
{
    if (!m_view || m_answered)
        return;
    if (accept && !m_view->canConfirm())
        return;
    PromptAnswer answer;
    answer.accepted = accept;
    if (accept) {
        answer.name = m_view->name->text();
        answer.chosen = m_view->chosen();
        answer.remember = m_view->remember->isVisible() && m_view->remember->isChecked();
    }
    m_answered = true;
    close();
    answered.emit(std::move(answer));
}

void PromptDialog::close()
{
    if (!m_dialog)
        return;
    keepState();
    m_view = nullptr;
    if (m_dialog->window()) {
        m_dialog->onClosed = nullptr;
        m_dialog->close();
    }
}

bool PromptDialog::isOpen() const
{
    return m_dialog && m_dialog->window();
}

cutefish::ui::Window* PromptDialog::window() const
{
    return m_dialog ? m_dialog->window() : nullptr;
}

} // namespace passwords::ui
