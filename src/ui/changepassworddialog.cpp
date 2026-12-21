// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/changepassworddialog.h"

#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/text_field.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr double kDialogWidth = 400;
static constexpr double kBlockSpacing = 16;
static constexpr double kFieldGap = 8;
static constexpr double kCaptionGap = 6;

static double smallFontSize()
{
    return std::max(1.0, Theme::current().fontSize() - 1);
}

static TextFormRow* passwordRow(FormCard* card, const std::string& name)
{
    auto* row = card->addChild<TextFormRow>(std::string());
    row->field()->setName(name);
    row->field()->setEchoMode(TextField::EchoMode::Password);
    row->field()->setInputPurpose(TextPurpose::Password);
    // Shown, a password still copies nowhere: no clipboard, no selection.
    row->field()->setSecret(true);
    return row;
}

// What the dialog asks, the three fields in one card, the strength and
// what keeps the password from being changed, then the buttons.
class ChangePasswordDialog::Content : public View
{
public:
    Content(ChangePasswordDialog& dialog)
        : m_dialog(dialog)
    {
        const Options& options = dialog.m_options;
        message = addChild<Label>(options.asksCurrent
                                      ? tr("Type the password the database opens with now, then the new one.")
                                      : tr("The database has no password now. The new one will be needed together "
                                           "with what opens it now."));
        message->setName("changePassword:message");
        message->setWrap(true);
        fields = addChild<FormCard>();
        current = passwordRow(fields, "changePassword:current");
        current->label()->setText(tr("Current"));
        current->setVisible(options.asksCurrent);
        current->field()->onTextChanged = [this] { update(); };
        current->field()->onAccepted = [this] { password->field()->setFocus(FocusReason::Keyboard); };
        password = passwordRow(fields, "changePassword:password");
        password->label()->setText(tr("New"));
        password->field()->onTextChanged = [this] { update(); };
        password->field()->onAccepted = [this] { confirm->field()->setFocus(FocusReason::Keyboard); };
        reveal = password->addTrailing("reveal");
        reveal->setName("changePassword:reveal");
        reveal->onClicked = [this] { setRevealed(!m_revealed); };
        confirm = passwordRow(fields, "changePassword:confirm");
        confirm->label()->setText(tr("Repeat"));
        confirm->setSeparatorVisible(false);
        confirm->field()->onTextChanged = [this] { update(); };
        confirm->field()->onAccepted = [&dialog] { dialog.accept(); };
        strength = addChild<StrengthBar>();
        strength->setName("changePassword:strength");
        strengthLabel = addChild<Label>();
        strengthLabel->setName("changePassword:strengthLabel");
        strengthLabel->setFontSize(smallFontSize());
        problem = addChild<Label>();
        problem->setName("changePassword:problem");
        problem->setFontSize(smallFontSize());
        problem->setWrap(true);
        note = addChild<Label>(options.allowsEmpty
                                   ? tr("Leave the new password empty to open the database without one, with what "
                                        "else opens it now.")
                                   : tr("Nobody can recover the database without this password: keep it somewhere "
                                        "safe."));
        note->setName("changePassword:note");
        note->setFontSize(smallFontSize());
        note->setWrap(true);
        cancel = addChild<DialogButton>(tr("Cancel"));
        cancel->setName("changePassword:cancel");
        cancel->onClicked = [&dialog] { dialog.reject(); };
        change = addChild<DialogButton>(tr("Change Password"), true);
        change->setName("changePassword:change");
        change->onClicked = [&dialog] { dialog.accept(); };
        setRevealed(false);
        update();
    }

    // What keeps the new password from being taken, in the order the user
    // meets it; empty when nothing does.
    std::string blocker() const
    {
        const std::string& text = password->field()->text();
        if (!confirm->field()->text().empty() && confirm->field()->text() != text)
            return tr("The passwords are not the same.");
        return {};
    }

    bool isAcceptable() const
    {
        const std::string& text = password->field()->text();
        if (text != confirm->field()->text())
            return false;
        return !text.empty() || m_dialog.m_options.allowsEmpty;
    }

    void setRevealed(bool revealed)
    {
        m_revealed = revealed;
        for (TextFormRow* row : {current, password, confirm}) {
            row->field()->setEchoMode(revealed ? TextField::EchoMode::Normal : TextField::EchoMode::Password);
            row->field()->setFontFamily(revealed ? monospaceFamily() : std::string());
            row->requestLayout();
        }
        reveal->setGlyph(revealed ? "conceal" : "reveal");
        reveal->setToolTip(revealed ? tr("Hide") : tr("Show"));
    }

    void showProblem(std::string text)
    {
        m_shownProblem = std::move(text);
        update();
    }

    void update()
    {
        const std::string& text = password->field()->text();
        const bool rated = m_dialog.strengthOf && !text.empty();
        const int level = rated ? m_dialog.strengthOf(text) : 0;
        strength->setLevel(level, !rated);
        strengthLabel->setText(rated ? strengthLevelText(level) : std::string());
        const std::string mismatch = blocker();
        problem->setText(!mismatch.empty() ? mismatch : m_shownProblem);
        change->setEnabled(isAcceptable() && !m_dialog.m_busy);
        requestLayout();
    }

    // A change of a field clears a problem the caller showed.
    void edited()
    {
        m_shownProblem.clear();
        update();
    }

    Label* message;
    FormCard* fields;
    TextFormRow* current;
    TextFormRow* password;
    GlyphButton* reveal;
    TextFormRow* confirm;
    StrengthBar* strength;
    Label* strengthLabel;
    Label* problem;
    Label* note;
    DialogButton* cancel;
    DialogButton* change;

    double heightForWidth(double width) const override
    {
        double height = std::ceil(message->heightForWidth(width));
        height += kBlockSpacing + std::ceil(fields->heightForWidth(width));
        height += kFieldGap + StrengthBar::kHeight + kCaptionGap + problemHeight(width);
        height += kCaptionGap + std::ceil(note->heightForWidth(width));
        return height + kBlockSpacing + std::ceil(change->sizeHint().height);
    }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = geometry().width;
        double y = 0;
        const auto place = [&](View* view, double height) {
            view->setGeometry({0, y, width, height});
            y += height;
        };
        message->setColor(ColorId::Text);
        place(message, std::ceil(message->heightForWidth(width)));
        y += kBlockSpacing;
        place(fields, std::ceil(fields->heightForWidth(width)));
        y += kFieldGap;
        place(strength, StrengthBar::kHeight);
        y += kCaptionGap;
        // The problem takes the strength's line while there is one.
        const bool hasProblem = !problem->text().empty();
        strengthLabel->setVisible(!hasProblem);
        problem->setVisible(hasProblem);
        problem->setColor(ColorId::DestructiveAction);
        strengthLabel->setColor(ColorId::DisabledText);
        const double line = problemHeight(width);
        problem->setGeometry({0, y, width, line});
        strengthLabel->setGeometry({0, y, width, std::ceil(strengthLabel->sizeHint().height)});
        y += line + kCaptionGap;
        note->setColor(ColorId::DisabledText);
        place(note, std::ceil(note->heightForWidth(width)));
        y += kBlockSpacing;
        double right = width;
        for (DialogButton* button : {change, cancel}) {
            const SizeF size = button->sizeHint();
            right = snap(right - std::ceil(size.width), scale);
            button->setGeometry({right, y, std::ceil(size.width), size.height});
            right -= metrics::buttonSpacing;
        }
    }

private:
    double problemHeight(double width) const
    {
        const double line = std::ceil(strengthLabel->sizeHint().height);
        if (problem->text().empty())
            return line;
        return std::max(line, std::ceil(problem->heightForWidth(width)));
    }

    ChangePasswordDialog& m_dialog;
    bool m_revealed = false;
    std::string m_shownProblem;
};

ChangePasswordDialog::ChangePasswordDialog(Window* parent, Options options)
    : m_parent(parent)
    , m_options(options)
{
}

ChangePasswordDialog::~ChangePasswordDialog() = default;

void ChangePasswordDialog::show()
{
    if (isOpen())
        return;
    m_dialog = std::make_unique<DialogWindow>(m_parent, tr("Change Password"), kDialogWidth);
    m_dialog->setCloseVisible(false);
    m_content = m_dialog->setContent<Content>(*this);
    for (TextFormRow* row : {m_content->current, m_content->password, m_content->confirm}) {
        row->field()->onTextEdited = [this] {
            if (m_content)
                m_content->edited();
        };
    }
    m_dialog->window()->addShortcut(NoModifier, key::Escape, [this] { reject(); });
    m_dialog->onClosed = [this] { m_content = nullptr; };
    (m_options.asksCurrent ? m_content->current : m_content->password)->field()->setFocus(FocusReason::Other);
    m_dialog->show();
}

void ChangePasswordDialog::showProblem(std::string text, bool current)
{
    if (!m_content)
        return;
    m_content->showProblem(std::move(text));
    if (current && m_content->current->isVisible()) {
        m_content->current->field()->setFocus(FocusReason::Other);
        m_content->current->field()->selectAll();
    }
}

void ChangePasswordDialog::setBusy(bool busy)
{
    m_busy = busy;
    if (!m_content)
        return;
    for (TextFormRow* row : {m_content->current, m_content->password, m_content->confirm})
        row->field()->setEnabled(!busy);
    m_content->reveal->setEnabled(!busy);
    m_content->cancel->setEnabled(!busy);
    m_content->update();
}

void ChangePasswordDialog::accept()
{
    if (!m_content || m_busy || !m_content->isAcceptable())
        return;
    accepted.emit(m_content->current->isVisible() ? m_content->current->field()->text() : std::string(),
                  m_content->password->field()->text());
}

void ChangePasswordDialog::reject()
{
    if (!m_content || m_busy)
        return;
    close();
    rejected.emit();
}

void ChangePasswordDialog::close()
{
    if (!m_content)
        return;
    for (TextFormRow* row : {m_content->current, m_content->password, m_content->confirm})
        row->field()->setText({});
    m_content = nullptr;
    m_dialog->close();
}

bool ChangePasswordDialog::isOpen() const
{
    return m_content != nullptr;
}

Window* ChangePasswordDialog::window() const
{
    return m_dialog ? m_dialog->window() : nullptr;
}

} // namespace passwords::ui
