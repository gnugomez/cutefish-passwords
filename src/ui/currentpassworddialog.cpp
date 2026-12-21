// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/currentpassworddialog.h"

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
static constexpr double kCaptionGap = 6;

// What is about to change, the field in a card, a problem under it, then
// the buttons.
class CurrentPasswordDialog::Content : public View
{
public:
    Content(CurrentPasswordDialog& dialog)
    {
        message = addChild<Label>(dialog.m_options.message);
        message->setName("currentPassword:message");
        message->setWrap(true);
        fields = addChild<FormCard>();
        password = addPasswordRow(fields, "currentPassword:password");
        password->label()->setText(tr("Password"));
        password->setSeparatorVisible(false);
        password->field()->onTextChanged = [this] { update(); };
        password->field()->onTextEdited = [this] {
            problem->setText({});
            update();
        };
        password->field()->onAccepted = [&dialog] { dialog.accept(); };
        problem = addChild<Label>();
        problem->setName("currentPassword:problem");
        problem->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
        problem->setWrap(true);
        cancel = addChild<DialogButton>(tr("Cancel"));
        cancel->setName("currentPassword:cancel");
        cancel->onClicked = [&dialog] { dialog.reject(); };
        confirm = addChild<DialogButton>(dialog.m_options.confirmText, true);
        confirm->setName("currentPassword:confirm");
        confirm->onClicked = [&dialog] { dialog.accept(); };
        update();
    }

    void update()
    {
        confirm->setEnabled(!password->field()->text().empty());
        requestLayout();
    }

    Label* message;
    FormCard* fields;
    TextFormRow* password;
    Label* problem;
    DialogButton* cancel;
    DialogButton* confirm;

    double heightForWidth(double width) const override
    {
        double height = std::ceil(message->heightForWidth(width));
        height += kBlockSpacing + std::ceil(fields->heightForWidth(width));
        if (!problem->text().empty())
            height += kCaptionGap + std::ceil(problem->heightForWidth(width));
        return height + kBlockSpacing + std::ceil(confirm->sizeHint().height);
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
        const bool hasProblem = !problem->text().empty();
        problem->setVisible(hasProblem);
        if (hasProblem) {
            y += kCaptionGap;
            problem->setColor(ColorId::DestructiveAction);
            place(problem, std::ceil(problem->heightForWidth(width)));
        }
        y += kBlockSpacing;
        double right = width;
        for (DialogButton* button : {confirm, cancel}) {
            const SizeF size = button->sizeHint();
            right = snap(right - std::ceil(size.width), scale);
            button->setGeometry({right, y, std::ceil(size.width), size.height});
            right -= metrics::buttonSpacing;
        }
    }
};

CurrentPasswordDialog::CurrentPasswordDialog(Window* parent, Options options)
    : m_parent(parent)
    , m_options(std::move(options))
{
}

CurrentPasswordDialog::~CurrentPasswordDialog()
{
    close();
}

void CurrentPasswordDialog::show()
{
    if (isOpen())
        return;
    m_dialog = std::make_unique<DialogWindow>(m_parent, m_options.title, kDialogWidth);
    m_dialog->setCloseVisible(false);
    m_content = m_dialog->setContent<Content>(*this);
    m_dialog->window()->addShortcut(NoModifier, key::Escape, [this] { reject(); });
    m_dialog->onClosed = [this] { m_content = nullptr; };
    m_content->password->field()->setFocus(FocusReason::Other);
    m_dialog->show();
}

void CurrentPasswordDialog::showProblem(std::string text)
{
    if (!m_content)
        return;
    m_content->problem->setText(std::move(text));
    m_content->update();
    m_content->password->field()->setFocus(FocusReason::Other);
    m_content->password->field()->selectAll();
}

void CurrentPasswordDialog::accept()
{
    if (!m_content || m_content->password->field()->text().empty())
        return;
    accepted.emit(m_content->password->field()->text());
}

void CurrentPasswordDialog::reject()
{
    if (!m_content)
        return;
    close();
    rejected.emit();
}

void CurrentPasswordDialog::close()
{
    if (!m_content)
        return;
    m_content->password->field()->setText({});
    m_content = nullptr;
    m_dialog->close();
}

bool CurrentPasswordDialog::isOpen() const
{
    return m_content != nullptr;
}

Window* CurrentPasswordDialog::window() const
{
    return m_dialog ? m_dialog->window() : nullptr;
}

} // namespace passwords::ui
