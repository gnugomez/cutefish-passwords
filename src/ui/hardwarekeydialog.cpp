// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/hardwarekeydialog.h"

#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/row_combo_box.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr double kDialogWidth = 400;
static constexpr double kBlockSpacing = 16;
static constexpr double kNoteSpacing = 8;

enum Answer { Cancel, Confirm, Remove };

// The message, the key to use or why there is none, the warning, then the
// buttons.
class HardwareKeyDialog::Content : public View
{
public:
    Content(HardwareKeyDialog& dialog, const Options& options)
    {
        message = addChild<Label>(options.message);
        message->setName("hardwareKey:message");
        message->setWrap(true);
        card = addChild<Card>();
        auto* row = card->addChild<SettingRow>(std::string(tr("Key")));
        row->setSeparatorVisible(false);
        choice = row->setControl<RowComboBox>();
        choice->setName("hardwareKey:choice");
        none = addChild<Label>();
        none->setName("hardwareKey:none");
        none->setWrap(true);
        warning = addChild<Label>(options.warning);
        warning->setName("hardwareKey:warning");
        warning->setWrap(true);
        warning->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
        warning->setVisible(!options.warning.empty());
        remove = addChild<DialogButton>(tr("Remove Key"));
        remove->setName("hardwareKey:remove");
        remove->setDestructive(true);
        remove->setVisible(options.offersRemoval);
        remove->onClicked = [&dialog] { dialog.finish(Remove); };
        cancel = addChild<DialogButton>(tr("Cancel"));
        cancel->setName("hardwareKey:cancel");
        cancel->onClicked = [&dialog] { dialog.finish(Cancel); };
        confirm = addChild<DialogButton>(options.confirmText, true);
        confirm->setName("hardwareKey:confirm");
        confirm->onClicked = [&dialog] { dialog.finish(Confirm); };
    }

    void update(const std::vector<KeyChoice>& choices, bool searching)
    {
        std::vector<std::string> labels;
        for (const KeyChoice& each : choices)
            labels.push_back(each.label);
        const int current = choice->currentIndex();
        choice->setItems(labels);
        choice->setCurrentIndex(std::clamp(current, 0, std::max(0, int(labels.size()) - 1)));
        card->setVisible(!choices.empty());
        none->setText(searching ? std::string(tr("Looking for hardware keys…"))
                                : std::string(tr("No hardware key with challenge-response is plugged in. Plug in "
                                                 "your key: it needs HMAC-SHA1 challenge-response set up in one of "
                                                 "its slots with your key’s management tool.")));
        none->setVisible(choices.empty());
        confirm->setEnabled(!choices.empty());
        requestLayout();
    }

    double heightForWidth(double width) const override
    {
        double height = std::ceil(message->heightForWidth(width)) + kBlockSpacing;
        height += card->isVisible() ? std::ceil(card->heightForWidth(width)) : std::ceil(none->heightForWidth(width));
        if (warning->isVisible())
            height += kNoteSpacing + std::ceil(warning->heightForWidth(width));
        return height + kBlockSpacing + std::ceil(confirm->sizeHint().height);
    }

    Label* message;
    Card* card;
    RowComboBox* choice;
    Label* none;
    Label* warning;
    DialogButton* remove;
    DialogButton* cancel;
    DialogButton* confirm;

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
        if (card->isVisible()) {
            place(card, std::ceil(card->heightForWidth(width)));
        } else {
            none->setColor(ColorId::DisabledText);
            place(none, std::ceil(none->heightForWidth(width)));
        }
        if (warning->isVisible()) {
            y += kNoteSpacing;
            warning->setColor(ColorId::DisabledText);
            place(warning, std::ceil(warning->heightForWidth(width)));
        }
        y += kBlockSpacing;
        double right = width;
        for (DialogButton* button : {confirm, cancel}) {
            const SizeF size = button->sizeHint();
            right = snap(right - std::ceil(size.width), scale);
            button->setGeometry({right, y, std::ceil(size.width), size.height});
            right -= metrics::buttonSpacing;
        }
        if (remove->isVisible()) {
            const SizeF size = remove->sizeHint();
            remove->setGeometry({0, y, std::ceil(size.width), size.height});
        }
    }
};

HardwareKeyDialog::HardwareKeyDialog(Window* parent, Options options)
    : m_parent(parent)
    , m_options(std::move(options))
{
}

HardwareKeyDialog::~HardwareKeyDialog() = default;

void HardwareKeyDialog::setChoices(std::vector<KeyChoice> choices)
{
    std::optional<hardware::KeySlot> chosen;
    if (m_content && m_content->choice->currentIndex() >= 0 && size_t(m_content->choice->currentIndex()) < m_choices.size())
        chosen = m_choices[size_t(m_content->choice->currentIndex())].key;
    m_choices = std::move(choices);
    m_searching = false;
    if (!m_content)
        return;
    m_content->update(m_choices, m_searching);
    for (size_t i = 0; chosen && i < m_choices.size(); ++i) {
        if (m_choices[i].key == *chosen)
            m_content->choice->setCurrentIndex(int(i));
    }
}

void HardwareKeyDialog::setSearching(bool searching)
{
    m_searching = searching;
    if (m_content)
        m_content->update(m_choices, m_searching);
}

void HardwareKeyDialog::show()
{
    if (isOpen()) {
        m_dialog->window()->activate();
        return;
    }
    m_dialog = std::make_unique<DialogWindow>(m_parent, m_options.title, kDialogWidth);
    m_dialog->setCloseVisible(false);
    m_content = m_dialog->setContent<Content>(*this, m_options);
    m_content->update(m_choices, m_searching);
    m_dialog->window()->addShortcut(NoModifier, key::Escape, [this] { finish(Cancel); });
    m_dialog->onClosed = [this] { m_content = nullptr; };
    m_dialog->show();
}

void HardwareKeyDialog::finish(int answer)
{
    if (!m_content)
        return;
    std::optional<hardware::KeySlot> chosen;
    const int index = m_content->choice->currentIndex();
    if (index >= 0 && size_t(index) < m_choices.size())
        chosen = m_choices[size_t(index)].key;
    if (answer == Confirm && !chosen)
        return;
    close();
    if (answer == Confirm)
        accepted.emit(*chosen);
    else if (answer == Remove)
        removeRequested.emit();
    else
        rejected.emit();
}

void HardwareKeyDialog::close()
{
    if (isOpen())
        m_dialog->close();
}

bool HardwareKeyDialog::isOpen() const
{
    return m_dialog && m_dialog->window();
}

Window* HardwareKeyDialog::window() const
{
    return m_dialog ? m_dialog->window() : nullptr;
}

} // namespace passwords::ui
