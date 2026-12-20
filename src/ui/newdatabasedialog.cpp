// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/newdatabasedialog.h"

#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/row_combo_box.h"
#include "ui/switch.h"
#include "ui/text_field.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr double kDialogWidth = 360;
static constexpr double kBlockSpacing = 16;
static constexpr double kFieldGap = 8;
static constexpr double kCaptionGap = 6;

static std::string trimmed(const std::string& text)
{
    const size_t first = text.find_first_not_of(" \t");
    if (first == std::string::npos)
        return {};
    const size_t last = text.find_last_not_of(" \t");
    return text.substr(first, last - first + 1);
}

static double smallFontSize()
{
    return std::max(1.0, Theme::current().fontSize() - 1);
}

// The name and where the file goes, the two password fields, the strength
// and what keeps the database from being made, then the buttons.
class NewDatabaseDialog::Content : public View
{
public:
    Content(NewDatabaseDialog& dialog, const std::string& name, const std::string& place)
        : m_dialog(dialog)
    {
        nameField = addChild<TextField>(name);
        nameField->setName("newDatabase:name");
        nameField->setPlaceholder(tr("Name"));
        nameField->selectAll();
        nameField->onTextChanged = [this] { update(); };
        caption = addChild<Label>(place);
        caption->setName("newDatabase:place");
        caption->setFontSize(smallFontSize());
        caption->setElide(Label::Elide::Middle);
        caption->setVisible(!place.empty());
        password = addChild<TextField>();
        password->setName("newDatabase:password");
        password->setPlaceholder(tr("Password"));
        password->setEchoMode(TextField::EchoMode::Password);
        password->onTextChanged = [this] { update(); };
        password->onAccepted = [this] { confirm->setFocus(FocusReason::Keyboard); };
        confirm = addChild<TextField>();
        confirm->setName("newDatabase:confirm");
        confirm->setPlaceholder(tr("Repeat Password"));
        confirm->setEchoMode(TextField::EchoMode::Password);
        confirm->onTextChanged = [this] { update(); };
        confirm->onAccepted = [&dialog] { dialog.finish(true); };
        strength = addChild<StrengthBar>();
        strength->setName("newDatabase:strength");
        strengthLabel = addChild<Label>();
        strengthLabel->setName("newDatabase:strengthLabel");
        strengthLabel->setFontSize(smallFontSize());
        problem = addChild<Label>();
        problem->setName("newDatabase:problem");
        problem->setFontSize(smallFontSize());
        note = addChild<Label>(tr("Nobody can recover the database without this password: keep it somewhere safe."));
        note->setName("newDatabase:note");
        note->setFontSize(smallFontSize());
        note->setWrap(true);

        keyCard = addChild<Card>();
        auto* useRow = keyCard->addChild<SettingRow>(std::string(tr("Protect with a Hardware Key")));
        useKey = useRow->setControl<Switch>();
        useKey->setName("newDatabase:useHardwareKey");
        useKey->onToggled = [this, &dialog](bool on) {
            if (on)
                dialog.hardwareKeysWanted.emit();
            update();
        };
        keyRow = keyCard->addChild<SettingRow>(std::string(tr("Key")));
        keyRow->setSeparatorVisible(false);
        keyChoice = keyRow->setControl<RowComboBox>();
        keyChoice->setName("newDatabase:hardwareKey");
        noKey = addChild<Label>(tr("Plug in a key with HMAC-SHA1 challenge-response set up in one of its slots."));
        noKey->setName("newDatabase:noHardwareKey");
        noKey->setFontSize(smallFontSize());
        noKey->setWrap(true);
        keyNote = addChild<Label>(tr("Without the key the database can’t be opened. Set up a second key with the same "
                                     "secret and keep it somewhere safe."));
        keyNote->setName("newDatabase:hardwareKeyNote");
        keyNote->setFontSize(smallFontSize());
        keyNote->setWrap(true);
        cancel = addChild<DialogButton>(tr("Cancel"));
        cancel->setName("newDatabase:cancel");
        cancel->onClicked = [&dialog] { dialog.finish(false); };
        create = addChild<DialogButton>(tr("Create"), true);
        create->setName("newDatabase:create");
        create->onClicked = [&dialog] { dialog.finish(true); };
        update();
    }

    bool isAcceptable() const
    {
        return !trimmed(nameField->text()).empty() && !password->text().empty()
               && password->text() == confirm->text() && (!usesKey() || !m_dialog.m_choices.empty());
    }

    bool usesKey() const { return keyCard->isVisible() && useKey->isChecked(); }

    void setChoices(const std::vector<KeyChoice>& choices)
    {
        std::vector<std::string> labels;
        for (const KeyChoice& choice : choices)
            labels.push_back(choice.label);
        keyChoice->setItems(labels);
        keyChoice->setCurrentIndex(0);
        update();
    }

    void update()
    {
        const std::string& text = password->text();
        const int level = m_dialog.strengthOf && !text.empty() ? m_dialog.strengthOf(text) : 0;
        strength->setLevel(level, text.empty() || !m_dialog.strengthOf);
        strengthLabel->setText(text.empty() || !m_dialog.strengthOf ? std::string() : strengthLevelText(level));
        const bool mismatch = !confirm->text().empty() && confirm->text() != text;
        problem->setText(mismatch ? std::string(tr("The passwords are not the same.")) : std::string());
        keyCard->setVisible(m_dialog.m_hardwareKeysAvailable);
        const bool key = usesKey();
        static_cast<CardRow*>(useKey->parent())->setSeparatorVisible(key && !m_dialog.m_choices.empty());
        keyRow->setVisible(key && !m_dialog.m_choices.empty());
        noKey->setVisible(key && m_dialog.m_choices.empty());
        keyNote->setVisible(key);
        create->setEnabled(isAcceptable());
        keyCard->requestLayout();
        requestLayout();
    }

    TextField* nameField;
    Label* caption;
    TextField* password;
    TextField* confirm;
    StrengthBar* strength;
    Label* strengthLabel;
    Label* problem;
    Label* note;
    Card* keyCard;
    Switch* useKey;
    SettingRow* keyRow;
    RowComboBox* keyChoice;
    Label* noKey;
    Label* keyNote;
    DialogButton* cancel;
    DialogButton* create;

    double heightForWidth(double width) const override
    {
        double height = std::ceil(nameField->sizeHint().height);
        if (caption->isVisible())
            height += kCaptionGap + std::ceil(caption->sizeHint().height);
        height += kBlockSpacing + std::ceil(password->sizeHint().height) + kFieldGap
                  + std::ceil(confirm->sizeHint().height);
        height += kFieldGap + StrengthBar::kHeight + kCaptionGap + lineHeight();
        height += kCaptionGap + std::ceil(note->heightForWidth(width));
        if (keyCard->isVisible()) {
            height += kBlockSpacing + std::ceil(keyCard->heightForWidth(width));
            for (const Label* label : {noKey, keyNote}) {
                if (label->isVisible())
                    height += kCaptionGap + std::ceil(label->heightForWidth(width));
            }
        }
        return height + kBlockSpacing + std::ceil(create->sizeHint().height);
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
        place(nameField, std::ceil(nameField->sizeHint().height));
        if (caption->isVisible()) {
            y += kCaptionGap;
            caption->setColor(ColorId::DisabledText);
            place(caption, std::ceil(caption->sizeHint().height));
        }
        y += kBlockSpacing;
        place(password, std::ceil(password->sizeHint().height));
        y += kFieldGap;
        place(confirm, std::ceil(confirm->sizeHint().height));
        y += kFieldGap;
        place(strength, StrengthBar::kHeight);
        y += kCaptionGap;
        // The problem takes the strength's line while there is one.
        const bool hasProblem = !problem->text().empty();
        strengthLabel->setVisible(!hasProblem);
        problem->setVisible(hasProblem);
        problem->setColor(ColorId::DestructiveAction);
        strengthLabel->setColor(ColorId::DisabledText);
        problem->setGeometry({0, y, width, lineHeight()});
        strengthLabel->setGeometry({0, y, width, lineHeight()});
        y += lineHeight() + kCaptionGap;
        note->setColor(ColorId::DisabledText);
        place(note, std::ceil(note->heightForWidth(width)));
        if (keyCard->isVisible()) {
            y += kBlockSpacing;
            place(keyCard, std::ceil(keyCard->heightForWidth(width)));
            for (Label* label : {noKey, keyNote}) {
                if (!label->isVisible())
                    continue;
                y += kCaptionGap;
                label->setColor(ColorId::DisabledText);
                place(label, std::ceil(label->heightForWidth(width)));
            }
        }
        y += kBlockSpacing;
        double right = width;
        for (DialogButton* button : {create, cancel}) {
            const SizeF size = button->sizeHint();
            right = snap(right - std::ceil(size.width), scale);
            button->setGeometry({right, y, std::ceil(size.width), size.height});
            right -= metrics::buttonSpacing;
        }
    }

private:
    double lineHeight() const { return std::ceil(strengthLabel->sizeHint().height); }

    NewDatabaseDialog& m_dialog;
};

NewDatabaseDialog::NewDatabaseDialog(Window* parent, std::string place, std::string name)
    : m_parent(parent)
    , m_place(std::move(place))
    , m_name(std::move(name))
{
}

NewDatabaseDialog::~NewDatabaseDialog() = default;

void NewDatabaseDialog::setHardwareKeysAvailable(bool available)
{
    m_hardwareKeysAvailable = available;
    if (m_content)
        m_content->update();
}

void NewDatabaseDialog::setHardwareKeyChoices(std::vector<KeyChoice> choices)
{
    m_choices = std::move(choices);
    if (m_content)
        m_content->setChoices(m_choices);
}

void NewDatabaseDialog::show()
{
    if (isOpen()) {
        m_dialog->window()->activate();
        return;
    }
    m_dialog = std::make_unique<DialogWindow>(m_parent, tr("New Database"), kDialogWidth);
    m_dialog->setCloseVisible(false);
    m_content = m_dialog->setContent<Content>(*this, m_name, m_place);
    m_content->setChoices(m_choices);
    m_dialog->window()->addShortcut(NoModifier, key::Escape, [this] { finish(false); });
    m_dialog->onClosed = [this] { m_content = nullptr; };
    m_content->password->setFocus(FocusReason::Other);
    m_dialog->show();
}

void NewDatabaseDialog::finish(bool accept)
{
    if (!m_content)
        return;
    if (accept && !m_content->isAcceptable())
        return;
    const std::string name = trimmed(m_content->nameField->text());
    std::string password = m_content->password->text();
    m_hardwareKey.reset();
    const int index = m_content->keyChoice->currentIndex();
    if (m_content->usesKey() && index >= 0 && size_t(index) < m_choices.size())
        m_hardwareKey = m_choices[size_t(index)].key;
    m_content->password->setText({});
    m_content->confirm->setText({});
    close();
    if (accept)
        accepted.emit(name, std::move(password));
    else
        rejected.emit();
}

void NewDatabaseDialog::close()
{
    if (isOpen())
        m_dialog->close();
}

bool NewDatabaseDialog::isOpen() const
{
    return m_dialog && m_dialog->window();
}

Window* NewDatabaseDialog::window() const
{
    return m_dialog ? m_dialog->window() : nullptr;
}

} // namespace passwords::ui
