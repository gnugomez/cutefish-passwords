// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/unlockview.h"

#include "ui/style.h"
#include "ui/unlockform.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/icon.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/progress_bar.h"
#include "ui/text_field.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>
#include <filesystem>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr double kIcon = 96;
// The lock on the icon's bottom-right corner, its centre this far in from
// the icon's edges, in a ring of the background that parts it from the icon.
static constexpr double kBadge = 36;
static constexpr double kBadgeRing = 2;
static constexpr double kBadgeInset = 14;
static constexpr double kBadgeGlyph = 20;
static constexpr double kIconGap = 20;
static constexpr double kPathGap = 4;
static constexpr double kFormGap = 24;
static constexpr double kLineGap = 8;
static constexpr double kLinksGap = 12;
static constexpr double kOptionGap = 4;
// The line under the field: the message, or the indicator while busy.
static constexpr double kStatusHeight = 22;
static constexpr double kBusySize = 16;

// A lock in a light disc, the same in light and dark.
class LockBadge : public View
{
public:
    LockBadge()
    {
        setName("unlock:badge");
        m_glyph = addChild<Icon>("locked", kBadgeGlyph);
        m_glyph->setColor(PasswordsColor::LockBadgeGlyph);
    }

    SizeF sizeHint() const override { return {kBadge + 2 * kBadgeRing, kBadge + 2 * kBadgeRing}; }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double offset = snap((geometry().width - kBadgeGlyph) / 2, scale);
        m_glyph->setGeometry({offset, snap((geometry().height - kBadgeGlyph) / 2, scale), kBadgeGlyph, kBadgeGlyph});
    }

    void paint(Painter& painter) override
    {
        painter.fillEllipse(localRect(), color(ColorId::Background));
        const RectF disc{kBadgeRing, kBadgeRing, geometry().width - 2 * kBadgeRing,
                         geometry().height - 2 * kBadgeRing};
        painter.fillEllipse(disc, color(PasswordsColor::LockBadge));
        painter.strokeRoundedRect(disc, disc.width / 2, color(PasswordsColor::LockBadgeEdge));
    }

private:
    Icon* m_glyph;
};

static void makeQuiet(LinkLabel* link)
{
    link->label()->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
}

static std::string fileName(const std::string& path)
{
    const std::string name = std::filesystem::path(path).filename().string();
    return name.empty() ? path : name;
}

UnlockView::UnlockView()
{
    setName("unlock");
    m_icon = addChild<ThemeIcon>("cutefish-passwords", kIcon);
    m_icon->setName("unlock:icon");
    m_badge = addChild<LockBadge>();
    m_name = addChild<Label>();
    m_name->setName("unlock:name");
    m_name->setFontSize(metrics::points(17));
    m_name->setWeight(700);
    m_name->setTextAlignment(Label::TextAlignment::Center);
    m_path = addChild<Label>();
    m_path->setName("unlock:path");
    m_path->setColor(ColorId::DisabledText);
    m_path->setElide(Label::Elide::Middle);
    m_path->setTextAlignment(Label::TextAlignment::Center);

    m_form = std::make_unique<UnlockForm>(*this, "unlock");
    m_form->onSubmit = [this](const std::string& password) { unlockRequested.emit(password, m_keyFile); };
    m_form->onStateChanged = [this] {
        if ((m_form->isBusy() && !m_form->hasNotice()) || !m_form->error()->isVisible())
            m_hint->setVisible(false);
        requestLayout();
    };
    m_hint = addChild<Label>();
    m_hint->setName("unlock:hint");
    m_hint->setColor(ColorId::DisabledText);
    m_hint->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
    m_hint->setTextAlignment(Label::TextAlignment::Center);
    m_hint->setWrap(true);
    m_hint->setVisible(false);

    m_moreOptions = addChild<LinkLabel>();
    m_moreOptions->setName("unlock:moreOptions");
    makeQuiet(m_moreOptions);
    m_moreOptions->onClicked = [this] { showMoreOptions(); };

    m_chooseKeyFile = addChild<LinkLabel>();
    m_chooseKeyFile->setName("unlock:keyFile");
    makeQuiet(m_chooseKeyFile);
    m_chooseKeyFile->onClicked = [this] { chooseKeyFileRequested.emit(); };
    m_keyFileName = addChild<Label>();
    m_keyFileName->setName("unlock:keyFileName");
    m_keyFileName->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
    m_keyFileName->setElide(Label::Elide::Middle);
    m_keyFileName->setTextAlignment(Label::TextAlignment::Center);
    m_clearKeyFile = addChild<GlyphButton>("clear");
    m_clearKeyFile->setName("unlock:clearKeyFile");
    m_clearKeyFile->setColor(ColorId::DisabledText);
    // The options stay in sight once their last key is taken off.
    m_clearKeyFile->onClicked = [this] {
        m_optionsRevealed = true;
        setKeyFile({});
    };

    m_chooseHardwareKey = addChild<LinkLabel>();
    m_chooseHardwareKey->setName("unlock:hardwareKey");
    makeQuiet(m_chooseHardwareKey);
    m_chooseHardwareKey->onClicked = [this] { chooseHardwareKeyRequested.emit(); };
    m_hardwareKeyName = addChild<Label>();
    m_hardwareKeyName->setName("unlock:hardwareKeyName");
    m_hardwareKeyName->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
    m_hardwareKeyName->setElide(Label::Elide::Middle);
    m_hardwareKeyName->setTextAlignment(Label::TextAlignment::Center);
    m_clearHardwareKey = addChild<GlyphButton>("clear");
    m_clearHardwareKey->setName("unlock:clearHardwareKey");
    m_clearHardwareKey->setColor(ColorId::DisabledText);
    m_clearHardwareKey->onClicked = [this] {
        m_optionsRevealed = true;
        setHardwareKey(std::nullopt);
    };
    m_cancelTouch = addChild<LinkLabel>();
    m_cancelTouch->setName("unlock:cancelTouch");
    m_cancelTouch->onClicked = [this] { cancelTouchRequested.emit(); };

    m_other = addChild<LinkLabel>();
    m_other->setName("unlock:other");
    makeQuiet(m_other);
    m_other->onClicked = [this] { openOtherRequested.emit(); };

    m_quickUnlock = addChild<DialogButton>(std::string(), true);
    m_quickUnlock->setName("unlock:quick");
    m_quickUnlock->onClicked = [this] {
        if (!m_form->isBusy())
            quickUnlockRequested.emit();
    };
    m_usePassword = addChild<LinkLabel>();
    m_usePassword->setName("unlock:usePassword");
    makeQuiet(m_usePassword);
    m_usePassword->onClicked = [this] {
        showPasswordForm();
        passwordInsteadRequested.emit();
    };

    retranslate();
}

UnlockView::~UnlockView() = default;

void UnlockView::setIconSource(std::string source)
{
    m_icon->setIconName(std::move(source));
}

void UnlockView::showMoreOptions()
{
    m_optionsRevealed = true;
    updateState();
}

bool UnlockView::areOptionsShown() const
{
    return !m_quickShown && (m_optionsRevealed || !m_keyFile.empty() || m_hardwareKey || m_waitingForTouch);
}

void UnlockView::setDatabase(std::string name, std::string path)
{
    m_databaseName = name.empty() ? fileName(path) : std::move(name);
    m_databasePath = std::move(path);
    retranslate();
}

void UnlockView::setKeyFile(std::string path)
{
    m_keyFile = std::move(path);
    updateState();
}

void UnlockView::setHardwareKey(std::optional<hardware::KeySlot> key, std::string name)
{
    m_hardwareKey = key;
    m_hardwareKeyLabel = key ? std::move(name) : std::string();
    updateState();
}

void UnlockView::setHardwareKeysAvailable(bool available)
{
    m_hardwareKeysAvailable = available;
    updateState();
}

void UnlockView::setQuickUnlock(bool offered)
{
    if (m_quickShown == offered)
        return;
    m_quickShown = offered;
    m_authorizing = false;
    m_hint->setVisible(false);
    retranslate();
    if (offered)
        m_quickUnlock->setFocus();
}

void UnlockView::showPasswordForm()
{
    setQuickUnlock(false);
    m_form->focus();
}

void UnlockView::setAuthorizing(bool authorizing)
{
    m_authorizing = authorizing;
    updateState();
}

void UnlockView::setBusy(bool busy)
{
    if (!busy)
        setWaitingForTouch(false);
    m_form->setBusy(busy);
    updateState();
}

void UnlockView::setWaitingForTouch(bool waiting)
{
    if (m_waitingForTouch == waiting)
        return;
    m_waitingForTouch = waiting;
    m_hint->setVisible(false);
    if (waiting)
        m_form->showNotice(tr("Touch your hardware key."));
    else
        m_form->clearNotice();
    updateState();
}

void UnlockView::showNotice(std::string message, std::string hint)
{
    m_waitingForTouch = false;
    m_form->setBusy(false);
    m_form->showNotice(std::move(message));
    if (!m_quickShown)
        m_form->focus();
    m_hint->setText(std::move(hint));
    m_hint->setVisible(!m_hint->text().empty());
    updateState();
}

bool UnlockView::isBusy() const
{
    return m_form->isBusy();
}

TextField* UnlockView::passwordField() const
{
    return m_form->password();
}

void UnlockView::showError(std::string message, std::string hint)
{
    m_form->showError(std::move(message));
    m_hint->setText(std::move(hint));
    m_hint->setVisible(!m_hint->text().empty());
    updateState();
}

void UnlockView::reset()
{
    m_waitingForTouch = false;
    m_authorizing = false;
    m_optionsRevealed = false;
    m_form->reset();
    m_hint->setVisible(false);
    updateState();
}

bool UnlockView::keyPress(const KeyEvent& event)
{
    if (!m_quickShown || event.modifiers != NoModifier
        || (event.key != key::Return && event.key != key::KeypadEnter))
        return false;
    if (m_quickUnlock->isEnabled())
        quickUnlockRequested.emit();
    return true;
}

void UnlockView::focusPassword()
{
    // Return then asks the system.
    if (m_quickShown)
        m_quickUnlock->setFocus();
    else
        m_form->focus();
}

void UnlockView::retranslate()
{
    m_form->retranslate();
    m_name->setText(tr("Passwords Is Locked"));
    if (m_databaseName.empty())
        m_path->setText({});
    else if (m_quickShown)
        m_path->setText(
            format(tr("Unlock “{name}” with your system password to continue."), {{"name", m_databaseName}}));
    else
        m_path->setText(format(tr("Enter the password for “{name}” to continue."), {{"name", m_databaseName}}));
    m_path->setToolTip(m_databasePath);
    m_moreOptions->setText(tr("More Options"));
    m_chooseKeyFile->setText(tr("Use a Key File…"));
    m_clearKeyFile->setToolTip(tr("Remove Key File"));
    m_chooseHardwareKey->setText(tr("Use a Hardware Key…"));
    m_clearHardwareKey->setToolTip(tr("Don’t Use the Hardware Key"));
    m_cancelTouch->setText(tr("Cancel"));
    m_other->setText(tr("Open Another Database…"));
    m_usePassword->setText(tr("Use Password Instead"));
    updateState();
}

void UnlockView::updateState()
{
    const bool options = areOptionsShown();
    const bool hasKeyFile = !m_keyFile.empty();
    m_keyFileName->setText(hasKeyFile ? format(tr("Key file: {name}"), {{"name", fileName(m_keyFile)}})
                                      : std::string());
    m_keyFileName->setVisible(options && hasKeyFile);
    m_clearKeyFile->setVisible(options && hasKeyFile);
    m_chooseKeyFile->setVisible(options && !hasKeyFile);

    const bool hasHardwareKey = m_hardwareKey.has_value();
    m_hardwareKeyName->setText(hasHardwareKey
                                   ? format(tr("Hardware key: {name}"), {{"name", m_hardwareKeyLabel}})
                                   : std::string());
    m_hardwareKeyName->setVisible(options && hasHardwareKey);
    m_clearHardwareKey->setVisible(options && hasHardwareKey);
    m_chooseHardwareKey->setVisible(options && !hasHardwareKey && m_hardwareKeysAvailable);
    m_other->setVisible(options);
    m_moreOptions->setVisible(!m_quickShown && !options);

    const bool busy = m_form->isBusy();
    m_cancelTouch->setVisible(busy && m_waitingForTouch);
    m_chooseKeyFile->setEnabled(!busy);
    m_clearKeyFile->setEnabled(!busy);
    m_chooseHardwareKey->setEnabled(!busy);
    m_clearHardwareKey->setEnabled(!busy);
    m_other->setEnabled(!busy);
    m_moreOptions->setEnabled(!busy);
    m_form->setAllowsEmpty(hasKeyFile);

    // The system asks in a dialog of its own.
    m_quickUnlock->setText(busy || m_authorizing ? tr("Unlocking…") : tr("Unlock…"));
    m_quickUnlock->setEnabled(!busy && !m_authorizing);
    m_usePassword->setEnabled(!busy);
    m_quickUnlock->setVisible(m_quickShown);
    m_usePassword->setVisible(m_quickShown);
    m_form->password()->setVisible(!m_quickShown);
    m_form->submit()->setVisible(!m_quickShown);
    requestLayout();
}

void UnlockView::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double inner = std::max(0.0, std::min(width - 2 * metrics::pagePadding, metrics::fieldWidth));
    const double wide = std::max(0.0, std::min(width - 2 * metrics::pagePadding, metrics::welcomeWidth));
    const double left = snap((width - inner) / 2, scale);
    const double wideLeft = snap((width - wide) / 2, scale);

    const double nameHeight = std::ceil(m_name->sizeHint().height);
    const double pathHeight = std::ceil(m_path->sizeHint().height);
    TextField* password = m_form->password();
    DialogButton* submit = m_form->submit();
    const double fieldHeight = m_quickShown ? 0 : std::ceil(password->sizeHint().height);
    DialogButton* button = m_quickShown ? m_quickUnlock : submit;
    const double buttonHeight = std::ceil(button->sizeHint().height);
    const double linkHeight =
        std::ceil(m_quickShown ? m_usePassword->sizeHint().height : m_moreOptions->sizeHint().height);
    const double hintHeight = m_hint->isVisible() ? std::ceil(m_hint->heightForWidth(wide)) : 0;
    const double optionsHeight = layoutOptions(0, width, inner);

    // Centred on what always shows, so that a hint or the options grow
    // downwards without moving the rest, as far as the window has room.
    double base = kIcon + kIconGap + nameHeight + kPathGap + pathHeight + kFormGap + buttonHeight + kStatusHeight;
    if (m_quickShown)
        base += kLineGap + linkHeight;
    else
        base += fieldHeight + kLineGap + kLinksGap + linkHeight;
    // The options start where More Options was.
    const double total = base + hintHeight + std::max(0.0, optionsHeight - (m_quickShown ? 0 : linkHeight));
    const double top = metrics::headerHeight;
    const double room = std::max(0.0, geometry().height - top);
    double y = top + std::max(0.0, (room - base) / 2 - top / 2);
    y = snap(std::max(top, std::min(y, top + room - total - metrics::pagePadding)), scale);

    const double iconX = snap((width - kIcon) / 2, scale);
    m_icon->setGeometry({iconX, y, kIcon, kIcon});
    const double badge = kBadge + 2 * kBadgeRing;
    m_badge->setGeometry({snap(iconX + kIcon - kBadgeInset - badge / 2, scale),
                          snap(y + kIcon - kBadgeInset - badge / 2, scale), badge, badge});
    y = snap(y + kIcon + kIconGap, scale);
    m_name->setGeometry({wideLeft, y, wide, nameHeight});
    y = snap(y + nameHeight + kPathGap, scale);
    // The sentence may take more of the window's width before the name
    // loses its middle.
    const double pathWidth =
        std::max(wide, std::min(std::ceil(m_path->sizeHint().width), width - 2 * metrics::pagePadding));
    m_path->setGeometry({snap((width - pathWidth) / 2, scale), y, pathWidth, pathHeight});
    y = snap(y + pathHeight + kFormGap, scale);

    if (m_quickShown) {
        // Unlock where the field would be, and what the system or the
        // hardware key said under the way back to the password.
        button->setGeometry({left, y, inner, buttonHeight});
        y = snap(y + buttonHeight + kLineGap, scale);
        const SizeF usePassword = m_usePassword->sizeHint();
        m_usePassword->setGeometry(
            {snap((width - usePassword.width) / 2, scale), y, std::ceil(usePassword.width), linkHeight});
        y = snap(y + linkHeight, scale);
        layoutStatus(y, width, wideLeft, wide);
        y = snap(y + kStatusHeight, scale);
        m_hint->setGeometry({wideLeft, y, wide, hintHeight});
        return;
    }
    password->setGeometry({left, y, inner, fieldHeight});
    y = snap(y + fieldHeight, scale);
    layoutStatus(y, width, wideLeft, wide);
    y = snap(y + kStatusHeight, scale);
    m_hint->setGeometry({wideLeft, y, wide, hintHeight});
    y = snap(y + hintHeight + kLineGap, scale);
    button->setGeometry({left, y, inner, buttonHeight});
    y = snap(y + buttonHeight + kLinksGap, scale);
    const SizeF more = m_moreOptions->sizeHint();
    m_moreOptions->setGeometry({snap((width - more.width) / 2, scale), y, std::ceil(more.width), linkHeight});
    layoutOptions(y, width, inner);
}

// The line under the field: the message, with Cancel while the hardware key
// waits for a touch, or the indicator.
void UnlockView::layoutStatus(double y, double width, double wideLeft, double wide)
{
    const double scale = scaleOf(this);
    Label* error = m_form->error();
    const double errorHeight = std::ceil(error->sizeHint().height);
    if (m_cancelTouch->isVisible()) {
        // The notice and Cancel share the line, centred together.
        const double noticeWidth = std::min(std::ceil(error->sizeHint().width), wide);
        const SizeF cancel = m_cancelTouch->sizeHint();
        const double both = noticeWidth + metrics::rowSpacing + std::ceil(cancel.width);
        const double x = snap((width - both) / 2, scale);
        error->setGeometry({x, y + snap((kStatusHeight - errorHeight) / 2, scale), noticeWidth, errorHeight});
        m_cancelTouch->setGeometry({x + noticeWidth + metrics::rowSpacing,
                                    y + snap((kStatusHeight - cancel.height) / 2, scale), std::ceil(cancel.width),
                                    std::ceil(cancel.height)});
    } else {
        error->setGeometry({wideLeft, y + snap((kStatusHeight - errorHeight) / 2, scale), wide, errorHeight});
    }
    m_form->busy()->setGeometry({snap((width - kBusySize) / 2, scale), y + snap((kStatusHeight - kBusySize) / 2, scale),
                                  kBusySize, kBusySize});
}

// Under Unlock while shown: the key file, as a link to choose one or its
// name and a button to remove it, the same for the hardware key, and
// opening another database.
double UnlockView::layoutOptions(double y, double width, double inner)
{
    if (!m_other->isVisible())
        return 0;
    const double scale = scaleOf(this);
    const double start = y;
    const double clear = metrics::glyphButton;
    const auto line = [&](LinkLabel* choose, Label* name, GlyphButton* remove) {
        const double height = std::ceil(std::max(choose->sizeHint().height, name->sizeHint().height));
        const SizeF size = choose->sizeHint();
        choose->setGeometry({snap((width - size.width) / 2, scale), y, std::ceil(size.width), height});
        const double nameWidth = std::min(std::ceil(name->sizeHint().width), std::max(0.0, inner - clear));
        const double nameX = snap((width - nameWidth - clear) / 2, scale);
        name->setGeometry({nameX, y, nameWidth, height});
        remove->setGeometry({nameX + nameWidth, y + snap((height - clear) / 2, scale), clear, clear});
        y = snap(y + height + kOptionGap, scale);
    };
    line(m_chooseKeyFile, m_keyFileName, m_clearKeyFile);
    if (m_chooseHardwareKey->isVisible() || m_hardwareKeyName->isVisible())
        line(m_chooseHardwareKey, m_hardwareKeyName, m_clearHardwareKey);
    const SizeF other = m_other->sizeHint();
    m_other->setGeometry({snap((width - other.width) / 2, scale), y, std::ceil(other.width), std::ceil(other.height)});
    y += std::ceil(other.height);
    return y - start;
}

void UnlockView::paint(Painter& painter)
{
    painter.fillRect(localRect(), Theme::current().background);
}

} // namespace passwords::ui
