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

static constexpr double kGlyph = 48;
static constexpr double kGlyphGap = 16;
static constexpr double kPathGap = 2;
static constexpr double kFormGap = 24;
static constexpr double kLineGap = 8;
// The line under the field: the message, or the indicator while busy.
static constexpr double kStatusHeight = 22;
static constexpr double kBusySize = 16;

static std::string fileName(const std::string& path)
{
    const std::string name = std::filesystem::path(path).filename().string();
    return name.empty() ? path : name;
}

UnlockView::UnlockView()
{
    setName("unlock");
    m_glyph = addChild<Icon>("database", kGlyph);
    m_glyph->setColor(ColorId::DisabledText);
    m_name = addChild<Label>();
    m_name->setName("unlock:name");
    m_name->setFontSize(metrics::welcomeTitleSize);
    m_name->setWeight(500);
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

    m_chooseKeyFile = addChild<LinkLabel>();
    m_chooseKeyFile->setName("unlock:keyFile");
    m_chooseKeyFile->onClicked = [this] { chooseKeyFileRequested.emit(); };
    m_keyFileName = addChild<Label>();
    m_keyFileName->setName("unlock:keyFileName");
    m_keyFileName->setElide(Label::Elide::Middle);
    m_keyFileName->setTextAlignment(Label::TextAlignment::Center);
    m_clearKeyFile = addChild<GlyphButton>("clear");
    m_clearKeyFile->setName("unlock:clearKeyFile");
    m_clearKeyFile->setColor(ColorId::DisabledText);
    m_clearKeyFile->onClicked = [this] { setKeyFile({}); };

    m_chooseHardwareKey = addChild<LinkLabel>();
    m_chooseHardwareKey->setName("unlock:hardwareKey");
    m_chooseHardwareKey->onClicked = [this] { chooseHardwareKeyRequested.emit(); };
    m_hardwareKeyName = addChild<Label>();
    m_hardwareKeyName->setName("unlock:hardwareKeyName");
    m_hardwareKeyName->setElide(Label::Elide::Middle);
    m_hardwareKeyName->setTextAlignment(Label::TextAlignment::Center);
    m_clearHardwareKey = addChild<GlyphButton>("clear");
    m_clearHardwareKey->setName("unlock:clearHardwareKey");
    m_clearHardwareKey->setColor(ColorId::DisabledText);
    m_clearHardwareKey->onClicked = [this] { setHardwareKey(std::nullopt); };
    m_cancelTouch = addChild<LinkLabel>();
    m_cancelTouch->setName("unlock:cancelTouch");
    m_cancelTouch->onClicked = [this] { cancelTouchRequested.emit(); };

    m_other = addChild<LinkLabel>();
    m_other->setName("unlock:other");
    m_other->onClicked = [this] { openOtherRequested.emit(); };

    m_quickUnlock = addChild<DialogButton>(std::string(), true);
    m_quickUnlock->setName("unlock:quick");
    m_quickUnlock->onClicked = [this] {
        if (!m_form->isBusy())
            quickUnlockRequested.emit();
    };
    m_usePassword = addChild<LinkLabel>();
    m_usePassword->setName("unlock:usePassword");
    m_usePassword->onClicked = [this] {
        showPasswordForm();
        passwordInsteadRequested.emit();
    };

    retranslate();
}

UnlockView::~UnlockView() = default;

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
        m_path->setText(format(tr("Unlock “{name}” with your system password."), {{"name", m_databaseName}}));
    else
        m_path->setText(format(tr("Enter the password for “{name}” to unlock."), {{"name", m_databaseName}}));
    m_path->setToolTip(m_databasePath);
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
    const bool hasKeyFile = !m_keyFile.empty();
    m_keyFileName->setText(hasKeyFile ? format(tr("Key file: {name}"), {{"name", fileName(m_keyFile)}})
                                      : std::string());
    m_keyFileName->setVisible(hasKeyFile);
    m_clearKeyFile->setVisible(hasKeyFile);
    m_chooseKeyFile->setVisible(!hasKeyFile);

    const bool hasHardwareKey = m_hardwareKey.has_value();
    m_hardwareKeyName->setText(hasHardwareKey
                                   ? format(tr("Hardware key: {name}"), {{"name", m_hardwareKeyLabel}})
                                   : std::string());
    m_hardwareKeyName->setVisible(hasHardwareKey);
    m_clearHardwareKey->setVisible(hasHardwareKey);
    m_chooseHardwareKey->setVisible(!hasHardwareKey && m_hardwareKeysAvailable);

    const bool busy = m_form->isBusy();
    m_cancelTouch->setVisible(busy && m_waitingForTouch);
    m_chooseKeyFile->setEnabled(!busy);
    m_clearKeyFile->setEnabled(!busy);
    m_chooseHardwareKey->setEnabled(!busy);
    m_clearHardwareKey->setEnabled(!busy);
    m_other->setEnabled(!busy);
    m_form->setAllowsEmpty(hasKeyFile);

    m_quickUnlock->setText(busy || m_authorizing ? tr("Unlocking…") : tr("Unlock"));
    m_quickUnlock->setEnabled(!busy && !m_authorizing);
    m_usePassword->setEnabled(!busy);
    m_quickUnlock->setVisible(m_quickShown);
    m_usePassword->setVisible(m_quickShown);
    m_form->password()->setVisible(!m_quickShown);
    m_form->submit()->setVisible(!m_quickShown);
    if (m_quickShown) {
        for (View* view : std::initializer_list<View*>{m_chooseKeyFile, m_keyFileName, m_clearKeyFile,
                                                       m_chooseHardwareKey, m_hardwareKeyName, m_clearHardwareKey})
            view->setVisible(false);
    }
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
    const double fieldHeight = m_quickShown ? 0 : std::ceil(password->sizeHint().height) + kLineGap;
    const double keyHeight = std::ceil(std::max(m_chooseKeyFile->sizeHint().height, m_keyFileName->sizeHint().height));
    const bool hardwareLine = m_hardwareKeyName->isVisible() || m_chooseHardwareKey->isVisible();
    const double hardwareHeight = hardwareLine ? keyHeight + kPathGap : 0;
    DialogButton* button = m_quickShown ? m_quickUnlock : submit;
    const double buttonHeight = std::ceil(button->sizeHint().height);
    // Under the button: Use Password Instead, or the key file and hardware key.
    const double linksHeight = m_quickShown ? std::ceil(m_usePassword->sizeHint().height) : keyHeight + hardwareHeight;
    const double otherHeight = std::ceil(m_other->sizeHint().height);
    const double hintHeight = m_hint->isVisible() ? std::ceil(m_hint->heightForWidth(wide)) : 0;
    const double total = kGlyph + kGlyphGap + nameHeight + kPathGap + pathHeight + kFormGap + fieldHeight
                         + kStatusHeight + hintHeight + kLineGap + buttonHeight + kLineGap + linksHeight + kFormGap
                         + otherHeight;
    const double room = std::max(0.0, geometry().height - metrics::headerHeight);
    double y = metrics::headerHeight + snap(std::max(0.0, (room - total) / 2 - metrics::headerHeight / 2), scale);

    m_glyph->setGeometry({snap((width - kGlyph) / 2, scale), y, kGlyph, kGlyph});
    y = snap(y + kGlyph + kGlyphGap, scale);
    m_name->setGeometry({wideLeft, y, wide, nameHeight});
    y = snap(y + nameHeight + kPathGap, scale);
    // The longer sentence beside Unlock may take more of the window's width
    // before the name loses its middle.
    const double pathWidth =
        m_quickShown ? std::max(wide, std::min(std::ceil(m_path->sizeHint().width), width - 2 * metrics::pagePadding))
                     : wide;
    m_path->setGeometry({snap((width - pathWidth) / 2, scale), y, pathWidth, pathHeight});
    y = snap(y + pathHeight + kFormGap, scale);

    if (m_quickShown) {
        // Unlock where the field would be, and what the system or the
        // hardware key said under the way back to the password.
        button->setGeometry({left, y, inner, buttonHeight});
        y = snap(y + buttonHeight + kLineGap, scale);
        const SizeF usePassword = m_usePassword->sizeHint();
        m_usePassword->setGeometry(
            {snap((width - usePassword.width) / 2, scale), y, std::ceil(usePassword.width), linksHeight});
        y = snap(y + linksHeight, scale);
        layoutStatus(y, width, wideLeft, wide);
        y = snap(y + kStatusHeight, scale);
        m_hint->setGeometry({wideLeft, y, wide, hintHeight});
        y = snap(y + hintHeight + kLineGap, scale);
    } else {
        password->setGeometry({left, y, inner, fieldHeight - kLineGap});
        y = snap(y + fieldHeight, scale);
        layoutStatus(y, width, wideLeft, wide);
        y = snap(y + kStatusHeight, scale);
        m_hint->setGeometry({wideLeft, y, wide, hintHeight});
        y = snap(y + hintHeight + kLineGap, scale);
        button->setGeometry({left, y, inner, buttonHeight});
        y = snap(y + buttonHeight + kLineGap, scale);
        layoutKeys(y, width, inner, keyHeight, hardwareLine);
        y = snap(y + linksHeight, scale);
    }
    y = snap(y + kFormGap, scale);

    const SizeF other = m_other->sizeHint();
    m_other->setGeometry({snap((width - other.width) / 2, scale), y, std::ceil(other.width), otherHeight});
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

// The key file: a link to choose one, or its name and a button to remove
// it; the same for the hardware key on the line under it.
void UnlockView::layoutKeys(double y, double width, double inner, double keyHeight, bool hardwareLine)
{
    const double scale = scaleOf(this);
    const SizeF choose = m_chooseKeyFile->sizeHint();
    m_chooseKeyFile->setGeometry({snap((width - choose.width) / 2, scale), y, std::ceil(choose.width), keyHeight});
    const double clear = metrics::glyphButton;
    const double nameWidth = std::min(std::ceil(m_keyFileName->sizeHint().width), std::max(0.0, inner - clear));
    const double nameX = snap((width - nameWidth - clear) / 2, scale);
    m_keyFileName->setGeometry({nameX, y, nameWidth, keyHeight});
    m_clearKeyFile->setGeometry({nameX + nameWidth, y + snap((keyHeight - clear) / 2, scale), clear, clear});
    y = snap(y + keyHeight, scale);
    if (!hardwareLine)
        return;
    y = snap(y + kPathGap, scale);
    const SizeF chooseKey = m_chooseHardwareKey->sizeHint();
    m_chooseHardwareKey->setGeometry(
        {snap((width - chooseKey.width) / 2, scale), y, std::ceil(chooseKey.width), keyHeight});
    const double keyNameWidth = std::min(std::ceil(m_hardwareKeyName->sizeHint().width), std::max(0.0, inner - clear));
    const double keyNameX = snap((width - keyNameWidth - clear) / 2, scale);
    m_hardwareKeyName->setGeometry({keyNameX, y, keyNameWidth, keyHeight});
    m_clearHardwareKey->setGeometry({keyNameX + keyNameWidth, y + snap((keyHeight - clear) / 2, scale), clear, clear});
}

void UnlockView::paint(Painter& painter)
{
    painter.fillRect(localRect(), Theme::current().background);
}

} // namespace passwords::ui
