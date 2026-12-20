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
    m_form->reset();
    m_hint->setVisible(false);
    updateState();
}

void UnlockView::focusPassword()
{
    m_form->focus();
}

void UnlockView::retranslate()
{
    m_form->retranslate();
    m_name->setText(tr("Passwords Is Locked"));
    m_path->setText(m_databaseName.empty()
                        ? std::string()
                        : format(tr("Enter the password for “{name}” to unlock."), {{"name", m_databaseName}}));
    m_path->setToolTip(m_databasePath);
    m_chooseKeyFile->setText(tr("Use a Key File…"));
    m_clearKeyFile->setToolTip(tr("Remove Key File"));
    m_chooseHardwareKey->setText(tr("Use a Hardware Key…"));
    m_clearHardwareKey->setToolTip(tr("Don’t Use the Hardware Key"));
    m_cancelTouch->setText(tr("Cancel"));
    m_other->setText(tr("Open Another Database…"));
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
    Label* error = m_form->error();
    DialogButton* submit = m_form->submit();
    const double fieldHeight = std::ceil(password->sizeHint().height);
    const double keyHeight = std::ceil(std::max(m_chooseKeyFile->sizeHint().height, m_keyFileName->sizeHint().height));
    const bool hardwareLine = m_hardwareKeyName->isVisible() || m_chooseHardwareKey->isVisible();
    const double hardwareHeight = hardwareLine ? keyHeight + kPathGap : 0;
    const double buttonHeight = std::ceil(submit->sizeHint().height);
    const double otherHeight = std::ceil(m_other->sizeHint().height);
    const double hintHeight = m_hint->isVisible() ? std::ceil(m_hint->heightForWidth(wide)) : 0;
    const double total = kGlyph + kGlyphGap + nameHeight + kPathGap + pathHeight + kFormGap + fieldHeight + kLineGap
                         + kStatusHeight + hintHeight + kLineGap + buttonHeight + kLineGap + keyHeight + hardwareHeight
                         + kFormGap + otherHeight;
    const double room = std::max(0.0, geometry().height - metrics::headerHeight);
    double y = metrics::headerHeight + snap(std::max(0.0, (room - total) / 2 - metrics::headerHeight / 2), scale);

    m_glyph->setGeometry({snap((width - kGlyph) / 2, scale), y, kGlyph, kGlyph});
    y = snap(y + kGlyph + kGlyphGap, scale);
    m_name->setGeometry({wideLeft, y, wide, nameHeight});
    y = snap(y + nameHeight + kPathGap, scale);
    m_path->setGeometry({wideLeft, y, wide, pathHeight});
    y = snap(y + pathHeight + kFormGap, scale);

    password->setGeometry({left, y, inner, fieldHeight});
    y = snap(y + fieldHeight + kLineGap, scale);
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
    y = snap(y + kStatusHeight, scale);
    m_hint->setGeometry({wideLeft, y, wide, hintHeight});
    y = snap(y + hintHeight + kLineGap, scale);

    submit->setGeometry({left, y, inner, buttonHeight});
    y = snap(y + buttonHeight + kLineGap, scale);

    // The key file: a link to choose one, or its name and a button to remove it.
    const SizeF choose = m_chooseKeyFile->sizeHint();
    m_chooseKeyFile->setGeometry({snap((width - choose.width) / 2, scale), y, std::ceil(choose.width), keyHeight});
    const double clear = metrics::glyphButton;
    const double nameWidth = std::min(std::ceil(m_keyFileName->sizeHint().width), std::max(0.0, inner - clear));
    const double nameX = snap((width - nameWidth - clear) / 2, scale);
    m_keyFileName->setGeometry({nameX, y, nameWidth, keyHeight});
    m_clearKeyFile->setGeometry({nameX + nameWidth, y + snap((keyHeight - clear) / 2, scale), clear, clear});
    y = snap(y + keyHeight, scale);

    if (hardwareLine) {
        y = snap(y + kPathGap, scale);
        const SizeF chooseKey = m_chooseHardwareKey->sizeHint();
        m_chooseHardwareKey->setGeometry(
            {snap((width - chooseKey.width) / 2, scale), y, std::ceil(chooseKey.width), keyHeight});
        const double keyNameWidth =
            std::min(std::ceil(m_hardwareKeyName->sizeHint().width), std::max(0.0, inner - clear));
        const double keyNameX = snap((width - keyNameWidth - clear) / 2, scale);
        m_hardwareKeyName->setGeometry({keyNameX, y, keyNameWidth, keyHeight});
        m_clearHardwareKey->setGeometry(
            {keyNameX + keyNameWidth, y + snap((keyHeight - clear) / 2, scale), clear, clear});
        y = snap(y + keyHeight, scale);
    }
    y = snap(y + kFormGap, scale);

    const SizeF other = m_other->sizeHint();
    m_other->setGeometry({snap((width - other.width) / 2, scale), y, std::ceil(other.width), otherHeight});
}

void UnlockView::paint(Painter& painter)
{
    painter.fillRect(localRect(), Theme::current().background);
}

} // namespace passwords::ui
