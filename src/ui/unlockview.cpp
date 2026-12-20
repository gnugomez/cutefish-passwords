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
        if (m_form->isBusy() || !m_form->error()->isVisible())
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

void UnlockView::setBusy(bool busy)
{
    m_form->setBusy(busy);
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

    const bool busy = m_form->isBusy();
    m_chooseKeyFile->setEnabled(!busy);
    m_clearKeyFile->setEnabled(!busy);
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
    const double buttonHeight = std::ceil(submit->sizeHint().height);
    const double otherHeight = std::ceil(m_other->sizeHint().height);
    const double hintHeight = m_hint->isVisible() ? std::ceil(m_hint->heightForWidth(wide)) : 0;
    const double total = kGlyph + kGlyphGap + nameHeight + kPathGap + pathHeight + kFormGap + fieldHeight + kLineGap
                         + kStatusHeight + hintHeight + kLineGap + buttonHeight + kLineGap + keyHeight + kFormGap
                         + otherHeight;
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
    error->setGeometry({wideLeft, y + snap((kStatusHeight - errorHeight) / 2, scale), wide, errorHeight});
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
    y = snap(y + keyHeight + kFormGap, scale);

    const SizeF other = m_other->sizeHint();
    m_other->setGeometry({snap((width - other.width) / 2, scale), y, std::ceil(other.width), otherHeight});
}

void UnlockView::paint(Painter& painter)
{
    painter.fillRect(localRect(), Theme::current().background);
}

} // namespace passwords::ui
