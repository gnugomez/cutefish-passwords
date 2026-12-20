// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/welcomeview.h"

#include "ui/style.h"

#include "base/i18n.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/icon.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr double kGlyph = 48;
static constexpr double kGlyphGap = 16;
static constexpr double kTextGap = 6;
static constexpr double kButtonsGap = 24;

WelcomeView::WelcomeView()
{
    setName("welcome");
    m_glyph = addChild<Icon>("database", kGlyph);
    m_glyph->setColor(ColorId::DisabledText);
    m_title = addChild<Label>();
    m_title->setName("welcome:title");
    m_title->setFontSize(metrics::welcomeTitleSize);
    m_title->setWeight(500);
    m_title->setTextAlignment(Label::TextAlignment::Center);
    m_text = addChild<Label>();
    m_text->setName("welcome:text");
    m_text->setWrap(true);
    m_text->setTextAlignment(Label::TextAlignment::Center);
    m_text->setColor(ColorId::DisabledText);
    m_open = addChild<DialogButton>();
    m_open->setName("welcome:open");
    m_open->onClicked = [this] { openRequested.emit(); };
    m_create = addChild<DialogButton>(std::string(), true);
    m_create->setName("welcome:create");
    m_create->onClicked = [this] { createRequested.emit(); };
    retranslate();
}

void WelcomeView::retranslate()
{
    m_title->setText(tr("Passwords"));
    m_text->setText(tr("Your passwords live in one encrypted file that you keep. Open the one you have, or create a "
                       "new one."));
    m_open->setText(tr("Open Database…"));
    m_create->setText(tr("Create Database…"));
    requestLayout();
}

void WelcomeView::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double inner = std::max(0.0, std::min(width - 2 * metrics::pagePadding, metrics::welcomeWidth));
    const double left = snap((width - inner) / 2, scale);
    const double titleHeight = std::ceil(m_title->heightForWidth(inner));
    const double textHeight = std::ceil(m_text->heightForWidth(inner));
    const SizeF open{std::ceil(m_open->sizeHint().width), m_open->sizeHint().height};
    const SizeF create{std::ceil(m_create->sizeHint().width), m_create->sizeHint().height};
    const double buttonHeight = std::max(open.height, create.height);
    const double total = kGlyph + kGlyphGap + titleHeight + kTextGap + textHeight + kButtonsGap + buttonHeight;
    // Centred in the window, below the header's line.
    const double room = std::max(0.0, geometry().height - metrics::headerHeight);
    double y = metrics::headerHeight + snap(std::max(0.0, (room - total) / 2 - metrics::headerHeight / 2), scale);

    m_glyph->setGeometry({snap((width - kGlyph) / 2, scale), y, kGlyph, kGlyph});
    y = snap(y + kGlyph + kGlyphGap, scale);
    m_title->setGeometry({left, y, inner, titleHeight});
    y = snap(y + titleHeight + kTextGap, scale);
    m_text->setGeometry({left, y, inner, textHeight});
    y = snap(y + textHeight + kButtonsGap, scale);
    // Side by side, the primary one at the end, as a dialog's footer.
    const double gap = metrics::buttonSpacing;
    const double buttonsWidth = open.width + gap + create.width;
    const double x = snap((width - buttonsWidth) / 2, scale);
    m_open->setGeometry({x, y, open.width, buttonHeight});
    m_create->setGeometry({x + open.width + gap, y, create.width, buttonHeight});
}

void WelcomeView::paint(Painter& painter)
{
    painter.fillRect(localRect(), Theme::current().background);
}

} // namespace passwords::ui
