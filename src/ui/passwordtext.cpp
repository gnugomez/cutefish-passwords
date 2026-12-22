// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/passwordtext.h"

#include "ui/style.h"

#include "ui/label.h"

#include <algorithm>
#include <cmath>
#include <string_view>
#include <utility>
#include <vector>

using namespace cutefish::ui;

namespace passwords::ui {

static constexpr double kFontSize = metrics::points(13);
static constexpr int kMinimumLines = 3;

static ColorRecipe colourOf(std::string_view character)
{
    const char c = character.front();
    if (c >= '0' && c <= '9')
        return PasswordsColor::PasswordDigit;
    if (c >= 'A' && c <= 'Z')
        return PasswordsColor::PasswordUpperCase;
    if (c >= 'a' && c <= 'z')
        return ColorId::Text;
    return PasswordsColor::PasswordSymbol;
}

static std::vector<Label::Span> colouredSpans(const std::vector<std::string>& lines)
{
    std::vector<Label::Span> spans;
    for (const std::string& line : lines) {
        if (!spans.empty())
            spans.back().text += '\n';
        for (const std::string_view character : charactersOf(line)) {
            Label::Span span;
            span.text = std::string(character);
            span.color = colourOf(character);
            spans.push_back(std::move(span));
        }
    }
    return spans;
}

PasswordText::PasswordText()
{
    m_label = addChild<Label>();
    m_label->setName("passwordText");
    // An unwrapped label shows the first line alone.
    m_label->setWrap(true);
    m_ten = addChild<Label>("0000000000");
    m_ten->setVisible(false);
    for (Label* label : {m_label, m_ten}) {
        label->setFontFamily(monospaceFamily());
        label->setFontSize(kFontSize);
    }
}

void PasswordText::setPassword(std::string password, const GeneratorViewOptions& options)
{
    if (password == m_password && options == m_options)
        return;
    m_password = std::move(password);
    m_options = options;
    m_shownColumns = 0;
    requestLayout();
}

int PasswordText::columns(double width) const
{
    return std::max(1, int(std::floor(width * 10 / std::max(1.0, m_ten->sizeHint().width))));
}

double PasswordText::heightForWidth(double width) const
{
    const int characters = columns(width);
    // Two words fit a line; what is added to them may need one more.
    const bool more = !m_options.added.empty() || m_options.salt != GeneratorViewOptions::Salt::None;
    const int expected = m_options.kind == GeneratorViewOptions::Kind::Words
                             ? (m_options.words + 1) / 2 + int(more)
                             : (m_options.length + characters - 1) / characters;
    const int lines = std::max(expected, int(passwordLines(m_password, m_options, characters).size()));
    return std::max(lines, kMinimumLines) * std::ceil(m_ten->sizeHint().height);
}

void PasswordText::layout()
{
    const double width = geometry().width;
    const int characters = columns(width);
    if (characters != m_shownColumns) {
        m_shownColumns = characters;
        m_label->setSpans(colouredSpans(passwordLines(m_password, m_options, characters)));
    }
    const double height = std::ceil(m_label->heightForWidth(width));
    m_label->setGeometry({0, snap(std::max(0.0, geometry().height - height) / 2, scaleOf(this)), width, height});
}

} // namespace passwords::ui
