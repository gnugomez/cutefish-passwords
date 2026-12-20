// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/toolkit_clipboard.h"

#include "ui/clipboard.h"

namespace passwords::app {

void ToolkitClipboard::setText(const std::string& text, bool secret)
{
    cutefish::ui::MimeData data;
    data.setText(text);
    if (secret)
        data.setData(std::string(kPasswordManagerHintType), std::string(kPasswordManagerHintSecret));
    cutefish::ui::Clipboard::setMimeData(data);
}

bool ToolkitClipboard::ownsData() const
{
    return cutefish::ui::Clipboard::ownsData();
}

void ToolkitClipboard::clear()
{
    cutefish::ui::Clipboard::clear();
}

} // namespace passwords::app
