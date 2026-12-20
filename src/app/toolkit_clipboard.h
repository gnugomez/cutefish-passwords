// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/clipboard_guard.h"

// The toolkit's clipboard behind ClipboardAccess. Built apart, in
// passwords-app-clipboard, so the rest of this layer needs no graphical
// library.
namespace passwords::app {

class ToolkitClipboard final : public ClipboardAccess
{
public:
    void setText(const std::string& text, bool secret) override;
    bool ownsData() const override;
    void clear() override;
};

} // namespace passwords::app
