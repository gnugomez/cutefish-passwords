// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace passwords::app {

// Characters of a client's or a page's text a prompt shows, by default.
inline constexpr size_t kDisplayTextLength = 120;

// Text another program chose (a browser, a page, a keyring client, an
// item's label) as one line of a card or prompt: control characters, line
// and paragraph separators become spaces, bidirectional controls go,
// invalid UTF-8 becomes U+FFFD, the ends are trimmed, and past
// `maxCharacters` (0: no limit) it is cut with an ellipsis. Only for
// showing; stored values keep what they hold.
std::string displayText(std::string_view text, size_t maxCharacters = kDisplayTextLength);

} // namespace passwords::app
