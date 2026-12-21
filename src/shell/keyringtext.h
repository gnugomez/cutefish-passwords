// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace passwords::shell {

// A string a program chose (its file name, an item's label), made fit to
// show on one line of a card: control characters and line breaks become
// spaces, characters that reorder text (bidirectional controls) go, bytes
// that are not UTF-8 become U+FFFD, and past `maxCharacters` it ends in an
// ellipsis. Labels draw plain text, so nothing is interpreted either way;
// this keeps a program from reshaping the card or hiding part of a name.
std::string shownText(std::string_view text, size_t maxCharacters = 80);

} // namespace passwords::shell
