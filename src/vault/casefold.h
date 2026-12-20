// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <string>
#include <string_view>

// Case-insensitive comparison of UTF-8 text without a Unicode library.
//
// Folding maps each code point to its simple lower case, one to one, for:
// ASCII; Latin-1 Supplement; Latin Extended-A; the regular pairs of Latin
// Extended-B (U+01CD-U+01DC, U+01DE-U+01EF, U+01F8-U+021F, U+0222-U+0233);
// Latin Extended Additional (U+1E00-U+1E95, U+1EA0-U+1EFF, and U+1E9E to
// U+00DF); Greek and Coptic (U+0386-U+03AB, final sigma to sigma,
// U+03D8-U+03EF); Cyrillic and Cyrillic Supplement (U+0400-U+052F); and the
// fullwidth Latin capitals. U+0130 folds to "i" and U+017F to "s". Nothing
// else changes: no accent stripping, no expansions such as U+00DF to "ss",
// and bytes that are not valid UTF-8 pass through unchanged.
namespace passwords::vault {

// Replaces `out` with the folded text, reusing its storage.
void foldCase(std::string_view text, std::string& out);
std::string foldCase(std::string_view text);

// Negative, zero or positive as `a` sorts before, with or after `b` once
// both are folded, code point by code point. Allocates nothing.
int compareFolded(std::string_view a, std::string_view b);

} // namespace passwords::vault
